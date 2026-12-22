"""Validate and install a private initial deployment. Never replace a running or existing installation."""
import argparse
import grp
import ipaddress
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import stat
import subprocess
import time
from urllib.parse import urlsplit

os.umask(0o077)
p = argparse.ArgumentParser(description=__doc__)
p.add_argument("server",type=Path)
p.add_argument("address",type=ipaddress.IPv4Address)
p.add_argument("--stage",type=Path,help="create a new local test tree without changing system files")
p.add_argument("--enable-managed",action="store_true",help="opt into native managed device ID registration on the same 443 TLS listener")
p.add_argument("--managed-tenant",default="Pilot",help="initial managed enrollment tenant label")
p.add_argument("--managed-host-uses",type=int,default=25)
p.add_argument("--managed-full-uses",type=int,default=5)
a = p.parse_args()
root = a.stage or Path("/")
if a.enable_managed:
    require_tenant=a.managed_tenant
    if not (1<=len(require_tenant)<=64 and require_tenant[0].isalnum() and
            all(c.isascii() and (c.isalnum() or c in '._-') for c in require_tenant)):
        raise SystemExit("invalid managed tenant name")
    if not 1<=a.managed_host_uses<=1000 or not 1<=a.managed_full_uses<=1000:
        raise SystemExit("managed enrollment key issue limit must be 1-1000")
src = a.server
def require(ok,msg):
    if not ok:
        raise SystemExit(msg)
def run(*cmd,**opts):
    return subprocess.run(cmd,check=True,**opts)
def safe(path):
    return path.is_absolute() and path.resolve()==path and not any(ord(c)<32 for c in str(path))
def object_pairs(pairs):
    require(len(dict(pairs))==len(pairs),"duplicate config key")
    return dict(pairs)
require(safe(src) and src.is_dir() and safe(root),"use absolute paths without links")
require(any(a.address in ipaddress.ip_network(n) for n in ("127.0.0.1/32","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")),"only private IPv4 addresses or 127.0.0.1")
require(not a.stage or not root.exists(),"use a new test directory")
expected={"server.json","server-cert.pem","server-key.pem","client-ca.pem","state","state/ledger.json"}
require({str(x.relative_to(src)) for x in src.rglob("*")}==expected,"use only the initial server export, without extra files")
for f in [src]+[src/name for name in sorted(expected)]:
    m=f.lstat()
    require(m.st_uid==os.geteuid() and not (m.st_mode & 0o077),"owner-only files and directories required (root for system install)")
    directory = f in (src,src/"state")
    require(stat.S_ISDIR(m.st_mode) if directory else stat.S_ISREG(m.st_mode) and m.st_nlink==1 and 0<m.st_size<=(67108864 if f.name=="ledger.json" else 65536),"invalid file, link or size")
cfg=json.loads((src/"server.json").read_text(),object_pairs_hook=object_pairs)
require(set(cfg)=={"listen","public_url","tls_cert","tls_key","client_ca","state_file"},"unexpected server fields")
url=urlsplit(cfg["public_url"])
require(url.hostname and cfg["public_url"]=="https://"+url.hostname and url.port is None,"expected one HTTPS origin on port 443")
try:
    numeric=ipaddress.ip_address(url.hostname)
except ValueError:
    check="-verify_hostname"
else:
    require(numeric==a.address,"IP SAN must match the bind address")
    check="-verify_ip"
run("openssl","verify","-purpose","sslserver",check,url.hostname,"-CAfile",src/"client-ca.pem",src/"server-cert.pem")
cert=run("openssl","x509","-in",src/"server-cert.pem","-noout","-pubkey",stdout=subprocess.PIPE).stdout
key=run("openssl","pkey","-in",src/"server-key.pem","-passin","pass:","-pubout",stdout=subprocess.PIPE).stdout
require(cert==key,"server key mismatch")
run("./bin/aegis-hub","inspect-state","-state",src/"state/ledger.json")
if not a.stage:
    with socket.socket() as s:
        s.bind((str(a.address),443))
app=root/"opt/aegis-web"
etc=root/"etc/aegis-web"
state=root/"var/lib/aegis-web"
unit=root/"etc/systemd/system/aegis-web.service"
# There is no separate Web daemon: one pinned `serve-web` process handles
# the API, browser assets and mTLS listener. Reject accidental native-only units.
unit_source=Path("aegis-web.service")
unit_text=unit_source.read_text()
require("ExecStart=/opt/aegis-web/bin/aegis-hub serve-web -config /etc/aegis-web/server.json -assets /opt/aegis-web/web" in unit_text,
        "service unit must serve Hub and Web assets on one listener")
require("User=aegis-web" in unit_text and "AmbientCapabilities=CAP_NET_BIND_SERVICE" in unit_text,
        "missing unprivileged service or TCP 443 bind capability")
for path in (app,etc,state,unit):
    require(safe(path) and not path.exists(),"existing installation or unsafe path, refusing replacement")
uid,gid=os.geteuid(),os.getegid()
if not a.stage:
    require(uid==0 and Path("/run/systemd/system").is_dir(),"systemd and root required for system install")
    require(not any((Path(d)/unit.name).exists() for d in ("/lib/systemd/system","/usr/lib/systemd/system","/run/systemd/system")),"unit already installed")
    for lookup in (pwd.getpwnam,grp.getgrnam):
        try:lookup("aegis-web")
        except KeyError:continue
        raise SystemExit("service account or group already exists, refusing reuse")
    for path in (app.parent,etc.parent,state.parent,unit.parent):
        require(path.is_dir() and path.stat().st_uid==0 and not path.stat().st_mode & 0o022,"unsafe system parent")
    run("useradd","--system","--user-group","--no-create-home","--home-dir",state,"--shell","/usr/sbin/nologin","aegis-web")
    identity=pwd.getpwnam("aegis-web")
    uid,gid=identity.pw_uid,identity.pw_gid
else:
    root.mkdir(mode=0o700)
    for parent in (app.parent,etc.parent,state.parent,unit.parent):
        parent.mkdir(parents=True,exist_ok=True)
def write(path,data,mode,private=False):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    path.chmod(mode)
    if private and not a.stage:os.chown(path,uid,gid)
for path in (app,app/"bin",app/"web",etc,state):
    path.mkdir()
    if path not in (etc,state):path.chmod(0o755)
for name in ("bin/aegis-hub","web/codec.js","web/codec_bg.wasm"):
    write(app/name,Path(name).read_bytes(),0o755 if name.startswith("bin/") else 0o644)
cfg.update(listen=str(a.address)+":443",state_file=str(state/"ledger.json"))
if a.enable_managed:
    managed_file=state/"managed.json"
    run("./bin/aegis-hub","managed-init","-state",managed_file)
    require(managed_file.is_file(),"native managed state initialization failed")
    managed_file.chmod(0o600)
    cfg["managed_state_file"]=str(managed_file)
    token_dir=(root/"root/aegis-managed-initial") if not a.stage else root/"managed-tokens"
    require(not token_dir.exists() and safe(token_dir),"managed enrollment secret output already exists")
    token_dir.mkdir(mode=0o700,parents=True)
    if not a.stage:
        require(token_dir.stat().st_uid==0 and token_dir.stat().st_mode & 0o077==0,
                "managed enrollment secrets require root-only directory")
    for edition,count in (("host",a.managed_host_uses),("full",a.managed_full_uses)):
        run("./bin/aegis-hub","managed-issue","-state",managed_file,
            "-tenant",a.managed_tenant,"-edition",edition,"-uses",str(count),"-hours","8",
            "-output",token_dir/(edition+".token"))
    if not a.stage:os.chown(managed_file,uid,gid)
    print("M43 initial enrollment keys stored privately in",token_dir)
    print("Transfer protected token files to approved clients, remove from Hub afterward.")
for field,f in (("tls_cert","server-cert.pem"),("tls_key","server-key.pem"),("client_ca","client-ca.pem")):
    cfg[field]=str(etc/f)
    write(etc/f,(src/f).read_bytes(),0o400,True)
write(etc/"server.json",(json.dumps(cfg,indent=2)+"\n").encode(),0o400,True)
write(state/"ledger.json",(src/"state/ledger.json").read_bytes(),0o600,True)
write(unit,Path(unit.name).read_bytes(),0o644)
if not a.stage:
    for path in (etc,state):os.chown(path,uid,gid)
    etc.chmod(0o500)
    run("systemctl","daemon-reload")
    try:
        run("systemctl","start",unit.name)
        time.sleep(2)
        run("systemctl","is-active","--quiet",unit.name)
        run("systemctl","enable",unit.name)
    except subprocess.CalledProcessError:
        subprocess.run(["systemctl","stop",unit.name],check=False)
        raise SystemExit("service installation incomplete, inspect journalctl -u aegis-web before recovery")
    print("Service active. Verify from an enrolled client at",cfg["public_url"]+"/web/")
else:
    print("Staged only. No service installed.",etc/"server.json")
