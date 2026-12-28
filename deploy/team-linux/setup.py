"""Install the combined account server. A lab never touches services or system trust."""
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

KIT = Path(__file__).resolve().parent
APP = Path("/opt/aegis-team")
STATE = Path("/var/lib/aegis-team")
UNIT = Path("/etc/systemd/system/aegis-team.service")
HOOK = Path("/etc/letsencrypt/renewal-hooks/deploy/aegis-team")
USER = "aegis-team"
os.umask(0o077)

def check(ok, msg):
    if not ok:
        raise SystemExit(msg)

def run(*cmd, **kwargs):
    return subprocess.run([str(v) for v in cmd], check=True, **kwargs)

def name(value, title):
    value = value or input(title + "  ").strip()
    check(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", value), "Use a 1–64 character name beginning with a letter or digit. Dots, hyphens and underscores are allowed.")
    return value

def account(args):
    tenant = name(args.tenant, "Tenant ID")
    user = name(args.admin, "Administrator username")
    if args.password_stdin:
        check(not sys.stdin.isatty(), "Use the standard hidden prompt when running interactively.")
        pw = sys.stdin.readline().rstrip("\r\n")
    else:
        check(sys.stdin.isatty(), "Run interactively for the password prompt or pipe a secret with --password-stdin.")
        pw = getpass.getpass("Administrator password (14–256 characters)  ")
        check(pw == getpass.getpass("Confirm password  "), "Passwords do not match.")
    check(14 <= len(pw.strip()) and len(pw) <= 256 and pw.isprintable() and pw.casefold()!=user.casefold(), "Choose a password of 14–256 printable characters.")
    return tenant, user, (pw + "\n").encode()

def private(path, data, owner=None, mode=0o600):
    with path.open("xb") as f:
        f.write(data)
        if owner:
            os.fchown(f.fileno(), owner.pw_uid, owner.pw_gid)
        os.fchmod(f.fileno(), mode)
        f.flush()
        os.fsync(f.fileno())

def verify():
    files = ["Hub/aegis-hub", "Hub/aegis-link", "Web/codec.js", "Web/codec_bg.wasm", "setup.py", "setup.sh", "aegis-team.service", "country-access.sh"]
    inventory = KIT / "SHA256SUMS.txt"
    check(inventory.is_file(), "Run setup from the extracted Linux native kit.")
    sums = {line[66:].removeprefix("./"):line[:64] for line in inventory.read_text().splitlines() if len(line)>66}
    for item in files:
        path = KIT / item
        check(path.is_file() and not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest()==sums.get(item), "Missing or altered kit file " + item)

def make_config(root, state, host, port, owner, output=None):
    authority = host if port==443 else f"{host}:{port}"
    config = dict(listen=("0.0.0.0" if owner else "127.0.0.1")+f":{port}", public_url="https://"+authority,
                  tls_cert=str(root/"server.pem"), tls_key=str(root/"server.key"),
                  client_ca=str(root/"unused-client-ca.pem"), state_file=str(state/"team.json"))
    private((output or root)/"server.json", json.dumps(config, indent=2).encode(), owner, 0o400)
    return config

def create(root, owner, credentials, reset=False):
    tenant, user, password = credentials
    opts = dict(user=owner.pw_uid, group=owner.pw_gid, extra_groups=[]) if owner else {}
    run(root/"Hub/aegis-hub","team-reset-admin" if reset else "team-create","-config",root/"server.json","-tenant",tenant,"-user",user,input=password, **opts)

def copy_runtime(root):
    for item in ("Hub/aegis-hub", "Hub/aegis-link", "Web/codec.js", "Web/codec_bg.wasm"):
        target = root/item
        target.parent.mkdir(mode=0o755,exist_ok=True)
        target.parent.chmod(0o755)
        private(target, (KIT/item).read_bytes(), mode=0o755 if item.startswith("Hub/") else 0o644)

def probe(root, config, lab=False):
    env=os.environ.copy()
    if lab:
        env["SSL_CERT_FILE"]=str(root/"lab-ca.pem")
    else:
        env.pop("SSL_CERT_FILE",None)
    for _ in range(18):
        p=subprocess.run([root/"Hub/aegis-link","team-health","-hub",config["public_url"]],env=env,capture_output=True,timeout=9)
        if not p.returncode:
            print("Verified the AEGIS Hub over HTTPS at", config["public_url"],flush=True)
            return
        time.sleep(.35)
    raise SystemExit("HTTPS probe failed. Check the DNS name, server chain, CA trust and service log.\n"+p.stderr.decode(errors="replace")[:350])

def rehearsal(args):
    root=args.lab.absolute()
    if not root.exists():
        creds=account(args)
        root.mkdir(mode=0o700)
        copy_runtime(root)
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            ca=Path(tmp)/"ca.key"
            csr=Path(tmp)/"server.csr"
            ext=Path(tmp)/"server.ext"
            ext.write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
            run("openssl","req","-new","-x509","-nodes","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-subj","/CN=AEGIS temporary lab CA","-days","7","-addext","basicConstraints=critical,CA:TRUE","-keyout",ca,"-out",root/"lab-ca.pem")
            run("openssl","req","-new","-nodes","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-subj","/CN=127.0.0.1","-keyout",root/"server.key","-out",csr)
            run("openssl","x509","-req","-in",csr,"-CA",root/"lab-ca.pem","-CAkey",ca,"-set_serial","1","-days","7","-extfile",ext,"-out",root/"server.pem")
        conf=make_config(root,root,"127.0.0.1",args.port or 8443,None)
        create(root,None,creds)
    else:
        check(root.is_dir() and not root.is_symlink() and (root/"lab-ca.pem").is_file() and (root/"team.json").is_file(), "Supply a new lab directory or an existing AEGIS lab.")
        conf=json.loads((root/"server.json").read_text())
        check(not args.port or args.port==urlsplit(conf["public_url"]).port,"Existing lab uses another port. Use its configured port or a new directory.")
        check(conf["listen"].startswith("127.0.0.1:") and conf["public_url"].startswith("https://127.0.0.1:"),"Unexpected lab configuration")
    print("Loopback lab only. No system trust, firewall or service changes.",flush=True)
    cmd=[root/"Hub/aegis-hub","serve-team","-config",root/"server.json","-assets",root/"Web"]
    with subprocess.Popen(cmd) as proc:
        try:
            probe(root,conf,True)
            if not args.check_only:
                print("Press Ctrl+C to stop.",flush=True)
                raise SystemExit(proc.wait())
        except KeyboardInterrupt:
            pass
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=15)

def verify_chain(cert,key,host):
    check(cert.is_file() and key.is_file() and cert.stat().st_size<=65536 and key.stat().st_size<=32768, "Check the server chain and unencrypted private key paths.")
    a=run("openssl","x509","-in",cert,"-pubkey","-noout",capture_output=True)
    b=run("openssl","pkey","-passin","pass:","-in",key,"-pubout",capture_output=True)
    check(a.stdout==b.stdout,"Certificate and key do not match.")
    run("openssl","verify","-verify_hostname",host,"-purpose","sslserver","-untrusted",cert,cert)

def start(config):
    run("systemctl","enable","--now",UNIT.name)
    run("systemctl","start",UNIT.name)
    probe(APP,config)

def rotate(args, config, owner):
    if args.renew:
        line=Path(os.environ.get("RENEWED_LINEAGE","/")).resolve()
        if not (APP/"acme").exists() or str(line)!=(APP/"acme").read_text():
            return
        args.cert,args.key=line/"fullchain.pem",line/"privkey.pem"
    check(args.cert and args.key,"Provide both --cert and --key.")
    verify_chain(args.cert,args.key,urlsplit(config["public_url"]).hostname)
    with tempfile.TemporaryDirectory(dir=APP) as tmp:
        stage=Path(tmp)
        pair={"server.pem":args.cert,"server.key":args.key}
        for n,src in pair.items():
            private(stage/n,src.read_bytes(),owner,0o400)
            shutil.copyfile(APP/n,stage/(n+".old"))
        try:
            for n in pair:
                os.replace(stage/n,APP/n)
            run("systemctl","restart",UNIT.name)
            probe(APP,config)
        except BaseException:
            for n in pair:
                old=stage/(n+".old")
                os.chown(old,owner.pw_uid,owner.pw_gid)
                old.chmod(0o400)
                os.replace(old,APP/n)
            run("systemctl","restart",UNIT.name)
            raise

def upgrade(config):
    # Stage the exact checked runtime on the same volume, then swap only
    # binaries and assets. Never replace a live ledger with a stale snapshot.
    for name in ("Hub","Web","setup.py"):
        check((APP/name).exists() and not (APP/name).is_symlink(),"Check the existing installation.")
    with tempfile.TemporaryDirectory(dir=APP) as tmp:
        stage=Path(tmp)
        copy_runtime(stage)
        private(stage/"setup.py",Path(__file__).read_bytes(),mode=0o500)
        backup=Path(tempfile.mkdtemp(prefix="aegis-before-m71-",dir=APP.parent))
        print("Keep this private snapshot for offline recovery",backup,flush=True)
        run("systemctl","stop",UNIT.name)
        moved=[]
        try:
            for name in ("team.json",*(p.name for p in STATE.glob("aegis-history-*.json")),*(p.name for p in STATE.glob("team.geo-*"))):
                original=STATE/name
                check(original.is_file() and not original.is_symlink(),"Unexpected state path")
                shutil.copyfile(original,backup/name)
                (backup/name).chmod(0o600)
            run(stage/"Hub/aegis-hub","inspect-state","-state",backup/"team.json")
            for name in ("Hub","Web","setup.py"):
                os.replace(APP/name,backup/name)
                moved.append(name)
                os.replace(stage/name,APP/name)
        except BaseException:
            for name in reversed(moved):
                if (APP/name).exists():
                    os.replace(APP/name,stage/name)
                os.replace(backup/name,APP/name)
            run("systemctl","start",UNIT.name)
            raise
        try:
            start(config)
        except BaseException:
            run("systemctl","stop",UNIT.name)
            def snapshot(folder):
                files=[folder/"team.json",*folder.glob("aegis-history-*.json"),*folder.glob("team.geo-*")]
                result={}
                for path in files:
                    check(path.is_file() and not path.is_symlink(),"Unexpected state path")
                    digest=hashlib.sha256()
                    with path.open("rb") as src:
                        for block in iter(lambda:src.read(1048576),b""):
                            digest.update(block)
                    result[path.name]=digest.digest()
                return result
            try:
                if snapshot(STATE)==snapshot(backup):
                    for name in reversed(moved):
                        os.replace(APP/name,stage/name)
                        os.replace(backup/name,APP/name)
                    print("Readiness failed. Previous runtime restored. State was unchanged.",file=sys.stderr)
                else:
                    print("Readiness failed after a ledger change. M71 retained. Check service logs and preserve the private snapshot.",file=sys.stderr)
            finally:
                run("systemctl","start",UNIT.name)
            raise
        print("Upgrade complete. Linked accounts and server certificates were retained.")

def change_port(args,cfg,owner):
    check(args.port is not None,"Use --change-port --port NUMBER.")
    old=urlsplit(cfg["public_url"])
    if args.port==(old.port or 443):
        return start(cfg)
    with socket.socket() as sock:
        sock.bind(("0.0.0.0",args.port))
    with tempfile.TemporaryDirectory(dir=APP) as tmp:
        stage=Path(tmp)
        saved=(APP/"server.json").read_bytes()
        updated=make_config(APP,STATE,old.hostname,args.port,owner,output=stage)
        os.replace(stage/"server.json",APP/"server.json")
        try:
            run("systemctl","restart",UNIT.name)
            probe(APP,updated)
        except BaseException:
            private(stage/"old",saved,owner,0o400)
            os.replace(stage/"old",APP/"server.json")
            run("systemctl","restart",UNIT.name)
            raise
    print("Port changed. Link PCs to the new Hub address",updated["public_url"])

def install(args):
    check(os.geteuid()==0 and Path("/run/systemd/system").is_dir(),"Use sudo on a Linux server running systemd, or run --lab as a normal user.")
    if APP.exists() or STATE.exists() or UNIT.exists():
        check((APP/"server.json").is_file() and (STATE/"team.json").is_file() and UNIT.is_file(),"Partial installation detected. Preserve the database and inspect /opt/aegis-team and /var/lib/aegis-team before retrying.")
        cfg=json.loads((APP/"server.json").read_text())
        owner=pwd.getpwnam(USER)
        active=urlsplit(cfg["public_url"])
        print("Installed Hub",cfg["public_url"],flush=True)
        check(not args.domain or args.domain.lower()==active.hostname,"The installed DNS name differs. Keep the existing name or plan a certificate and address migration.")
        if args.change_port:
            return change_port(args,cfg,owner)
        check(not args.port or args.port==(active.port or 443),"The port differs. Use --change-port --port NUMBER to change the installed address.")
        if args.upgrade:
            return upgrade(cfg)
        if args.renew or args.rotate:
            return rotate(args,cfg,owner)
        if args.new_tenant or args.reset_admin:
            creds=account(args)
            run("systemctl","stop",UNIT.name)
            try:
                create(APP,owner,creds,args.reset_admin)
            finally:
                run("systemctl","start",UNIT.name)
        else:
            print("Existing installation found. Preserving accounts, binaries and certificates.")
        return start(cfg)
    check(not (args.upgrade or args.change_port or args.new_tenant or args.reset_admin or args.renew or args.rotate),"Install the server first.")
    check(all(not p.is_symlink() for p in (APP,STATE,UNIT)),"Refusing linked installation paths")
    host=(args.domain or input("Hub DNS name, e.g. support.example.com  ")).strip().lower()
    check(0<len(host)<254 and "." in host and host.split(".")[-1].isalpha() and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",p) for p in host.split(".")), "Enter the DNS name without a scheme or port.")
    port=args.port or 443
    with socket.socket() as sock:
        sock.bind(("0.0.0.0",port))
    if not (args.cert or args.key or args.acme):
        args.acme=input("Use Certbot for a public DNS name? Requires TCP 80 and Certbot. [y/N]  ").strip().lower() in ("y","yes")
    if args.acme:
        check(not (args.cert or args.key) and shutil.which("certbot") and not HOOK.exists(), "Install Certbot first and check that the AEGIS renewal hook is unused.")
        run("certbot","certonly","--standalone","--preferred-challenges","http","--cert-name",host,"-d",host)
        acme=Path("/etc/letsencrypt/live")/host
        args.cert,args.key=acme/"fullchain.pem",acme/"privkey.pem"
    else:
        args.cert=args.cert or Path(input("Server full chain PEM path  ").strip())
        args.key=args.key or Path(input("Server key PEM path  ").strip())
    verify_chain(args.cert,args.key,host)
    creds=account(args)
    try:
        pwd.getpwnam(USER)
        raise SystemExit("The service account aegis-team already exists without an installation. Resolve the name conflict first.")
    except KeyError:
        pass
    run("useradd","--system","--user-group","--home-dir",STATE,"--no-create-home","--shell",shutil.which("nologin") or "/usr/sbin/nologin",USER)
    owner=pwd.getpwnam(USER)
    made=[]
    try:
        APP.mkdir()
        made.append(APP)
        os.chown(APP,0,owner.pw_gid)
        APP.chmod(0o750)
        STATE.mkdir(mode=0o700)
        made.append(STATE)
        os.chown(STATE,owner.pw_uid,owner.pw_gid)
        copy_runtime(APP)
        private(APP/"server.pem",args.cert.read_bytes(),owner,0o400)
        private(APP/"server.key",args.key.read_bytes(),owner,0o400)
        private(APP/"setup.py",Path(__file__).read_bytes(),mode=0o500)
        cfg=make_config(APP,STATE,host,port,owner)
        create(APP,owner,creds)
        if args.acme:
            private(APP/"acme",str(acme.resolve()).encode())
            HOOK.parent.mkdir(parents=True, exist_ok=True)
            private(HOOK,b"#!/bin/sh\nexec /usr/bin/python3 -I /opt/aegis-team/setup.py --renew\n",mode=0o700)
            made.append(HOOK)
        private(UNIT,(KIT/UNIT.name).read_bytes(),mode=0o644)
        made.append(UNIT)
        run("systemctl","daemon-reload")
    except BaseException:
        for p in reversed(made):
            if p.is_dir():
                shutil.rmtree(p)
            else:
                p.unlink()
        subprocess.run(["userdel",USER],check=False)
        raise
    try:
        start(cfg)
    except BaseException:
        print("Files and accounts were saved. Initial startup failed for",cfg["public_url"],"Check systemctl status aegis-team. Retry setup.sh or use --change-port --port NUMBER.",file=sys.stderr)
        raise
    print("Open",cfg["public_url"],"and sign in as",creds[1])
    print("Use the same address and your username on Full and Host. Allow client traffic on TCP",port)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab",type=Path,metavar="NEW_DIRECTORY",help="loopback only, no services")
    parser.add_argument("--check-only",action="store_true",help="exit lab after the HTTPS probe")
    parser.add_argument("--domain")
    parser.add_argument("--port",type=int)
    parser.add_argument("--tenant")
    parser.add_argument("--admin")
    parser.add_argument("--password-stdin",action="store_true")
    parser.add_argument("--cert",type=Path)
    parser.add_argument("--key",type=Path)
    mode=parser.add_mutually_exclusive_group()
    for v in ("new-tenant","reset-admin","acme","rotate","renew","upgrade","change-port"):
        mode.add_argument("--"+v,action="store_true")
    args=parser.parse_args()
    check(sys.version_info>=(3,9) and platform.machine()=="x86_64" and sys.platform.startswith("linux"),"Use x86-64 Linux with Python 3.9 or later.")
    check(args.port is None or 1<=args.port<=65535,"Invalid port")
    check(not args.check_only or args.lab,"--check-only requires --lab.")
    if args.renew:
        check(KIT==APP,"Use the installed Certbot hook")
    else:
        verify()
    if args.lab:
        check(not (args.change_port or args.upgrade or args.new_tenant or args.reset_admin or args.rotate or args.renew or args.acme),"Lab mode cannot manage a system service.")
        check((args.port or 8443)>1023,"Choose a non-privileged lab port")
        rehearsal(args)
    else:
        install(args)

if __name__=="__main__":
    try:
        main()
    except (subprocess.CalledProcessError, OSError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(f"Setup failed. {exc}") from exc
