"""Offline, initial pilot only. No generated private material belongs in the kit."""
import argparse
import getpass
import ipaddress
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

os.umask(0o077)
p = argparse.ArgumentParser(description=__doc__)
p.add_argument("directory", type=Path)
p.add_argument("server_name")
p.add_argument("tenant")
p.add_argument("host")
p.add_argument("technician")
a = p.parse_args()
base = a.directory
if not base.is_absolute() or base.resolve() != base or base.exists() or not base.parent.is_dir():
    p.error("choose a new absolute directory with an existing parent and no links")
if not sys.stdin.isatty() or not sys.stderr.isatty():
    p.error("start an interactive terminal for private password entry")
for name in [a.host, a.technician, a.tenant]:
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", name):
        p.error("invalid alias or tenant")
name = a.server_name.lower()
if not re.fullmatch(r"[a-z0-9.-]{1,253}", name):
    p.error("use an IPv4 address or an ASCII DNS name")
try:
    addr = ipaddress.IPv4Address(name)
except ValueError:
    if name.split('.')[-1].isdigit():
        p.error("invalid address")
else:
    if not any(addr in ipaddress.ip_network(n) for n in ("127.0.0.1/32","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")):
        p.error("private deployment addresses only")
pw = getpass.getpass("Technician PFX password (16 or more characters): ")
if not (16 <= len(pw) <= 128 and pw.isascii() and pw.isprintable()) or pw != getpass.getpass("Confirm password: "):
    p.error("use matching passwords with 16–128 printable ASCII characters")
def hub(verb,*args):
    subprocess.run(["./bin/aegis-hub",verb,"-dir",base,"-tenant",a.tenant,*args],check=True)
hub("bootstrap","-server-name",name)
# Production public origin is standard HTTPS on TCP 443. The underlying
# development bootstrap uses 8443 for isolated integration tests.
server_config = base / "server" / "server.json"
import json
config = json.loads(server_config.read_text())
if config["public_url"] != "https://" + name + ":8443":
    p.error("unexpected bootstrap origin; refusing to rewrite")
config["public_url"] = "https://" + name
config["listen"] = "127.0.0.1:443"
server_config.write_text(json.dumps(config, indent=2) + "\n")

for role, alias in [("host",a.host),("technician",a.technician)]:
    hub("enroll","-role",role,"-alias",alias)
out = base/"export.pending"
out.mkdir()
shutil.copytree(base/"server",out/"server")
host = base/"clients"/(a.tenant+"-host-"+a.host)
tech = base/"clients"/(a.tenant+"-technician-"+a.technician)
(out/"host").mkdir()
(out/"technician").mkdir()
for f in ("client-cert.pem","client-key.pem","ca.pem"):
    shutil.copyfile(host/f,out/"host"/f)
shutil.copyfile(tech/"ca.pem",out/"technician"/"ca.pem")
pfx = out/"technician"/"technician.pfx"
subprocess.run(["openssl","pkcs12","-export","-inkey",tech/"client-key.pem","-in",tech/"client-cert.pem",
                "-name","AEGIS "+a.technician,"-keypbe","AES-256-CBC","-certpbe","AES-256-CBC",
                "-macalg","sha256","-iter","200000","-out",pfx,"-passout","stdin"],
               input=(pw+"\n").encode("ascii"),check=True)
subprocess.run(["openssl","pkcs12","-in",pfx,"-noout","-passin","stdin"],
               input=(pw+"\n").encode("ascii"),check=True)
del pw
subprocess.run(["openssl","x509","-noout","-fingerprint","-sha256","-in",tech/"ca.pem"],check=True)
out.rename(base/"exports")
print("Three separate exports ready under", base/"exports")
print("Keep the entire issuing tree offline. Transfer each individual export only to its intended recipient.")
