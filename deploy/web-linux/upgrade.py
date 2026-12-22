"""Offline M35 to M36 upgrade. Exchange only the program tree after verifying its origin and the private ledger."""
import argparse
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import tempfile

os.umask(0o077)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--apply", action="store_true", help="exchange program directories after verification")
parser.add_argument("--stage", type=Path, help="only operate on a previously staged test install, as its non-root owner")
args = parser.parse_args()
root = args.stage or Path("/")
owner = os.geteuid()
previous = {
    "bin/aegis-hub": "d5b9930da37c42d287c89c823233b38e667fa16f019e728fd3e47ad53178fab8",
    "web/codec.js": "7215026fe32e86ab2d7265c873ac53d6d56aaa4131958d6d685fc8c11987aa91",
    "web/codec_bg.wasm": "3dc1630f1250e0de0cac0d6e79f0528bd9a695a77bb1b116c50e338c2cc08801",
}
def require(condition, message):
    if not condition:
        raise SystemExit(message)
def check(path, uid, directory=False, private=False):
    info = path.lstat()
    kind = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    mask = 0o077 if private else 0o022
    require(kind and path.resolve() == path and info.st_uid == uid and not info.st_mode & mask,
            "Unexpected ownership, permissions or link at " + str(path))
def durable(path, data, mode):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())
def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

if args.stage:
    require(owner != 0 and root.is_absolute() and root != Path("/"), "Stage requires an absolute non-root test tree")
    check(root, owner, True, True)
    service_uid = owner
else:
    require(owner == 0, "Run as root for the installed service, or use --stage as a regular user")
    state = subprocess.check_output(["systemctl","show","-p","ActiveState","--value","aegis-web.service"], text=True)
    require(state.strip() == "inactive", "Stop aegis-web.service and verify that it is inactive first")
    service_uid = pwd.getpwnam("aegis-web").pw_uid
    require(service_uid != 0, "Invalid service account")
app = root / "opt/aegis-web"
directory = root / "var/lib/aegis-web"
ledger = directory / "ledger.json"
etc = root / "etc/aegis-web"
unit = root / "etc/systemd/system/aegis-web.service"
for path in (app.parent, app, app/"bin", app/"web", directory.parent, etc.parent, unit.parent):
    check(path, owner, True)
check(unit, owner)
require(digest(unit)=="6243b4d22b6c6994481334b86a9248ddbded23d3071d8e317280f293ea499eba",
        "Unexpected service unit. Review the customized installation manually")
check(directory, service_uid, True, True)
check(etc, service_uid, True, True)
lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    raise SystemExit("Active writer. Stop it before upgrade")
require({x.name for x in directory.iterdir()} == {"ledger.json"}, "Unexpected state files or stale lock. Inspect before proceeding")
check(ledger, service_uid, private=True)
require(0 < ledger.stat().st_size <= 67108864, "Unsupported ledger size")
for name in ("server.json","server-key.pem","server-cert.pem","client-ca.pem"):
    check(etc/name, service_uid, private=True)
require(json.loads((etc/"server.json").read_bytes()).get("state_file") == str(ledger), "Custom ledger location")
require({x.relative_to(app).as_posix() for x in app.rglob("*")} == set(previous) | {"bin","web"},
        "Unexpected files under the existing program directory")
for name, hash_value in previous.items():
    check(app/name, owner)
    require(digest(app/name)==hash_value, "Expected the original M35 program set. Refusing replacement")
    check(Path.cwd()/name, owner)
subprocess.run(["./bin/aegis-hub","inspect-state","-state",ledger], check=True)
if not args.apply:
    print("M35 preflight passed. No files were replaced.")
    raise SystemExit(0)
# Both sides of the exchange are on the same filesystem. Never perform
# a sequential copy over the active executable or mix releases.
backup = Path(tempfile.mkdtemp(dir=app.parent, prefix="aegis-web-before-M36-"))
old = backup / "app"
old.mkdir(mode=0o755)
old.chmod(0o755)
for folder in ("web","bin"):
    (old/folder).mkdir()
    (old/folder).chmod(0o755)
for name in previous:
    durable(old/name, Path(name).read_bytes(), 0o755 if name.startswith("bin/") else 0o644)
    require(digest(old/name)==digest(Path(name)), "Staged program verification failed")
durable(backup/"ledger.json", ledger.read_bytes(), 0o600)
require(digest(backup/"ledger.json")==digest(ledger), "State changed during backup")
for folder in (old/"bin",old/"web",old,backup,app.parent):
    sync_dir(folder)
exchange = ctypes.CDLL(None, use_errno=True).renameat2
exchange.argtypes = [ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
exchange.restype = ctypes.c_int
if exchange(-100, os.fsencode(old), -100, os.fsencode(app), 2) != 0:
    raise OSError(ctypes.get_errno(), "Atomic directory exchange unavailable. Original installation retained")
sync_dir(backup)
sync_dir(app.parent)
print("M36 staged in place. Configuration, keys and live ledger preserved. Service remains stopped.")
print("Private pre-upgrade files:", backup)
