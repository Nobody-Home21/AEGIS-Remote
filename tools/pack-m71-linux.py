"""Create the offline reference kit from a trusted Linux CPython 3.12 environment."""
from pathlib import Path
from hashlib import sha256
from importlib.metadata import distribution
import base64
import json
import platform
import shutil
import sys
import tarfile
import tempfile

root=Path(__file__).resolve().parents[1]
if sys.platform!='linux' or platform.machine()!='x86_64' or sys.version_info[:2]!=(3,12):
    raise SystemExit('Run on Linux x64 using CPython 3.12.')
if len(sys.argv)!=2:raise SystemExit('Supply a new output .tar.gz path.')
out=Path(sys.argv[1]).resolve()
if out.exists():raise SystemExit('Choose a new archive path.')
with tempfile.TemporaryDirectory() as stage:
    dest=Path(stage)/'AEGIS-M71-Linux-x64'
    vendor=dest/'vendor'
    vendor.mkdir(parents=True)
    for line in (root/'assist'/'requirements.txt').read_text().splitlines():
        if not line or line.startswith('#'):continue
        name,version=line.split('==')
        package=distribution(name)
        if package.version!=version:raise SystemExit(f'Missing {line}')
        license_count=0
        for item in package.files or []:
            if '..' in item.parts or item.is_absolute() or item.suffix=='.pyc' or item.name in ('INSTALLER','REQUESTED','RECORD','direct_url.json'):continue
            if item.suffix in ('.pth','.pyo') or item.hash is None:raise SystemExit(f'Unexpected metadata {item}')
            src=Path(package.locate_file(item))
            if not src.is_file() or src.is_symlink():raise SystemExit(f'Unexpected vendor file {item}')
            payload=src.read_bytes()
            if item.hash.mode!='sha256' or base64.urlsafe_b64encode(sha256(payload).digest()).decode().rstrip('=')!=item.hash.value:
                raise SystemExit(f'Installed bytes changed for {item}')
            if 'license' in item.name.lower():license_count+=1
            target=vendor/item
            target.parent.mkdir(exist_ok=True,parents=True)
            target.write_bytes(payload)
        if not license_count:raise SystemExit(f'License file missing for {name}')
    shutil.copytree(root/'assist',dest/'assist',ignore=shutil.ignore_patterns('__pycache__','*.pyc','offline.py','bootstrap.py'))
    shutil.copyfile(root/'assist'/'offline.py',dest/'offline.py')
    shutil.copyfile(root/'docs'/'M71-OPERATIONS.md',dest/'OPERATIONS.md')
    shutil.copyfile(root/'docs'/'M71-FEATURE-COVERAGE.md',dest/'FEATURE-COVERAGE.md')
    shutil.copyfile(root/'M71_RELEASE_GATES.json',dest/'M71_RELEASE_GATES.json')
    shutil.copyfile(root/'M71-VERIFICATION.md',dest/'VERIFICATION.md')
    (dest/'README.md').write_text("""# AEGIS Assist M71 for Linux x64

The separate account Hub and technician console use the native Linux server kit. Full deployment guides are in the matching source archive under docs.

The offline kit contains the Python reference hub, web client, visible desktop host and Python dependencies. It requires CPython 3.12 on x86-64 Linux. The host also needs Tk, X11, XTest, /usr/bin/xrandr, system TrueType fonts and a local unlocked logind session. The two-tab practice workspace runs without a desktop host.

Run `./aegis` to open practice mode. If the browser does not open, visit http://127.0.0.1:8765/assist/ on the same computer. Use **Open second desk** to try both roles. Start the optional desktop host separately with `./aegis host`. Stop the hub with Ctrl+C.

Use `./aegis --help` for command names. In OPERATIONS.md substitute `./aegis` for `./start-aegis.sh`. Node 24 is used only by the tests. The original Rust workspace, Windows packaging, Rust hub build and source launcher are in the full project ZIP.

The kit is for isolated evaluation. Keep it separate from any installed hub. It contains no credentials. The file inventory detects accidental changes and is unsigned. The included dependencies retain their license notices under vendor.
""")
    entry=dest/'aegis'
    entry.write_text('''#!/usr/bin/env bash
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
if command -v python3.12 >/dev/null 2>&1; then
    exec python3.12 -I -B -S "$root/offline.py" "$@"
fi
exec python3 -I -B -S "$root/offline.py" "$@"
''')
    entry.chmod(0o755)
    files={p.relative_to(dest).as_posix():sha256(p.read_bytes()).hexdigest() for p in sorted(dest.rglob('*')) if p.is_file()}
    (dest/'SHA256.json').write_text(json.dumps(files,indent=2,sort_keys=True)+'\n')
    def normalize(info):
        info.uid=info.gid=0
        info.uname=info.gname=''
        return info
    with tarfile.open(out,'x:gz',compresslevel=7) as tar:tar.add(dest,arcname=dest.name,filter=normalize)
    print('Packaged',len(files),'verified kit files.')
