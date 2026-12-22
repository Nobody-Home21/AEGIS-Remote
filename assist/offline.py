"""Offline CPython 3.12 x64 entry. Run with -I -B -S."""
import hashlib
import json
from pathlib import Path
import platform
import sys

if sys.version_info[:2]!=(3,12) or sys.platform not in ('linux','win32') or platform.machine().lower() not in ('x86_64','amd64') or sys.implementation.name!='cpython':
    sys.exit('This offline kit requires x64 Windows or Linux with CPython 3.12. Use the project source on other platforms.')
root=Path(__file__).resolve().parent
if (root/'runtime').is_dir() != (sys.platform=='win32'):
    sys.exit('Select the kit for this operating system.')
inventory=json.loads((root/'SHA256.json').read_text('utf8'))
for name,digest in inventory.items():
    path=root/name
    if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
        sys.exit(f'Kit file missing or changed. Extract a fresh copy. {name}')
sys.path[:0]=[str(root/'assist'),str(root/'vendor')]
import application
try:application.main()
except KeyboardInterrupt:pass
except (ValueError,OSError) as e:sys.exit(f'AEGIS stopped. {e}')
