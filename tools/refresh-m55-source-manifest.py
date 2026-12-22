#!/usr/bin/env python3
"""Rebuild M55 cumulative-source SHA-256 manifest. Never authorize release."""
from __future__ import annotations
from pathlib import Path
from hashlib import sha256
import json

root = Path(__file__).resolve().parents[1]
manifest_file = root / 'SOURCE_MANIFEST.json'
manifest = json.loads(manifest_file.read_text())
files: dict[str,str] = {}
for file in root.rglob('*'):
    relative = file.relative_to(root)
    if {'.pytest_cache', '__pycache__'}.intersection(relative.parts) or file.suffix == '.pyc':
        continue
    if file.is_symlink():
        raise RuntimeError('symlink present in source: ' + relative.as_posix())
    if file.is_file() and file != manifest_file:
        files[relative.as_posix()] = sha256(file.read_bytes()).hexdigest()
assert sum(name.endswith('.rs') for name in files) == 82
manifest.update({
    'milestone':'AEGIS M55 attended foreground liveness and explicit local viewer launch',
    'artifact_type':'complete cumulative Rust engineering source; native build UNVERIFIED; production NO-GO',
    'distribution':'AEGIS-M55-COMPLETE-SOURCE-NO-GO',
    'comment':'Signed presence during approval, nonblocking exact human consent, immutable request nonce and pinned optional attended LAB viewer. No unattended/password/browser media authorization.',
    'integration_status':'Source-level attended orchestration; native Rust and real two-Windows-machine encrypted screen/input not verified',
    'files':dict(sorted(files.items())),
    'native_compilation_verified':False,
    'commercial_approval':False,
    'python_quality_scripts_in_source':sum(name.endswith('.py') for name in files),
})
manifest_file.write_text(json.dumps(manifest, indent=2, sort_keys=True)+'\n')
print('M55 manifest refreshed:',len(files),'source files, 82 Rust')
