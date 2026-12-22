#!/usr/bin/env python3
"""Regenerate M56 development source manifest; cannot authorize production."""
from __future__ import annotations
from hashlib import sha256
from pathlib import Path
import json
root=Path(__file__).resolve().parents[1]
manifest_path=root/'SOURCE_MANIFEST.json'
manifest=json.loads(manifest_path.read_text())
files={}
for p in root.rglob('*'):
    r=p.relative_to(root)
    if {'__pycache__','.pytest_cache'}.intersection(r.parts) or p.suffix=='.pyc':
        continue
    if p.is_symlink():
        raise RuntimeError('source symlink forbidden: '+r.as_posix())
    if p.is_file() and p!=manifest_path:
        files[r.as_posix()]=sha256(p.read_bytes()).hexdigest()
if sum(n.endswith('.rs') for n in files)!=82:
    raise RuntimeError('missing native Rust product source')
manifest.update({
    'milestone':'AEGIS M56 isolated managed GUI attended handoff',
    'distribution':'AEGIS-M56-COMPLETE-SOURCE-NO-GO',
    'artifact_type':'Complete cumulative Rust engineering source, native compilation UNVERIFIED',
    'integration_status':'GUI and relay wiring authored, native Rust builds and Windows runtime not executed',
    'comment':'Extended managed-only human pairing window, WebSocket PING handling, continuous GUI with local view-only guard, Host local permission ceiling. Existing legacy mTLS bridge unchanged.',
    'native_compilation_verified':False,
    'commercial_approval':False,
    'files':dict(sorted(files.items())),
    'python_quality_scripts_in_source':sum(n.endswith('.py') for n in files),
})
manifest_path.write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
print('M56 manifest refreshed:',len(files),'source files, 82 Rust files')
