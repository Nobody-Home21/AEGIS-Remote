#!/usr/bin/env python3
"""Hash complete M57 source. This does not authorize deployment or attest publisher authenticity."""
from __future__ import annotations
from pathlib import Path
from hashlib import sha256
import json
r=Path(__file__).resolve().parents[1]
m=r/'SOURCE_MANIFEST.json'
meta=json.loads(m.read_text())
files={}
for p in r.rglob('*'):
 rel=p.relative_to(r)
 if {'__pycache__','.pytest_cache'}.intersection(rel.parts) or p.suffix=='.pyc':continue
 if p.is_symlink():raise SystemExit('refusing source symlink: '+rel.as_posix())
 if p.is_file() and p!=m:files[rel.as_posix()]=sha256(p.read_bytes()).hexdigest()
if sum(name.endswith('.rs') for name in files)!=82:raise SystemExit('incomplete Rust workspace')
meta.update({
 'milestone':'AEGIS M57 request-bound managed inner attended E2EE context',
 'distribution':'AEGIS-M57-COMPLETE-SOURCE-NO-GO',
 'artifact_type':'Complete cumulative Rust engineering source; native compilation NOT VERIFIED',
 'integration_status':'M57 request-derived inner attended Context source; signed media grant and runtime unverified',
 'comment':'Canonical request-derived tenant/target/tag is included in the existing Host-authenticated E2EE Context. Manual trusted transfer remains a lab limitation. No new arbitrary session duration limit. NO-GO.',
 'native_compilation_verified':False,
 'commercial_approval':False,
 'files':dict(sorted(files.items())),
 'python_quality_scripts_in_source':sum(name.endswith('.py') for name in files),
 })
m.write_text(json.dumps(meta,indent=2,sort_keys=True)+'\n')
print('M57 source manifest refreshed:',len(files),'entries; 82 Rust files')
