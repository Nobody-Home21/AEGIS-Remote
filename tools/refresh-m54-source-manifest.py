#!/usr/bin/env python3
"""Developer packaging tool. Updates source SHA manifest, never approves rollout."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import sys


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    path = root / 'SOURCE_MANIFEST.json'
    data = json.loads(path.read_text('utf8'))
    hashes = {}
    for file in root.rglob('*'):
        name = file.relative_to(root)
        if ({'.pytest_cache', '__pycache__'} & set(name.parts)) or file.suffix == '.pyc':
            continue
        if file.is_symlink():
            raise RuntimeError(f'no symlinks in source package: {name}')
        if file.is_file() and file != path:
            hashes[name.as_posix()] = hashlib.sha256(file.read_bytes()).hexdigest()
    expected_rust = sum(key.endswith('.rs') for key in hashes)
    if expected_rust != 82:
        raise RuntimeError(f'critical Rust source inventory changed: {expected_rust}')
    data.update({
        'milestone': 'M54 feature-gated attended Full and Host operator workflows',
        'artifact_type': 'AEGIS M54 complete cumulative engineering source; not native compiled; production NO-GO',
        'distribution': 'AEGIS-M54-COMPLETE-SOURCE-NO-GO',
        'comment': 'M54 exact attended request/approval with independent loopback E2EE bridge; no auto-approve, password/unattended/browser media, or production authorization.',
        'integration_status': 'Source-level attended operator orchestration, native Rust build and two-PC Windows E2EE integration still unverified',
        'files': dict(sorted(hashes.items())),
        'native_compilation_verified': False,
        'commercial_approval': False,
        'python_quality_scripts_in_source': sum(name.endswith('.py') for name in hashes),
    })
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n', encoding='utf8')
    print(f'M54 manifest rebuilt: {len(hashes)} files, 82 Rust source files; rollout remains NO-GO')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
