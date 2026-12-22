#!/usr/bin/env python3
"""Inspect an AEGIS M38 Linux x64 release tar without extracting it.

Enforces exact checksums, ELF64 x86-64, WASM magic, basic packaging safety, and
source-manifest attribution. This is an engineering gate, NOT signature verification.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import struct
import sys
import tarfile

ROOT = 'AEGIS-M38-Linux-x64'
REQUIRED = {
    'bin/aegis-hub', 'bin/aegis-link', 'web/codec.js', 'web/codec_bg.wasm',
    'install.sh', 'provision.sh', 'provision.py', 'install.py', 'upgrade.sh',
    'disable.sh', 'check.sh', 'README.md', 'BUILD_EVIDENCE.json', 'SHA256SUMS',
    'AEGIS-Deploy.sh', 'DEPLOYMENT.md', 'EXECUTION_PREFLIGHT.md',
}
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024 * 1024


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def inspect(archive: Path, source_manifest: Path | None = None) -> dict:
    require(archive.is_file() and not archive.is_symlink(), 'archive absent or linked')
    require(0 < archive.stat().st_size < MAX_ARCHIVE_BYTES, 'archive size outside limit')
    with tarfile.open(archive, 'r:gz') as tar:
        members = tar.getmembers()
        require(10 <= len(members) <= 200, 'unexpected Linux kit member count')
        mapping = {}
        for member in members:
            if member.isdir():
                d = member.name.rstrip('/')
                require(d == ROOT or d.startswith(ROOT + '/'), f'unsafe kit directory: {d}')
                parts = PurePosixPath(d).parts
                require(all(part not in ('.', '..') for part in parts), f'unsafe directory path: {d}')
                continue
            require(member.isfile() and member.size <= MAX_FILE_BYTES,
                    f'non-regular, linked or oversized kit member: {member.name}')
            prefix = ROOT + '/'
            require(member.name.startswith(prefix), f'kit root mismatch: {member.name}')
            relative = member.name[len(prefix):]
            path = PurePosixPath(relative)
            require(relative and not relative.startswith('/') and '\\' not in relative
                    and path.parts and all(s not in ('.', '..') for s in path.parts)
                    and not re.match(r'^[a-zA-Z]:', relative),
                    f'unsafe kit path: {relative}')
            require(relative not in mapping, f'duplicate kit path: {relative}')
            mapping[relative] = member
        require(REQUIRED <= mapping.keys(), f'missing kit files: {sorted(REQUIRED - mapping.keys())}')
        def payload(name: str) -> bytes:
            f = tar.extractfile(mapping[name])
            require(f is not None, f'unreadable kit entry: {name}')
            with f:
                return f.read()
        data = {}
        total = 0
        for key in mapping:
            body = payload(key)
            total += len(body)
            require(total < MAX_ARCHIVE_BYTES, 'kit too large')
            data[key] = body
        checksums = {}
        for raw in data['SHA256SUMS'].decode('utf-8').splitlines():
            match = re.fullmatch(r'([a-fA-F0-9]{64})  \./(.+)', raw)
            require(match is not None, f'invalid checksum record: {raw!r}')
            digest, name = match.groups()
            require(name not in checksums, f'duplicate checksum record: {name}')
            checksums[name] = digest.lower()
        require(set(checksums) == set(mapping) - {'SHA256SUMS'},
                'checksums do not enumerate every kit file exactly once')
        for name, digest in checksums.items():
            require(hashlib.sha256(data[name]).hexdigest() == digest, f'kit checksum mismatch: {name}')
        for name in ('bin/aegis-hub', 'bin/aegis-link'):
            blob = data[name]
            require(len(blob) > 64 and blob[:6] == b'\x7fELF\x02\x01', f'ELF64 little-endian required: {name}')
            require(struct.unpack_from('<H', blob, 18)[0] == 62, f'ELF x86-64 required: {name}')
            require(mapping[name].mode & 0o111, f'executable permissions missing: {name}')
        require(data['web/codec_bg.wasm'][:4] == b'\x00asm', 'invalid WASM codec')
        require(data['web/codec.js'].strip(), 'empty browser codec JS')
        evidence = json.loads(data['BUILD_EVIDENCE.json'])
        require(evidence.get('schema') == 'aegis.m38.linux-x64-engineering.v1'
                and evidence.get('native_target') == 'x86_64-unknown-linux-musl'
                and evidence.get('browser_target') == 'wasm32-unknown-unknown',
                'Linux build evidence target mismatch')
        require(evidence.get('cargo_locked') is True and evidence.get('production_ready') is False,
                'invalid engineering status in build evidence')
        if evidence.get('native_managed_enrollment') == 'M43-native-v1-compiled':
            require('MANAGED_ENROLLMENT.md' in data and b'NOT a production release' in data['MANAGED_ENROLLMENT.md'],
                    'M43 requires its explicit managed-enrollment deployment restrictions')
        if source_manifest is not None:
            require(hashlib.sha256(source_manifest.read_bytes()).hexdigest() ==
                    evidence.get('source_manifest_sha256'), 'source manifest mismatch')
    return {'files': len(mapping), 'binaries': ['aegis-hub', 'aegis-link'], 'sha256': hashlib.sha256(archive.read_bytes()).hexdigest()}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive', type=Path, required=True)
    p.add_argument('--source-manifest', type=Path)
    args = p.parse_args()
    try:
        stats = inspect(args.archive, args.source_manifest)
        print(f'LINUX KIT PASS: {stats["files"]} files; ELF64 x86-64 Hub + Link; WASM codec; full checksums; SHA-256 {stats["sha256"]}')
        return 0
    except (OSError, tarfile.TarError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f'LINUX KIT REJECTED: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
