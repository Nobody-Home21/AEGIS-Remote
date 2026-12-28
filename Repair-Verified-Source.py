#!/usr/bin/env python3
"""Read-only by default: reconcile an AEGIS checkout against a verified source ZIP.

Use --restore to explicitly restore the archive's *original* bytes after backing up
all affected checkout files. Never changes SOURCE_MANIFEST.json. Only a listed lockfile can be restored.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import sys
import tempfile
import zipfile


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_rel(name: str) -> bool:
    path = PurePosixPath(name)
    return (bool(name) and path.as_posix() == name and not name.startswith('/') and '\\' not in name
            and ':' not in name and all(part not in ('.', '..', '') for part in path.parts))


def verified_archive(path: Path):
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        if len(names)>2500 or sum(a.file_size for a in z.infolist())>256*1024*1024 or any(a.file_size>32*1024*1024 for a in z.infolist()):
            raise ValueError('Unexpected source archive size')
        if len(names) != len(set(names)):
            raise ValueError('ZIP has duplicate entries')
        if any(not safe_rel(n.rstrip('/')) for n in names):
            raise ValueError('ZIP has unsafe or ambiguous paths')
        roots = [n[:-len('SOURCE_MANIFEST.json')] for n in names if n.endswith('/SOURCE_MANIFEST.json')]
        if len(roots) != 1:
            raise ValueError('ZIP must contain exactly one AEGIS project manifest')
        prefix = roots[0]
        if prefix + 'Cargo.toml' not in names:
            raise ValueError('ZIP does not contain AEGIS Cargo.toml')
        manifest = json.loads(z.read(prefix + 'SOURCE_MANIFEST.json'))
        entries = manifest.get('files')
        if (manifest.get('application_runtime_language')!='Rust workspace, Python Assist reference, browser JavaScript'
                or manifest.get('milestone') not in ('M59','M60','M61','M62','M63','M64','M65','M66','M67','M68','M69','M70','M71') or not isinstance(entries,dict)
                or entries.get('Cargo.lock')!=('cb9fb5b71cbfbef3a008918c4974e15649f4fa8442e1b6bb2284059775bd20ce' if manifest.get('milestone')=='M71' else '484dc70f67ca32b6b3060289ebd95ea43667cb4d0aaa051efa66eea4797b2019' if manifest.get('milestone') in ('M68','M69','M70','M71') else 'a80ea865e7b57f787058751ae78943ca369c20c93e58631a93af0f0068dc0d43' if manifest.get('milestone') in ('M62','M63','M64','M65','M66','M67') else '192842c57d1a6c88c4e7e17eceba7106cefffb4d59b6161cf0cc0fb390b93269')
                or (manifest['milestone']=='M61' and digest(z.read(prefix+'SOURCE_MANIFEST.json'))!='4971d8ead64419a8db5eb8360cbcac929824dec71179642c598f4f7df627b643')
                or (manifest['milestone']=='M62' and digest(z.read(prefix+'SOURCE_MANIFEST.json'))!='1820d8f8586e9bf87b277e67622a70535d4f044c267976f0da243e28de48ff45')
                or (manifest['milestone']=='M63' and digest(z.read(prefix+'SOURCE_MANIFEST.json'))!='136154054c359ed11dc37e1192593728dda9aa27363778b662bc1ae536592fb0')
                or (manifest['milestone']=='M64' and digest('\n'.join(sorted(entries)).encode())!='512d55d1cf0a0bf5ae2ae96586d87984d241c3c5c64b672859f13517c99a391b')
                or (manifest['milestone']=='M65' and digest('\n'.join(sorted(entries)).encode())!='794420182e3b263d3446249fd17b627f5d3d89d7d21f29b832bcc129fee047e0')
                or (manifest['milestone']=='M66' and digest('\n'.join(sorted(entries)).encode())!='003c18f9254c1b2aebf79225d5ee87129989228d5e25ac6b510299d4b9f58e88')
                or (manifest['milestone']=='M67' and digest('\n'.join(sorted(entries)).encode())!='0134462d9dbaf3020fa9a1b37ef6f5db45c5c44d0e8c38f9cdd16b930768578f')
                or (manifest['milestone']=='M68' and digest('\n'.join(sorted(entries)).encode())!='deda280bd6fab3e4f20a3cd33a2c00d83071db98ac587ef0760ed057f6354e85')
                or (manifest['milestone']=='M69' and digest('\n'.join(sorted(entries)).encode())!='2bd0ce8787e1c414a0a520bcdb0e65caa9710d336c178bb146d1bc9638f824c7')
                or (manifest['milestone']=='M70' and digest('\n'.join(sorted(entries)).encode())!='570596db6dd96aa750a54eb27647cb5296d8cf2ac4986b98d04c81e75e131452')
                or (manifest['milestone']=='M71' and digest('\n'.join(sorted(entries)).encode())!='522fd8a191c6cb9c82ab857c30ad813ff80f6eee8876872802fb8ddb9bc13bbe')
                or (manifest['milestone']=='M60' and digest(z.read(prefix+'SOURCE_MANIFEST.json'))!='713ca557851ab14fc3bed9d3eee0b0433a5b4dde703071c4c92816aea620ed7b')
                or (manifest['milestone']=='M59' and digest(z.read(prefix+'SOURCE_MANIFEST.json'))!='956bdbad33bcf2ed6ef04727354cfabffee696de4bcac0bdca79b8f7ec899cdf')):
            raise ValueError('Unexpected AEGIS distribution')
        if {n for n in names if not n.endswith('/')} != {prefix+k for k in entries} | {prefix+'SOURCE_MANIFEST.json'}:
            raise ValueError('Incorrect ZIP inventory')
        contents = {}
        for rel, expected in entries.items():
            if not safe_rel(rel) or not isinstance(expected, str) or len(expected) != 64:
                raise ValueError('Invalid path or SHA-256 in source manifest: ' + str(rel))
            name = prefix + rel
            if name not in names:
                raise ValueError('Archive missing manifest entry: ' + rel)
            member = z.getinfo(name)
            if member.is_dir() or (member.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError('Manifest entry is a directory or symlink: ' + rel)
            data = z.read(name)
            if digest(data).lower() != expected.lower():
                raise ValueError('Archive is inconsistent with manifest: ' + rel)
            contents[rel] = data
        return manifest, contents


def checked_target(root: Path, rel: str) -> Path:
    path = root / Path(*PurePosixPath(rel).parts)
    if path.is_symlink() or path.resolve()!=path:
        raise ValueError('Refusing symlinked file: ' + rel)
    parent = path.parent.resolve()
    if not parent.is_relative_to(root.resolve()):
        raise ValueError('Refusing path outside project: ' + rel)
    if path.exists() and not path.is_file():
        raise ValueError('Refusing non-file target: ' + rel)
    return path


def inspect(root: Path, contents: dict[str, bytes]) -> list[dict[str, str]]:
    changes = []
    for rel in sorted(contents):
        file = checked_target(root, rel)
        if not file.is_file():
            changes.append({'path': rel, 'status': 'missing', 'actual_sha256': ''})
        else:
            current = digest(file.read_bytes())
            if current != digest(contents[rel]):
                changes.append({'path': rel, 'status': 'modified', 'actual_sha256': current})
    return changes


def restore(root: Path, contents: dict[str, bytes], changes: list[dict[str, str]], only: str | None):
    targets = [x for x in changes if only is None or x['path'] == only]
    if not targets:
        return None, []
    stamp = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    backup_dir = root.parent / f'AEGIS-INTEGRITY-BACKUP-{stamp}-{os.getpid()}'
    backup_dir.mkdir(parents=True, exist_ok=False)
    records = []
    # Back up *every* existing modified file before replacing any file.
    for x in targets:
        file = checked_target(root, x['path'])
        if file.exists():
            backup = backup_dir / Path(*PurePosixPath(x['path']).parts)
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(file, backup)
            if digest(backup.read_bytes()) != x['actual_sha256']:
                raise RuntimeError('Backup verification failed; no sources replaced: ' + x['path'])
        records.append({'path': x['path'], 'previous': x['actual_sha256'],
                        'approved_sha256': digest(contents[x['path']]), 'status': x['status']})
    (backup_dir / 'RESTORE_AUDIT.json').write_text(json.dumps(records, indent=2) + '\n', encoding='utf-8')
    for x in targets:
        file = checked_target(root, x['path'])
        file.parent.mkdir(parents=True, exist_ok=True)
        data = contents[x['path']]
        fd, temp_name = tempfile.mkstemp(dir=file.parent, prefix='.aegis-verified-', suffix='.tmp')
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            if digest(Path(temp_name).read_bytes()) != digest(data):
                raise RuntimeError('Staged restore hash mismatch: ' + x['path'])
            os.replace(temp_name, file)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
    return backup_dir, targets


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, default=Path.cwd(), help='Extracted project directory containing Cargo.toml')
    parser.add_argument('--zip', dest='zip_path', type=Path, required=True, help='Original unmodified cumulative AEGIS ZIP')
    parser.add_argument('--restore', action='store_true', help='Explicitly restore mismatched files, with SHA-256-checked backups')
    parser.add_argument('--only', default=None, help='Restore only one approved relative path (with --restore)')
    parser.add_argument('--json-report', type=Path, default=None)
    args = parser.parse_args(argv)
    root = args.project.resolve()
    if not (root / 'Cargo.toml').is_file() or not (root / 'SOURCE_MANIFEST.json').is_file():
        parser.error('--project must be the AEGIS root containing Cargo.toml and SOURCE_MANIFEST.json')
    if args.only and (not safe_rel(args.only) or not args.restore):
        parser.error('--only requires --restore and a safe relative filename')
    manifest, contents = verified_archive(args.zip_path.resolve())
    local_manifest = json.loads((root / 'SOURCE_MANIFEST.json').read_text(encoding='utf-8'))
    if local_manifest != manifest:
        raise ValueError('Local SOURCE_MANIFEST.json differs from the selected distribution ZIP. Use the correct ZIP, or extract a fresh checkout.')
    if args.only and args.only not in contents:
        parser.error('--only path does not occur in the trusted distribution')
    changes = inspect(root, contents)
    print(f'Verified reference ZIP: {args.zip_path.name} ({len(contents)} entries)')
    print(f'Source mismatches: {len(changes)}')
    for x in changes:
        print(f"  {x['status']:8} {x['path']}\n    actual: {x['actual_sha256']}\n    expected: {digest(contents[x['path']])}")
    if args.json_report:
        args.json_report.parent.mkdir(parents=True, exist_ok=True)
        args.json_report.write_text(json.dumps({'project': str(root), 'zip': str(args.zip_path.resolve()), 'mismatches': changes}, indent=2) + '\n', encoding='utf-8')
    if args.restore:
        backup, restored = restore(root, contents, changes, args.only)
        if backup:
            print(f'Restored {len(restored)} file(s). Verified backups: {backup}')
        remaining = inspect(root, contents)
        if remaining:
            print(f'{len(remaining)} source mismatches remain. Run without --only to inspect.', file=sys.stderr)
            return 2
        print('PASS: complete checkout matches trusted ZIP manifest; unlisted files and target untouched.')
        return 0
    if changes:
        print('No files changed. To restore approved bytes with backups, rerun with --restore.')
        return 2
    print('PASS: source matches distribution ZIP. No repair needed.')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        raise SystemExit(3)
