#!/usr/bin/env python3
"""Verify the M38 source SHA-256 inventory, optionally safely unpack a WSL source tar.

Only verifies consistency with its co-located manifest, not publisher identity.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import tarfile

MAX_SOURCE_BYTES = 256 * 1024 * 1024
MAX_MEMBER_BYTES = 32 * 1024 * 1024


def require(predicate: bool, reason: str) -> None:
    if not predicate:
        raise ValueError(reason)


def safe_name(name: str) -> str:
    require(name and '\\' not in name and not name.startswith('/') and not name.startswith('./'),
            f'unsafe archive path: {name!r}')
    p = PurePosixPath(name)
    require(p.as_posix()==name and ':' not in name and all(part not in ('', '.', '..') and not part.endswith(('.', ' ')) for part in p.parts)
            and not re.match(r'^[A-Za-z]:', name) and not name.startswith('~'),
            f'unsafe archive path: {name!r}')
    return str(p)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as fh:
        for block in iter(lambda: fh.read(1048576), b''):
            h.update(block)
    return h.hexdigest()


def source_files(root: Path) -> dict[str, str]:
    manifest_file = root / 'SOURCE_MANIFEST.json'
    manifest = json.loads(manifest_file.read_text(encoding='utf-8'))
    expected = manifest.get('files')
    require(isinstance(expected, dict) and len(expected) >= 400, 'invalid or incomplete source manifest')
    require(manifest.get('cargo_lock_included') is True, 'missing locked Cargo dependencies')
    for name, digest in expected.items():
        safe_name(name)
        require(isinstance(digest, str) and re.fullmatch('[0-9a-fA-F]{64}', digest) is not None,
                f'invalid manifest digest: {name}')
        path = root.joinpath(*PurePosixPath(name).parts)
        require(path.resolve()==root.resolve().joinpath(*PurePosixPath(name).parts) and not path.is_symlink() and path.is_file() and path.stat().st_nlink == 1,
                f'missing or linked source file: {name}')
        require(sha256(path).lower() == digest.lower(), f'source SHA-256 mismatch: {name}')
    return expected


def extract_verified_source(archive_path: Path, output_path: Path) -> None:
    require(not output_path.exists() and not output_path.is_symlink(), 'source destination already exists')
    with tarfile.open(archive_path, 'r:gz') as archive:
        members = archive.getmembers()
        require(400 <= len(members) <= 2500, 'source archive file count outside approved bounds')
        names = set()
        regular_files = []
        total = 0
        for member in members:
            rel = safe_name(member.name.rstrip('/') if member.isdir() else member.name)
            if member.isdir():
                continue  # BSD and GNU tar may include normal parent directories.
            require(member.isfile(), f'archive contains link or device: {rel}')
            require(rel not in names, f'duplicate archive entry: {rel}')
            names.add(rel)
            regular_files.append(member)
            total += member.size
            require(0 <= member.size <= MAX_MEMBER_BYTES and total <= MAX_SOURCE_BYTES,
                    'source archive size limit exceeded')
        require('SOURCE_MANIFEST.json' in names, 'missing source manifest')
        output_path.mkdir(mode=0o700)
        try:
            for member in regular_files:
                rel = safe_name(member.name)
                target = output_path.joinpath(*PurePosixPath(rel).parts)
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                payload = archive.extractfile(member)
                require(payload is not None, f'unreadable source file: {rel}')
                with target.open('xb') as dest, payload:
                    shutil.copyfileobj(payload, dest, 1048576)
                target.chmod(0o600)
            expected = source_files(output_path)
            require(names == set(expected) | {'SOURCE_MANIFEST.json'},
                    'source archive contains unlisted or missing files')
        except Exception:
            shutil.rmtree(output_path, ignore_errors=True)
            raise
    print(f'LINUX SOURCE PASS: {len(expected)} pinned source files, no links or undeclared files')


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument('--root', type=Path)
    group.add_argument('--extract-tar', type=Path)
    p.add_argument('--output', type=Path)
    args = p.parse_args()
    try:
        if args.root is not None:
            require(args.output is None, '--output requires --extract-tar')
            expected = source_files(args.root)
            print(f'LINUX SOURCE PASS: {len(expected)} SHA-256-verified files')
        else:
            require(args.output is not None and args.output.is_absolute(), 'absolute --output required')
            extract_verified_source(args.extract_tar, args.output)
        return 0
    except (OSError, json.JSONDecodeError, tarfile.TarError, ValueError) as exc:
        print(f'LINUX SOURCE REJECTED: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
