#!/usr/bin/env python3
"""Verify BOTH offline release signatures and atomically stage immutable AEGIS artifacts.

The trusted public keys, signed manifest and detached signatures MUST come
from an administrator-approved OUT-OF-BAND channel. This utility never
executes/install binaries, generates trust keys or downloads remote code.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import stat
import sys
import uuid

from hardened_artifact_gate import validate
from release_integrity import SecurityError, inventory, require, verify, checked_openssl, strict_json, check_manifest


def regular_outside(path: Path, root: Path) -> Path:
    require(path.is_file() and not path.is_symlink(), f'trust material missing or linked: {path}')
    require(not path.resolve().is_relative_to(root.resolve()),
            'trusted verification material must be supplied OUTSIDE the untrusted release tree')
    return path


def safe_destination(target: Path) -> None:
    require(target.is_absolute() and not target.exists() and not target.is_symlink(),
            'destination must be a new absolute directory, never a link')
    parent = target.parent
    require(parent.is_dir() and not parent.is_symlink(), 'staging parent must exist and not be a link')
    if os.name == 'posix':
        m = parent.stat()
        require(m.st_uid == os.geteuid() and not (m.st_mode & 0o077),
                'staging parent must be owned by the current user and inaccessible to other users')
    else:
        raise SecurityError('secure staging currently requires a POSIX host with private directory modes')


def private_copy(source: Path, output: Path, records: list[dict]) -> None:
    output.mkdir(mode=0o700)
    for record in records:
        rel = Path(record['path'])
        src = source / rel
        dst = output / rel
        dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        original_mode = src.stat(follow_symlinks=False).st_mode
        require(stat.S_ISREG(original_mode) and not src.is_symlink(), f'symlinked source refused: {rel}')
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
        source_fd = os.open(src, flags)
        try:
            with os.fdopen(source_fd, 'rb') as readable:
                before = os.fstat(readable.fileno())
                require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                        f'unsafe source link or file: {rel}')
                with open(dst, 'xb') as writable:
                    while data := readable.read(1024 * 1024):
                        writable.write(data)
                    writable.flush()
                    os.fsync(writable.fileno())
                after = os.fstat(readable.fileno())
                require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) ==
                        (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns),
                        f'source mutated while copying: {rel}')
                dst.chmod(0o700 if original_mode & stat.S_IXUSR else 0o600)
        except Exception:
            raise
    for folder in sorted((p for p in output.rglob('*') if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
        folder.chmod(0o700)


def stage(args: argparse.Namespace) -> None:
    root = args.root
    require(args.native in ('linux', 'windows'), 'signed staging requires explicit --native linux or --native windows validation')
    require(root.is_dir() and not root.is_symlink(), 'release tree must be a directory')
    paths = [args.manifest, args.pq_public, args.classical_public, args.pq_signature, args.classical_signature]
    for file in paths:
        regular_outside(file, root)
    tool = checked_openssl(args.openssl)
    # First verification catches obvious tampering before creating a staging tree.
    verify(tool, root, args.manifest, args.pq_public, args.classical_public,
           args.pq_signature, args.classical_signature)
    validate(root, args.native)
    release = strict_json(args.manifest.read_bytes())
    check_manifest(release)
    require(release['release_id'] == args.expected_release_id,
            'signed release identifier does not match the independently authorized deployment target')
    safe_destination(args.destination)
    records = inventory(root)
    work = args.destination.parent / f'.aegis-verified-{uuid.uuid4().hex}'
    try:
        private_copy(root, work, records)
        # Crucial: verify the ACTUAL COPY that an admin will install. This
        # closes the verify/copy TOCTOU gap, including changed source files.
        verify(tool, work, args.manifest, args.pq_public, args.classical_public,
               args.pq_signature, args.classical_signature)
        validate(work, args.native)
        require(not args.destination.exists(), 'destination appeared during staging')
        work.rename(args.destination)
    finally:
        if work.exists():
            shutil.rmtree(work)
    print(f'IMMUTABLE SIGNED STAGE PASS: {args.destination}')
    print('Only execute installers from this PRIVATE verified stage; do not copy files from the original release again.')


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('command', choices=('verify', 'stage'))
    p.add_argument('--root', type=Path, required=True)
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--pq-public', type=Path, required=True)
    p.add_argument('--classical-public', type=Path, required=True)
    p.add_argument('--pq-signature', type=Path, required=True)
    p.add_argument('--classical-signature', type=Path, required=True)
    p.add_argument('--openssl', default='openssl')
    p.add_argument('--native', choices=('auto', 'none', 'windows', 'linux'), default='auto')
    p.add_argument('--destination', type=Path)
    p.add_argument('--expected-release-id', default='')
    args = p.parse_args()
    try:
        if args.command == 'stage':
            require(args.destination is not None and bool(args.expected_release_id), '--destination and --expected-release-id mandatory for staging')
            stage(args)
        else:
            for file in (args.manifest, args.pq_public, args.classical_public,
                         args.pq_signature, args.classical_signature):
                regular_outside(file, args.root)
            verify(checked_openssl(args.openssl), args.root, args.manifest,
                   args.pq_public, args.classical_public,
                   args.pq_signature, args.classical_signature)
            validate(args.root, args.native)
            print('SIGNED RELEASE VERIFIED: dual publisher authentication, complete inventory, artifact security gate')
        return 0
    except (SecurityError, OSError, ValueError, RuntimeError) as error:
        print(f'SIGNED RELEASE REJECTED: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
