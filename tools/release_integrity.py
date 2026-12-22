#!/usr/bin/env python3
"""AEGIS offline release inventory, dual-signature verification and byte integrity.

Security boundary: trusted ML-DSA-87 and P-384 verification keys are obtained
OUT OF BAND. This tool is run by the release publisher/administrator before
installation; it is NOT an executable packer, remote update service or runtime
anti-tamper engine.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile

SCHEMA = 'aegis-signed-release-v1'
ALGORITHMS = {'post_quantum': 'ML-DSA-87', 'classical': 'ECDSA-P384-SHA384'}
MAX_MANIFEST = 4_000_000
MAX_FILES = 10000
CHUNK = 1024 * 1024

class SecurityError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SecurityError(message)


def strict_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for k, v in pairs:
        require(k not in result, f'duplicate JSON key: {k}')
        result[k] = v
    return result


def strict_json(raw: bytes) -> dict:
    require(len(raw) <= MAX_MANIFEST, 'manifest exceeds 4MB')
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=strict_pairs,
                     parse_constant=lambda _: (_ for _ in ()).throw(SecurityError('nonfinite JSON')))
    require(isinstance(obj, dict), 'manifest must be a JSON object')
    return obj


def safe_relative(s: str) -> bool:
    if not isinstance(s, str) or not 1 <= len(s) <= 1024 or '\\' in s or ':' in s:
        return False
    path = PurePosixPath(s)
    reserved = {'CON', 'PRN', 'AUX', 'NUL'} | {f'COM{i}' for i in range(1, 10)} | {f'LPT{i}' for i in range(1, 10)}
    segments = s.split('/')
    return (not path.is_absolute() and str(path) == s
            and all(seg not in ('.', '..') and seg == seg.rstrip(' .')
                    and seg.split('.')[0].upper() not in reserved for seg in segments)
            and not any(ord(char) < 32 for char in s))


def inventory(root: Path) -> list[dict]:
    require(root.is_dir() and not root.is_symlink(), 'root must be a real directory')
    files, windows_names = [], set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for dirname in dirnames:
            folder = Path(dirpath) / dirname
            require(not folder.is_symlink(), f'symlinked directory refused: {folder}')
        for name in filenames:
            path = Path(dirpath) / name
            relative = path.relative_to(root).as_posix()
            require(safe_relative(relative), f'unsafe release path: {relative}')
            lowered = relative.casefold()
            require(lowered not in windows_names, f'Windows case-conflicting path: {relative}')
            windows_names.add(lowered)
            mode = path.lstat().st_mode
            require(stat.S_ISREG(mode), f'nonregular/symlink release file: {relative}')
            flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
            fd = os.open(path, flags)
            try:
                with os.fdopen(fd, 'rb') as fh:
                    before = os.fstat(fh.fileno())
                    require(stat.S_ISREG(before.st_mode), f'nonregular release file: {relative}')
                    digest = hashlib.sha256()
                    total = 0
                    while chunk := fh.read(CHUNK):
                        digest.update(chunk)
                        total += len(chunk)
                    after = os.fstat(fh.fileno())
                    require(total == before.st_size == after.st_size
                            and before.st_ino == after.st_ino,
                            f'file mutated during inventory: {relative}')
                    files.append({'path': relative, 'size': total, 'sha256': digest.hexdigest()})
            except Exception:
                # fdopen owns fd; it closes it on both normal and error paths.
                raise
            require(len(files) <= MAX_FILES, 'release contains too many files')
    return sorted(files, key=lambda item: item['path'])


def check_manifest(obj: dict) -> None:
    require(set(obj) == {'schema', 'release_id', 'algorithms', 'files'}, 'unknown manifest fields')
    require(obj['schema'] == SCHEMA, 'unexpected manifest schema')
    release_id = obj['release_id']
    require(isinstance(release_id, str) and re.fullmatch(r'[A-Za-z0-9._-]{4,96}', release_id) is not None,
            'invalid release identifier')
    require(obj['algorithms'] == ALGORITHMS, 'required dual-signature algorithms missing')
    entries = obj['files']
    require(isinstance(entries, list) and 0 < len(entries) <= MAX_FILES, 'empty/oversized inventory')
    prev = ''
    seen_case = set()
    for entry in entries:
        require(isinstance(entry, dict) and set(entry) == {'path', 'size', 'sha256'}, 'bad inventory entry')
        path = entry['path']
        require(safe_relative(path) and path > prev, 'unsorted or unsafe inventory path')
        prev = path
        lowered = path.casefold()
        require(lowered not in seen_case, 'Windows case-conflicting inventory paths')
        seen_case.add(lowered)
        require(type(entry['size']) is int and 0 <= entry['size'] < 2**63, 'invalid byte count')
        require(isinstance(entry['sha256'], str)
                and re.fullmatch(r'[0-9a-f]{64}', entry['sha256']) is not None,
                'invalid sha256 digest')


def checked_openssl(executable: str) -> str:
    result = subprocess.run([executable, 'version'], capture_output=True, text=True,
                            check=True, timeout=12)
    match = re.match(r'^OpenSSL\s+(\d+)\.(\d+)\.(\d+)', result.stdout)
    require(match is not None, 'OpenSSL version cannot be authenticated')
    require(tuple(map(int, match.groups())) >= (3, 5, 0),
            'OpenSSL 3.5+ with native FIPS 204 ML-DSA support is required')
    return executable


def key_type(openssl: str, key: Path, private: bool, expected: str) -> None:
    require(key.is_file() and not key.is_symlink(), 'trusted key must be a regular file')
    cmd = [openssl, 'pkey']
    if not private:
        cmd.append('-pubin')
    cmd += ['-in', str(key), '-text_pub', '-noout']
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=12)
    require(result.returncode == 0 and expected in result.stdout,
            f'incorrect key algorithm: expected {expected}')


def openssl_call(args: list[str]) -> None:
    result = subprocess.run(args, capture_output=True, text=True, timeout=30)
    require(result.returncode == 0, f'cryptographic signature operation failed (exit {result.returncode})')


def sign(openssl: str, manifest: Path, pq: Path, classical: Path, pq_out: Path, classical_out: Path) -> None:
    require(manifest.is_file() and not manifest.is_symlink(), 'manifest path must be a regular file')
    require(not pq_out.exists() and not classical_out.exists(), 'refuse to overwrite a signature')
    payload = manifest.read_bytes()
    check_manifest(strict_json(payload))
    key_type(openssl, pq, True, 'ML-DSA-87')
    key_type(openssl, classical, True, 'secp384r1')
    # Sign a private, immutable-in-this-run snapshot, not a path that could
    # change between the first and second signature operation.
    with tempfile.TemporaryDirectory(prefix='aegis-sign-') as td:
        frozen = Path(td) / 'approved-manifest.json'
        frozen.write_bytes(payload)
        openssl_call([openssl, 'pkeyutl', '-sign', '-rawin', '-inkey', str(pq),
                      '-in', str(frozen), '-out', str(pq_out)])
        try:
            openssl_call([openssl, 'dgst', '-sha384', '-sign', str(classical), '-out',
                          str(classical_out), str(frozen)])
        except Exception:
            pq_out.unlink(missing_ok=True)
            raise


def verify(openssl: str, root: Path, manifest: Path, pq_pub: Path, classical_pub: Path,
           pq_sig: Path, classical_sig: Path) -> None:
    for f in (manifest, pq_pub, classical_pub, pq_sig, classical_sig):
        require(f.is_file() and not f.is_symlink(), f'missing/symlinked verification material: {f}')
    payload = manifest.read_bytes()
    obj = strict_json(payload)
    check_manifest(obj)
    key_type(openssl, pq_pub, False, 'ML-DSA-87')
    key_type(openssl, classical_pub, False, 'secp384r1')
    # Verify the exact bytes we parsed, without rereading a potentially
    # attacker-mutable external path between two signature verifications.
    with tempfile.TemporaryDirectory(prefix='aegis-verify-') as td:
        frozen = Path(td) / 'approved-manifest.json'
        frozen.write_bytes(payload)
        openssl_call([openssl, 'pkeyutl', '-verify', '-rawin', '-pubin',
                      '-inkey', str(pq_pub), '-in', str(frozen), '-sigfile', str(pq_sig)])
        openssl_call([openssl, 'dgst', '-sha384', '-verify', str(classical_pub),
                      '-signature', str(classical_sig), str(frozen)])
    actual = inventory(root)
    expected = obj['files']
    require(len(actual) == len(expected), 'release inventory differs: missing or added files')
    for want, got in zip(expected, actual):
        require(want['path'] == got['path'] and want['size'] == got['size']
                and hmac.compare_digest(want['sha256'], got['sha256']),
                f'release file differs from signed manifest: {want["path"]}')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--openssl', default='openssl')
    cmds = parser.add_subparsers(dest='command', required=True)
    build = cmds.add_parser('inventory', help='inventory an immutable build tree')
    build.add_argument('--root', required=True, type=Path)
    build.add_argument('--release-id', required=True)
    build.add_argument('--out', required=True, type=Path)
    signing = cmds.add_parser('sign', help='sign with two offline held PRIVATE keys')
    signing.add_argument('--manifest', required=True, type=Path)
    signing.add_argument('--pq-private', required=True, type=Path)
    signing.add_argument('--classical-private', required=True, type=Path)
    signing.add_argument('--pq-signature', required=True, type=Path)
    signing.add_argument('--classical-signature', required=True, type=Path)
    checking = cmds.add_parser('verify', help='verify signatures and EVERY shipped file')
    checking.add_argument('--root', required=True, type=Path)
    checking.add_argument('--manifest', required=True, type=Path)
    checking.add_argument('--pq-public', required=True, type=Path)
    checking.add_argument('--classical-public', required=True, type=Path)
    checking.add_argument('--pq-signature', required=True, type=Path)
    checking.add_argument('--classical-signature', required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == 'inventory':
            require(not args.out.exists(), 'refuse to overwrite manifest')
            require(args.out.resolve() != args.root.resolve()
                    and not args.out.resolve().is_relative_to(args.root.resolve()),
                    'signed manifest must be stored outside the build tree')
            obj = {'schema': SCHEMA, 'release_id': args.release_id,
                   'algorithms': ALGORITHMS, 'files': inventory(args.root)}
            check_manifest(obj)
            args.out.write_bytes((json.dumps(obj, separators=(',', ':'), ensure_ascii=True) + '\n').encode())
            print(f'INVENTORY PASS: {len(obj["files"])} files: {args.out}')
        else:
            tool = checked_openssl(args.openssl)
            if args.command == 'sign':
                sign(tool, args.manifest, args.pq_private, args.classical_private,
                     args.pq_signature, args.classical_signature)
                print('SIGN PASS: independent ML-DSA-87 and P-384/SHA-384 signatures created')
            else:
                verify(tool, args.root, args.manifest, args.pq_public, args.classical_public,
                       args.pq_signature, args.classical_signature)
                print('VERIFIED: both signatures valid and every artifact byte matches; no extras')
    except (SecurityError, OSError, ValueError, subprocess.SubprocessError, UnicodeError, json.JSONDecodeError) as exc:
        print(f'FAIL CLOSED: {exc}', file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
