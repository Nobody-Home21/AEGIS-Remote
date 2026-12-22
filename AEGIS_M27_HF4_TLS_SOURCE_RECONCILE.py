#!/usr/bin/env python3
"""Diagnose and optionally repair stale HF3 TLS provider source in an AEGIS Rust checkout.

Use: py -3 AEGIS_M27_HF4_TLS_SOURCE_RECONCILE.py --root .
     py -3 AEGIS_M27_HF4_TLS_SOURCE_RECONCILE.py --root . --apply

The repair is limited to the M27 HF3->HF4 rustls provider changes in exactly
three files.  Unknown or partially customized versions fail closed.  All changed
files are backed up before writing; Cargo.lock and target/ are never modified.
This is not native Rust compilation or a production acceptance test.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import sys

FILES = (
    'crates/aegis-hub/Cargo.toml',
    'crates/aegis-hub/src/client.rs',
    'crates/aegis-hub/src/server.rs',
)
OLD_PROVIDER = 'rustls::crypto::ring::default_provider()'
NEW_PROVIDER = 'rustls::crypto::aws_lc_rs::default_provider()'
INIT_BLOCK = '''        // reqwest 0.12's `rustls-tls` feature unconditionally pulls in ring,
        // even if our direct tokio-rustls dependency opts into aws-lc-rs.
        // Use `rustls-tls-no-provider` and establish one explicit PQ-capable
        // process default for the REST client before reqwest constructs TLS.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let active = rustls::crypto::CryptoProvider::get_default()
            .context("AEGIS Hub REST TLS cryptographic provider unavailable")?;
        ensure!(
            active.kx_groups.iter().any(|group| group.name() == rustls::NamedGroup::X25519MLKEM768),
            "AEGIS Hub REST TLS crypto provider must support hybrid X25519MLKEM768"
        );
'''


def digest(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def transform_manifest(src: str) -> str:
    lines = src.splitlines(keepends=True)
    changed = {'reqwest': False, 'tokio-rustls': False}
    for idx, line in enumerate(lines):
        strip = line.strip()
        if strip.startswith('reqwest = {'):
            if line.count('rustls-tls-no-provider') == 1 and '"rustls-tls"' not in line:
                changed['reqwest'] = True
            elif '"rustls-tls"' in line and '"rustls-tls-no-provider"' not in line:
                lines[idx] = line.replace('"rustls-tls"', '"rustls-tls-no-provider"')
                changed['reqwest'] = True
            else:
                raise ValueError('unexpected reqwest feature declaration; refusing to rewrite')
        if strip.startswith('tokio-rustls = {'):
            if '"aws_lc_rs"' in line and '"ring"' not in line:
                changed['tokio-rustls'] = True
            elif '"ring"' in line and '"aws_lc_rs"' not in line:
                lines[idx] = line.replace('"ring"', '"aws_lc_rs"')
                changed['tokio-rustls'] = True
            else:
                raise ValueError('unexpected tokio-rustls feature declaration; refusing to rewrite')
    if not all(changed.values()):
        raise ValueError('missing reqwest or tokio-rustls line')
    outcome = ''.join(lines)
    if 'default-features = false' not in outcome:
        raise ValueError('disabled provider-feature defaults missing')
    return outcome


def transform_client(src: str) -> str:
    count = src.count(OLD_PROVIDER)
    if count > 1:
        raise ValueError('more than one old client TLS provider; refusing changes')
    if count == 1:
        src = src.replace(OLD_PROVIDER, NEW_PROVIDER, 1)
    if src.count('let provider = Arc::new(' + NEW_PROVIDER + ');') != 1:
        raise ValueError('expected exactly one explicitly configured aws-lc-rs client provider')
    has_default = 'rustls::crypto::CryptoProvider::get_default()' in src
    has_hybrid = 'rustls::NamedGroup::X25519MLKEM768' in src
    if has_default != has_hybrid:
        raise ValueError('partial or customized REST TLS default-provider initialization')
    if not has_default:
        sig = 'pub fn new(cfg: ClientConfig) -> Result<Self> {'
        if src.count(sig) != 1:
            raise ValueError('unrecognized client constructor signature')
        point = src.index(sig) + len(sig)
        tail = src[point:]
        marker = '\n        cfg.validate()?;'
        if not tail.startswith(marker):
            raise ValueError('unrecognized client validation placement')
        src = src[:point + len(marker)] + '\n' + INIT_BLOCK.rstrip('\n') + src[point + len(marker):]
    # A correct source can already contain the matching initialization. Check
    # critical security settings but do not attempt to fix unknown divergence.
    guards = (
        '.with_protocol_versions(&[&rustls::version::TLS13])?',
        '.tls_built_in_root_certs(false)',
        'rustls::crypto::CryptoProvider::get_default()',
        'rustls::NamedGroup::X25519MLKEM768',
        '.install_default()',
        'let provider = Arc::new(' + NEW_PROVIDER + ');',
    )
    for guard in guards:
        if guard not in src:
            raise ValueError('required client TLS guard missing: ' + guard)
    if OLD_PROVIDER in src:
        raise ValueError('deprecated client provider remains')
    return src


def transform_server(src: str) -> str:
    count = src.count(OLD_PROVIDER)
    if count > 1:
        raise ValueError('more than one old server TLS provider; refusing changes')
    if count == 1:
        src = src.replace(OLD_PROVIDER, NEW_PROVIDER, 1)
    guards = (
        'let provider = Arc::new(' + NEW_PROVIDER + ');',
        'WebPkiClientVerifier::builder_with_provider',
        '.with_protocol_versions(&[&rustls::version::TLS13])?',
    )
    for guard in guards:
        if guard not in src:
            raise ValueError('required server TLS guard missing: ' + guard)
    if OLD_PROVIDER in src:
        raise ValueError('deprecated server provider remains')
    return src


def plan(root: Path) -> tuple[dict[str, bytes], dict[str, bytes], list[str]]:
    if not (root / 'Cargo.toml').is_file():
        raise ValueError('Cargo.toml not found at --root (choose the actual AEGIS project root)')
    original = {}
    updated = {}
    transforms = (transform_manifest, transform_client, transform_server)
    for rel, fn in zip(FILES, transforms):
        path = root / rel
        if not path.is_file() or path.is_symlink():
            raise ValueError(f'missing or symlinked source: {rel}')
        raw = path.read_bytes()
        # Preserve original newline style and reject non-UTF8 source.
        text = raw.decode('utf-8')
        crlf = b'\r\n' in raw
        normalized = text.replace('\r\n', '\n')
        after = fn(normalized)
        if crlf:
            after = after.replace('\n', '\r\n')
        original[rel] = raw
        updated[rel] = after.encode('utf-8')
    changes = [rel for rel in FILES if updated[rel] != original[rel]]
    return original, updated, changes


def apply(root: Path, original: dict[str, bytes], updated: dict[str, bytes], changes: list[str]) -> list[str]:
    if not changes:
        return []
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    backups = [(root / rel, root / (rel + '.before-AEGIS-HF4-' + stamp + '.bak')) for rel in changes]
    for source, backup in backups:
        if backup.exists():
            raise ValueError('backup exists; refusing overwrite: ' + str(backup))
    # Back up *all* affected files before mutating any.
    for source, backup in backups:
        with backup.open('xb') as out:
            out.write(original[source.relative_to(root).as_posix()])
    try:
        for rel in changes:
            source = root / rel
            staged = source.with_name(source.name + '.AEGIS-HF4-pending')
            if staged.exists():
                raise ValueError('stale staged file exists; refused: ' + str(staged))
            with staged.open('xb') as out:
                out.write(updated[rel])
            try:
                shutil.copymode(source, staged)
                os.replace(staged, source)
            finally:
                if staged.exists():
                    staged.unlink()
    except Exception:
        # Roll back changed files using the preserved copies.
        for source, backup in backups:
            if backup.is_file():
                shutil.copy2(backup, source)
        raise
    return [str(p) for _, p in backups]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, default=Path.cwd(), help='Exact project directory containing Cargo.toml')
    ap.add_argument('--apply', action='store_true', help='Back up and surgically repair old HF3 TLS source')
    ap.add_argument('--json', action='store_true', help='Emit a machine-readable source diagnostic')
    args = ap.parse_args(argv)
    root = args.root.resolve()
    lock = root / 'Cargo.lock'
    lock_before = digest(lock.read_bytes()) if lock.is_file() else None
    try:
        original, updated, changes = plan(root)
        backups = apply(root, original, updated, changes) if args.apply else []
        if lock_before is not None and digest(lock.read_bytes()) != lock_before:
            raise ValueError('Cargo.lock changed unexpectedly')
        response = {
            'workspace': str(root),
            'provider_compatible': True,
            'changes_required': changes if not args.apply else [],
            'changes_applied': changes if args.apply else [],
            'backups': backups,
            'Cargo.lock_sha256_preserved': lock_before,
            'note': 'Source-level verification only. Native Rust cargo test/clippy required.',
        }
    except (ValueError, OSError, UnicodeError) as exc:
        response = {'workspace': str(root), 'provider_compatible': False, 'error': str(exc)}
        if args.json:
            print(json.dumps(response, indent=2))
        else:
            print('FAILED:', response['error'], file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(response, indent=2))
    else:
        print('AEGIS TLS source root:', response['workspace'])
        if changes and not args.apply:
            print('SOURCE MISMATCH: old or mixed HF3/HF4 provider source detected; repairs available:')
            for rel in changes:
                print(' -', rel)
            print('Run again with --apply; it will back up each file and preserve Cargo.lock.')
        elif changes:
            print('PASS: TLS provider source reconciled; backed up before repair:')
            for backup in backups:
                print(' -', backup)
        else:
            print('PASS: HF4 TLS provider configuration already present; no changes made.')
        print('Next: python -B -m quality.rust_hub_clippy_preflight --root .')
        print('Then: cargo clippy --locked -p aegis-hub --all-targets -- -D warnings')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
