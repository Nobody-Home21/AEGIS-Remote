#!/usr/bin/env python3
"""Repair the M28 Rust Hub test's `unused_must_use` compiler error.

Use from the project root containing Cargo.toml. Repairs *only* a known
Host-offline test heartbeat invocation, preserving original file, Cargo.lock,
and target build cache. Fails closed on unrecognized code or prior backups.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

RELATIVE = Path('crates/aegis-hub/src/server.rs')
CALL = re.compile(
    r'(?m)^(?P<indent>[ \t]*)heartbeat\s*\(\s*'
    r'State\s*\(\s*hub\.clone\s*\(\s*\)\s*\)\s*,\s*'
    r'Extension\s*\(\s*host_pin\.clone\s*\(\s*\)\s*\)\s*,\s*'
    r'Bytes::new\s*\(\s*\)\s*,?\s*\)\s*'
    r'\.await\s*\.expect\s*\(\s*"foreground sharing heartbeat"\s*\)\s*;',
)
RESPONSE = 'let heartbeat_response = heartbeat('
ONLINE = 'assert_eq!(heartbeat_response.0["online"].as_bool(), Some(true));'
SUPPORT = 'assert_eq!(heartbeat_response.0["support_id"].as_str(), Some(host.support_id.as_str()));'


def repair(root: Path, dry_run: bool) -> str:
    source = root / RELATIVE
    if not (root / 'Cargo.toml').is_file() or not source.is_file():
        raise ValueError('Must run inside M28 workspace containing Cargo.toml and crates/aegis-hub/src/server.rs')
    raw = source.read_bytes()
    text = raw.decode('utf-8')
    if RESPONSE in text:
        if ONLINE in text and SUPPORT in text and not CALL.search(text):
            return 'already-fixed'
        raise ValueError('Partially fixed / unexpected heartbeat test; do not overwrite it')
    matches = list(CALL.finditer(text))
    if len(matches) != 1 or 'async fn foreground_host_offline_revokes_pending_sessions_and_prevents_new_requests()' not in text:
        raise ValueError('Unknown Hub test revision; expected exactly one unbound M28 foreground heartbeat invocation')
    match = matches[0]
    indent = match.group('indent')
    nl = '\r\n' if '\r\n' in text else '\n'
    original = match.group(0)
    # Keep the exact original call formatting; change only the binding and
    # strengthen its result-contract assertions.
    new = indent + RESPONSE.replace('heartbeat(', '') + original[len(indent):]
    new += nl + indent + ONLINE + nl + indent + SUPPORT
    patched = text[:match.start()] + new + text[match.end():]
    if CALL.search(patched) or patched.count(RESPONSE) != 1:
        raise ValueError('Post-patch must-use proof failed')
    if dry_run:
        return 'needs-repair'
    backup = source.with_name(source.name + '.m28-hf2.bak')
    try:
        with backup.open('xb') as stream:
            stream.write(raw)
    except FileExistsError as exc:
        raise ValueError('An existing repair backup is present: ' + str(backup)) from exc
    temp = source.with_name(source.name + '.m28-hf2.pending')
    if temp.exists():
        raise ValueError('A pending repair file already exists: ' + str(temp))
    try:
        with temp.open('xb') as stream:
            stream.write(patched.encode('utf-8'))
        shutil.copymode(source, temp)
        os.replace(temp, source)
    finally:
        temp.unlink(missing_ok=True)
    return 'repaired'


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--run-checks', action='store_true')
    args = ap.parse_args()
    try:
        root = args.root.resolve()
        status = repair(root, args.dry_run)
        print('M28 HF2 heartbeat result binding:', status)
        if status == 'repaired':
            print('Original saved to:', root / RELATIVE.parent / 'server.rs.m28-hf2.bak')
        if args.run_checks and not args.dry_run:
            for cmd in [
                ['cargo', 'fmt', '--all'],
                ['cargo', 'fmt', '--all', '--', '--check'],
                ['cargo', 'test', '--locked', '-p', 'aegis-hub', '--all-targets'],
                ['cargo', 'clippy', '--locked', '-p', 'aegis-hub', '--all-targets', '--', '-D', 'warnings'],
            ]:
                print('Running:', ' '.join(cmd), flush=True)
                subprocess.run(cmd, cwd=root, check=True)
        return 0
    except (ValueError, OSError, UnicodeError, subprocess.CalledProcessError) as exc:
        print('ERROR:', exc, file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
