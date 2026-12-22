#!/usr/bin/env python3
"""Safe one-file repair for the M26 attended binary's Clippy module-order failure.

Place this file beside Cargo.toml in the M26 checkout and run `py -3 ...`.
Keeps the original test module intact, creates an exclusive backup, never
changes Cargo.lock, and is a no-op if already fixed. Source only; use Cargo
and Clippy on Windows for authoritative compilation validation.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

RELATIVE = Path('crates/aegis-attended/src/main.rs')
MODULE = re.compile(r'(?m)^#\[cfg\(test\)\][ \t]*\r?\nmod[ \t]+m26_pairing_tests[ \t]*\{')
# This anchored closing brace is at file scope. Inner function closures are indented.
EXPECTED_SUCCESSOR = re.compile(r'\s*fn\s+run_client\s*\(', re.S)


def repair(root: Path, dry_run: bool = False) -> str:
    file = root / RELATIVE
    if not (root / 'Cargo.toml').is_file() or not file.is_file():
        raise ValueError('Run from an extracted M26 project root containing Cargo.toml and aegis-attended/src/main.rs')
    original = file.read_bytes()
    text = original.decode('utf-8')
    matches = list(MODULE.finditer(text))
    if len(matches) != 1:
        raise ValueError('Expected exactly one M26 pairing test module; file is a different revision')
    first = matches[0]
    main = re.search(r'(?m)^fn\s+main\s*\(', text)
    if not main:
        raise ValueError('Could not identify the Rust main entry point')
    if first.start() > main.start():
        if text[first.start():].count('fn invalid_code_cannot_become_a_pairing_secret') != 1:
            raise ValueError('Pairing tests differ from the expected revision')
        return 'already-fixed'
    if text.count('fn human_host_code_matches_lan_pairing_proof') != 1 or text.count('fn invalid_code_cannot_become_a_pairing_secret') != 1:
        raise ValueError('Pairing tests have unexpected content; refusing to transform')
    # Identify the module's file-scope `}` directly before `fn run_client`.
    closer = re.compile(r'(?m)^\}[ \t]*\r?\n(?=\r?\nfn[ \t]+run_client[ \t]*\()')
    endings = [m for m in closer.finditer(text, first.end(), main.start())]
    if len(endings) != 1:
        raise ValueError('Cannot identify the M26 test module boundary safely; source unchanged')
    end = endings[0].end()
    test = text[first.start():end].strip()
    before = text[:first.start()].rstrip('\r\n')
    remainder = text[end:].lstrip('\r\n')
    if not EXPECTED_SUCCESSOR.match(remainder):
        raise ValueError('Unexpected items after the test module; source unchanged')
    newline = '\r\n' if '\r\n' in text else '\n'
    patched = before + newline * 2 + remainder.rstrip('\r\n') + newline * 2 + test + newline
    if patched.count('fn human_host_code_matches_lan_pairing_proof') != 1 or patched.count('fn invalid_code_cannot_become_a_pairing_secret') != 1:
        raise ValueError('Patch integrity check failed; source unchanged')
    if dry_run:
        return 'needs-repair'
    backup = file.with_name(file.name + '.m26-hf1.bak')
    # O_EXCL avoids overwriting the user\'s previous backup on repeat repair.
    try:
        with backup.open('xb') as handle:
            handle.write(original)
    except FileExistsError as exc:
        raise ValueError(f'Backup already exists: {backup}. Refusing to overwrite it.') from exc
    staged = file.with_name(file.name + '.m26-hf1.pending')
    if staged.exists():
        raise ValueError(f'Stale pending file exists: {staged}; original unchanged')
    try:
        with staged.open('xb') as handle:
            handle.write(patched.encode('utf-8'))
        shutil.copymode(file, staged)
        os.replace(staged, file)
    finally:
        if staged.exists():
            staged.unlink()
    return 'repaired'


def run_checks(root: Path) -> None:
    commands = [
        ['cargo', 'fmt', '--all'],
        ['cargo', 'clippy', '--locked', '-p', 'aegis-attended', '--all-targets', '--', '-D', 'warnings'],
        ['cargo', 'clippy', '--locked', '--workspace', '--exclude', 'aegis-web', '--all-targets', '--', '-D', 'warnings'],
    ]
    for cmd in commands:
        print('Running:', ' '.join(cmd), flush=True)
        result = subprocess.run(cmd, cwd=root, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"Command failed with exit {result.returncode}: {' '.join(cmd)}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--run-checks', action='store_true', help='Run cargo fmt and strict attended/workspace Clippy after repair')
    args = ap.parse_args()
    try:
        root = args.root.resolve()
        result = repair(root, dry_run=args.dry_run)
        print(f'M26 HF1 attended module ordering: {result}')
        if result == 'repaired':
            print('Backup: crates/aegis-attended/src/main.rs.m26-hf1.bak')
        if args.run_checks and not args.dry_run:
            run_checks(root)
    except (ValueError, RuntimeError, OSError, UnicodeError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
