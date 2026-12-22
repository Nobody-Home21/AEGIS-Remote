#!/usr/bin/env python3
"""M25 HF1: guarded in-place repair for two strict-Clippy failures.

Place beside Cargo.toml and run `py -3 AEGIS_M25_HF1_Repair_Existing_Checkout.py`.
On change, backs up only the two affected Rust files, never Cargo.lock.
This is NOT a generic Rust auto-fixer and does NOT certify a production build.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import re
import shutil
import subprocess
import sys

OUTER_IF = re.compile(
    r'if\s+needle\.is_empty\(\)\s*\|\|\s*'
    r'format!\(\s*"\{label\} \{desc\}"\s*\)\s*'
    r'\.to_lowercase\(\)\s*\.contains\(&needle\)\s*\{', re.S,
)
NESTED_IF = re.compile(r'^\s*if\s+(?P<click>ui\s*\.add_sized\b.*?\.clicked\(\))\s*\{', re.S)
LAN_HELPER = re.compile(
    r'^pub\s+fn\s+start_lookup\s*\(\s*target\s*:\s*Target\s*\)\s*'
    r'->\s*Receiver\s*<\s*Result\s*<\s*LocatedHost\s*,\s*String\s*>\s*>\s*\{'
    r'(?:(?!^\}).)*^\}\s*\n', re.S | re.M,
)


def closing_brace(source: str, brace_at: int) -> int:
    assert source[brace_at] == '{'
    depth = 0
    for position in range(brace_at, len(source)):
        char = source[position]
        # All format-argument braces in the bounded, known M25 command block
        # are balanced. The safety check below prevents broad modifications.
        if char == '{':
            depth += 1
        elif char == '}':
            depth -= 1
            if depth == 0:
                return position
    raise ValueError('Unmatched Rust block; refusing source changes')


def fix_palette(source: str) -> str:
    marker = 'for (label, desc) in commands'
    start = source.find(marker)
    if start < 0:
        raise ValueError('M25 Quick Actions Tools loop not found')
    found = OUTER_IF.search(source, start)
    if found is None:
        tail = source[start:source.index('let devices =', start)]
        if re.search(r'if\s*\(\s*needle\.is_empty\(\).*?\.contains\(&needle\)\s*\)\s*&&', tail, re.S):
            return source  # already fixed; idempotent
        raise ValueError('M25 old/new Quick Actions pattern not recognized; refusing edit')
    opening = found.end() - 1
    nested = NESTED_IF.match(source[opening + 1:])
    if nested is None:
        raise ValueError('M25 nested clicked() action does not match known source')
    nested_open = opening + 1 + nested.end() - 1
    nested_close = closing_brace(source, nested_open)
    outer_close = closing_brace(source, opening)
    if source[nested_close + 1:outer_close].strip():
        raise ValueError('Outer if includes additional behavior; refusing unsafe collapse')
    body = source[nested_open + 1:nested_close]
    if not (re.search(r'match\s+label\s*\{', body)
            and '"Add computer" => add = true' in body
            and '"Library tools" => tools = true' in body
            and '_ => show_preferences = true' in body):
        raise ValueError('M25 Quick Actions body differs from verified implementation')
    click = nested.group('click')
    replacement = (
        'if (needle.is_empty() || format!("{label} {desc}").to_lowercase().contains(&needle))\n'
        '                                && ' + click + '\n'
        '                            {' + body + '}'
    )
    return source[:found.start()] + replacement + source[outer_close + 1:]


def fix_lan(source: str) -> str:
    result, count = LAN_HELPER.subn('', source)
    if count > 1:
        raise ValueError('Multiple LAN helpers found; refusing changes')
    old_import = 'use aegis_lan::{LocatedHost, Target};'
    if count == 1:
        if result.count(old_import) != 1:
            raise ValueError('M25 expected LAN import not found')
        result = result.replace(old_import, 'use aegis_lan::LocatedHost;', 1)
    elif old_import in result:
        raise ValueError('Orphaned Target import without recognized LAN helper')
    if 'pub fn start_lookup(' in result:
        raise ValueError('LAN helper remains after repair')
    if 'use aegis_lan::LocatedHost;' not in result:
        raise ValueError('LocatedHost import missing; refusing edit')
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument('--check', action='store_true', help='Run cargo fmt/check/strict Clippy after patch')
    args = parser.parse_args()
    root = args.root.resolve()
    if not (root / 'Cargo.toml').is_file():
        parser.error('Place the script beside Cargo.toml, or pass --root')
    paths = [root / 'crates/aegis-ui/src/lib.rs', root / 'crates/aegis-ui/src/lan_ui.rs']
    for path in paths:
        if not path.is_file():
            raise SystemExit(f'Missing Rust source: {path}')
    lock = root / 'Cargo.lock'
    lock_hash = hashlib.sha256(lock.read_bytes()).digest() if lock.exists() else None
    original = [p.read_text(encoding='utf-8') for p in paths]
    updated = [fix_palette(original[0]), fix_lan(original[1])]
    changes = [i for i, (a,b) in enumerate(zip(original,updated)) if a != b]
    if changes:
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        for i in changes:
            path = paths[i]
            backup = path.with_name(path.name + f'.before-M25HF1-{stamp}.bak')
            if backup.exists():
                raise SystemExit(f'Backup exists, refusing overwrite: {backup}')
            shutil.copy2(path, backup)
            print(f'Backup: {backup}')
        for i in changes:
            paths[i].write_text(updated[i], encoding='utf-8', newline='')
            print(f'Corrected: {paths[i].relative_to(root)}')
    else:
        print('Source already contains both M25 HF1 corrections; no changes made.')
    if lock_hash is not None and hashlib.sha256(lock.read_bytes()).digest() != lock_hash:
        raise SystemExit('Cargo.lock changed unexpectedly')
    print('PASS: M25 known Clippy source regressions addressed; Cargo.lock preserved.')
    if args.check:
        if shutil.which('cargo') is None:
            raise SystemExit('Cannot run --check: cargo is not on PATH')
        commands = [
            ['cargo', 'fmt', '--all'],
            ['cargo', 'check', '--locked', '-p', 'aegis-ui', '--all-targets'],
            ['cargo', 'clippy', '--locked', '-p', 'aegis-ui', '--all-targets', '--', '-D', 'warnings'],
            ['cargo', 'clippy', '--locked', '--workspace', '--exclude', 'aegis-web', '--all-targets', '--', '-D', 'warnings'],
        ]
        for cmd in commands:
            print('RUN:', ' '.join(cmd), flush=True)
            subprocess.run(cmd, cwd=root, check=True)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        sys.exit(1)
