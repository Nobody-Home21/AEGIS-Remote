#!/usr/bin/env python3
"""M28 HF3: narrow, fail-closed in-place fix for the integrated Full/Host UI Clippy lint.

This repair is intentionally limited to a single Rust `if` in hub_ui.rs.
It operates on the packaged M28 HF2 source or a rustfmt-normalized checkout,
creates an exclusive backup, preserves Cargo.lock/target, and is idempotent.
The authoritative check is native `cargo clippy --locked --all-targets -- -D warnings`.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import sys

FILE = Path('crates/aegis-ui/src/hub_ui.rs')
# Accept the original compact HF2 expression and its rustfmt 0.37 reformatted
# equivalent, but nothing else. Reject unknown edits instead of guessing.
OLD = re.compile(
    r'(?m)^(?P<indent>[ \t]*)if\s+viewer\.is_none\(\)\s*&&\s*'
    r'self\.ready_port\.is_none\(\)\s*&&\s*!self\.viewer_started\s*\{\s*'
    r'if\s+ui\s*\.\s*add_enabled\s*\(\s*'
    r'self\.fingerprint_verified\s*&&\s*aegis_lan::pairing_secret\(code\)\.is_ok\(\)\s*,\s*'
    r'egui::Button::new\("Connect encrypted desktop"\)\s*,?\s*'
    r'\)\s*\.\s*clicked\(\)\s*\{\s*'
    r'self\.send\(Command::BeginRelay\(id\)\);\s*\}\s*\}'
)


def repair(root: Path, *, dry_run: bool = False) -> str:
    rust = root / FILE
    if not (root / 'Cargo.toml').is_file() or not rust.is_file():
        raise ValueError('Expected the AEGIS M28 project root containing Cargo.toml and crates/aegis-ui/src/hub_ui.rs')
    raw = rust.read_bytes()
    source = raw.decode('utf-8')
    matches = list(OLD.finditer(source))
    if len(matches) == 0:
        if (source.count('self.send(Command::BeginRelay(id));') == 1
                and '&& ui\n' in source
                and 'if viewer.is_none() && self.ready_port.is_none() && !self.viewer_started' in source
                and 'egui::Button::new("Connect encrypted desktop")' in source):
            return 'already-fixed'
        raise ValueError('Unsupported or already modified Hub UI layout; no files were changed')
    if len(matches) != 1 or source.count('self.send(Command::BeginRelay(id));') != 1:
        raise ValueError('Unexpected number of Hub connection handlers; source was not changed')
    match = matches[0]
    indent = match.group('indent')
    newline = '\r\n' if '\r\n' in source else '\n'
    # The click widget remains short-circuited by the same viewer/session
    # conditions. This is the exact behavior-preserving Clippy suggestion.
    changed = (indent + 'if viewer.is_none() && self.ready_port.is_none() && !self.viewer_started'
        + newline + indent + '    && ui'
        + newline + indent + '        .add_enabled('
        + newline + indent + '            self.fingerprint_verified && aegis_lan::pairing_secret(code).is_ok(),'
        + newline + indent + '            egui::Button::new("Connect encrypted desktop"),'
        + newline + indent + '        )'
        + newline + indent + '        .clicked()'
        + newline + indent + '{'
        + newline + indent + '    self.send(Command::BeginRelay(id));'
        + newline + indent + '}')
    updated = source[:match.start()] + changed + source[match.end():]
    if updated.count('self.send(Command::BeginRelay(id));') != 1 or updated.count('egui::Button::new("Connect encrypted desktop")') != 1:
        raise ValueError('Repair verification failed; source unchanged')
    if dry_run:
        return 'needs-repair'
    backup = rust.with_name(rust.name + '.m28-hf3.bak')
    pending = rust.with_name(rust.name + '.m28-hf3.pending')
    if pending.exists():
        raise ValueError(f'Stale pending file: {pending}')
    # Exclusive open: a subsequent repair can never overwrite an earlier backup.
    with backup.open('xb') as handle:
        handle.write(raw)
    try:
        with pending.open('xb') as handle:
            handle.write(updated.encode('utf-8'))
        os.chmod(pending, rust.stat().st_mode)
        os.replace(pending, rust)
    finally:
        if pending.exists():
            pending.unlink()
    return 'repaired'


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    try:
        outcome = repair(args.root.resolve(), dry_run=args.dry_run)
        print('M28 HF3 integrated UI strict-Clippy repair:', outcome)
        if outcome == 'repaired':
            print('Backup:', FILE.with_name(FILE.name + '.m28-hf3.bak'))
        if outcome in ('repaired', 'already-fixed'):
            print('NOTE: If the checkout still has its original HF2 SOURCE_MANIFEST.json,')
            print('      apply the complete HF3 patch (including its reviewed manifest)')
            print('      before Verify-Full-Product.ps1 or Build-All-Engineering.cmd.')
            print('      Do not regenerate integrity hashes silently.')
        return 0
    except (OSError, UnicodeError, ValueError) as error:
        print('ERROR:', error, file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
