#!/usr/bin/env python3
"""Reproducible source-only preflight. Does NOT execute Rust/WiX code.

This script explicitly returns blocked statuses when no native toolchain exists.
"""
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def scan_delimiters(text):
    # Conservative approximate source delimiter balance (not a Rust parser).
    # Exclude quoted string literals, ordinary character literals and line comments.
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    text = re.sub(r"'(?:\\.|[^'\\])'", "''", text)
    text = re.sub(r'//[^\n]*', '', text)
    stack = []
    opening = '([{'
    closing = ')]}'
    for char in text:
        if char in opening:
            stack.append(char)
        elif char in closing:
            if not stack or opening.index(stack.pop()) != closing.index(char):
                return False
    return not stack


def main():
    proc = subprocess.run([sys.executable, '-m', 'pytest', '-q', str(ROOT / 'quality/tests'),
                           '--disable-warnings', '--tb=short'], cwd=ROOT, capture_output=True,
                          text=True, timeout=45)
    all_rust = sorted(ROOT.glob('crates/**/*.rs'))
    bad_source = [str(path.relative_to(ROOT)) for path in all_rust if not scan_delimiters(path.read_text(encoding='utf8'))]
    source_count = int(re.search(r'(\d+) passed', proc.stdout).group(1)) if re.search(r'(\d+) passed', proc.stdout) else 0
    report = {
        'project': 'AEGIS Remote Rust M8 v2.6',
        'generated_utc': datetime.now(timezone.utc).isoformat(),
        'classification': 'source engineering candidate, NOT production remote access',
        'source_contract_tests': {'executed': True, 'passed': source_count,
                                  'exit_code': proc.returncode, 'log': proc.stdout[-4000:]},
        'rust_source_delimiter_scan': {'executed': True, 'balanced': len(bad_source) == 0,
                                       'files_checked': len(all_rust), 'imbalanced_files': bad_source,
                                       'note': 'Not a syntax parser/compiler'},
        'rust_compilation': {'status': 'BLOCKED' if not shutil.which('cargo') else 'NOT_EXECUTED',
                             'reason': 'Cargo is not installed in this runtime' if not shutil.which('cargo') else 'Windows compilation requires dedicated build VM'},
        'wix_build': {'status': 'BLOCKED' if not shutil.which('wix') else 'NOT_EXECUTED',
                      'reason': 'WiX and Windows runtime unavailable'},
        'windows_service_and_tray_runtime': {'status': 'BLOCKED', 'reason': 'Linux container, not Windows'},
        'host_screen_control': {'status': 'NOT_IMPLEMENTED'},
        'html5_remote_control': {'status': 'NOT_IMPLEMENTED'},
        'published_msi_or_exe': False,
        'cargo_lock_present': (ROOT / 'Cargo.lock').is_file(),
    }
    output = ROOT / 'quality/validation-m8.json'
    output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf8')
    print(json.dumps({k: v for k, v in report.items() if k in
                      ('project','source_contract_tests','rust_source_delimiter_scan','rust_compilation','wix_build')}, indent=2))
    return 0 if proc.returncode == 0 and not bad_source else 1

if __name__ == '__main__':
    sys.exit(main())
