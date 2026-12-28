"""M71 full-distribution source manifest and stale-crypto audit.

Advisory inspection only; *not* native compilation, Clippy, security
certification, signing, or a guarantee that remote-control features work.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

REQUIRED = [
    'Cargo.toml',
    'Build-Hub.cmd',
    'Build-Full.cmd',
    'Build-Host.cmd',
    'Build-QuickSupport.cmd',
    'Build-Web.cmd',
    'Build-All-Engineering.cmd',
    'Build-All-Engineering.ps1',
    'Verify-Full-Product.ps1',
    'crates/aegis-hub/Cargo.toml',
    'crates/aegis-hub/src/client.rs',
    'crates/aegis-hub/src/server.rs',
    'crates/aegis-hub/src/bin/aegis-hub.rs',
    'crates/aegis-hub/src/bin/aegis-link.rs',
    'crates/aegis-ui/Cargo.toml',
    'crates/aegis-attended/Cargo.toml',
    'crates/aegis-web/Cargo.toml',
    'installer/Build-M27-Rust-Hub.ps1',
    'installer/Build-Windows.ps1',
    'installer/Build-Web.ps1',
    'M27_HF4_POST_QUANTUM_RUSTLS_PROVIDER_REMEDIATION.md',
]
BAD_PROVIDER = re.compile(r'rustls\s*::\s*crypto\s*::\s*ring\s*::\s*default_provider\s*\(')
GOOD_PROVIDER = re.compile(r'rustls\s*::\s*crypto\s*::\s*aws_lc_rs\s*::\s*default_provider\s*\(')


def tls_findings(client: str, server: str, manifest: str) -> list[str]:
    issues = []
    for name, text in [('client.rs', client), ('server.rs', server)]:
        if BAD_PROVIDER.search(text):
            issues.append(f'{name}: deprecated ring::default_provider still used')
        if not GOOD_PROVIDER.search(text):
            issues.append(f'{name}: aws_lc_rs::default_provider missing')
        if 'rustls::version::TLS13' not in text:
            issues.append(f'{name}: TLS1.3 binding missing')
    if 'rustls-tls-no-provider' not in manifest or '"aws_lc_rs"' not in manifest:
        issues.append('aegis-hub/Cargo.toml: crypto feature migration missing')
    if '"rustls-tls"' in manifest or '"ring"' in manifest:
        issues.append('aegis-hub/Cargo.toml: deprecated ring feature still explicitly selected')
    return issues


def check(root: Path) -> list[str]:
    root = root.resolve()
    if not (root / 'Cargo.toml').is_file() or not (root / 'SOURCE_MANIFEST.json').is_file():
        return ['Cargo.toml or SOURCE_MANIFEST.json missing from AEGIS project root']
    errors: list[str] = []
    try:
        data = json.loads((root / 'SOURCE_MANIFEST.json').read_text(encoding='utf-8'))
    except (UnicodeError, OSError, ValueError) as exc:
        return [f'invalid source manifest: {exc}']
    files = data.get('files')
    if (not isinstance(files,dict) or data.get('milestone')!='M71'
        or data.get('application_runtime_language')!='Rust workspace, Python Assist reference, browser JavaScript'
        or data.get('cargo_lock_included') is not True or data.get('commercial_approval') is not False
        or files.get('Cargo.lock')!='cb9fb5b71cbfbef3a008918c4974e15649f4fa8442e1b6bb2284059775bd20ce' or hashlib.sha256('\n'.join(sorted(files)).encode()).hexdigest()!='522fd8a191c6cb9c82ab857c30ad813ff80f6eee8876872802fb8ddb9bc13bbe'):
        return ['unexpected or incomplete M71 full-product source manifest']
    for name in REQUIRED+['assist/hub.py','assist/web/app.mjs','assist/web/admin.mjs','tools/verify_m71.py']:
        if name not in files:
            errors.append(f'unlisted product component: {name}')
    for name, expected in sorted(files.items()):
        if not isinstance(name, str) or not isinstance(expected, str):
            errors.append('non-string manifest entry')
            continue
        candidate = Path(name)
        if candidate.is_absolute() or '..' in candidate.parts or '\\' in name or ':' in name:
            errors.append(f'unsafe manifest entry: {name}')
            continue
        path = root / candidate
        if not path.is_file() or path.is_symlink() or path.resolve()!=path:
            errors.append(f'missing or symlinked product file: {name}')
            continue
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected.lower():
            errors.append(f'SHA-256 mismatch: {name}')
    go_sources = [p.relative_to(root).as_posix() for p in (root / 'crates').rglob('*.go')]
    if go_sources:
        errors.append(f'Go runtime files unexpectedly present: {go_sources[:5]}')
    try:
        client = (root / 'crates/aegis-hub/src/client.rs').read_text()
        server = (root / 'crates/aegis-hub/src/server.rs').read_text()
        hub_manifest = (root / 'crates/aegis-hub/Cargo.toml').read_text()
        errors += tls_findings(client, server, hub_manifest)
    except (OSError, UnicodeError) as exc:
        errors.append(f'cannot inspect Rust TLS provider: {exc}')
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    root = ap.parse_args().root.resolve()
    errors = check(root)
    for item in errors:
        print('FAIL:', item)
    if errors:
        return 1
    count = len(json.loads((root / 'SOURCE_MANIFEST.json').read_text())['files'])
    print(f'PASS: complete AEGIS M71 distribution with {count} verified SHA-256 entries. Hub TLS provider checked. Native Windows tests still required.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
