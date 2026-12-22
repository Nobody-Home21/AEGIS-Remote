"""Targeted M27 HF4 source guard for Hub Clippy and rustls provider regression.

This is an *advisory* preflight, NOT native compilation or Clippy. The required
`cargo clippy --locked -p aegis-hub --all-targets -- -D warnings` remains the
source of truth. No third-party runtime dependencies are used.
"""
from __future__ import annotations
import argparse
import re
from pathlib import Path


# Rustfmt may move `.kx_groups` and `.retain(...)` onto separate lines.
# Match the *complete* allowlist filter (not merely the group identifier) so
# removing the filter still fails. This is a source heuristic, NOT Cargo Clippy.
HYBRID_RETAIN_FILTER = re.compile(
    r"""\bprovider\s*\.\s*kx_groups\s*\.\s*retain\s*\(
    \s*\|\s*group\s*\|\s*(?:\{\s*)?
    group\s*\.\s*name\s*\(\s*\)\s*==\s*
    rustls\s*::\s*NamedGroup\s*::\s*X25519MLKEM768
    \s*(?:\}\s*)?\)\s*;""",
    flags=re.X | re.S,
)


def hybrid_group_filter_count(text: str) -> int:
    """Count complete, restrictive TLS hybrid kx group allowlist filters."""
    return len(HYBRID_RETAIN_FILTER.findall(text))


def check(root: Path) -> list[str]:
    hub = root / 'crates/aegis-hub/src'
    if not (root / 'Cargo.toml').is_file() or not hub.is_dir():
        return ['not an AEGIS Rust Hub Cargo workspace']
    cargo_manifest = root / 'crates/aegis-hub/Cargo.toml'
    try:
        manifest = cargo_manifest.read_text(encoding='utf-8')
    except (OSError, UnicodeError) as exc:
        return [f'Cargo.toml: not readable: {exc}']
    required = ('ledger.rs', 'client.rs', 'server.rs', 'pki.rs', 'model.rs')
    source = {}
    for item in required:
        try:
            source[item] = (hub / item).read_text(encoding='utf-8')
        except (OSError, UnicodeError) as exc:
            return [f'{item}: source not readable: {exc}']
    errors = []
    rules = (
        ('deprecated ring provider without PQ support', r'rustls\s*::\s*crypto\s*::\s*ring\s*::\s*default_provider\s*\(', ['client.rs','server.rs']),
        ('deprecated rustls protocol builder', r'\bbuilder_with_protocol_versions\s*\(', ['client.rs','server.rs']),
        ('deprecated rustls WebPKI verifier builder', r'WebPkiClientVerifier\s*::\s*builder\s*\(', ['server.rs']),
        ('unused anyhow bail import', r'use\s+anyhow\s*::\s*\{[^}]*\bbail\b[^}]*\}', ['ledger.rs']),
        ('needless parse Ok and ? wrapper', r'Ok\s*\(\s*serde_json\s*::\s*from_slice\s*\([^)]*\)\s*\.\s*context\s*\([^)]*\)\s*\?\s*\)', ['ledger.rs']),
        ('nested disable revocation if', r'if\s+session\.host_key\s*==\s*fingerprint\s*\|\|\s*session\.technician_key\s*==\s*fingerprint\s*\{\s*if\s+session\.phase\.active\(\)', ['pki.rs']),
    )
    for title, regex, targets in rules:
        for item in targets:
            if re.search(regex, source[item], flags=re.S):
                errors.append(f'{item}: {title} regression reintroduced')
    for item, label in (('server.rs','ServerConfig'),('client.rs','ClientConfig')):
        text = source[item]
        if f'rustls::{label}::builder_with_provider(provider)' not in text:
            errors.append(f'{item}: explicit {label} provider builder missing')
        if '.with_protocol_versions(&[&rustls::version::TLS13])?' not in text:
            errors.append(f'{item}: explicit TLS1.3 version missing')
        if 'let mut provider = rustls::crypto::aws_lc_rs::default_provider();' not in text:
            errors.append(f'{item}: required aws-lc-rs post-quantum provider missing from explicit TLS builder')
        if hybrid_group_filter_count(text) < 1:
            errors.append(f'{item}: classical-only TLS downgrade must be disabled')
    if not re.search(r'tokio-rustls\s*=\s*\{[^\n}]*default-features\s*=\s*false[^\n}]*features\s*=\s*\[[^\n\]]*"aws_lc_rs"[^\n\]]*\]', manifest):
        errors.append('Cargo.toml: tokio-rustls must explicitly enable aws_lc_rs without default features')
    if re.search(r'tokio-rustls\s*=\s*\{[^\n}]*features\s*=\s*\[[^\n\]]*"ring"', manifest):
        errors.append('Cargo.toml: do not force the deprecated ring provider')
    if not re.search(r'reqwest\s*=\s*\{[^\n}]*features\s*=\s*\[[^\n\]]*"rustls-tls-no-provider"', manifest):
        errors.append('Cargo.toml: reqwest 0.12 must not implicitly activate the deprecated ring provider')
    if 'rustls::crypto::CryptoProvider::get_default()' not in source['client.rs'] or '.install_default()' not in source['client.rs']:
        errors.append('client.rs: explicit PQ-capable default crypto provider for reqwest REST missing')
    if 'rustls::NamedGroup::X25519MLKEM768' not in source['client.rs']:
        errors.append('client.rs: no proof REST TLS provider offers the hybrid PQ key-exchange group')
    if 'active.kx_groups.len() == 1' not in source['client.rs']:
        errors.append('client.rs: REST TLS must reject permissive process default providers')
    if hybrid_group_filter_count(source['client.rs']) != 2:
        errors.append('client.rs: both REST and WebSocket connections must restrict hybrid TLS groups')
    if 'WebPkiClientVerifier::builder_with_provider' not in source['server.rs']:
        errors.append('server.rs: explicit mTLS verifier provider missing')
    # M28 HF2: heartbeat() returns ApiResult<Json<Value>>. A bare awaited
    # expression (or `let _ =`) discards a must-use Json response and fails
    # strict Clippy. Require assertions on both response fields so the test
    # actually checks the public API contract rather than merely silencing it.
    for handler in ('heartbeat', 'host_offline', 'create_session'):
        if re.search(rf'(?m)^[ \t]*(?:let[ \t]+_[ \t]*=[ \t]*)?{handler}\s*\(\s*State\s*\(', source['server.rs']):
            errors.append(f'server.rs: discarded must-use Json from {handler} test')
    if 'let heartbeat_response = heartbeat(' not in source['server.rs']:
        errors.append('server.rs: heartbeat test must bind ApiResult<Json<Value>> response')
    if 'heartbeat_response.0["online"].as_bool(), Some(true)' not in source['server.rs']:
        errors.append('server.rs: heartbeat test must assert online=true response')
    if not re.search(r'heartbeat_response\.0\["support_id"\]\.as_str\(\),\s*Some\(host\.support_id\.as_str\(\)\)', source['server.rs']):
        errors.append('server.rs: heartbeat test must assert registered Support ID')
    if '.tls_built_in_root_certs(false)' not in source['client.rs']:
        errors.append('client.rs: private CA-only server trust missing')
    if 'strict_request_body(&headers, &body)?' not in source['server.rs']:
        errors.append('server.rs: strict duplicate-key HTTP JSON guard missing')
    elif source['server.rs'].count('strict_request_body(&headers, &body)?') < 2:
        errors.append('server.rs: both session request and Host decision must use strict JSON')
    if '"Host-approved session missing attended identity"' not in source['model.rs']:
        errors.append('model.rs: approved-session attended identity invariant missing')
    if '"disabled identity retains an active session"' not in source['model.rs']:
        errors.append('model.rs: disabled identity live-session invariant missing')
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    root = ap.parse_args().root.resolve()
    findings = check(root)
    for issue in findings:
        print('FAIL:', issue)
    if findings:
        return 1
    print('PASS: M27 HF4 Hub aws-lc-rs PQ provider, TLS 1.3, Clippy, JSON, PKI and identity source contracts (native Cargo required).')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
