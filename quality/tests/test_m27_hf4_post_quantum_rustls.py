"""M27 HF4 source regression checks for rustls provider migration.

These are fast guardrails. They do not run Cargo and cannot certify a TLS
handshake. The real Rust provider test and Windows mTLS integration gates remain
mandatory.
"""
from pathlib import Path
import shutil
import re

from quality.rust_hub_clippy_preflight import check, hybrid_group_filter_count

ROOT = Path(__file__).resolve().parents[2]
HUB = ROOT / 'crates/aegis-hub'


def test_client_and_server_use_supported_pq_aws_lc_provider_only():
    for name, kind in [('client.rs', 'ClientConfig'), ('server.rs', 'ServerConfig')]:
        text = (HUB / 'src' / name).read_text(encoding='utf-8')
        assert text.count('rustls::crypto::aws_lc_rs::default_provider()') == (2 if name == 'client.rs' else 1)
        assert 'rustls::crypto::ring::default_provider()' not in text
        assert f'rustls::{kind}::builder_with_provider(provider)' in text
        assert '.with_protocol_versions(&[&rustls::version::TLS13])?' in text
        assert '#[allow(deprecated)]' not in text
        assert '#[expect(deprecated)]' not in text


def test_tokio_rustls_feature_is_aws_lc_rs_and_does_not_force_ring():
    manifest = (HUB / 'Cargo.toml').read_text(encoding='utf-8')
    assert 'tokio-rustls = { version = "0.26", default-features = false, features = ["aws_lc_rs"] }' in manifest
    assert 'features = ["ring"]' not in manifest
    assert 'reqwest = { version = "0.12", default-features = false, features = ["json", "rustls-tls-no-provider"] }' in manifest
    assert '"rustls-tls"]' not in manifest


def test_existing_private_ca_and_mtls_verification_unchanged():
    client = (HUB / 'src/client.rs').read_text(encoding='utf-8')
    server = (HUB / 'src/server.rs').read_text(encoding='utf-8')
    assert 'rustls::crypto::CryptoProvider::get_default()' in client
    assert 'let mut provider = rustls::crypto::aws_lc_rs::default_provider();' in client
    assert 'let _ = provider.install_default();' in client
    assert 'active.kx_groups.len() == 1' in client
    assert 'rustls::NamedGroup::X25519MLKEM768' in client
    assert '.tls_built_in_root_certs(false)' in client
    assert '.add_root_certificate(root)' in client
    assert '.with_root_certificates(roots)' in client
    assert '.min_tls_version(reqwest::tls::Version::TLS_1_3)' in client
    assert '.with_client_auth_cert(certs, key)?' in client
    assert 'WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))' in server
    assert '.with_client_cert_verifier(verifier)' in server
    assert '.with_single_cert(certificates, key)?' in server


def test_native_rust_test_requires_hybrid_post_quantum_kx_capability():
    src = (HUB / 'src/lib.rs').read_text(encoding='utf-8')
    assert 'fn aws_lc_rs_provider_offers_x25519_mlkem768()' in src
    assert 'rustls::NamedGroup::X25519MLKEM768' in src
    assert 'kx_groups' in src
    assert 'post_quantum_tls_provider_tests' in src
    assert src.index('pub mod server;') < src.index('mod post_quantum_tls_provider_tests')


def _temporary_source_tree(tmp_path):
    root = tmp_path / 'fixture'
    (root / 'crates/aegis-hub/src').mkdir(parents=True)
    shutil.copy2(ROOT / 'Cargo.toml', root / 'Cargo.toml')
    for name in ('Cargo.toml',):
        shutil.copy2(HUB / name, root / 'crates/aegis-hub' / name)
    for name in ('client.rs', 'server.rs', 'ledger.rs', 'pki.rs', 'model.rs'):
        shutil.copy2(HUB / 'src' / name, root / 'crates/aegis-hub/src' / name)
    return root


def test_guard_rejects_deprecated_ring_provider_when_reintroduced(tmp_path):
    root = _temporary_source_tree(tmp_path)
    client = root / 'crates/aegis-hub/src/client.rs'
    current = client.read_text(encoding='utf-8')
    assert current.count('rustls::crypto::aws_lc_rs::default_provider()') == 2
    client.write_text(current.replace('let mut provider = rustls::crypto::aws_lc_rs::default_provider();',
                                      'let mut provider = rustls::crypto::ring::default_provider();'))
    findings = check(root)
    assert any('deprecated ring provider' in message for message in findings)
    assert any('required aws-lc-rs' in message for message in findings)


def test_guard_rejects_manifest_feature_reversion(tmp_path):
    root = _temporary_source_tree(tmp_path)
    manifest = root / 'crates/aegis-hub/Cargo.toml'
    old = manifest.read_text(encoding='utf-8')
    assert old.count('features = ["aws_lc_rs"]') == 1
    manifest.write_text(old.replace('features = ["aws_lc_rs"]', 'features = ["ring"]'))
    findings = check(root)
    assert any('must explicitly enable aws_lc_rs' in message for message in findings)
    assert any('do not force the deprecated ring provider' in message for message in findings)


def test_guard_rejects_provider_omission_without_suppression(tmp_path):
    root = _temporary_source_tree(tmp_path)
    server = root / 'crates/aegis-hub/src/server.rs'
    content = server.read_text(encoding='utf-8')
    assert content.count('rustls::crypto::aws_lc_rs::default_provider()') == 1
    server.write_text(content.replace('rustls::crypto::aws_lc_rs::default_provider()',
                                      'rustls::crypto::CryptoProvider::get_default().unwrap().clone()'))
    assert any('required aws-lc-rs' in message for message in check(root))


def test_all_existing_hub_source_preflights_still_pass():
    assert check(ROOT) == []


def test_windows_build_still_requires_full_native_test_and_clippy():
    script = (ROOT / 'installer/Build-M27-Rust-Hub.ps1').read_text(encoding='utf-8')
    assert 'quality.rust_hub_clippy_preflight' in script
    assert 'cargo.exe test --locked -p aegis-hub --all-targets' in script
    assert 'cargo.exe clippy --locked -p aegis-hub --all-targets -- -D warnings' in script
    assert 'cargo.exe build --locked --release -p aegis-hub' in script
    assert '-SkipTests' not in script


def test_language_and_edition_separation_preserved():
    assert not (ROOT / 'services').exists()
    assert not list((ROOT / 'crates').rglob('*.go'))
    for name in ('Build-Full.cmd', 'Build-Host.cmd', 'Build-QuickSupport.cmd', 'Build-Hub.cmd', 'Build-Web.cmd'):
        assert (ROOT / name).is_file()


def test_guard_rejects_reqwest_implicit_ring_feature(tmp_path):
    root = _temporary_source_tree(tmp_path)
    manifest = root / 'crates/aegis-hub/Cargo.toml'
    original = manifest.read_text(encoding='utf-8')
    assert '"rustls-tls-no-provider"' in original
    manifest.write_text(original.replace('"rustls-tls-no-provider"', '"rustls-tls"'))
    assert any('reqwest 0.12 must not implicitly activate' in finding for finding in check(root))


def test_guard_rejects_rest_crypto_provider_ambiguity(tmp_path):
    root = _temporary_source_tree(tmp_path)
    client = root / 'crates/aegis-hub/src/client.rs'
    original = client.read_text(encoding='utf-8')
    assert 'rustls::NamedGroup::X25519MLKEM768' in original
    client.write_text(original.replace('rustls::NamedGroup::X25519MLKEM768', 'rustls::NamedGroup::X25519'))
    assert any('hybrid PQ key-exchange' in finding for finding in check(root))


def test_guard_detects_classical_tls_fallback_in_both_connectors(tmp_path):
    root = _temporary_source_tree(tmp_path)
    client = root / 'crates/aegis-hub/src/client.rs'
    current = client.read_text()
    assert hybrid_group_filter_count(current) == 2
    # Delete all allowlist filters: both must fail the source security gate.
    changed = re.sub(r'\bretain\s*\(\s*\|group\|', 'retain_disabled(|group|', current)
    assert changed != current
    client.write_text(changed)
    assert any('classical-only TLS downgrade' in v or 'WebSocket connections must restrict' in v for v in check(root))


def test_guard_detects_server_classical_downgrade(tmp_path):
    root = _temporary_source_tree(tmp_path)
    server = root / 'crates/aegis-hub/src/server.rs'
    original = server.read_text()
    changed = re.sub(r'\bretain\s*\(\s*\|group\|', 'retain_disabled(|group|', original)
    assert changed != original
    server.write_text(changed)
    assert any('classical-only TLS downgrade' in v for v in check(root))
