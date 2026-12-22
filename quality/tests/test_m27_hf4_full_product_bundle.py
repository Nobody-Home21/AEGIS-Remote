"""Bundle completeness and negative regression fixtures for M27 HF4 distribution.

These tests are about source-package integrity, not GUI/relay acceptance.
"""
from pathlib import Path

from quality.full_product_sanity import check, tls_findings

ROOT = Path(__file__).resolve().parents[2]


def test_full_cumulative_product_inventory_and_hashes():
    assert check(ROOT) == []


def test_deprecated_provider_regression_rejected_without_suppressing_warning():
    src = (ROOT / 'crates/aegis-hub/src/client.rs').read_text()
    server = (ROOT / 'crates/aegis-hub/src/server.rs').read_text()
    cargo = (ROOT / 'crates/aegis-hub/Cargo.toml').read_text()
    bad = src.replace('rustls::crypto::aws_lc_rs::default_provider()',
                      'rustls::crypto::ring::default_provider()')
    assert any('deprecated ring' in e for e in tls_findings(bad, server, cargo))
    assert tls_findings(src, server, cargo) == []


def test_feature_rollback_regression_rejected():
    cargo = (ROOT / 'crates/aegis-hub/Cargo.toml').read_text()
    client = (ROOT / 'crates/aegis-hub/src/client.rs').read_text()
    server = (ROOT / 'crates/aegis-hub/src/server.rs').read_text()
    assert tls_findings(client, server, cargo.replace('"aws_lc_rs"', '"ring"'))
    assert tls_findings(client, server, cargo.replace('"rustls-tls-no-provider"', '"rustls-tls"'))


def test_product_build_entrypoint_runs_hub_and_every_edition_fail_closed():
    script = (ROOT / 'Build-All-Engineering.ps1').read_text()
    for value in ('Verify-Full-Product.ps1', 'Build-M27-Rust-Hub.ps1',
                  'Build-Windows.ps1', 'Build-Web.ps1', 'Full', 'Host', 'QuickSupport',
                  'FULL_PRODUCT_BUILD_NOT_VALIDATED.txt', 'commercial_approval=$false'):
        assert value in script
    assert 'go.exe' not in script
    assert 'Build-All-Engineering.ps1' in (ROOT / 'Build-All-Engineering.cmd').read_text()


def test_both_source_audits_use_workspace_paths_not_old_download_names():
    ps = (ROOT / 'Verify-Full-Product.ps1').read_text()
    assert 'Get-FileHash' in ps and 'SOURCE_MANIFEST.json' in ps
    assert 'cargo.exe locate-project --workspace' in ps
    assert 'ring' in ps and 'aws_lc_rs' in ps
    assert (ROOT / 'AEGIS_M27_TLS_SOURCE_AUDIT.ps1').is_file()
    assert (ROOT / 'AEGIS_M27_HF4_TLS_SOURCE_RECONCILE.py').is_file()


def test_all_product_build_targets_declared():
    workspace = (ROOT / 'Cargo.toml').read_text()
    for crate in ('aegis-hub', 'aegis-ui', 'aegis-service', 'aegis-attended',
                  'aegis-web', 'aegis-browser-session', 'aegis-relay'):
        assert f'"crates/{crate}"' in workspace
    assert 'name = "aegis-hub"' in (ROOT / 'crates/aegis-hub/Cargo.toml').read_text()
    assert 'name = "aegis-link"' in (ROOT / 'crates/aegis-hub/Cargo.toml').read_text()
