"""M27 HF1 preflight: explicit handler error type and Rust-only runtime.

The previous anyhow::Result<T, ApiError> is also valid Rust. This test
ensures clarity/consistency rather than claiming to fix a compiler error.
Native cargo check / tests / Clippy remain required.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
HUB = ROOT / 'crates/aegis-hub'
SERVER = HUB / 'src/server.rs'


def test_handler_error_alias_is_two_generic_std_result():
    text = SERVER.read_text()
    assert 'use anyhow::{Context, Result};' in text
    assert 'type ApiResult<T> = std::result::Result<T, ApiError>;' in text
    for handler in ['principal', 'healthz', 'identity', 'heartbeat', 'devices',
                    'create_session', 'pending', 'get_session', 'decide',
                    'revoke', 'audit', 'portal', 'css', 'websocket_relay']:
        # Match fn header through return arrow; source must use ApiResult.
        match = re.search(r'\b(?:fn|async\s+fn)\s+' + handler + r'\s*\(', text)
        assert match, handler
        body_start = text.find('{', match.end())
        signature = text[match.start():body_start]
        assert 'ApiResult<' in signature, f'{handler} uses wrong Result alias'
    assert not re.search(r'(?<!::)\bResult\s*<[^\n]*,\s*ApiError\s*>', text)
    assert 'pub async fn serve(config: ServerConfig) -> Result<()>' in text


def test_no_go_or_browser_js_runtime_anywhere_in_product_modules():
    for folder in ('crates', 'deploy'):
        for file in (ROOT / folder).rglob('*'):
            if file.is_file():
                assert file.suffix.lower() not in {'.go','.js','.jsx','.ts','.tsx','.c','.cc','.cpp','.cs'}, file
    assert not (ROOT / 'services').exists()
    assert (HUB / 'src/bin/aegis-hub.rs').exists()
    assert (HUB / 'src/bin/aegis-link.rs').exists()
    assert (HUB / 'tests/rust_only_policy.rs').exists()


def test_go_toolchain_never_required_in_active_build_scripts():
    for p in [ROOT / 'Build-Hub.cmd', ROOT / 'installer/Build-M27-Rust-Hub.ps1']:
        text = p.read_text()
        assert not re.search(r'(?<![A-Za-z0-9_])go(?:\.exe)?\s+(?:build|test|run)\b',text,re.I)
        assert 'cargo' in text.lower() or 'Rust' in text
    assert 'cargo test --locked -p aegis-hub' in (ROOT / 'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text()


def test_new_source_policy_runs_under_cargo():
    text = (HUB / 'tests/rust_only_policy.rs').read_text()
    assert 'only_rust_application_and_service_runtime_sources' in text
    assert 'discover_runtime_sources' in text
    assert 'services' in text
    assert 'aegis-link.rs' in text


def test_readme_refuses_old_m26_go_build_guide_as_active():
    readme=(ROOT/'docs/history/m57/input/README.md.original').read_text()
    assert 'M26 archive notes (superseded)' in readme
    assert 'Build-Hub.cmd' in readme
    assert (ROOT/'M27_RUST_ONLY_CONTROL_PLANE.md').exists()


def test_replay_marker_binding_is_checked_on_ledger_load_and_commit():
    model = (HUB / 'src/model.rs').read_text()
    assert 'replay marker scope or request binding mismatch' in model
    assert 'orphaned replay marker' in model
    assert 'control permission cannot survive a terminal or pending phase' in model
    assert 'replay_markers_bind_exact_tenant_technician_and_request' in model
    fixture = __import__('json').loads((HUB / 'tests/fixtures/m26_go_v1_ledger.json').read_text())['payload']
    for key, session_id in fixture['requests'].items():
        session = fixture['sessions'][session_id]
        assert key == f"{session['tenant']}\0{session['technician_key']}\0{session['request_id']}"


def test_rust_only_dockerfile_builds_from_source_without_go_and_runs_tests():
    src = (ROOT / 'deploy/rust-hub/Dockerfile').read_text()
    assert 'FROM rust:' in src
    assert 'cargo generate-lockfile' in src
    assert 'cargo test --locked -p aegis-hub --all-targets' in src
    assert 'cargo clippy --locked -p aegis-hub --all-targets' in src
    assert not re.search(r'(?<![A-Za-z0-9_])go\s+build\b', src)
