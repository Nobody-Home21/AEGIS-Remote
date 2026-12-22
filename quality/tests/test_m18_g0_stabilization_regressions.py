"""Executable checks still require Windows Cargo; this suite guards source regressions."""
from pathlib import Path
import re
from quality.rust_contract import read_contract_text

R = Path(__file__).resolve().parents[2]
def src(name):
    return read_contract_text(R/name)


def test_attended_tests_import_write_only_inside_test_module():
    s = src('crates/aegis-attended/src/lib.rs')
    assert 'io::{self, Read, Write}' not in s
    tests = s[s.index('#[cfg(test)]\nmod tests {'):]
    assert 'use std::io::Write;' in tests
    assert 'peer.write_all(b"AGRX")' in tests
    assert 'stream.write_all(&encoded[..6])' in tests
    assert 'stream.write_all(&encoded[6..])' in tests


def test_typed_backends_reduce_overlong_host_api_signatures():
    s = src('crates/aegis-attended/src/lib.rs')
    assert 'pub struct HostBackends<' in s
    assert 'let HostBackends { capture, input, guard } = backends;' in s
    for fun in ('serve_one_private_lab','serve_one_authorized',
                'serve_one_private_lab_authorized','serve_one_with_network_scope'):
        match = re.search(r'\b(?:fn|pub fn)\s+' + fun + r'<[^>]+>\((.*?)\)\s*->', str(s), re.S)
        assert match, fun
        params = match.group(1)
        assert len([v for v in params.split(',') if ':' in v]) <= 7, fun
        assert 'HostBackends<C, I, G>' in params
    assert 'Some(expected_controller)' in s
    assert 'Some(grant_policy)' in s


def test_call_sites_have_typed_backends_and_existing_security_boundary():
    cli = src('crates/aegis-attended/src/main.rs')
    integration = src('crates/aegis-coordinator/tests/m17_authorized_attended.rs')
    assert cli.count('HostBackends::new(') >= 9
    assert integration.count('HostBackends::new(') == 3
    for f in ('serve_one_authorized','serve_one_private_lab_authorized'):
        assert f in cli
    assert 'serve_one_authorized' in integration
    assert 'if private_peer.is_none() && !bind.ip().is_loopback()' in cli
    assert 'APPROVE CONTROL' in cli and 'APPROVE VIEW' in cli


def test_g0_runner_does_not_mutate_source_automatically():
    script = (R/'installer/Invoke-M18-ConsolidatedQuality.ps1').read_text(encoding='utf-8')
    assert '[switch]$ApplyAutoFixes' in script
    assert '[switch]$ApplyFormatting' in script
    assert 'Explicit-Rustfmt-source-normalization' in script
    assert 'if ($ApplyAutoFixes) {' in script
    assert 'if ($CheckOnly -and ($ApplyAutoFixes -or $ApplyFormatting))' in script
    assert 'Native-check-after-autofix-' in script
    assert 'Strict-Clippy-readonly' in script
    assert 'ForEach-Object { $_.ToString() }' in script
    assert 'LOCAL_NATIVE_G0_PASS_NOT_PRODUCTION' in script
    assert "production_ready = $false" in script


def test_lockfile_deps_remain_unchanged_but_smoke_uses_session_binding():
    session_client=src('crates/aegis-session-client/src/lib.rs')
    manifest=(R/'crates/aegis-session-client/Cargo.toml').read_text(encoding='utf-8')
    assert 'aegis-session = { path = "../aegis-session" }' in manifest
    assert 'aegis_session::Binding {' in session_client
    assert '.validate()' in session_client


def test_viewer_background_worker_has_bounded_argument_surface():
    viewer = src('crates/aegis-ui/src/bin/viewer_lab.rs')
    assert 'struct WorkerConnection {' in viewer
    assert 'fn run_worker(connection: WorkerConnection,' in viewer
    assert 'let WorkerConnection {' in viewer
    assert 'managed_scope,' in viewer and 'let WorkerConnection {' in viewer
    assert 'managed_pointer_permitted(managed_scope, client.mode())' in viewer
