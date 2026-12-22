"""M55 source-contract and negative operational policy checks.

These tests run Python and inspect authored Rust source; they do NOT
compile Rust or prove that a remote encrypted desktop session ran.
"""
from __future__ import annotations
from dataclasses import dataclass, replace
from hashlib import sha256
import json
from pathlib import Path
from quality.rust_contract import read_contract_text
import subprocess
import sys
import pytest

ROOT = Path(__file__).resolve().parents[2]
LINK = ROOT / 'crates/aegis-hub/src/bin/aegis-link.rs'
RELAY = ROOT / 'crates/aegis-hub/src/managed_relay.rs'
ATTENDED = ROOT / 'crates/aegis-attended/src/main.rs'
GATE = ROOT / ('tools/m57_release_gate.py' if (ROOT/'M57_RELEASE_GATES.json').exists() else 'tools/m56_release_gate.py' if (ROOT/'M56_RELEASE_GATES.json').exists() else 'tools/m55_release_gate.py')


def source(file: Path) -> str:
    return read_contract_text(file,encoding='utf8')


def test_m55_changes_are_exactly_three_explicit_rust_sources(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    baseline = json.loads((ROOT / 'M54_SOURCE_BASELINE.json').read_text())['rust_files']
    actual = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob('*.rs')}
    assert actual == set(baseline) and len(baseline) == 82
    changed = {path for path, digest in baseline.items()
               if sha256((ROOT / path).read_bytes()).hexdigest() != digest}
    expected = {
        'crates/aegis-hub/src/managed_relay.rs',
        'crates/aegis-hub/src/bin/aegis-link.rs',
        'crates/aegis-attended/src/main.rs',
    }
    if (ROOT/'M56_RELEASE_GATES.json').exists():
        expected.add('crates/aegis-ui/src/bin/viewer_lab.rs')
    if (ROOT/'M57_RELEASE_GATES.json').exists():
        expected.add('crates/aegis-attended/src/lib.rs')
    assert changed == expected
    pinned = json.loads((ROOT / 'M51_UNCHANGED_BASELINE.json').read_text())['files']
    for name, digest in pinned.items():
        assert sha256((ROOT / name).read_bytes()).hexdigest() == digest


def test_client_renews_presence_before_and_after_consent():
    link, relay = source(LINK), source(RELAY)
    assert link.count('managed_relay::with_verified_presence(config, async {') >= 2
    assert 'pub async fn with_verified_presence<T, F>' in relay
    assert 'result = renew_presence(config_path) => match result' in relay
    assert 'last_verified.elapsed() >= PRESENCE_FAILURE_BUDGET' in relay
    assert 'tokio::time::timeout(Duration::from_secs(10)' in relay
    assert 'managed_client::heartbeat(config).await?' in link


def test_host_consent_stays_foreground_nonblocking_and_cancellable():
    link = source(LINK)
    assert 'std::thread::Builder::new().name("aegis-attended-consent"' in link
    assert 'tokio::sync::oneshot::channel()' in link
    assert 'response = managed_foreground_approval(' in link
    assert 'format!("APPROVE {}", intent.id)' in link
    assert 'let approve = answer == expected;' in link
    assert 'tokio::time::sleep(remaining - Duration::from_secs(12))' in link
    assert 'approval window elapsed; restart foreground Host' in link
    assert 'decide_attended(config, &intent.id, false).await' in link
    assert 'chrono::Utc::now() + chrono::Duration::seconds(12) < intent.expires_at' in link
    assert 'poll_failures >= 5' in link
    assert 'tokio::signal::ctrl_c()' in link
    assert 'auto_approve = true' not in link


def test_request_id_cannot_change_during_consent():
    link = source(LINK)
    assert 'request_id: String,' in link
    assert 'valid_request_id(request_id)' in link
    assert 'request_id: request_id.to_owned()' in link
    assert 'remote_control_authorized' in link
    assert 'same_managed_intent(&observed, &intent)' in link
    assert 'same_managed_intent(&intent, &managed_intent(&current)?)' in link
    assert 'same_managed_intent(&intent, &managed_intent(&decision)?)' in link


def test_viewer_path_is_local_and_sha256_pinned_before_request_and_spawn():
    link, relay = source(LINK), source(RELAY)
    assert 'validate_attended_viewer(path, pin)?' in link
    assert link.index('validate_attended_viewer(path, pin)?') < link.index('request_attended(config, support, pointer)')
    assert '-viewer-exe' in link and '-viewer-sha256' in link
    assert 'viewer_path == viewer_hash' in link
    for item in ('path.is_absolute()', 'meta.file_type().is_symlink()',
                 '"aegis-attended-lab.exe"', 'meta.len() <= 128 * 1024 * 1024',
                 'sha256_pin.len() == 64', 'Sha256::new()',
                 'eq_ignore_ascii_case(sha256_pin)'):
        assert item in relay
    assert relay.count('validate_attended_viewer(viewer_path, viewer_sha256)?') >= 2


def test_viewer_uses_fixed_argv_no_shell_and_propagates_failure(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    relay = source(RELAY)
    assert 'tokio::process::Command::new(viewer_path)' in relay
    if (ROOT/'M57_RELEASE_GATES.json').exists():
        assert 'managed request binding requires the native GUI viewer' in relay
        assert '.arg("--managed-tag").arg(inner_tag)' in relay
    else:
        assert 'process.arg("--client").arg(bind.to_string())' in relay
    assert 'kill_on_drop(true)' in relay
    assert 'status = child.wait()' in relay
    assert 'local attended viewer did not complete encrypted session' in relay
    assert 'Command::new("cmd")' not in relay and 'Command::new("sh")' not in relay
    assert 'std::process::Command::new("powershell")' not in relay


def test_windows_host_has_explicit_approved_loopback_port():
    attended = source(ATTENDED)
    assert '"--host-windows-live-port"' in attended
    assert 'attended_managed_port(port)' in attended
    assert '(34920..=34927).contains(&port)' in attended
    host_call = ('run_host(localhost(p), None, true, false, None, None)' if (ROOT/'M57_RELEASE_GATES.json').exists()
                 else 'run_host(localhost(p), None, true, false, None)'
                 if (ROOT/'M56_RELEASE_GATES.json').exists()
                 else 'run_host(localhost(p), None, true, false)')
    assert host_call in attended
    assert 'if private_peer.is_none() && !bind.ip().is_loopback()' in attended
    assert 'HostBackends::new(ConsoleScreen, input, ConsoleGuard)' in attended


def test_new_native_unit_tests_are_authored_not_executed():
    assert 'fn viewer_is_explicit_sha256_pinned_and_not_a_symlink_or_arbitrary_program()' in source(RELAY)
    assert 'fn managed_windows_live_host_accepts_only_local_attended_ports()' in source(ATTENDED)
    gate = json.loads((ROOT / 'M55_RELEASE_GATES.json').read_text())
    assert not gate['native_compilation_verified'] and not gate['native_tests_executed']


@dataclass(frozen=True)
class Request:
    target_ok: bool = True
    request_id_ok: bool = True
    consented: bool = True
    attended: bool = True
    password_checked: bool = False
    permission_escalated: bool = False
    expired: bool = False
    host_present: bool = True


def can_join(r: Request) -> bool:
    """Independent state oracle; does not run the native Rust transport."""
    return (r.target_ok and r.request_id_ok and r.consented and r.attended
            and not r.password_checked and not r.permission_escalated
            and not r.expired and r.host_present)


@pytest.mark.parametrize('change', [
    {'target_ok': False}, {'request_id_ok': False}, {'consented': False},
    {'attended': False}, {'password_checked': True},
    {'permission_escalated': True}, {'expired': True}, {'host_present': False},
])
def test_independent_policy_oracle_blocks_unauthorized_handoff(change):
    assert can_join(Request())
    assert not can_join(replace(Request(), **change))


def test_release_gate_refuses_production_even_under_python_optimized_mode(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    GATE=ROOT/'tools/m57_release_gate.py'
    for flags in ([], ['-O']):
        verified = subprocess.run([sys.executable, *flags, str(GATE), '--root', str(ROOT)],
                                  capture_output=True, text=True, timeout=20)
        assert verified.returncode == 0, verified.stderr
        denied = subprocess.run([sys.executable, *flags, str(GATE), '--root', str(ROOT),
                                 '--require-production'],capture_output=True,text=True,timeout=20)
        assert denied.returncode == 3 and 'NO-GO' in denied.stdout


def test_source_is_locked_to_authorized_hub_and_no_password_media():
    source_set = source(LINK) + source(RELAY) + source(ATTENDED)
    assert 'thepalaceus.com' not in source_set.lower()
    assert 'thepalaceus.org' not in source_set.lower()
    assert 'http://aegis.securegatewaylabs.com' not in source_set.lower()
    gates = json.loads((ROOT / 'M55_RELEASE_GATES.json').read_text())
    assert gates['official_hub_origin'] == 'https://aegis.securegatewaylabs.com'
    assert gates['tls_port'] == 443
    assert gates['attended_only']
    assert not gates['unattended_or_password_modes_enabled_on_managed_relay']
    assert not gates['browser_screen_control_enabled_on_managed_relay']
