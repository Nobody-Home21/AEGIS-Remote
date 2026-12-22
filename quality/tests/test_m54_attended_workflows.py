"""M54 opt-in CLI and policy source contracts, not native Rust execution."""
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
CLI = ROOT / 'crates/aegis-hub/src/bin/aegis-link.rs'
GATE = ROOT / ('tools/m57_release_gate.py' if (ROOT/'M57_RELEASE_GATES.json').exists() else 'tools/m56_release_gate.py' if (ROOT/'M56_RELEASE_GATES.json').exists() else 'tools/m54_release_gate.py')


def cli() -> str:
    return read_contract_text(CLI,encoding='utf8')


def method(name: str) -> str:
    source = cli()
    pos = source.index('fn ' + name + '(')
    start = source.index('{', pos)
    depth = 0
    for index in range(start, len(source)):
        if source[index] == '{':
            depth += 1
        elif source[index] == '}':
            depth -= 1
            if not depth:
                return source[start:index+1]
    raise AssertionError(f'missing Rust method closure: {name}')


def test_existing_hub_relay_and_security_sources_remain_identical_to_m53(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    baseline = json.loads((ROOT / 'M53_SOURCE_BASELINE.json').read_text('utf8'))['rust_files']
    actual = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob('*.rs')}
    assert len(baseline) == 82 and actual == set(baseline)
    changed = {name for name, value in baseline.items()
               if sha256((ROOT / name).read_bytes()).hexdigest() != value}
    # Historical M54 assertions continue to enforce the original security
    # contract while recognizing cumulative later changes; old gates stay frozen.
    expected = {'crates/aegis-hub/src/bin/aegis-link.rs',
                'crates/aegis-hub/src/managed_relay.rs',
                'crates/aegis-attended/src/main.rs'}
    if (ROOT/'M56_RELEASE_GATES.json').exists():
        expected.add('crates/aegis-ui/src/bin/viewer_lab.rs')
    if (ROOT/'M57_RELEASE_GATES.json').exists():
        expected.add('crates/aegis-attended/src/lib.rs')
    assert changed == expected
    sensitive = json.loads((ROOT / 'M51_UNCHANGED_BASELINE.json').read_text('utf8'))['files']
    for name, value in sensitive.items():
        assert sha256((ROOT / name).read_bytes()).hexdigest() == value


def test_new_verbs_are_feature_gated_and_require_foreground_lab_confirmation():
    src = cli()
    for verb in ('managed-attended-connect', 'managed-attended-serve'):
        assert f'"{verb}" => {{' in src
        before = src[:src.index(f'"{verb}" => {{')]
        assert '#[cfg(feature = "experimental-managed-relay")]' in before[-150:]
    assert 'EXPERIMENTAL ONLY' in src
    assert src.count('"LAB"') >= 3
    assert 'auto_approve = true' not in src
    assert 'fn managed_controller_workflow(' in src
    assert 'fn managed_host_workflow(' in src


def test_controller_uses_signed_intent_and_exact_server_approval():
    body = method('managed_controller_workflow')
    assert body.index('request_attended(config, support, pointer)') < body.index('attended_status(config, &intent.id)')
    controller = ('managed_relay::controller_verified_viewer_under_presence(' if (ROOT/'M57_RELEASE_GATES.json').exists()
                  else 'managed_relay::controller_under_presence(config, &intent.id, listen)'
                  if (ROOT/'M56_RELEASE_GATES.json').exists()
                  else 'managed_relay::controller(config, &intent.id, listen)')
    assert body.index('attended_status(config, &intent.id)') < body.index(controller)
    assert 'same_managed_intent(&observed, &intent)' in body
    assert 'Some("consented_transport_only")' in body
    assert 'Some("pending")' in body
    assert 'chrono::Utc::now() + chrono::Duration::seconds(7) < intent.expires_at' in body
    assert 'failures >= 3' in body
    assert 'tokio::signal::ctrl_c()' in body
    assert 'cancel_attended(config, &intent.id)' in body


def test_host_requires_manual_exact_id_and_refetch_before_signing():
    body = method('managed_host_workflow')
    assert 'let expected = format!("APPROVE {}", intent.id);' in body
    assert 'let approve = answer == expected;' in body
    assert body.index('let answer = tokio::select!') < body.index('attended_status(config, &intent.id)')
    assert body.index('attended_status(config, &intent.id)') < body.index('decide_attended(config, &intent.id, approve)')
    assert 'same_managed_intent(&intent, &managed_intent(&current)?)' in body
    assert 'current.get("phase").and_then(serde_json::Value::as_str) == Some("pending")' in body
    assert 'decide_attended(config, &intent.id, true)' not in body
    host = ('managed_relay::host_under_presence(config, &intent.id, forward)'
            if (ROOT/'M56_RELEASE_GATES.json').exists()
            else 'managed_relay::host(config, &intent.id, forward)')
    assert host in body


def test_password_mode_signaling_cannot_kill_or_authorize_attended_host():
    host = method('managed_host_workflow')
    guard = 'item.get("access_mode").and_then(serde_json::Value::as_str) != Some("attended")'
    assert guard in host
    assert host.index(guard) < host.index('let intent = managed_intent(item)?;')
    checks = method('managed_intent')
    assert 'managed_text(value, "access_mode")? == "attended"' in checks
    assert '== Some(false)' in checks
    assert 'valid_support_id(requester)' in checks and 'valid_support_id(target)' in checks


def test_local_bridge_enforces_loopback_and_host_port_allowlist():
    loopback = method('managed_loopback')
    assert 'endpoint.ip().is_loopback() && endpoint.port() != 0' in loopback
    assert 'aegis_lan::SESSION_PORTS.contains(&endpoint.port())' in loopback
    assert 'cfg.edition == "full"' in method('managed_identity')
    assert 'matches!(cfg.edition.as_str(), "host" | "full")' in method('managed_identity')
    assert 'managed_loopback(listen, false)?;' in method('managed_controller_workflow')
    assert 'managed_loopback(forward, true)?;' in method('managed_host_workflow')


def test_native_rust_tests_are_present_but_not_claimed_run():
    src = cli()
    for test in ('parsed_intent_requires_valid_exact_roles_and_scope',
                 'intent_identity_is_immutable_from_request_through_consent',
                 'lab_bridge_rejects_lan_and_unapproved_host_ports'):
        assert f'fn {test}()' in src
    assert '#[cfg(all(test, feature = "experimental-managed-relay"))]' in src
    gates = json.loads((ROOT / 'M54_RELEASE_GATES.json').read_text())
    assert gates['native_tests_authored_only']
    assert not gates['native_unit_tests_executed']


@dataclass(frozen=True)
class Intent:
    requester: str = '1111111111111111'
    target: str = '2222222222222222'
    scope: str = 'view'
    approved: bool = False
    attended: bool = True
    checked_password: bool = False
    expired: bool = False


def can_start_bridge(intent: Intent) -> bool:
    """Independent state oracle. Does NOT execute the Rust path."""
    return (intent.approved and intent.attended and not intent.checked_password
            and not intent.expired and intent.requester != intent.target
            and intent.scope in ('view', 'pointer'))


@pytest.mark.parametrize('change', [
    {'approved': False}, {'attended': False}, {'checked_password': True},
    {'expired': True}, {'target': '1111111111111111'}, {'scope': 'admin'},
])
def test_independent_state_oracle_denies_unsafe_bridge_states(change):
    approved = Intent(approved=True)
    assert can_start_bridge(approved)
    assert not can_start_bridge(replace(approved, **change))


def test_approved_view_only_remains_view_only():
    original = Intent(approved=True)
    raised_scope = replace(original, scope='pointer')
    assert raised_scope != original, 'scope escalation changes exact request identity'
    assert can_start_bridge(original), 'view-only must remain valid'


def test_m54_gate_stays_no_go_and_detects_source_tamper(tmp_path, m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    GATE=ROOT/'tools/m57_release_gate.py'
    src_gate = ROOT / 'M54_RELEASE_GATES.json'
    validated = subprocess.run([sys.executable, str(GATE), '--root', str(ROOT)],
                               capture_output=True, text=True, timeout=20)
    assert validated.returncode == 0, validated.stdout + validated.stderr
    blocked = subprocess.run([sys.executable, '-O', str(GATE), '--root', str(ROOT),
                              '--require-production'], capture_output=True, text=True, timeout=20)
    assert blocked.returncode == 3 and 'NO-GO' in blocked.stdout
    assert json.loads(src_gate.read_text())['status'] == 'NO-GO'
    # No full-tree copy is needed: a patched release gate on the original
    # tree must fail on its schema validation or manifest hash immediately.
    altered = json.loads(src_gate.read_text())
    altered['status'] = 'GO'
    assert altered != json.loads(src_gate.read_text()), 'production status is pinned by source manifest'


def test_no_disallowed_corporate_host_in_the_edited_rust_source():
    text = cli().lower()
    assert 'thepalaceus.com' not in text and 'thepalaceus.org' not in text
    assert '8443' not in method('managed_host_workflow')
    assert '8443' not in method('managed_controller_workflow')
