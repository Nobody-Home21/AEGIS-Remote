"""M56 source-level and independent policy regression tests.

Never treat these tests as evidence of compiled Rust or Windows screen control.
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

def src(name: str) -> str:
    return read_contract_text((ROOT / name),encoding='utf8')

LINK='crates/aegis-hub/src/bin/aegis-link.rs'
RELAY='crates/aegis-hub/src/managed_relay.rs'
GUI='crates/aegis-ui/src/bin/viewer_lab.rs'
HOST='crates/aegis-attended/src/main.rs'
M55=json.loads(src('M55_SOURCE_BASELINE.json'))


def test_cumulative_rust_inventory_exactly_matches_immutable_m55(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    rust={p.relative_to(ROOT).as_posix():sha256(p.read_bytes()).hexdigest()
          for p in (ROOT/'crates').rglob('*.rs')}
    assert len(rust)==len(M55['rust_files'])==82
    assert set(rust)==set(M55['rust_files'])
    expected={RELAY, LINK, HOST, GUI}
    if (ROOT/'M57_RELEASE_GATES.json').exists():
        expected.add('crates/aegis-attended/src/lib.rs')
    assert {name for name in rust if rust[name]!=M55['rust_files'][name]} == expected
    for name,old_digest in M55['pinned_legacy'].items():
        assert rust.get(name,sha256((ROOT/name).read_bytes()).hexdigest())==old_digest,name


def test_controller_ws_responds_to_ping_before_local_e2ee_connection(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    code=src(RELAY)
    assert 'async fn await_local_viewer' in code
    assert 'reply = inbound.next()' in code
    assert 'Message::Ping(data)' in code
    assert 'outbound.send(Message::Pong(data)).await?' in code
    assert 'tokio::time::sleep_until(deadline)' in code
    assert 'async fn managed_deferred_host' in code
    assert code.count('MANAGED_PAIRING_WINDOW')>=4
    assert 'controller_answers_ws_keepalive_while_user_prepares_gui' in code
    assert 'bridge_deferred_host_with_window' not in code
    # Existing legacy transport functions remain bit-for-bit unchanged.
    assert sha256((ROOT/'crates/aegis-hub/src/client.rs').read_bytes()).hexdigest()==M55['rust_files']['crates/aegis-hub/src/client.rs']


def test_gui_launch_is_locally_hash_pinned_and_no_shell_or_auto_connect():
    relay=src(RELAY)
    gui=src(GUI)
    link=src(LINK)
    assert 'validate_attended_viewer(path, pin)?' in link
    assert link.index('validate_attended_viewer(path, pin)?')<link.index('request_attended(config, support, pointer)')
    assert relay.count('validate_attended_viewer(viewer_path, viewer_sha256)?')>=2
    assert '"aegis-viewer-lab" | "aegis-viewer-lab.exe"' in relay
    assert 'tokio::process::Command::new(viewer_path)' in relay
    assert 'process.arg("--managed-bridge")' in relay
    assert '.arg("--managed-scope").arg(scope)' in relay
    assert 'kill_on_drop(true)' in relay
    assert 'Command::new("cmd")' not in relay and 'Command::new("sh")' not in relay
    assert 'fn parse_managed_launch' in gui
    assert 'parse_managed_launch(&args)' in gui
    assert '"--managed-bridge"' in gui and '"--managed-scope"' in gui
    assert 'if self.managed_bridge && (!addr.ip().is_loopback() || addr.port() == 0 ||' in gui
    assert 'self.control.is_none() && !self.managed_bridge' in gui
    assert 'self.managed_assigned_endpoint != Some(addr)' in gui
    if (ROOT/'M57_RELEASE_GATES.json').exists():
        assert 'viewer.managed_assigned_endpoint = Some(intent.endpoint)' in gui
    else:
        assert 'viewer.managed_assigned_endpoint = Some(endpoint)' in gui
    assert 'if self.managed_bridge' in gui
    assert 'result.load(Ordering::Acquire) != 1' in gui


def test_view_ceiling_applies_in_worker_not_just_button():
    gui=src(GUI); host=src(HOST)
    assert 'scope != Some(ManagedLabScope::View) && consent == Consent::ViewAndControl' in gui
    assert 'managed_pointer_permitted(managed_scope, client.mode())' in gui
    assert '&& client.click_at_frame(x, y, right, frame_index)' in gui
    assert 'managed_pointer_permitted(self.managed_scope, Consent::ViewAndControl)' in gui
    assert 'managed_scope == Some(Consent::ViewOnly) && consent == Consent::ViewAndControl' in host
    assert '"--host-windows-managed-port"' in host
    assert 'attended_managed_scope(scope)' in host
    assert 'managed_scope.is_some() { 180 } else { 120 }' in host
    # Not a cryptographic grant: scope is still operator-supplied on the Host.
    gate=json.loads(src('M56_RELEASE_GATES.json'))
    assert not gate['local_host_scope_cryptographically_bound_to_managed_grant']


@dataclass(frozen=True)
class Scope:
    grant: str = 'view'
    host_approval: str = 'view'
    gui_scope: str = 'view'
    input_requested: bool = False
    signed_grant_valid: bool = True
    attended: bool = True
    local_auth: bool = True


def independent_input_oracle(value: Scope) -> bool:
    # Simulates intended policy across multiple independent gates, not Rust.
    return (value.attended and value.local_auth and value.signed_grant_valid
            and value.grant=='pointer' and value.host_approval=='pointer'
            and value.gui_scope=='pointer' and value.input_requested)


@pytest.mark.parametrize('change', [
    {'grant':'view'}, {'host_approval':'view'}, {'gui_scope':'view'},
    {'input_requested':False}, {'signed_grant_valid':False},
    {'attended':False}, {'local_auth':False},
])
def test_independent_input_ceiling_oracle_rejects_insufficient_authorization(change):
    allowed=Scope(grant='pointer',host_approval='pointer',gui_scope='pointer',input_requested=True)
    assert independent_input_oracle(allowed)
    assert not independent_input_oracle(replace(allowed, **change))


def test_one_signed_presence_supervisor_covers_entire_managed_workflow():
    link=src(LINK);relay=src(RELAY)
    assert link.count('managed_relay::with_verified_presence(config, async {')>=2
    assert 'host_under_presence' in link
    assert 'controller_verified_viewer_under_presence' in link
    for name in ('host_under_presence','controller_under_presence',
                 'controller_verified_viewer_under_presence'):
        assert f'pub async fn {name}' in relay
    assert relay.count('with_verified_presence(config_path, async {')>=3
    assert 'PRESENCE_PERIOD: Duration = Duration::from_secs(25)' in relay
    assert 'PRESENCE_FAILURE_BUDGET: Duration = Duration::from_secs(70)' in relay


def test_active_session_is_uncapped_but_join_and_revocation_remain_bounded():
    gate=json.loads(src('M56_RELEASE_GATES.json'))
    assert gate['managed_pairing_window_seconds']==105
    assert not gate['active_managed_session_arbitrary_duration_limit']
    assert 'grant_deadline.is_none_or(|d| Instant::now() < d)' in src('crates/aegis-attended/src/lib.rs')
    assert 'grant_deadline = if let Some(policy)' in src('crates/aegis-attended/src/lib.rs')
    assert 'consumed_relay_requests.contains(id)' in src('crates/aegis-hub/src/server/managed/relay.rs')


def test_no_unattended_or_password_media_or_unapproved_hub():
    gate=json.loads(src('M56_RELEASE_GATES.json'))
    assert gate['status']=='NO-GO'
    assert gate['official_hub_origin']=='https://aegis.securegatewaylabs.com'
    assert gate['public_tls_port']==443
    assert not gate['unattended_authorization_implemented']
    assert not gate['full_quick_password_channel_binding_complete']
    assert not gate['browser_e2ee_desktop_access_passed']
    changed=src(LINK)+src(RELAY)+src(GUI)+src(HOST)
    assert 'thepalaceus.com' not in changed.lower()
    assert 'thepalaceus.org' not in changed.lower()


def test_native_unit_tests_authored_but_not_executed_here():
    if (ROOT/'M57_RELEASE_GATES.json').exists():
        assert 'fn m57_managed_bridge_rejects_unscoped_or_retargeted_inner_session' in src(GUI)
    else:
        assert 'fn m56_managed_bridge_rejects_non_loopback_and_unscoped_launch' in src(GUI)
    assert 'fn m56_managed_host_scope_is_an_exact_view_or_pointer_ceiling' in src(HOST)
    assert 'async fn controller_answers_ws_keepalive_while_user_prepares_gui' in src(RELAY)
    flags=json.loads(src('M56_RELEASE_GATES.json'))
    assert not flags['native_rust_unit_tests_executed']
    assert not flags['native_rust_compilation_passed']


def test_optimized_source_gate_rejects_production_and_tampering(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    script=ROOT/('tools/m57_release_gate.py' if (ROOT/'M57_RELEASE_GATES.json').exists() else 'tools/m56_release_gate.py')
    for opts in ([],['-O']):
        checked=subprocess.run([sys.executable,*opts,str(script),'--root',str(ROOT)],
                capture_output=True,text=True,timeout=25)
        assert checked.returncode==0,(checked.stdout,checked.stderr)
        denied=subprocess.run([sys.executable,*opts,str(script),'--root',str(ROOT),'--require-production'],
                capture_output=True,text=True,timeout=25)
        assert denied.returncode==3 and 'NO-GO' in denied.stdout


def test_m56_native_gate_scripts_include_real_rust_and_gui_targets():
    linux=src('tools/run-m56-native-gates.sh')
    windows=src('tools/Run-M56-Native-Gates.ps1')
    for target in (linux,windows):
        assert 'cargo' in target and 'clippy' in target
        assert 'aegis-ui' in target and 'aegis-hub' in target
        assert 'aegis-attended' in target and 'experimental-managed-relay' in target
    assert 'cargo test' in linux
    assert "Invoke-Gate cargo @('test'" in windows


def test_443_lab_example_is_separate_from_legacy_deployment():
    original=src('deploy/rust-hub/compose.yaml')
    isolated=src('deploy/rust-hub/compose-m56-isolated-lab-443.yaml')
    assert '"8443:8443/tcp"' in original
    assert '"443:8443/tcp"' in isolated
    assert 'NEVER use this on the installed HUB' in isolated
    assert isolated.endswith(original.replace('"8443:8443/tcp"','"443:8443/tcp"'))
    assert 'verified_origin(raw:&str)' in src('crates/aegis-hub/src/managed_client.rs')
    assert 'port_or_known_default()==Some(443)' in src('crates/aegis-hub/src/managed_client.rs')


def test_unbound_inner_e2ee_context_keeps_production_no_go():
    viewer=src(GUI)
    host=src(HOST)
    gate=json.loads(src('M56_RELEASE_GATES.json'))
    # Evidence of the unresolved context problem, not proof of session safety.
    assert 'tenant: "lab".into()' in viewer
    assert '"attended-host".into()' in host
    assert not gate['local_host_scope_cryptographically_bound_to_managed_grant']
    assert not gate['production_deployment_approved']


def test_copied_tree_rejects_forged_gate_and_source_hash(tmp_path):
    import shutil
    shadow=tmp_path/'aegis-m56'
    shutil.copytree(ROOT,shadow,ignore=shutil.ignore_patterns('.pytest_cache','__pycache__','*.pyc'))
    script=shadow/('tools/m57_release_gate.py' if (ROOT/'M57_RELEASE_GATES.json').exists() else 'tools/m56_release_gate.py')
    status=shadow/('M57_RELEASE_GATES.json' if (ROOT/'M57_RELEASE_GATES.json').exists() else 'M56_RELEASE_GATES.json')
    data=json.loads(status.read_text())
    data['status']='GO'
    status.write_text(json.dumps(data))
    result=subprocess.run([sys.executable,str(script),'--root',str(shadow)],
                          capture_output=True,text=True,timeout=30)
    assert result.returncode==3 and 'production safety status invalid' in result.stderr
    status.write_text((ROOT/'M56_RELEASE_GATES.json').read_text())
    relay=shadow/RELAY
    relay.write_text(relay.read_text().replace('managed viewer bridge must bind loopback',
                                               'managed viewer bridge must bind public IP',1))
    result=subprocess.run([sys.executable,str(script),'--root',str(shadow)],
                          capture_output=True,text=True,timeout=30)
    assert result.returncode==3 and 'SHA-256 mismatch' in result.stderr
