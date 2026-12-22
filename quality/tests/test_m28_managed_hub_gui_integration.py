"""Source contract negatives for M28 integrated Full/Host/Web engineering build."""
from quality.rust_contract import read_contract_text
from pathlib import Path

from quality.rust_m28_integration_preflight import inspect, scan

ROOT = Path(__file__).resolve().parents[2]
FILES = [
    'crates/aegis-web/src/lib.rs',
    'crates/aegis-ui/src/lib.rs',
    'crates/aegis-ui/src/hub_ui.rs',
    'crates/aegis-ui/src/lan_ui.rs',
    'crates/aegis-hub/src/client.rs',
    'crates/aegis-hub/src/bin/aegis-link.rs',
    'crates/aegis-ui/Cargo.toml',
    'crates/aegis-hub/src/server.rs',
]


def read():
    return [(ROOT / f).read_text(encoding='utf-8') for f in FILES]


def mutate(slot: int, old: str, replacement: str):
    args = read()
    assert old in args[slot], (slot, old)
    args[slot] = args[slot].replace(old, replacement, 1)
    return inspect(*args)


def test_clean_m28_guard():
    assert scan(ROOT) == []


def test_wrong_egui_037_panel_binding_is_rejected():
    assert mutate(0, '.show(ui, |ui|', '.show(ui.ctx(), |ui|')


def test_missing_hub_ui_exposure_is_rejected():
    assert mutate(1, 'hub.technician_panel(', 'no_hub_connection(')
    assert mutate(1, 'hub.host_panel(', 'missing_approval_panel(')


def test_host_must_defer_one_shot_listener():
    assert mutate(4, 'relay_host_deferred', 'relay_host_unsafe')
    assert mutate(5, 'relay_host_deferred', 'relay_unsafe')
    assert mutate(2, 'relay_host_deferred', 'relay_unsafe')


def test_production_hub_endpoint_must_not_use_user_selected_port():
    assert mutate(2, 'Ipv4Addr::LOCALHOST, 0', 'Ipv4Addr::UNSPECIFIED, 34930')


def test_hub_fails_closed_on_permission_mismatch():
    assert mutate(2, 'same_scope(share.consent, false)', 'true')
    assert mutate(3, 'approved_control != actual_control', 'false')


def test_web_client_retains_independent_crypto_pairing():
    assert mutate(3, 'AttendedClient::connect(options)', 'AttendedClient::connect_private_lab(options)')
    assert mutate(3, 'pairing_secret(one_time_code)', 'do_not_validate_code(one_time_code)')


def test_stop_closes_hub_authority():
    assert mutate(1, 'console.stop_viewer()', 'unused_call()')
    assert mutate(2, 'Command::Revoke', 'Command::DisconnectLocally')


def test_wss_is_prepared_before_viewer_handshake():
    assert mutate(2, 'prepared.bridge(local)', 'relay_unsafe(local)')


def test_native_transport_regression_is_present():
    assert mutate(4, 'fn host_local_socket_is_deferred_until_first_ciphertext_frame', 'fn no_test')


def test_rust_only_runtime_policy():
    assert not list((ROOT / 'crates').rglob('*.go'))
    assert 'aegis-hub' in (ROOT / 'crates/aegis-ui/Cargo.toml').read_text()


def test_web_build_requires_egui_037_source_guard():
    source = (ROOT / 'installer/Build-Web.ps1').read_text()
    assert 'Invoke-M28-IntegrationPreflight.ps1' in source
    assert source.index('Invoke-M28-IntegrationPreflight.ps1') < source.index('cargo.exe check --locked')


def test_windows_build_requires_m28_source_guard():
    source = (ROOT / 'installer/Build-Editions.ps1').read_text()
    assert 'Invoke-M28-IntegrationPreflight.ps1' in source
    assert source.index('Invoke-M28-IntegrationPreflight.ps1') < source.index('cargo.exe clippy')


def test_hub_has_real_deferred_stream_native_test():
    source = read_contract_text((ROOT / 'crates/aegis-hub/src/client.rs'))
    assert '#[tokio::test]' in source
    assert 'local.accept()' in source
    assert 'viewer.send(Message::Binary' in source
    assert 'assert_eq!(result, hello)' in source


def test_no_false_commercial_acceptance():
    statement = (ROOT / 'M28_RUST_HUB_FULL_HOST_END_TO_END_ENGINEERING.md').read_text()
    assert 'NO-GO' in statement
    assert 'two-Windows-machine' in statement


def test_all_individual_build_launchers_use_powershell_7():
    for edition in ("Full", "Host", "QuickSupport", "Web"):
        text = (ROOT / f"Build-{edition}.cmd").read_text()
        assert 'where pwsh.exe' in text
        assert 'pwsh.exe -NoProfile' in text
        assert 'powershell.exe' not in text


def test_acceptance_harness_never_auto_certifies_remote_pixels():
    acceptance = (ROOT / 'installer/Invoke-M28-TwoPC-Acceptance.ps1').read_text()
    assert 'manual_real_desktop_frames' in acceptance
    assert "'NOT_VERIFIED'" in acceptance
    assert "'NO-GO'" in acceptance
    assert 'Get-FileHash' in acceptance
    assert 'aegis-link.exe' in acceptance
    guide = (ROOT / 'M28_RUST_HUB_FULL_HOST_END_TO_END_ENGINEERING.md').read_text()
    assert 'two-Windows-machine' in guide
    assert 'NO-GO' in guide


def test_host_offline_cannot_be_skipped():
    assert mutate(7, 'route("/v1/hosts/offline", put(host_offline))', 'route("/offline/unused", put(host_offline))')
    assert mutate(7, 'let present = h.presence.lock().await;', 'let present = no_lock();')
    assert mutate(2, 'client.offline().await', 'nothing_is_revoked().await')


def test_native_host_offline_regression_is_retained():
    server = read_contract_text((ROOT / 'crates/aegis-hub/src/server.rs'))
    assert 'fn foreground_host_offline_revokes_pending_sessions_and_prevents_new_requests' in server
    assert 'SessionPhase::Revoked' in server
    assert 'Host is offline' in server
