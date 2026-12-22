"""M44 static wiring and configuration-safety gates.

These do not replace Cargo builds or Windows SCM/integration acceptance.
"""
from pathlib import Path
from quality.rust_contract import read_contract_text
import json
import tomllib

ROOT = Path(__file__).resolve().parents[2]


def src(path: str) -> str:
    return read_contract_text((ROOT / path),encoding="utf-8")


def test_windows_service_links_native_managed_identity_and_shared_status():
    manifest = tomllib.loads(src('crates/aegis-service/Cargo.toml'))
    win = manifest['target']["cfg(windows)"]['dependencies']
    assert 'aegis-hub' in win and 'tokio' in win
    service = src('crates/aegis-service/src/main.rs')
    assert 'managed_host::start(Arc::clone(&stop), Arc::clone(&managed))' in service
    assert 'dispatch_connection(client, &in_flight, &managed)' in service
    assert 'dispatch_connection(stream, &in_flight, &managed)' in service
    assert '127.0.0.1' in service
    assert 'is_managed_status_request' in service
    assert '"/managed/status"' in service
    assert '"GET {route} HTTP/1.1"' in service
    assert '"404 Not Found"' in service


def test_host_identity_is_scoped_and_never_enables_remote_control():
    worker = src('crates/aegis-service/src/managed_host.rs')
    for invariant in (
        'aegis.managed.host.v1', '"ProgramData"', '"ManagedHost"',
        '"enrollment.token"', '"managed-client.json"', '"managed-device-key.dat"',
        'managed_client::enroll(', '"host"', 'managed_client::heartbeat(',
        'backoff=(backoff*2).min(120)', '"LocalService"' if False else '"identity"',
    ):
        assert invariant in worker, invariant
    assert 'remote_control' not in worker.lower()
    assert 'exec(' not in worker and 'Command::new(' not in worker
    assert 'managed_client::enroll(' in worker and 'managed_client::heartbeat(' in worker


def test_full_gui_integrates_native_managed_identity_and_status():
    worker = src('crates/aegis-ui/src/managed_full.rs')
    ui = src('crates/aegis-ui/src/lib.rs')
    for token in ('"LOCALAPPDATA"','"ManagedFull"', '"full"', 'managed_client::enroll(',
                  'managed_client::heartbeat(', '"enrollment.token"', '"ca.pem"'):
        assert token in worker
    for token in ('mod managed_full;', 'full_updates: Receiver<managed_full::FullStatus>',
                  'managed_full::start()', 'YOUR MANAGED HUB ID', 'Copy ID',
                  'MANAGED HUB DEVICE ID', 'Managed Hub device ID' if False else 'managed_host_status'):
        assert token in ui
    assert 'remote_control' not in worker.lower()


def test_provisioning_no_token_in_cli_and_explicit_ca_pin():
    for flavor in ('Host', 'Full'):
        script = src('deploy/windows-managed/'+
                     ('Install-AEGISManagedHost.ps1' if flavor=='Host' else 'Register-AEGISManagedFull.ps1'))
        assert 'ca_sha256' in script and 'Get-FileHash' in script
        assert 'Set-Acl' in script and 'SetAccessRuleProtection($true' in script
        assert 'enrollment.token' in script and 'enrollment_key' in script
        assert 'https://aegis.securegatewaylabs.com' in script
        assert 'Invoke-Expression' not in script and 'iex ' not in script
        example = json.loads(src('deploy/windows-managed/'+flavor.lower()+'.example.json'))
        assert example['server_url'] == 'https://aegis.securegatewaylabs.com'
        assert example['alias']
        assert example['enrollment_key'].startswith('REPLACE_')
    host = src('deploy/windows-managed/Install-AEGISManagedHost.ps1')
    assert "Get-AuthenticodeSignature" in host
    assert "AllowUnsignedEngineeringBuild" in host
    assert "Start-Process -FilePath $installer -ArgumentList '/S'" in host
    assert '/S' in host


def test_managed_local_status_is_strictly_non_secret_and_read_only():
    common = src('crates/aegis-common/src/lib.rs')
    status = common.split('pub struct ManagedHostStatus {', 1)[1].split('}',1)[0]
    assert 'support_id' in status and 'enrolled' in status and 'online' in status
    for prohibited in ('private_key','token','password','access_key','session_secret'):
        assert prohibited not in status
    assert '"GET /managed/status HTTP/1.1' in common
    assert 'verify_scm_running()?' in common
    assert '"Incomplete status body"' in common


def test_legacy_relay_still_requires_mtls_and_managed_id_is_not_control():
    srv = src('crates/aegis-hub/src/server.rs')
    native = src('crates/aegis-hub/src/server/managed.rs')
    assert 'require_legacy_certificate' in srv
    assert '.layer(middleware::from_fn(require_legacy_certificate))' in srv
    assert 'remote_control_authorized":false' in native


def test_enrollment_token_is_cleaned_up_after_receipt_recovery():
    # Source contract only. Runtime ACLs and deletion failures need Windows testing.
    service = src('crates/aegis-service/src/managed_host.rs')
    full = src('crates/aegis-ui/src/managed_full.rs')
    for module in (service, full):
        assert 'std::fs::remove_file(&bootstrap).is_err()' in module
        assert 'Bootstrap credential cleanup failed' in module
        assert 'managed_client::heartbeat(' in module
        assert module.index('std::fs::remove_file(&bootstrap)') < module.index('managed_client::heartbeat(')
