"""Source-level contract checks for M44 admin and installer paths.

No assertions here are a substitute for native Rust or Windows tests.
"""
from pathlib import Path
from quality.rust_contract import read_contract_text
import tomllib

ROOT=Path(__file__).resolve().parents[2]


def read(path):
    return read_contract_text((ROOT/path),encoding='utf-8')


def test_managed_admin_operations_are_offline_atomic_and_audited():
    module=read('crates/aegis-hub/src/server/managed.rs')
    for token in ('pub fn disable_device(', 'pub fn revoke_key(', 'pub fn inventory(',
                  'let ledger=Ledger::open(state_path)?;', 'ledger.update(|state| {',
                  '"managed.device.disable"', '"managed.token.revoke"',
                  '"management_mode":"offline_only"'):
        assert token in module,token
    assert 'device.disabled=true;' in module
    assert 'token.disabled=true;' in module
    assert '"remote_control_authorized":false' in module
    assert 'state.managed.devices.get_mut(id)' in module


def test_cli_administration_requires_exact_offline_state():
    main=read('crates/aegis-hub/src/bin/aegis-hub.rs')
    for token in ('"managed-inventory"','"managed-disable-device"','"managed-revoke-key"',
                  'server::managed::disable_device(&state,&id)',
                  'server::managed::revoke_key(&state,&digest)',
                  '"-sha256"'):
        assert token in main
    assert '"-token"' not in main  # no plaintext key through CLI


def test_nsis_supports_direct_host_managed_config_and_secure_stage():
    nsis=read('installer/AEGIS-Engineering-Setup.nsi')
    for token in ('!include "FileFunc.nsh"', 'Var ManagedConfig',
                  '${GetOptions} $R1 "/MANAGEDCFG=" $ManagedConfig',
                  'File "..\\deploy\\windows-managed\\Install-AEGISManagedHost.ps1"',
                  '-EnrollmentConfig "$ManagedConfig" -StageOnly',
                  'StrCpy $R9 "Managed Host configuration or CA fingerprint validation failed.',
                  'LocalService'):
        assert token in nsis,token
    script=read('deploy/windows-managed/Install-AEGISManagedHost.ps1')
    assert '[switch]$StageOnly' in script and 'if (-not $StageOnly)' in script
    assert 'SetAccessRuleProtection($true, $false)' in script
    assert 'Get-AuthenticodeSignature' in script
    assert "'S-1-5-19'" in script


def test_cargo_lock_tracks_manifest_workspace_changes():
    lock=tomllib.loads(read('Cargo.lock'))
    packages={p['name']:p for p in lock['package'] if p['name'] in ('aegis-service','aegis-ui')}
    service=tomllib.loads(read('crates/aegis-service/Cargo.toml'))
    ui=tomllib.loads(read('crates/aegis-ui/Cargo.toml'))
    service_deps=set(service['dependencies']) | set(service['target']["cfg(windows)"]['dependencies'])
    ui_deps=set(ui['dependencies']) | set(ui['target']["cfg(windows)"]['dependencies'])
    assert service_deps <= set(packages['aegis-service']['dependencies'])
    assert ui_deps <= {x.split()[0] for x in packages['aegis-ui']['dependencies']}


def test_managed_credential_is_not_http_relay_permission():
    managed=read('crates/aegis-hub/src/server/managed.rs')
    legacy=read('crates/aegis-hub/src/server.rs')
    assert 'remote_control_authorized":false' in managed
    assert 'require_legacy_certificate' in legacy
    assert 'builder.allow_unauthenticated().build()?' in legacy
    assert 'app.merge(managed::routes(' in legacy
