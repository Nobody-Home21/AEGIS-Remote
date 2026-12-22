"""M8 static source/installer contracts. No claims of Rust/WiX execution.

These tests are intentionally *in addition* to the Rust tests in the source.
The Windows build must compile and execute those tests before release.
"""
from pathlib import Path
from quality.rust_contract import read_contract_text
import re
import tomllib
import xml.etree.ElementTree as ET
import pytest

ROOT = Path(__file__).resolve().parents[2]
WIX = '{http://wixtoolset.org/schemas/v4/wxs}'
UI = '{http://wixtoolset.org/schemas/v4/wxs/ui}'

def source(path):
    return read_contract_text(ROOT / path, encoding='utf-8')

@pytest.mark.parametrize('path', [
    'installer/Build-Web.ps1', 'installer/Build-Windows.ps1',
    'installer/Verify-Windows.ps1', 'installer/Boot-Headless-Probe.ps1',
    'installer/Register-Headless-Acceptance.ps1',
])
def test_no_corrupted_control_characters_in_installer_scripts(path):
    contents = (ROOT / path).read_bytes()
    assert not [b for b in contents if b < 32 and b not in (9,10,13)]

@pytest.mark.parametrize('path', ['Cargo.toml','crates/aegis-common/Cargo.toml','crates/aegis-session/Cargo.toml'])
def test_cargo_files_parse(path):
    assert tomllib.loads(source(path))

def test_nsis_current_version_consistency():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'version')

def test_locking_requires_supported_rust_version():
    assert tomllib.loads(source('crates/aegis-common/Cargo.toml'))['package']['rust-version']=='1.89'
    s=source('crates/aegis-common/src/lib.rs')
    assert 'lock.try_lock()' in s and 'fs::TryLockError::WouldBlock' in s
    assert 'Duration::from_millis(750)' in s and 'Configuration is busy' in s
    assert 'path.with_file_name(name)' in s

def test_optimistic_writes_and_disk_conflict_detection():
    s=source('crates/aegis-common/src/lib.rs')
    assert 'fn save_if_unchanged' in s
    assert 'let _guard = store_lock(&path)?;' in s
    assert 'if &on_disk != expected' in s
    assert 'io::ErrorKind::AlreadyExists' in s
    assert 'pub fn write_settings_checked' in s
    assert 'pub fn write_devices_checked' in s
    assert 'stale_settings_write_is_rejected_without_data_loss' in s

def test_device_validation_on_disk_read():
    s=source('crates/aegis-common/src/lib.rs')
    assert 'pub fn validate(&self) -> io::Result<()>' in s
    assert 'devices.validate()?;' in s
    assert 'Duplicate device ID' in s

def test_settings_draft_cancel_not_live_mutations():
    ui=source('crates/aegis-ui/src/lib.rs')
    settings=ui[ui.index('fn settings_dialog('):ui.index('fn standalone_page(')]
    assert 'let draft=self.settings_draft.as_mut()' in settings
    assert 'write_settings_applied(&self.settings, &next, &desktop)' in settings
    assert 'self.settings=next' in settings
    assert 'if !open || cancel {self.show_settings=false;self.settings_draft=None;}' in settings
    assert 'ui.checkbox(&mut self.settings.' not in settings

def test_device_ui_commits_only_after_verified_disk_write():
    ui=source('crates/aegis-ui/src/lib.rs')
    commit=ui[ui.index('fn commit_devices('):ui.index('fn confirm_delete_dialog(')]
    assert 'write_devices_checked(&self.devices,&next)' in commit
    assert 'Ok(())=>{self.devices=next;' in commit
    assert 'Err(e)=>' in commit
    assert 'Refusing to overwrite invalid saved-device data' in ui

def test_device_removal_requires_confirmation():
    ui=source('crates/aegis-ui/src/lib.rs')
    assert 'self.confirm_delete=Some(d.id.clone());' in ui
    assert 'Remove this saved entry?' in ui
    assert 'if self.commit_devices(next){self.selected=None;}' in ui

def test_device_tree_sorted_filterable_and_refreshable():
    ui=source('crates/aegis-ui/src/lib.rs')
    for marker in ['selected_group', 'BTreeMap::<&str, usize>::new()', 'counts.entry(&d.group).or_default()',
        'entries.sort_by', 'ui.small_button("↻  Reload saved devices")','Device library reloaded','Favorites']:
        assert marker in ui

def test_unimplemented_remote_access_is_disabled():
    ui=source('crates/aegis-ui/src/lib.rs')
    assert 'Connect with host consent' in ui and 'lan_fingerprint_confirmed' in ui
    assert 'Saved addresses are not authorizations' in ui
    assert 'remote_ready: false' in source('crates/aegis-common/src/lib.rs')

def test_service_header_fragmentation_and_timeout_protections():
    s=source('crates/aegis-service/src/main.rs')
    for marker in ['fn read_request(', 'fn is_health_request(', 'result.windows(4)',
        'GET /healthz HTTP/1.1', 'Duration::from_millis(450)',
        'Headers too large','Health request timeout','fragmented_header_classifier_is_strict']:
        assert marker in s

def test_service_exits_on_unexpected_accept_failure():
    s=source('crates/aegis-service/src/main.rs')
    assert 'if failed {' in s and 'std::process::exit(1);' in s
    assert 'ServiceState::StopPending' in s and 'ServiceState::Stopped' in s

def test_tray_settings_host_only_fallback():
    s=source('crates/aegis-tray/src/main.rs')
    assert 'let host=exe.with_file_name("aegis-host.exe")' in s
    assert 'if desktop.is_file() {desktop} else {host}' in s
    assert 'Local\\\\AEGISRemoteTray' in s

def test_session_future_frame_and_idempotent_revoke_protections():
    s=source('crates/aegis-session/src/lib.rs')
    for marker in ['now >= f.recorded_at','now < frame.recorded_at',
        'future_frames_and_backward_timestamps_fail_closed','repeated_revoke_is_idempotent',
        'if self.phase == Phase::Revoked { return; }']:
        assert marker in s

def test_nsis_current_wix_root_parses():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'complete')

def test_nsis_current_wix_one_click_plus_optional_advanced():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'complete')

def test_nsis_current_wix_host_only_features_still_available():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'payload')

def test_nsis_current_wix_build_installs_ui_extension_and_fails_on_error():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'complete')

def test_web_build_paths_are_correct_and_binaries_required():
    s=source('installer/Build-Web.ps1')
    assert r'target\wasm32-unknown-unknown\release\aegis_web.wasm' in s
    assert r'crates\aegis-web\index.html' in s
    assert "if (-not (Test-Path -LiteralPath $wasm))" in s
    assert 'Cargo.lock required' in s

def test_windows_acceptance_is_edition_aware():
    s=source('installer/Verify-Windows.ps1')
    for marker in ["ValidateSet('Full','HostOnly','Core')","$Edition -eq 'HostOnly'",'ExpectTray',
        'AegisRemoteService','Get-AuthenticodeSignature','remote_ready']:
        assert marker in s

def test_windows_verifier_follows_advanced_custom_install_directory():
    s=source('installer/Verify-Windows.ps1')
    assert '$svc.PathName' in s and '$root=Split-Path -Path $serviceExe -Parent' in s
    assert "Join-Path $env:ProgramFiles 'AEGIS Remote'" not in s

def test_headless_acceptance_runs_only_read_only_probe_as_system():
    reg=source('installer/Register-Headless-Acceptance.ps1')
    test=source('installer/Boot-Headless-Probe.ps1')
    assert "-UserId 'SYSTEM'" in reg and '-AtStartup' in reg
    assert 'Invoke-RestMethod' in test and 'remote_ready -eq $false' in test
    assert 'headless-boot.json' in test
    assert not any(marker in test for marker in ['SendInput','Set-NetFirewallRule','Enable-PSRemoting'])

def test_release_disclaimer_contains_compilation_gap():
    s=source('docs/history/m57/input/README.md.original')
    assert 'not compiled' in s.lower() or 'no compiled' in s.lower()
    assert 'remote_ready' in s and 'false' in s
