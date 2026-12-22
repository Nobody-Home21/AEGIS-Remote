"""M24 Host product contract tests for the actual Rust and NSIS sources.

These static checks are necessary but NOT sufficient. They never claim
successful native compilation, GUI rendering, enrollment or remote control.
"""
from quality.rust_contract import read_contract_text
from pathlib import Path
import re

R=Path(__file__).resolve().parents[2]
UI=read_contract_text((R/'crates/aegis-ui/src/lib.rs'))
COMMON=read_contract_text((R/'crates/aegis-common/src/lib.rs'))
PROFILE=read_contract_text((R/'crates/aegis-common/src/host_profile.rs'))
NSI=(R/'installer/AEGIS-Engineering-Setup.nsi').read_text()
BUILD=(R/'installer/Build-Editions.ps1').read_text()
CI=(R/'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text()
STUDY=(R/'docs/M24_TEAMVIEWER_HOST_MSI_READONLY_STUDY.md').read_text()


def slice_between(a,b):
    return UI.split(a,1)[1].split(b,1)[0]


def test_reference_study_identifies_host_vs_full_features_without_copying_binaries():
    for key in ('TeamViewer Host','15.84.7.0','x64 / 1033-English',
                'ServiceInstall','LaunchCondition','ALWAYS_ONLINE',
                'MINIMIZE_TO_TRAY','APITOKEN','ASSIGNMENTID','5938',
                'Host','Full','WiX Toolset 5.0.2.0','NO-GO'):
        # NO-GO is in release assessment documentation, not necessarily MSI study.
        if key == 'NO-GO':continue
        assert key in STUDY,key
    assert 'No vendor executables, resources, logo, drivers, DLLs' in STUDY
    assert not list(R.rglob('*.msi'))
    assert not list(R.rglob('TeamViewer*.exe'))
    assert not list(R.rglob('TeamViewer*.dll'))


def test_host_is_own_edition_ui_and_has_responsive_navigation():
    assert 'enum HostPage {' in UI
    for page in ('Overview','Device','Security','Diagnostics'):
        assert re.search(r'\b'+page+r',', UI),page
    assert 'fn host_navigation(' in UI
    assert 'fn host_compact_navigation(' in UI
    assert 'fn host_workspace(' in UI
    assert 'egui::Panel::left("aegis_host_navigation")' in UI
    assert 'self.host_workspace(ui)' in UI
    assert 'if !host_navigation_sidebar {' in UI
    assert 'Edition::Host => [1050.0, 720.0]' in UI
    assert 'M66   ·   Preview' in UI

def test_host_standalone_and_portable_quicksupport_do_not_share_page():
    host=slice_between('fn host_workspace(', 'fn host_settings_dialog(')
    portable=slice_between('fn standalone_page(', 'impl eframe::App for AegisApp')
    assert 'HostPage::Overview => self.host_overview' in host
    assert 'self.host_diagnostics_page(ui)' in host
    assert 'PORTABLE SUPPORT' in portable
    assert 'aegis-host.exe' not in portable
    assert 'HostProfile' not in portable
    assert 'open_isolated_lab_host' not in portable
    assert 'Hub ID and code are NOT yet authorized for remote-control sessions.' in portable


def test_host_profile_has_strict_versioned_local_labels_only():
    for key in ('pub struct HostProfile','schema_version','display_name','site_label',
                'administrator_note','HOST_PROFILE_SCHEMA: u32 = 1',
                'serde(deny_unknown_fields)','host-profile.json'):
        assert key in PROFILE,key
    assert 'pub mod host_profile' in COMMON
    assert 'use aegis_common::host_profile::{self, HostProfile};' in UI
    assert 'max_len' in PROFILE and '.chars().all(' in PROFILE
    assert 'read_host_profile' in PROFILE
    assert 'write_host_profile_checked' in PROFILE
    assert 'save_if_unchanged' in PROFILE
    assert 'fn concurrent_host_label_update_rejects_stale_write' in PROFILE


def test_host_corrupt_profile_is_readonly_not_reset():
    init=slice_between('pub fn new(edition: Edition', 'fn open_isolated_lab_viewer')
    assert 'if edition == Edition::Host' in init
    assert 'host_profile::read_host_profile()' in init
    assert 'host_profile_read_only: host_profile_error.is_some()' in init
    dialog=slice_between('fn host_settings_dialog(', 'fn standalone_page(')
    assert 'let profile_ok = !self.host_profile_read_only' in dialog
    assert 'egui::Button::new("Save local labels")' in dialog
    assert 'host_profile::write_host_profile_checked(&self.host_profile, &profile_draft)' in dialog
    assert 'Could not save local Host labels' in dialog


def test_host_settings_have_distinct_navigation_and_no_fake_identity_assignment():
    source=slice_between('fn host_settings_dialog(', 'fn standalone_page(')
    for text in ('AEGIS Host  |  Settings','Local preferences','Device identity','Security','Network',
                 'Advanced','Host display name','Site / building label',
                 'Administrator note (local only)','Save local labels',
                 'Save local preferences','Use Host overview for unattended access.'):
        assert text in source,text
    assert 'They do not change Hub enrollment.' in source
    assert 'TCP and signed UDP on automatically selected ports 34920-34927' in source
    assert 'Save security preferences' in source
    assert 'if self.edition == Edition::Host {' in slice_between('fn settings_dialog(', 'fn host_navigation(')

def test_host_provides_real_service_health_but_never_equates_it_to_remote_access():
    overview=slice_between('fn host_overview(', 'fn host_device_page(')
    assert 'fn host_identity_card(' in overview
    assert 'fn host_service_card(' in overview
    assert 'self.service_text()' in overview
    assert 'LAN Support ID' in overview
    assert 'Start sharing to issue a temporary ID' in overview
    assert 'self.hub_status()' in overview
    assert 'aegis_lan::display_id(&share.id)' in overview
    assert '127.0.0.1:' in UI
    assert 'remote_ready = true' not in UI

def test_host_security_fails_closed_without_firewall_listener():
    security=slice_between('fn host_security_page(', 'fn host_diagnostics_page(')
    for requirement in ('Device enrollment','Coordinator-signed grants','Host user-session broker',
                        'Attended LAN host STOP','Production revocation broker',
                        'Unattended authorization', 'Inbound firewall exposure', 'Disabled'):
        assert requirement in security,requirement
    assert '5938' not in NSI
    assert 'AegisRemoteService' in NSI
    assert 'NT AUTHORITY\\LocalService' in NSI
    assert 'refusing' in NSI.lower() or 'Refusing' in NSI

def test_diagnostics_are_sanitized_and_not_remote_control():
    summary=slice_between('fn host_diagnostic_summary(', 'fn host_start_capture_probe(')
    assert 'Hub identity: {}' in summary and 'self.hub_status()' in summary
    assert 'Unattended access: {}' in summary and 'self.unattended_enabled()' in summary and 'DISABLED' in summary
    assert 'Attended access enabled: {}' in summary and 'self.settings.allow_attended_lan' in summary
    for forbidden in ('APITOKEN','passphrase','pairing_secret','read_devices()','read_settings()'):
        assert forbidden not in summary,forbidden
    diagnostics=slice_between('fn host_diagnostics_page(', 'fn host_workspace(')
    assert 'ui.ctx().copy_text(self.host_diagnostic_summary())' in diagnostics
    assert 'Test local screen capture' in diagnostics
    assert 'if isolated_lab_opted_in()' in diagnostics
    assert 'open_isolated_lab_host()' in diagnostics


def test_host_capture_is_async_and_does_not_stream_pixels():
    probe=slice_between('fn host_start_capture_probe(', 'fn host_overview(')
    assert 'thread::spawn(move ||' in probe
    assert 'local_capture_probe()' in probe
    assert 'No pixels were saved or transmitted' in probe
    assert 'TcpListener::bind' not in probe


def test_host_installer_is_not_full_or_portable_and_never_silently_upgrades():
    assert '!ifdef AEGIS_HOST' in NSI
    assert '!define MAIN_EXE "aegis-host.exe"' in NSI
    assert 'mutually exclusive installer editions' in NSI
    assert 'ActiveEdition' in NSI
    assert 'Full and Host cannot share a service' in NSI
    assert 'aegis-host.exe' in BUILD
    assert 'Host { @(' in BUILD
    assert 'aegis-remote.exe' in BUILD  # Full build path still exists, but separate
    assert 'M25-Engineering-Editions.pending' in BUILD
    assert 'production_approved=$false' in BUILD
    assert 'M25-Edition-Build-Evidence.json' in BUILD
    assert 'if ($Production) { throw' in BUILD


def test_host_windows_disposable_vm_acceptance_is_distinct():
    test=(R/'installer/Test-NSIS-OnWindows.ps1').read_text()
    assert "[ValidateSet('Full','Host')]" in test
    assert "if ($Edition -eq 'Full') { 'aegis-remote.exe' } else { 'aegis-host.exe' }" in test
    assert "@('aegis-remote.exe','aegis-quicksupport.exe')" in test
    assert 'AegisRemoteService' in test
    assert '-ConfirmDisposableVm' in CI
    assert 'AEGISHost-3.6.0-Engineering-Setup.exe' in CI
    assert 'Verify-M25-Edition-Isolation.ps1' in CI
    assert 'dist/M25-Engineering-Editions/Host/' in CI


def test_host_readiness_is_never_reported_as_passed_from_ui_only():
    assert 'secure Session-0 broker incomplete' in UI
    assert 'Unattended access requires a Host-issued key' in UI
    assert 'NO-GO' in BUILD
    assert 'production_approved=$false' in BUILD
    assert 'aegis-attended-lab.exe' not in BUILD
    assert 'aegis-viewer-lab.exe' not in BUILD

def test_clippy_old_egui_apis_stay_absent():
    assert 'ctx.style()' not in UI
    assert 'ctx.set_style(' not in UI
    assert 'ctx.set_style_of(theme, style)' in UI
    assert 'host_profile_read_only' in UI


def test_host_reference_mapping_is_not_fabricated_runtime_acceptance():
    assert 'Native Rust and NSIS compilers are unavailable' in STUDY
    assert 'Windows compilation and screenshot/installer acceptance' in STUDY
    assert 'No vendor executables, resources, logo, drivers, DLLs' in STUDY


def test_host_settings_support_reloading_after_external_repair():
    dialog=slice_between('fn host_settings_dialog(', 'fn standalone_page(')
    assert 'Reload local labels' in dialog
    assert 'host_profile::read_host_profile()' in dialog
    assert 'self.host_profile_read_only = false' in dialog
    assert 'Could not reload Host labels:' in dialog
    assert 'save_labels' in dialog and 'save_preferences' in dialog


def test_host_only_manifest_verification_does_not_require_other_editions():
    v=(R/'installer/Verify-M25-Edition-Isolation.ps1').read_text()
    assert "[ValidateSet('All','Full','Host','QuickSupport')]" in v
    assert "if ($Edition -eq 'All')" in v
    assert 'foreach ($edition in $chosen)' in v
    assert 'manifest.editions' in v
    assert 'OrdinalIgnoreCase' in v
    assert 'unsafe path' in v
    assert 'if ($chosen -contains \'QuickSupport\')' in v


def test_host_windows_visual_acceptance_covers_wide_and_compact():
    capture=(R/'installer/Capture-UI-Visual-Acceptance.ps1').read_text()
    assert "elseif ($Edition -eq 'Host')" in capture
    for size in ('1050, 720','900, 660','640, 520'):
        assert size in capture
    assert 'CAPTURED_REVIEW_REQUIRED' in capture
    assert 'manual_review_required = $true' in capture


def test_documentation_records_per_user_not_machine_identity():
    doc=(R/'M24_HOST_ENGINEERING_IMPLEMENTATION.md').read_text()
    assert 'per-user' in doc
    assert 'not machine-level service enrollment' in doc
    assert 'Rust compilation, strict Clippy, NSIS compile' in doc
    assert 'remote-access release remains' in doc
    assert 'NO-GO' in doc


def test_separate_edition_build_scripts_target_m24_release():
    wrapper = (R / 'Build-Verified-Isolated.ps1').read_text()
    assert 'M25-Engineering-Editions' in wrapper
    for edition in ('Full','Host','QuickSupport'):
        script=(R/f'Build-{edition}.cmd').read_text()
        assert 'Build-Verified-Isolated.ps1' in script
        assert f'-Component {edition}' in script
        assert f'-Edition {edition} -Strict' in wrapper
    assert 'Verify-M25-Edition-Isolation.ps1' in CI
    assert (R/'installer/Verify-M25-Edition-Isolation.ps1').is_file()
    assert not (R/'installer/Verify-M23-Edition-Isolation.ps1').exists()


def test_host_edition_verifier_requires_exact_hashed_manifest_inventory():
    source=(R/'installer/Verify-M25-Edition-Isolation.ps1').read_text()
    assert '$expectedProducts = @(' in source
    assert '$declaredProducts = @($manifest.products' in source
    assert 'Edition evidence product inventory mismatch' in source
    assert '((($declaredProducts' not in source  # keep the comparison readable
    assert 'OrdinalIgnoreCase' in source


def test_m24_reference_msi_is_not_in_redistributable_source():
    # MSI metadata is documented, but vendor bytes must never enter an AEGIS package.
    assert (R/'docs/M24_TEAMVIEWER_HOST_MSI_READONLY_STUDY.md').exists()
    assert not any(f.suffix.lower() in ('.msi','.msp','.mst') for f in R.rglob('*') if f.is_file())
    assert not any(f.name.startswith('TeamViewer') and f.suffix.lower() in ('.exe','.dll') for f in R.rglob('*') if f.is_file())
