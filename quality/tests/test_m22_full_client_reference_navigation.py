"""M22 Full-client structural and safety regression tests.

All tests validate the delivered Rust source, not executable Windows pixels
or actual remote-control interoperability. The real end-to-end release gates
must remain fail-closed until independent runtime evidence exists.
"""
from quality.rust_contract import read_contract_text
from pathlib import Path
import re

R = Path(__file__).resolve().parents[2]
UI = read_contract_text((R / 'crates/aegis-ui/src/lib.rs'))
COMMON = read_contract_text((R / 'crates/aegis-common/src/lib.rs'))
MSI = (R / 'docs/M22_FULL_CLIENT_REFERENCE_STUDY.md').read_text()


def area(start: str, end: str) -> str:
    assert start in UI and end in UI
    return UI.split(start,1)[1].split(end,1)[0]


def test_remote_home_is_default_only_full_screen():
    assert 'view: View::Remote' in UI
    main = area('impl eframe::App for AegisApp {','pub fn launch(edition: Edition)')
    assert 'if self.edition == Edition::Desktop' in main
    assert 'View::Remote =>' in main
    assert 'self.remote_home(ui)' in main
    assert 'self.standalone_page(ui)' in main


def test_reference_based_workflows_have_distinct_navigation():
    nav = area('fn sidebar(', 'fn compact_navigation(')
    for label in ('Remote control','Computers','Favorites','Recent checks','Diagnostics'):
        assert f'"{label}"' in nav
    assert 'SAVED GROUPS' in nav and 'self.directory.saved = false' in nav
    assert 'BTreeMap::<&str, usize>::new()' in nav and 'counts.entry(&d.group).or_default()' in nav
    assert nav.index('Remote control') < nav.index('Computers')


def test_home_has_two_separate_support_tasks_and_responsive_stacking():
    home = area('fn remote_home(', 'fn allow_remote_control_panel(')
    assert 'ui.columns(2, |columns|' in home
    assert 'self.allow_remote_control_panel' in home
    assert 'self.connect_remote_computer_panel' in home
    assert 'ui.available_width() >= 650.0' in home
    assert 'self.outbound_card(&mut right[0], p)' in home and 'self.outbound_card(ui, p)' in home
    assert 'Unattended access off' in UI and 'How to connect safely' in home
    assert 'Review security readiness' in home
    assert 'SettingsSection::Security' in home


def test_no_fabricated_teamviewer_id_password_or_session():
    allow = area('fn allow_remote_control_panel(', 'fn connect_remote_computer_panel(')
    assert 'YOUR LAN SUPPORT ID' in allow
    assert 'Sharing is off. Setup opens your security preferences.' in allow
    assert 'ONE-TIME PAIRING CODE' in allow
    assert 'Sharing::start' in allow
    connect = area('fn connect_remote_computer_panel(', 'fn recent_checks_page(')
    assert 'Connect with host consent' in connect
    assert 'self.lan_fingerprint_confirmed' in connect
    assert 'self.settings.allow_attended_lan' in connect
    assert 'remote_ready: false' in COMMON

def test_address_probe_rejects_public_address_before_network_attempt():
    probe = area('fn probe_endpoint(', 'fn remote_home(')
    assert probe.index('aegis_lan::parse_target') < probe.index('aegis_lan::discover')
    assert 'aegis_lan::Target::Ip' in probe
    assert 'thread::spawn(move ||' in probe
    assert 'self.last_verified_lan_ips' in probe
    lan = read_contract_text((R / 'crates/aegis-lan/src/lib.rs'))
    assert 'is_lan_address' in lan
    assert 'Only private LAN IPv4 addresses are allowed' in lan
    assert 'verifying_key.verify' in lan
    assert 'journal.events.truncate(MAX_JOURNAL_EVENTS)' in read_contract_text((R / 'crates/aegis-common/src/workspace.rs'))
    assert 'workspace::append_local_check(&diagnostic' in UI

def test_computer_workflows_remain_persisted_and_transactional():
    for marker in ('fn commit_devices(', 'write_devices_checked',
                   'fn device_list(', 'fn device_detail(', 'fn confirm_delete_dialog(',
                   'self.add_device = true;', 'Add to favorites', 'Edit details',
                   'Remove this saved entry?', 'Search name, group or address'):
        assert marker in UI


def test_recent_checks_are_distinct_from_session_history():
    section = area('fn recent_checks_page(', 'fn status_panel(')
    assert 'not remote-session history' in section
    assert 'Clear local history' in section
    assert 'workspace::clear_local_checks(&self.local_events)' in section
    assert 'No local checks yet' in section


def test_settings_dialog_has_six_semantic_sections():
    sect = area('fn settings_dialog(', 'fn standalone_page(')
    for section in ['General','Account','Security','RemoteControl','Network','Advanced']:
        assert f'SettingsSection::{section}' in sect
    assert '.default_width(760.0)' in sect
    assert '.min_width(440.0)' in sect
    assert 'ui.horizontal_wrapped(|ui|' in sect and 'ctx.content_rect().height()' in sect


def test_real_prefs_can_be_saved_and_cancel_is_draft_only():
    sect = area('fn settings_dialog(', 'fn standalone_page(')
    for marker in ('&mut draft.dark_theme','&mut draft.tray_on_logon',
                   '&mut draft.show_tray_icon','&mut draft.desktop_on_logon'):
        assert marker in sect
    assert 'write_settings_applied(&self.settings, &next, &desktop)' in sect
    assert 'self.settings_draft = None;' in sect
    assert 'if !open || cancel {' in sect
    assert 'ui.checkbox(&mut self.settings.' not in sect


def test_unimplemented_features_are_readonly_not_fake_toggles():
    sect = area('fn settings_dialog(', 'fn standalone_page(')
    for marker in ('No account connected', 'No single sign-on account', 'Each invitation still needs someone',
                   'Foreground attended LAN', 'Public Support IDs', 'Unattended access'):
        assert marker in sect
    assert 'ui.checkbox(&mut draft.allow_attended_lan' in sect
    assert 'Join Meeting' not in UI
    assert 'enable unattended' not in UI.lower()

def test_egui_037_verified_controls_and_rendered_m22_marker():
    assert 'M71   ·   Preview' in UI
    for api in ('ui.columns(2, |columns|', 'ui.horizontal_top(|ui|',
                'egui::Frame::new()', 'egui::ScrollArea::vertical()',
                'ctx.set_style_of(theme, style)', 'ui.set_style(active_style)'):
        assert api in UI
    assert 'ctx.set_style(' not in UI and 'ctx.style()' not in UI
    assert 'brand: C::from_rgb(20, 86, 209)' in UI

def test_no_proprietary_assets_appear_in_implementation():
    source = read_contract_text((R/'crates/aegis-ui/src/lib.rs'))
    assert 'TeamViewer.exe' not in source
    assert 'TeamViewer.ico' not in source
    assert 'TEAMVIEWER' not in source
    assert 'TeamViewer_Full.msi' not in source
    assert 'self.hub_status()' in source and 'self.lan_fingerprint_confirmed' in source


def test_msi_report_grounded_in_supplied_file():
    for token in ('15.84.7.0','x64','WiX Toolset 5.0.2.0',
                  'STARTWITHWINDOWS','INSTALLPRINTER','INSTALLVPN','UI_VERSION',
                  'No proprietary TeamViewer payloads'):
        assert token in MSI


def test_editions_still_have_distinct_shipping_contracts():
    nsi=(R/'installer/AEGIS-Engineering-Setup.nsi').read_text()
    build=(R/'installer/Build-Editions.ps1').read_text()
    assert '!ifdef AEGIS_FULL' in nsi and '!ifdef AEGIS_HOST' in nsi
    assert 'aegis-quicksupport.exe' in build
    assert 'Compress-Archive' in build
    assert 'aegis-quicksupport.exe' not in nsi


def test_remote_home_only_appears_for_full_edition():
    render=area('impl eframe::App for AegisApp {','pub fn launch(edition: Edition)')
    assert render.index('if self.edition == Edition::Desktop {') < render.index('self.remote_home(ui)')
    assert 'self.remote_home(ui)' not in area('fn standalone_page(', 'impl eframe::App for AegisApp {')
    assert 'PORTABLE - NO SERVICE' in UI


def test_no_unsupported_manual_restart_or_password_shortcuts():
    assert 'Hub ID and code are NOT yet authorized for remote-control sessions.' in UI
    assert 'A running status service is not evidence of working remote control.' in UI
    assert 'active_sessions: 0' in COMMON
    assert 'remote_ready: false' in COMMON


def test_readonly_windows_msi_inventory_avoids_installer_execution():
    ps=(R/'tools/Inspect-ReferenceMSI.ps1').read_text()
    assert 'OpenDatabase($source, 0)' in ps
    assert 'InstallProduct' in ps  # doc-only disclaimer, not an invocation
    assert 'input_sha256' in ps and 'property_names' in ps
    assert 'feature_metadata' in ps and 'service_metadata' in ps
    assert 'proprietary_payload_extracted = $false' in ps
    assert '$properties' in ps and '$_[0]' in ps
    assert '$properties | ConvertTo-Json' not in ps


def test_dedicated_edition_entrypoints_do_not_package_other_bins():
    for edition in ('Full', 'Host', 'QuickSupport'):
        cmd=(R/f'Build-{edition}.cmd').read_text()
        assert f'-Component {edition}' in cmd
        assert '-PackageOnly' not in cmd
        assert 'Build-Verified-Isolated.ps1' in cmd
    web=(R/'Build-Web.cmd').read_text()
    assert '-Component Web' in web and 'Build-Windows.ps1' not in web


def test_one_click_ui_quality_normalizes_format_before_strict_compile():
    cmd=(R/'Run-UI-Quality.cmd').read_text()
    ps=(R/'installer/Invoke-UI-Quality.ps1').read_text()
    assert '-ApplyFormatting' in cmd
    assert '[switch]$ApplyFormatting' in ps
    assert ps.index('& cargo.exe fmt --all\n') < ps.index('& cargo.exe fmt --all -- --check')
    assert ps.index('& cargo.exe fmt --all -- --check') < ps.index('& cargo.exe check --locked -p aegis-ui --all-targets')
