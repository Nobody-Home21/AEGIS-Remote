"""M23 structural regression: practical client workflows and isolated lab.

These checks are NOT compiled Rust or GUI runtime evidence. Rust unit tests
for workspace backup/journal still require Cargo on Windows; the LAN experiment
must be executed on separate disposable VMs to accept G2.
"""
from quality.rust_contract import read_contract_text
from pathlib import Path
import re

R = Path(__file__).resolve().parents[2]
UI = read_contract_text((R/'crates/aegis-ui/src/lib.rs'))
WS = read_contract_text((R/'crates/aegis-common/src/workspace.rs'))
COM = read_contract_text((R/'crates/aegis-common/src/lib.rs'))
LAB = (R/'installer/Build-Attended-Lab.ps1').read_text()
GUIDE = (R/'docs/M23_ISOLATED_ATTENDED_LAB.md').read_text()
EDITIONS = (R/'installer/Build-Editions.ps1').read_text()


def test_full_ui_has_operational_library_tools_not_placeholders():
    assert 'fn library_tools_dialog(' in UI
    section=UI.split('fn library_tools_dialog(',1)[1].split('fn settings_dialog(',1)[0]
    for marker in ('workspace::export_device_backup()', 'workspace::preview_device_import(',
                   'preview.check_unchanged(path)', 'self.commit_devices(preview.merged)',
                   'Merge {} new computers', 'Preview import', 'Export library to my profile'):
        assert marker in section
    assert 'self.library_tools_dialog(&ctx);' in UI
    assert 'Library tools' in UI


def test_versioned_backup_is_strict_and_conflicts_are_not_overwritten():
    assert 'aegis.local-devices.v1' in WS
    assert '#[serde(deny_unknown_fields)]' in WS
    assert 'MAX_BACKUP_BYTES: u64 = 1_048_576' in WS
    assert 'backup.devices.validate()?' in WS
    assert 'skipped_conflicts += 1; // Never overwrite an existing ID.' in WS
    assert 'skipped_conflicts += 1; // Never silently duplicate an address.' in WS
    assert 'create_new(true)' in WS
    assert 'Symlinks, directories and device files are not backup inputs' in WS
    assert 'Backup file changed since preview' in WS
    assert 'export_device_backup()' in WS
    assert 'read_devices()?' in WS
    assert 'fn import_merges_only_nonconflicting_ids_and_endpoints' in WS
    assert 'fn invalid_backup_rejected_before_any_merge' in WS


def test_diagnostic_events_are_persisted_bounded_and_private():
    assert 'pub mod workspace;' in COM
    assert 'MAX_JOURNAL_EVENTS: usize = 80' in WS
    for marker in ('pub fn append_local_check(', 'pub fn clear_local_checks(',
                   'pub fn read_local_checks(', 'journal.events.truncate(MAX_JOURNAL_EVENTS)',
                   'journal.validate()?', 'read_json(path.clone())?'):
        assert marker in WS
    assert 'write_devices_checked' in UI
    assert 'workspace::append_local_check(&diagnostic' in UI
    assert 'workspace::clear_local_checks(&self.local_events)' in UI
    assert 'workspace::read_local_checks()' in UI
    assert 'not remote-session history' in UI
    assert 'session plaintext' in WS
    assert 'DeviceLibrary::default()' in UI

def test_reachability_probe_validates_private_lan_before_tcp_connect():
    section=UI.split('fn probe_endpoint(',1)[1].split('fn remote_home(',1)[0]
    assert section.index('aegis_lan::parse_target') < section.index('aegis_lan::discover(&target)')
    assert 'aegis_lan::Target::SupportId' in section
    assert 'last_verified_lan_ips' in section
    assert 'self.probe_endpoint(self.partner_endpoint.trim().to_owned())' in UI
    assert 'Use address in Remote control' in UI
    assert 'self.start_partner(false,normalize_saved_target(&d.endpoint))' in UI
    assert 'pub fn discover(' in read_contract_text((R/'crates/aegis-lan/src/lib.rs'))

def test_readonly_corrupt_store_is_preserved_not_auto_overwritten():
    assert 'checks_read_only: checks_error.is_some()' in UI
    assert 'if !self.checks_read_only' in UI
    assert 'self.checks_read_only = true' in UI
    assert 'self.devices_read_only' in UI
    assert 'self.import_preview = None' in UI


def test_isolated_lab_launch_requires_explicit_approval_and_exact_local_binary():
    assert 'AEGIS_ENABLE_ISOLATED_LAB' in UI
    assert 'I_UNDERSTAND_LAB_ONLY' in UI
    assert 'if !isolated_lab_opted_in()' in UI
    assert 'with_file_name("aegis-viewer-lab.exe")' in UI
    assert 'with_file_name("aegis-attended-lab.exe")' in UI
    assert '.arg("--host-windows-private-lab")' in UI
    assert '.creation_flags(0x00000010)' in UI
    assert 'if self.edition != Edition::Host' in UI
    assert 'APPROVE VIEW or APPROVE CONTROL' in UI
    assert 'fn open_isolated_lab_host(' in UI


def test_lab_bundle_is_separate_and_does_not_install_service():
    assert "@('aegis-attended-lab.exe','aegis-viewer-lab.exe')" in LAB
    assert 'ConfirmIsolatedPrivateLab' in LAB
    assert 'if ($Production)' in LAB
    assert 'AEGIS-M23-Isolated-Attended-Lab.zip' in LAB
    assert 'No production remote sessions' in LAB
    assert 'aegis-service.exe' not in LAB
    assert 'AEGIS-Engineering-Setup.nsi' not in LAB
    assert 'aegis-attended-lab.exe' not in EDITIONS
    assert 'aegis-viewer-lab.exe' not in EDITIONS
    assert 'No remote access engine or production SaaS acceptance' in EDITIONS


def test_lab_docs_define_negative_security_acceptance():
    for term in ('wrong identity pin','replayed pairing secret','expired permit',
                 'unauthorized controller IP','APPROVE VIEW','APPROVE CONTROL',
                 'STOP','NOT FOR PRODUCTION','unattended', 'separate'):
        assert term in GUIDE
    assert 'G2 two-machine runtime gate remains *unaccepted*' in GUIDE


def test_header_identifies_updated_source_and_old_rust_api_stays_absent():
    assert 'M66   ·   Preview' in UI
    assert 'ctx.style()' not in UI and 'ctx.set_style(' not in UI
    assert 'ctx.set_style_of(theme, style)' in UI
    assert 'ui.columns(2, |columns|' in UI
    assert 'egui::Panel::left("aegis_workspace_navigation")' in UI
    assert 'egui::Panel::bottom("aegis_global_status")' in UI

def test_keyboard_command_palette_is_real_navigation_not_fake_connection():
    assert 'fn quick_actions_dialog(' in UI
    assert 'input.modifiers.command && input.key_pressed(egui::Key::K)' in UI
    assert 'self.quick_actions_dialog(&ctx);' in UI
    pal=UI.split('fn quick_actions_dialog(',1)[1].split('fn settings_dialog(',1)[0]
    for name in ('Remote control','Computers & contacts','Favorites','Recent checks',
                 'Diagnostics','Add computer','Library tools','Find AEGIS endpoint'):
        assert name in pal
    assert 'self.view = View::Devices;' in pal
    assert 'self.selected = Some(id);' in pal
    assert 'self.directory.partner=normalize_saved_target(&endpoint);' in pal
    assert 'self.library_tools = true;' in pal
    assert 'Secure LAN discovery never grants control' in pal

def test_host_and_full_lab_gate_never_exposes_quicksupport_or_shipping_listener():
    assert 'fn host_diagnostics_page(' in UI
    assert 'if isolated_lab_opted_in()' in UI
    assert 'self.open_isolated_lab_viewer();' in UI
    assert 'self.open_isolated_lab_host();' in UI
    assert 'Edition::QuickSupport' in UI
    assert 'aegis_lan::bind_attended(ip)' in read_contract_text((R/'crates/aegis-ui/src/lan_ui.rs'))
    assert 'remote_ready: false' in COM
    assert 'no service or startup task is installed.' in UI

def test_m23_ci_validates_independent_edition_package_hashes():
    ci=(R/'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text()
    verifier=(R/'installer/Verify-M25-Edition-Isolation.ps1').read_text()
    builder=(R/'installer/Build-Editions.ps1').read_text()
    assert 'Verify-M25-Edition-Isolation.ps1' in ci
    assert 'M25-Engineering-Editions' in ci and 'M25-Engineering-Editions' in builder
    assert 'M25-Edition-Build-Evidence.json' in ci and 'M25-Edition-Build-Evidence.json' in verifier
    assert 'aegis-attended-lab.exe' in verifier and 'aegis-viewer-lab.exe' in verifier
    assert 'Get-FileHash' in verifier and 'SHA256' in verifier
    assert 'AEGISQuickSupport-3.6.0-Portable.zip' in verifier
    assert 'if ($manifest.production_approved -ne $false)' in verifier
    assert 'No remote access engine or production SaaS acceptance' in builder

def test_m23_full_ui_quality_and_visual_accepted_only_on_windows():
    full=(R/'Build-Full.cmd').read_text()
    guide=(R/'docs/M23_WINDOWS_UI_ACCEPTANCE.md').read_text()
    assert 'Build-Verified-Isolated.ps1' in full and '-Component Full' in full
    assert 'Capture-UI-Visual-Acceptance.ps1' in guide
    assert 'Ctrl+K' in guide
    assert 'compiled Windows binaries' in guide
    assert 'Two-machine' in (R/'M23_FULL_CLIENT_PRODUCTIVITY_AND_ATTENDED_LAB_REPORT.md').read_text()
    assert 'NO-GO' in (R/'M23_FULL_CLIENT_PRODUCTIVITY_AND_ATTENDED_LAB_REPORT.md').read_text()
