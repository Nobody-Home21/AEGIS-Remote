"""M25 source contracts: compile and two-Windows-PC acceptance remain required.

These checks enforce selected security/design properties against source text;
they cannot establish cryptographic implementation correctness or runtime behavior.
"""
from quality.rust_contract import read_contract_text
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
LAN = read_contract_text((ROOT/'crates/aegis-lan/src/lib.rs'))
APP = read_contract_text((ROOT/'crates/aegis-ui/src/lib.rs'))
VIEWER = read_contract_text((ROOT/'crates/aegis-ui/src/lan_ui.rs'))
CORE = read_contract_text((ROOT/'crates/aegis-attended/src/lib.rs'))
COMMON = read_contract_text((ROOT/'crates/aegis-common/src/lib.rs'))
BUILD = (ROOT/'installer/Build-Editions.ps1').read_text()
CI = (ROOT/'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text()


def test_workspace_includes_new_source_lan_crate_and_existing_transport():
    assert '"crates/aegis-lan"' in (ROOT/'Cargo.toml').read_text()
    assert 'aegis-lan' in (ROOT/'crates/aegis-ui/Cargo.toml').read_text()
    assert 'aegis-lan' in (ROOT/'crates/aegis-common/Cargo.toml').read_text()
    assert 'aegis_attended::' in VIEWER


def test_private_ipv4_only_and_support_id_input_never_requires_port():
    for token in ['pub enum Target { SupportId(String), Ip(Ipv4Addr) }','pub fn parse_target(',
                  'Only private LAN IPv4 addresses are allowed','value.contains(\':\')',
                  'a 16-digit LAN Support ID or private IPv4 address; no port is needed']:
        assert token in LAN
    assert 'aegis_lan::parse_target(value)' in APP
    assert 'ip.is_private() && !ip.is_unspecified() && !ip.is_loopback()' in LAN


def test_fixed_bounded_discovery_port_range_not_generic_port_scanner():
    assert '34920..=34927' in LAN
    assert 'for port in SESSION_PORTS' in LAN
    assert 'socket.send_to(&bytes, (destination, port))' in LAN
    assert 'pub fn bind_attended(ip: Ipv4Addr)' in LAN
    assert 'TcpListener::bind((ip, port))' in LAN
    assert 'TcpListener::bind((Ipv4Addr::UNSPECIFIED' not in LAN


def test_signed_nonce_bound_discovery_and_identity_pin():
    for token in ['SigningKey','VerifyingKey','Signature','signed_payload(',
                  'request.nonce.len() != 32','reply.nonce != nonce','VerifyingKey::from_sec1_bytes',
                  'verifying_key.verify','support_id(&pubkey) != reply.support_id']:
        assert token in LAN
    assert 'host_identity_sec1: host.identity_sec1' in VIEWER


def test_discovery_does_not_advertise_pairing_code_or_secret():
    reply = LAN.split('struct Reply {',1)[1].split('}',1)[0]
    for forbidden in ['password','code','secret','pairing']:
        assert forbidden not in reply.lower()
    assert 'nonce' in reply and 'signature' in reply and 'public_key' in reply
    assert 'let code = aegis_lan::new_one_time_code()' in VIEWER
    assert 'pairing_secret: secret' in VIEWER
    assert 'impl Drop for Sharing' in VIEWER and 'self.code.zeroize()' in VIEWER


def test_fingerprint_confirmation_is_required_before_viewer_starts():
    pane = APP.split('fn connect_remote_computer_panel(',1)[1].split('fn recent_checks_page(',1)[0]
    assert 'self.lan_fingerprint_confirmed' in pane
    assert 'self.settings.allow_attended_lan' in pane
    assert 'pairing_secret(&self.lan_code_input).is_ok()' in pane
    assert pane.index('self.lan_fingerprint_confirmed') < pane.index('lan_ui::Viewer::start')
    assert 'I verified the host fingerprint out of band' in pane


def test_cached_ip_fallback_requires_operator_fingerprint_check_not_untrusted_discovery():
    refresh = APP.split('fn refresh_health(',1)[1].split('fn service_text(',1)[0]
    connect = APP.split('fn connect_remote_computer_panel(',1)[1].split('fn recent_checks_page(',1)[0]
    assert 'last_verified_lan_ips.insert' not in refresh
    assert 'last_verified_lan_ips.insert' not in connect
    assert connect.index('self.lan_fingerprint_confirmed') < connect.index('self.pending_ip')
    render = APP.split('fn render(',1)[1].split('pub fn launch(',1)[0]
    assert render.index('viewer.is_authenticated() && visible') < render.index('self.pending_ip.take()') < render.index('last_verified_lan_ips.insert')
    assert 'self.pending_ip = None' in render
    assert 'host.address, host.support_id' not in refresh


def test_m66_foreground_invitation_starts_view_only_with_explicit_opt_out():
    assert 'allow_attended_lan: true' in COMMON and 'auto_share: true' in COMMON
    assert 'personal_on_launch: true' in COMMON and 'personal_via_hub: false' in COMMON
    assert 'personal_control: false' in COMMON and 'pub allow_id_requests: bool' in COMMON
    launch=APP.split('fn launch_share(',1)[1].split('fn allow_remote_control_panel',1)[0]
    assert 'Consent::ViewOnly' in launch and 'Consent::ViewAndControl' not in launch
    assert 'self.settings.auto_share' in launch and 'personal::configured()' in launch
    assert 'self.settings.personal_on_launch' in launch and '!self.settings.allow_attended_lan' in launch
    assert 'self.resident.viewer' in launch and 'self.settings.personal_control' in launch
    assert 'self.show_settings' in launch and 'i.focused' in launch
    assert 'pub fn serve_one_attended_private_lan' in CORE
    assert 'if !is_private_lab_ip(bind)' in CORE
    assert 'if !is_private_lab_ip(peer.ip())' in CORE
    assert 'permit.validate(Instant::now())?' in CORE
    assert 'let expires = Instant::now() + Duration::from_secs(600);' in VIEWER
    assert 'Sharing::start' in APP
    assert 'Session-0' in APP


def test_pairing_proof_is_private_and_transcript_bound():
    assert 'verify_pairing_proof(&mut socket, &mut keys, &permit, &transcript, &stop)' in CORE
    assert 'let transcript = handshake_binding(&client, &server)' in CORE
    assert 'observed.zeroize()' in CORE and 'expected.zeroize()' in CORE
    assert 'options.pairing_secret.zeroize()' in CORE


def test_shutdown_revoke_and_close_cannot_leave_invitation_in_ui():
    assert 'impl Drop for Sharing' in VIEWER
    assert 'self.stop.cancel()' in VIEWER
    assert 'impl Drop for Viewer' in VIEWER
    assert 'self.lan_share = None;' in APP
    assert 'self.lan_viewer = None;' in APP
    assert 'if !next.allow_attended_lan' in APP
    assert 'if !settings_draft.allow_attended_lan' in APP


def test_actual_screen_bytes_and_input_are_from_host_backends_not_mock_frames():
    for token in ['PinnedScreen(display)', 'screen.check()', 'ConsoleInput', 'NoInput',
                  'decode_png(', 'ColorImage::from_rgba_unmultiplied',
                  'load_texture(', 'click_at_frame(', 'is_authenticated']:
        assert token in VIEWER
    assert 'SYNTHETIC_PNG_BASE64' not in VIEWER
    assert 'No simulated screen is displayed' in VIEWER


def test_decode_input_has_pixel_and_size_limits():
    assert '3840 * 2160' in VIEWER
    assert 'png.len() > 4 * 1024 * 1024' in VIEWER
    assert 'Remote PNG decoding failed' in VIEWER
    assert 'Remote PNG changed dimensions' in VIEWER


def test_cloud_and_unattended_are_not_falsely_enabled():
    assert 'remote_ready: false' in COMMON
    assert 'No single sign-on account is connected' in APP
    assert 'Unattended access' in APP
    assert 'Managed Hub uses a separate client certificate.' in APP
    assert 'if ($Production)' in BUILD
    assert 'NO-GO: commercial remote access' in BUILD


def test_host_settings_security_switch_has_real_save_path():
    settings=APP.split('fn host_settings_dialog(',1)[1].split('fn standalone_page(',1)[0]
    assert 'ui.checkbox(&mut settings_draft.allow_attended_lan' in settings
    assert 'Save security preferences' in settings
    assert 'save_preferences = true;' in settings
    assert 'write_settings_applied(&self.settings, &settings_draft' in settings


def test_quick_actions_groups_results_and_takes_actual_actions():
    pane=APP.split('fn quick_actions_dialog(',1)[1].split('fn settings_dialog(',1)[0]
    for token in ['"WORKSPACE"','"TOOLS"','"SAVED COMPUTERS"',
                  '"CONNECT"','"Find AEGIS endpoint','next_view = Some(view)',
                  'self.start_partner(false,normalize_saved_target(&value))','self.directory.partner=normalize_saved_target(&endpoint)',
                  'self.quick_actions = false']:
        assert token in pane
    assert 'let edit = ui.add(egui::TextEdit::singleline(&mut self.quick_query)' not in pane


def test_legacy_ip_port_records_do_not_force_manual_port_input():
    assert 'rsplit_once(\':\')' in COMMON
    assert 'self.start_partner(false,normalize_saved_target(&d.endpoint))' in APP
    assert 'self.directory.partner=normalize_saved_target(&endpoint)' in APP
    assert 'no port is needed' in APP.lower()


def test_internet_check_is_a_hint_not_cloud_authorization():
    assert 'pub fn probe_internet_egress()' in LAN
    assert 'Internet TCP egress detected; cloud coordinator not configured' in LAN
    assert 'Recheck Internet egress' in APP
    assert 'An Internet connection alone cannot issue a public Support ID' in APP


def test_automatic_fallback_only_to_verified_same_support_id():
    probe=APP.split('fn probe_endpoint(',1)[1].split('fn remote_home(',1)[0]
    assert 'last_verified_lan_ips.get(id).copied()' in probe
    assert 'found.support_id == *id' in probe
    assert 'Fallback host identity changed; refusing invitation' in probe
    assert 'lan_ip_fallback: true' in COMMON


def test_quicksupport_keeps_no_managed_listener_or_saved_credentials():
    section=APP.split('fn standalone_page(',1)[1].split('impl eframe::App for AegisApp',1)[0]
    assert 'no service or startup task is installed.' in section
    share=APP.split('fn allow_remote_control_panel(',1)[1].split('fn connect_remote_computer_panel(',1)[0]
    assert 'self.allow_remote_control_panel(ui)' in section
    assert 'let allow_pointer = !portable && self.lan_share_control' in share
    assert '(!portable || self.portable_consent)' in share
    assert 'self.portable_consent = false' in share
    compact=re.sub(r'\s+', '', VIEWER)
    assert 'HostBackends::new(screen,NoInput,screen)' in compact
    assert 'HostBackends::new(AreaCapture(selection,screen),NoInput,screen)' in compact
    assert 'display.scope(area,consent==Consent::ViewAndControl)' in compact
    assert compact.index('screen.check()') < compact.index('aegis_lan::bind_attended(')
    monitor=read_contract_text(ROOT/'crates/aegis-host-engine/src/monitor.rs')
    assert 'impl DesktopGuard for PinnedScreen' in monitor
    assert 'ConsoleGuard.normal_interactive_desktop()' in monitor
    assert 'Hub ID and code are NOT yet authorized for remote-control sessions.' in section
    assert 'HostProfile' not in section


def test_firewall_permissions_are_explicit_and_limited_to_local_subnet():
    fw=(ROOT/'installer/Configure-M25-AttendedLanFirewall.ps1').read_text()
    assert "[ValidateSet('Enable','Disable')]" in fw
    assert 'ConfirmPrivateLanRisk' in fw
    assert '-RemoteAddress \'LocalSubnet\'' in fw
    assert "-Profile @('Domain','Private')" in fw
    assert "'34920-34927'" in fw
    assert 'Get-NetFirewallRule' in fw
    for path in ['installer/Build-Editions.ps1','installer/AEGIS-Engineering-Setup.nsi']:
        assert 'Configure-M25-AttendedLanFirewall.ps1' not in (ROOT/path).read_text()


def test_ci_and_build_are_independent_and_not_release_approved():
    assert 'M25-Engineering-Editions' in BUILD
    assert 'production_approved=$false' in BUILD
    assert 'M25-Edition-Build-Evidence.json' in BUILD
    assert 'cargo test --locked -p aegis-lan --all-targets' in CI
    assert 'cargo test --locked -p aegis-attended --all-targets' in CI
    assert 'NO-GO' in CI


def test_source_fields_match_code_references_not_removed_reachability_member():
    struct=APP.split('pub struct AegisApp {',1)[1].split('\n}\n',1)[0]
    fields=set(re.findall(r'^\s*(\w+)\s*:',struct,re.M))
    readiness=read_contract_text(ROOT/'crates/aegis-ui/src/readiness.rs')
    directory=read_contract_text(ROOT/'crates/aegis-ui/src/directory.rs').split('impl AegisApp {',1)[1]
    methods=set(re.findall(r'\bfn\s+(\w+)\s*\(', APP+directory+readiness.split('impl AegisApp {',1)[1].split('#[cfg(test)]',1)[0]))
    members=set(re.findall(r'\bself\.(\w+)',APP))
    assert members <= fields | methods, sorted(members-fields-methods)
    assert 'reachability_probe' not in APP
