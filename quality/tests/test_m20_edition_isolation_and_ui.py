"""M20 edition isolation, UI contrast, and fail-closed safety source contracts.

These tests are executable assertions on shipped source. They must NOT be
represented as native Rust/NSIS/Windows functional acceptance.
"""
from quality.rust_contract import read_contract_text
from pathlib import Path
import re
import tomllib

R = Path(__file__).resolve().parents[2]
N = (R / 'installer/AEGIS-Engineering-Setup.nsi').read_text()
B = (R / 'installer/Build-Editions.ps1').read_text()
W = (R / 'installer/Build-Windows.ps1').read_text()
P = (R / 'installer/Test-NSIS-Compiler.ps1').read_text()
T = (R / 'installer/Test-NSIS-OnWindows.ps1').read_text()
UI = read_contract_text((R / 'crates/aegis-ui/src/lib.rs'))
WEB = read_contract_text((R / 'crates/aegis-web/src/lib.rs'))
WEB_HTML = (R / 'crates/aegis-web/index.html').read_text()
CI = (R / 'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text()


def test_distinct_compile_time_product_flags():
    for flag in ('AEGIS_FULL', 'AEGIS_HOST'):
        assert f'!ifdef {flag}' in N
    assert 'mutually exclusive installer editions' in N
    assert '!error "Specify exactly one' in N


def test_full_and_host_have_unique_paths_and_arp_keys():
    assert 'InstallDir "$PROGRAMFILES64\\AEGIS\\${PRODUCT_EDITION}"' in N
    assert 'Uninstall\\AEGIS${PRODUCT_EDITION}Engineering' in N
    assert '"ActiveEdition" "${PRODUCT_EDITION}"' in N
    assert 'AEGIS Full' in N and 'AEGIS Host' in N


def test_full_and_host_explicitly_conflict_on_shared_service():
    assert 'sc.exe" query AegisRemoteService' in N
    assert 'Call RequireServiceAbsent' in N
    assert 'ActiveEdition' in N
    assert 'In-place upgrade' not in N or 'not supported' in N.lower()


def test_edition_installer_has_exact_shared_service_tray_and_main_exe_only():
    files = re.findall(r'^\s*File "\$\{BUILD_DIR\}\\([^"\n]+)"', N, flags=re.M)
    assert set(files) == {'aegis-service.exe', 'aegis-tray.exe', '${MAIN_EXE}'}
    assert '!define MAIN_EXE "aegis-remote.exe"' in N
    assert '!define MAIN_EXE "aegis-host.exe"' in N


def test_quick_support_is_not_installed_or_service_registered():
    assert 'File "${BUILD_DIR}\\aegis-quicksupport.exe"' not in N
    assert 'QuickSupport' in B
    assert 'Compress-Archive' in B
    assert "@('aegis-quicksupport.exe')" in B
    assert 'Portable client has no permanent user preferences' in UI
    assert 'if edition != Edition::QuickSupport' in UI
    assert 'PORTABLE - NO SERVICE' in UI


def test_browser_has_its_own_build_path():
    assert 'cargo.exe build --release' not in (R/'installer/Build-Web.ps1').read_text()
    assert 'wasm32-unknown-unknown' in (R/'installer/Build-Web.ps1').read_text()
    web_build = (R/'installer/Build-Web.ps1').read_text()
    assert "$dir = Join-Path $dist 'Web'" in web_build
    assert "$pending = Join-Path $dist 'Web.pending'" in web_build
    assert "[IO.Directory]::Move($pending, $dir)" in web_build
    assert 'Independent AEGIS Web edition' in WEB
    assert 'No remote connection was opened' in WEB_HTML
    assert 'wasm-bindgen.exe' in (R/'installer/Build-Web.ps1').read_text()


def test_default_builder_no_longer_packages_one_exe_for_every_product():
    assert 'Build-Editions.ps1' in W
    assert "[ValidateSet('All','Full','Host','QuickSupport')]" in W
    assert "-Edition $Edition" in W
    assert not (R/'installer/Build-NSIS.ps1').exists()


def test_atomic_edition_publication_and_failure_retention():
    assert '$working = Join-Path $dist \'M25-Engineering-Editions.pending\'' in B
    assert '[IO.Directory]::Move($working, $bundle)' in B
    assert B.index('[IO.Directory]::Move($working, $bundle)') > B.index('foreach ($editionName in $editions)')
    assert 'Previous engineering edition set exists' in B
    assert 'Unclean pending edition set exists' in B


def test_build_reuses_compiled_binaries_or_builds_by_explicit_choice():
    assert 'if ($PackageOnly)' in B
    assert "foreach ($bin in $bins)" in B
    assert "@('--bin',$bin)" in B
    assert 'cargo.exe @args' in B
    assert 'Test-WindowsPE' in B
    assert 'Get-FileHash' in B
    assert 'Source/staged SHA-256 mismatch' in B


def test_engineering_no_go_is_not_bypassed_by_signing():
    assert 'if ($Production)' in B and 'NO-GO' in B
    assert 'production_approved=$false' in B
    assert 'signtool.exe verify /pa /all' in B


def test_preflight_builds_both_managed_editions_in_strict_mode():
    assert "foreach ($edition in @('Full','Host'))" in P
    assert "'/DAEGIS_FULL'" in P and "'/DAEGIS_HOST'" in P
    assert "'/WX'" in P
    assert 'LegalCopyright' in P
    assert 'Remove-Item -LiteralPath $smoke' in P
    assert B.index('Test-NSIS-Compiler.ps1') < B.index('cargo.exe generate-lockfile')


def test_uninstall_and_rollback_preserve_ownership():
    assert 'Function RollbackOwnedService' in N
    assert 'Function un.WaitServiceGone' in N
    assert 'AEGIS edition ownership mismatch' in N
    assert 'Call un.WaitServiceGone' in N
    assert 'WriteUninstaller' in N
    assert 'Uninstall-AEGIS.exe' in N


def test_windows_vm_test_covers_both_editions_without_foreign_binaries():
    assert "[ValidateSet('Full','Host')]" in T
    assert 'Foreign edition binary packaged' in T
    assert 'ActiveEdition -ne $Edition' in T
    assert 'http://127.0.0.1:34918/healthz' in T
    assert '-ConfirmDisposableVm' in T
    assert '-Edition Full' in CI and '-Edition Host' in CI


def test_quick_support_zip_must_contain_one_executable():
    assert "$entryNames.Count -ne 1" in CI
    assert "AEGISQuickSupport-3.6.0.exe" in CI


def test_all_version_strings_english_1033_and_engineering_label():
    assert len(re.findall(r'(?m)^VIAddVersionKey /LANG=1033 ', N)) == 8
    assert 'LegalCopyright' in N
    assert 'M66 remote support - engineering build' in N and 'Full and Host offer attended invitations. Personal access requires local configuration. Closing the window keeps AEGIS running. Use the tray menu to exit.' in N
    assert 'VIProductVersion "3.6.0.66"' in N
    assert tomllib.loads((R/'Cargo.toml').read_text())['workspace']['package']['version'] == '3.6.0'


def test_themed_ui_paints_every_surface_explicitly():
    for mark in ('fn palette(dark: bool)', 'override_text_color = Some(p.ink)',
                 'visuals.panel_fill = p.background', 'visuals.window_fill = p.surface',
                 'Frame::new().fill(p.background)', 'fn pane(p: Palette)',
                 'C::from_rgb(243, 246, 252)', 'C::from_rgb(11, 20, 40)'):
        assert mark in UI,mark


def test_desktop_has_real_device_management_and_search():
    for mark in ('fn device_list(', 'fn device_detail(', 'Search name, group or address',
                 'entries.sort_by', 'BTreeMap::<&str, usize>::new()', 'counts.entry(&d.group).or_default()',
                 'write_devices_checked', 'Remove device', 'Add to favorites', 'Edit details'):
        assert mark in UI,mark


def test_network_diagnostics_are_async_and_not_falsely_enrolled():
    ui = UI
    lan = read_contract_text((R / 'crates/aegis-lan/src/lib.rs'))
    assert 'thread::spawn(move ||' in ui
    assert 'aegis_lan::discover(&target)' in ui
    assert 'SigningKey' in lan and 'verify(' in lan
    assert 'UDP ports 34920-34927' in lan
    assert 'LAN discovery failed' in ui
    assert 'fingerprint' in ui
    assert 'remote_ready = true' not in ui

def test_host_and_portable_quicksupport_are_distinct_screens():
    assert 'fn standalone_page(' in UI
    assert 'fn host_workspace(' in UI
    assert 'fn host_security_page(' in UI
    assert 'PORTABLE SUPPORT' in UI
    assert 'Hub ID and code are NOT yet authorized for remote-control sessions.' in UI
    assert 'no service or startup task is installed.' in UI
    assert 'Run local capture test' in UI


def test_remote_control_cannot_be_activated_by_a_fake_ui_button():
    assert 'Connect with host consent' in UI
    assert 'lan_fingerprint_confirmed' in UI
    assert 'pairing_secret(&self.lan_code_input).is_ok()' in UI
    assert 'allow_attended_lan' in UI
    assert 'Sign in to workspace' not in WEB and 'WebSocket' not in WEB
    assert 'remote_ready: false' in read_contract_text((R/'crates/aegis-common/src/lib.rs'))
    assert 'Remote control is unavailable in this preview.' in WEB

def test_edition_build_artifacts_are_not_confused_with_production():
    assert 'Engineering' in B
    assert 'M25-Edition-Build-Evidence.json' in B
    assert 'production_approved=$false' in B
    assert 'independent outputs' in B


def test_old_embedded_html5_not_accepted_as_remote_transport():
    assert 'authenticated signaling' in WEB
    assert 'verified remote-control transport' in WEB
    assert 'Reset checklist' in WEB and 'No password or pairing code is collected here.' in WEB
    assert 'noindex' in WEB_HTML


def test_configured_server_health_does_not_claim_session_readiness():
    common = read_contract_text((R/'crates/aegis-common/src/lib.rs'))
    assert 'remote_ready: false' in common
    assert 'active_sessions: 0' in common
    assert 'A running status service is not evidence of working remote control.' in UI


def test_native_and_wasm_release_checks_remain_in_ci():
    assert 'cargo clippy' in CI
    assert 'cargo test --locked' in CI
    assert 'wasm32-unknown-unknown' in CI
    assert 'Test-NSIS-Compiler.ps1' in CI
    assert 'dist/M25-Engineering-Editions/Full/' in CI
    assert 'dist/M25-Engineering-Editions/Host/' in CI
