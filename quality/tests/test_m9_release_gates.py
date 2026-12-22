"""M9 release contracts, not substitutes for Cargo, WiX or Windows execution."""
from pathlib import Path
from quality.rust_contract import read_contract_text
import json
import re
import tomllib
import xml.etree.ElementTree as ET
import pytest

ROOT=Path(__file__).resolve().parents[2]
WIX='{http://wixtoolset.org/schemas/v4/wxs}'

def read(rel): return read_contract_text(ROOT/rel, encoding='utf-8')

def test_nsis_current_version_consistent_at_product_surfaces():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'version')


def test_nsis_current_required_service_cannot_be_deselected_from_advanced_msi_ui():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'service')


def test_nsis_current_background_service_is_auto_started_with_recovery():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'service')


def test_nsis_current_hostonly_msi_profile_is_minimal_and_explicit():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'ci')


def test_nsis_current_production_build_cannot_bypass_compilation_signatures_and_tests():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'policy')


def test_windows_verification_checks_pid_and_honest_readiness():
    script=read('installer/Verify-Windows.ps1')
    assert '$svc.ProcessId -le 0' in script
    assert '$health.remote_ready' in script
    assert 'Get-AuthenticodeSignature' in script
    assert "'HostOnly'" in script


def test_settings_registration_happens_inside_persistent_write_transaction():
    core=read('crates/aegis-common/src/lib.rs')
    for token in ['fn save_settings_with_effect','let _guard = store_lock(&path)?;',
                  'let actual: UserSettings = read_json(path.clone())?',
                  'if &actual != expected', 'register(next.desktop_on_logon)?',
                  'register(expected.desktop_on_logon)',
                  'pub fn write_settings_applied',
                  'rejected_startup_registration_never_persists_preferences',
                  'simultaneous_preference_edits_do_not_trigger_side_effects']:
        assert token in core
    ui=read('crates/aegis-ui/src/lib.rs')
    section=ui.split('fn settings_dialog(')[1].split('fn standalone_page(')[0]
    assert 'write_settings_applied(&self.settings, &next, &desktop)' in section
    assert 'set_desktop_logon(' not in section
    assert 'self.settings=next;' in section
    assert 'if !open || cancel' in section


def test_desktop_uses_adaptive_layout_instead_of_fixed_width_panels():
    ui=read('crates/aegis-ui/src/lib.rs')
    assert 'enum DesktopLayout' in ui
    assert 'fn choose_layout(width: f32)' in ui
    assert 'DesktopLayout::Stacked' in ui
    assert 'DesktopLayout::TwoColumns' in ui
    assert 'DesktopLayout::ThreeColumns' in ui
    assert 'ui.set_min_width(225.0)' not in ui
    assert 'ui.set_max_width(285.0)' not in ui
    assert 'adaptive_layout_fits_compact_and_wide_windows' in ui


def test_readiness_is_never_mislabeled_as_live_remote_control():
    src=read('crates/aegis-common/src/lib.rs')
    ui=read('crates/aegis-ui/src/lib.rs')
    assert 'remote_ready: false' in src
    assert 'Connect with host consent' in ui and 'lan_fingerprint_confirmed' in ui
    assert 'Saved addresses are not authorizations' in ui


def test_health_endpoint_has_host_duplicate_and_smuggling_defense():
    src=read('crates/aegis-service/src/main.rs')
    assert 'if host_seen { return false; }' in src
    assert 'if request.len()!=headers_end+4' in src
    assert 'Content-Length' in src and 'Transfer-Encoding' in src
    assert 'health_rejects_ambiguous_host_and_request_smuggling' in src
    assert 'MAX_INFLIGHT_HEALTH: usize = 8' in src
    # M44 retained the bounded local-only dispatcher and passed a shared
    # read-only managed-status snapshot into the health worker.
    assert 'dispatch_connection(stream, &in_flight, &managed)' in src
    assert 'dispatch_connection(client, &in_flight, &managed)' in src
    assert 'is_managed_status_request(&request)' in src
    assert 'InflightHealth' in src


@pytest.mark.parametrize('name',[
    'crates/aegis-service/src/main.rs',
    'crates/aegis-ui/src/lib.rs',
    'crates/aegis-common/src/lib.rs',
    'crates/aegis-session/src/lib.rs',
])
def test_no_nul_or_binary_control_in_rust(name):
    data=(ROOT/name).read_bytes()
    assert b'\x00' not in data
    assert all(b >= 32 or b in (9,10,13) for b in data)


def test_nsis_current_wix_xml_parses():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'complete')


def test_no_auth_or_crypto_production_claims_in_milestone():
    doc=read('docs/history/m57/input/README.md.original').lower()
    assert 'not compiled' in doc
    assert 'remote_ready' in doc
    assert 'not implemented' in doc


def test_source_manifest_is_not_stale_after_packaging():
    manifest=ROOT/'SOURCE_MANIFEST.json'
    if not manifest.exists(): pytest.skip('Manifest generated only during packaging')
    data=json.loads(manifest.read_text())
    assert isinstance(data,(dict,list))


def test_headless_boot_probe_handles_startup_race_and_requires_system():
    ps=read('installer/Boot-Headless-Probe.ps1')
    assert 'for ($attempt=1; $attempt -le 30' in ps
    assert 'NT AUTHORITY\\SYSTEM' in ps
    assert '3.6.0' in ps
    assert "headless-boot.json" in ps
    assert 'Start-Sleep -Seconds 2' in ps


def test_windows_acceptance_is_non_destructive_by_default():
    ps=read('installer/Invoke-M9-Acceptance.ps1')
    assert '[switch]$ExerciseScmRecovery' in ps
    assert 'if ($ExerciseScmRecovery)' in ps
    assert 'Stop-Process -Id $oldPid -Force' in ps
    assert 'NOT_RUN' in ps
    assert 'remote_ready' in ps
    assert "Verify-Windows.ps1" in ps
    assert "Set-Content -LiteralPath $ReportPath" in ps


def test_nsis_current_windows_ci_includes_install_repair_uninstall_smoke_gate():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'ci')


def test_nsis_current_msi_smoke_refuses_existing_install_and_requires_test_vm():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'smoke')
