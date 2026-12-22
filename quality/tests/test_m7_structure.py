"""Source and installer invariants only. These tests CANNOT compile Rust or WiX.

For real validation, use the included Windows CI/workflow and Windows acceptance VM.
"""
from pathlib import Path
from quality.rust_contract import read_contract_text
import re
import tomllib
import xml.etree.ElementTree as ET
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WIXNS = '{http://wixtoolset.org/schemas/v4/wxs}'


def text(path):
    return read_contract_text(ROOT/path, encoding='utf-8')


def toml(path):
    return tomllib.loads(text(path))


def test_workspace_version_and_members():
    root = toml('Cargo.toml')
    assert root['workspace']['package']['version'] == '3.6.0'
    members = root['workspace']['members']
    assert len(members) >= 6 and len(set(members)) == len(members)
    assert all(m in members for m in ['crates/aegis-common', 'crates/aegis-service', 'crates/aegis-ui', 'crates/aegis-tray', 'crates/aegis-web', 'crates/aegis-session'])
    for member in members:
        assert (ROOT/member/'Cargo.toml').is_file()


@pytest.mark.parametrize('crate', ['aegis-service','aegis-ui','aegis-tray','aegis-web','aegis-session','aegis-common'])
def test_crate_toml_valid(crate):
    parsed=toml('crates/'+crate+'/Cargo.toml')
    assert parsed['package']['name'] == crate


def test_session_core_has_no_network_or_crypto_dependency():
    core=toml('crates/aegis-session/Cargo.toml')
    assert core['dependencies'] == {}
    source=text('crates/aegis-session/src/lib.rs')
    for required in ['enum Consent','enum Denied','pub fn authorize_view','pub fn authorize_input','pub fn revoke',
                     'pub fn approve','record_frame','MAX_FRAME_AGE','MAX_SESSION_LIFETIME','BindingMismatch','InvalidGeneration']:
        assert required in source
    for forbidden in ['TcpListener','TcpStream','std::process::Command','inject_input','SendInput','screen_capture']:
        assert forbidden not in source


def test_policy_negative_unit_test_cases_declared():
    source=text('crates/aegis-session/src/lib.rs')
    names=re.findall(r'\#\[test\]\s*fn\s+([a-zA-Z0-9_]+)\(',source)
    assert len(names)>=10
    assert {'requires_host_consent','view_only_cannot_send_input','control_requires_recent_bound_frame',
            'binds_technician_tenant_device_and_handshake','stale_and_duplicate_frames_denied',
            'stop_is_terminal_and_invalidates_generation','expiration_fails_closed_and_ttl_is_bounded'}<=set(names)


def test_service_loopback_and_health_failclosed():
    service=text('crates/aegis-service/src/main.rs')
    common=text('crates/aegis-common/src/lib.rs')
    assert 'Ipv4Addr::LOCALHOST' in service
    assert 'GET /healthz' in service
    assert 'safe_local_only' in service
    assert 'remote_ready: false' in common and 'active_sessions: 0' in common
    assert 'status.version != VERSION' in common and '!status.service_running' in common


def test_json_update_safety_guards():
    common=text('crates/aegis-common/src/lib.rs')
    for s in ['create_new(true)','sync_all()','fs::rename','TEMP_ID.fetch_add','Duplicate device ID', 'repeated_atomic_saves_replace_existing_file']:
        assert s in common
    ui=text('crates/aegis-ui/src/lib.rs')
    assert 'settings_read_only' in ui and 'devices_read_only' in ui
    assert 'Refusing to overwrite invalid saved-device data' in ui


def test_web_wasm_canvas_typed():
    web=text('crates/aegis-web/src/lib.rs')
    config=toml('crates/aegis-web/Cargo.toml')
    assert 'HtmlCanvasElement' in web and 'runner.start(canvas,' in web
    assert 'WebRunner::new()' in web
    assert 'web-sys' in next(iter(config['target'].values()))['dependencies']
    assert 'runner.start("aegis_canvas"' not in web


def test_nsis_current_wix_xml_parses_and_packages_correct_version():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'version')


def test_nsis_current_installer_scm_identity_and_failure_policy():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'service')


def test_nsis_current_installer_features_and_references():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'payload')


def test_nsis_current_tray_autostart_is_not_the_service():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'service')


def test_nsis_current_windows_build_is_fail_on_compiler_or_wix_error():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'complete')


def test_windows_acceptance_checks_real_installed_scm_and_health():
    src=text('installer/Verify-Windows.ps1')
    for x in ['Win32_Service','StartMode','LocalService','sc.exe qfailure',
              'Get-AuthenticodeSignature','remote_ready','Tray','3.6.0']:
        assert x in src


def test_nsis_current_ci_yaml_and_reject_compiler_failure():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'ci')


def test_no_runtime_python_or_node_scripts_present():
    assert not list(ROOT.glob('crates/**/*.py'))
    assert not list(ROOT.glob('crates/**/*.js'))
    assert not list(ROOT.glob('crates/**/*.ts'))


def test_source_package_clearly_disclaims_missing_binary():
    readme=text('docs/history/m57/input/README.md.original')
    assert 'no compiled' in readme.lower()
    assert 'remote_ready' in readme and 'false' in readme
    assert 'not' in text('docs/M7_DELIVERY_AND_LIMITATIONS.md').lower()
