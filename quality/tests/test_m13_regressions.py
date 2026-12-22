"""M13 source-level regression contracts; Rust and Windows execution is REQUIRED
separately. These tests never claim or imply compiled proof."""
from pathlib import Path
from quality.rust_contract import read_contract_text
import json, tomllib, xml.etree.ElementTree as ET
R=Path(__file__).resolve().parents[2]
def txt(path):return read_contract_text(R/path, encoding='utf-8')

def test_nsis_current_m13_version_and_installer_consistency():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'version')

def test_nsis_current_default_entry_points_stay_loopback_and_no_prod_lan_implicit_enable():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'ci')

def test_lab_allowlist_requires_specific_private_ip_and_peer():
    s=txt('crates/aegis-attended/src/lib.rs')
    for term in ('v4.is_private()', 'peer == expected', '!v4.is_unspecified()',
                 'IpAddr::V6(_) => false', 'expected_controller: Option<IpAddr>',
                 'check_host_network(bind, peer.ip(), expected_controller)?',
                 'm13_private_lab_policy_rejects_public_and_wrong_peer',
                 'm13_client_private_lab_requires_explicit_opt_in'):
        assert term in s,term
    cli=txt('crates/aegis-attended/src/main.rs')
    assert 'bind.port()==0' in cli
    assert 'APPROVE VIEW' in cli and 'APPROVE CONTROL' in cli
    assert 'start_stop_console(stop.clone())' in cli

def test_nsis_current_viewer_is_real_rust_ui_but_only_lab_not_installed():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'payload')

def test_frame_size_and_session_lifetime_separated_from_pairing_expiry():
    lab=txt('crates/aegis-attended/src/lib.rs')
    crypto=txt('crates/aegis-crypto/src/lib.rs')
    assert 'const MAX_PNG_BYTES: usize = 4 * 1024 * 1024;' in lab
    assert 'const MAX_RECORD: usize = 7 * 1024 * 1024;' in crypto
    assert 'const MAX_ENCRYPTED_BYTES: usize = 7 * 1024 * 1024 + 16;' in lab
    assert 'HostEngine::with_expiry(binding,capture,input,guard,grant_deadline)' in lab
    assert 'const MAX_COMMANDS: usize = 1024;' in lab
    assert 'stale or repeated remote image index' in lab
    assert 'self.pairing_secret.zeroize()' in lab

def test_coordinator_jwks_misconfig_is_fail_closed():
    code=txt('crates/aegis-coordinator/src/lib.rs')
    for token in ('fn verify_public_jwk', 'PUBLIC_FIELDS',
                  'v.keys().any(', 'let parsed: Jwk=serde_json::from_value(jwk.clone())',
                  '(256..=1024)', 'field("crv")==Some("P-384")',
                  'DecodingKey::from_jwk(&parsed)',
                  'VerifyingKey::from_sec1_bytes(&point)',
                  'verify_public_jwk(kid, &p.algorithm, jwk)?',
                  'm13_public_key_preflight_blocks_symmetric_keys'):
        assert token in code,token
    assert 'StatusCode::NOT_IMPLEMENTED' in code
    assert 'remote_ready: false' in code

def test_nsis_current_ci_never_implicitly_generates_unreviewed_cargo_lock():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'ci')

def test_windows_m13_gate_writes_evidence_even_on_failure():
    script=txt('installer/Invoke-M13-EngineeringGates.ps1')
    for required in ('windows-execution-m13.json', 'finally {', "status='BLOCKED'",
                     "production_ready=$false", 'failed_step', 'rustfmt_passed',
                     'clippy_passed', 'cargo_lock_present', 'RunInstallerAcceptance',
                     'GenerateDevelopmentLockfile', 'BuildInstallers'):
        assert required in script
    assert 'real_windows_desktop_accepted=$true' not in script

def test_production_service_remains_without_unattended_control():
    common=txt('crates/aegis-common/src/lib.rs')
    service=txt('crates/aegis-service/src/main.rs')
    ui=txt('crates/aegis-ui/src/lib.rs')
    assert 'remote_ready: false' in common
    assert 'active_sessions: 0' in common
    assert 'TcpListener::bind' in service and 'aegis_common::HEALTH_PORT' in service
    assert 'Remote sessions disabled' in ui
    assert 'aegis-attended' not in txt('crates/aegis-service/Cargo.toml')

def test_three_modes_still_configuration_only():
    modes=[]
    for mode in ['self-hosted','hybrid','cloud']:
        cfg=json.loads(txt(f'deploy/coordinator.{mode}.example.json'))
        assert cfg['bind'].startswith('127.0.0.1:')
        modes.append(cfg['mode'])
    assert len(set(modes))==3
    assert 'relay_enabled: false' in txt('crates/aegis-coordinator/src/lib.rs')

def test_acceptance_requires_actual_windows_and_browser_evidence():
    guide=txt('docs/M13_WINDOWS_LAB_ACCEPTANCE.md')
    for item in ('G0','G1','G2','G3','G4','G5','G6','G7','NOT EXECUTED',
                 'NOT IMPLEMENTED','192.168.40.11', 'STOP', 'Winlogon'):
        # Winlogon appears in either guide or Rust guard documentation
        assert item in guide or item in txt('crates/aegis-host-engine/src/lib.rs')
