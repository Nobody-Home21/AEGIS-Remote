"""M10 structural security/integration contracts; NOT executable Rust verification."""
from pathlib import Path
from quality.rust_contract import read_contract_text
import json
import tomllib
import xml.etree.ElementTree as ET
import pytest
ROOT=Path(__file__).resolve().parents[2]
def src(name): return read_contract_text(ROOT/name, encoding='utf-8')

def test_workspace_contains_complete_m10_subsystems():
    workspace=tomllib.loads(src('Cargo.toml'))
    assert workspace['workspace']['package']['version']=='3.6.0'
    for name in ['aegis-wire','aegis-crypto','aegis-host-engine','aegis-coordinator','aegis-session-client','aegis-browser-session']:
        assert f'crates/{name}' in workspace['workspace']['members']
        assert (ROOT/'crates'/name/'Cargo.toml').exists()

def test_no_manual_cryptography_algorithm_or_fallback():
    cargo=src('crates/aegis-crypto/Cargo.toml')
    for dep in ['p384','ml-kem','aes-gcm','hkdf','sha2','zeroize']:
        assert dep+' =' in cargo
    code=src('crates/aegis-crypto/src/lib.rs')
    for term in ['MlKem1024','EphemeralSecret','SigningKey','VerifyingKey','HKDF','Hkdf::<Sha384>',
                 'Aes256Gcm','SUITE','UnsupportedSuite','InvalidSignature','IdentityMismatch',
                 'transcript_hash','MAX_RECORD','REKEY_BOUND','next_receive','self.next_receive += 1',
                 'handshake_rejects_identity_mismatch_and_signature_tamper']:
        assert term in code, term
    assert 'AES-ECB' not in code and 'P384-ONLY' in code

def test_no_plaintext_fallback_in_record_codec():
    wire=src('crates/aegis-wire/src/lib.rs')
    for term in ['HEADER_SIZE: usize = 20','MAX_BODY: usize = 8 * 1024 * 1024','unsupported protocol version',
                 'unknown frame kind','reserved field must be zero','oversized peer frame',
                 'read_exact','deny_unknown_fields','rejects_truncated_header_and_body']:
        assert term in wire

def test_host_rejects_preconsent_input_and_desktop_transitions():
    host=src('crates/aegis-host-engine/src/lib.rs')
    for term in ['SessionGate','approve_from_local_ui','gate.authorize_view','gate.authorize_input',
                 'confirm_encrypted_delivery','self.gate.revoke()','normal_interactive_desktop',
                 'GetTokenInformation','WTSGetActiveConsoleSessionId','OpenInputDesktop',
                 'frame_delivery_required_before_control','desktop_lock_is_terminal_even_when_unlocked']:
        assert term in host
    assert 'SendInput' not in host and 'unattended' in host.lower()

def test_native_and_wasm_use_same_rust_handshake():
    code=src('crates/aegis-browser-session/src/lib.rs')
    assert all(token in code for token in ('ClientPending','Context','ServerHello','SessionKeys'))
    assert 'seal_command' in code and 'open_response' in code
    assert 'if !input.is_empty()' in code
    native=src('crates/aegis-session-client/src/lib.rs')
    assert 'ClientPending::new' in native and 'accept(&hello,&identity)' in native
    assert 'loopback_hybrid_aead_exchange' in native

def test_coordinator_is_loopback_and_requires_verified_idp():
    code=src('crates/aegis-coordinator/src/lib.rs')
    for token in ['self.bind.ip().is_loopback()', 'Algorithm::ES384', 'Algorithm::RS256',
                  'validation.set_issuer','validation.set_audience', 'decode::<Claims>',
                  'required_group','StatusCode::FORBIDDEN','SessionPhase::PendingConsent',
                  'StatusCode::NOT_IMPLEMENTED','SessionPhase::Revoked',
                  'remote_ready: false','unattended_enabled: false','relay_enabled: false']:
        assert token in code, token
    assert 'Algorithm::HS256' not in code
    assert 'cors::Any' not in code

def test_all_three_modes_are_explicit_but_not_operational():
    code=src('crates/aegis-coordinator/src/lib.rs')
    for token in ['SelfHosted','HybridRelays','CloudHosted']:
        assert token in code
    for name,mode in [('self-hosted','self_hosted'),('hybrid','hybrid_relays'),('cloud','cloud_hosted')]:
        doc=json.loads(src('deploy/coordinator.'+name+'.example.json'))
        assert doc['mode']==mode
        assert doc['bind'].startswith('127.0.0.1:')
    assert json.loads(src('deploy/coordinator.self-hosted.example.json'))['allowed_relay_hosts']==[]

def test_existing_shells_scm_and_tray_remain_present():
    for name in ['aegis-ui/src/bin/desktop.rs','aegis-ui/src/bin/host.rs','aegis-ui/src/bin/quick.rs',
                 'aegis-service/src/main.rs','aegis-tray/src/main.rs','aegis-web/src/lib.rs']:
        assert (ROOT/'crates'/name).exists()
    ui=src('crates/aegis-ui/src/lib.rs')
    assert 'Run local capture test' in ui and 'capture_preflight' in ui
    assert 'Remote sessions disabled' in ui or 'Unattended access off' in ui
    assert 'Connect with host consent' in ui
    assert 'lan_fingerprint_confirmed' in ui
    assert 'M67   ·   Preview' in ui
    assert 'remote_ready: false' in src('crates/aegis-common/src/lib.rs')

def test_nsis_current_installer_is_fail_closed_and_source_only():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'policy')

def test_user_facing_docs_report_production_gates_open():
    readme=src('docs/history/m57/input/README.md.original')
    for term in ['NOT PRODUCTION','NOT been','remote_ready=false','not implemented',
                 'Windows', 'HTML5', 'Quick Support', 'unattended', 'Multiple']:
        assert term.lower() in readme.lower(),term

@pytest.mark.parametrize('crate',["aegis-wire","aegis-crypto","aegis-coordinator","aegis-host-engine","aegis-session-client","aegis-browser-session"])
def test_new_rust_sources_no_binary_control(crate):
    for path in (ROOT/'crates'/crate/'src').rglob('*.rs'):
        raw=path.read_bytes()
        assert b'\0' not in raw
        assert all(c>=32 or c in (9,10,13) for c in raw)
