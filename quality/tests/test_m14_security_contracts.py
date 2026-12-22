"""M14 structural/manifest checks only. These are NOT Rust unit tests.

The actual Rust unit tests (including live loopback cryptography) must run on
Windows/Linux with Cargo; Windows control needs two isolated disposable VMs.
"""
from pathlib import Path
from quality.rust_contract import read_contract_text
import tomllib
import re
ROOT=Path(__file__).resolve().parents[2]

def src(name):return read_contract_text(ROOT/name, encoding='utf8')

def manifest(name):return tomllib.loads(src(name))

def test_shared_crypto_proof_has_no_divergent_native_and_browser_implementations():
    root=manifest('Cargo.toml')
    assert root['workspace']['package']['version']=='3.6.0'
    assert 'crates/aegis-pairing' in root['workspace']['members']
    for crate in ['aegis-attended','aegis-browser-session']:
        toml=manifest(f'crates/{crate}/Cargo.toml')
        deps=toml.get('dependencies',{}) if crate=='aegis-attended' else toml['target']["cfg(target_arch = \"wasm32\")"]['dependencies']
        assert 'aegis-pairing' in deps
        assert deps['aegis-pairing']['path']=='../aegis-pairing'
    library=src('crates/aegis-pairing/src/lib.rs')
    assert library.count('pub fn pairing_proof(')==1
    assert library.count('pub fn handshake_binding(')==1
    assert 'Hmac<Sha384>' in library
    assert 'Zeroizing::new(hex::decode(secret)' in library
    assert 'AEGIS-M14-LAB-PAIRING-PROOF-v1' in library

def test_one_time_proof_checked_after_key_confirmation_before_host_approval():
    s=src('crates/aegis-attended/src/lib.rs')
    start=s.index('fn serve_one_with_network_scope')
    flow=s[start:s.index('pub struct ClientOptions', start)]
    assert flow.index('accept(&client, identity)') < flow.index('confirm_host(&mut socket')
    assert flow.index('confirm_host(&mut socket') < flow.index('verify_pairing_proof(&mut socket')
    assert flow.index('verify_pairing_proof(&mut socket') < flow.index('HostEngine::with_expiry')
    assert flow.index('verify_pairing_proof(&mut socket') < flow.index('host.approve_from_local_ui')
    assert 'observed.as_slice().ct_eq(expected.as_slice())' in s
    assert 'let encrypted = checked_frame(socket, deadline, 80' in s
    assert 'permit.validate(Instant::now())' in s

def test_public_verifier_only_used_for_routing_not_session_authorization():
    s=src('crates/aegis-attended/src/lib.rs')
    assert 'pairing_verifier(&permit.pairing_secret)' in s
    assert 'c.grant_id.as_bytes().ct_eq(expected_verifier.as_bytes())' in s
    assert 'send_pairing_proof(&mut stream, &mut keys' in s
    assert 'keys.seal(&proof)' in s
    assert 'keys.open(&encrypted)' in s
    assert 'pairing_secret: String' in s
    assert 'self.pairing_secret.zeroize()' in s

def test_negative_rust_tests_cover_sniffed_verifier_and_handshake_replay():
    code=src('crates/aegis-attended/src/lib.rs')
    names=re.findall(r'\#\[test\]\s*fn\s+(\w+)\s*\(',code)
    assert 'm14_public_verifier_alone_cannot_authorize_attended_control' in names
    assert 'm14_client_options_deny_mismatched_secret_and_public_verifier' in names
    assert 'wrong_host_identity_pin_cannot_start_session' in names
    assert 'screen_lock_terminates_authenticated_idle_session' in names
    assert 'local_stop_interrupts_partial_handshake' in names
    pair=src('crates/aegis-pairing/src/lib.rs')
    for name in ['secret_and_transcript_both_required_to_match',
                 'full_width_cryptographic_code_is_required',
                 'public_verifier_is_not_a_usable_code']:
        assert f'fn {name}(' in pair

def test_browser_contract_requires_pairing_code_and_proof_before_consent():
    b=src('crates/aegis-browser-session/src/lib.rs')
    assert 'pub fn new(tenant:String,endpoint:String,technician:String,pairing_code:String)' in b
    assert 'pub fn client_pairing_proof_frame(&mut self)' in b
    assert 'pairing_sent:bool' in b and 'self.pairing_sent=true' in b
    assert 'Zeroizing<String>' in b
    assert b.index('pub fn client_pairing_proof_frame')<b.index('pub fn seal_command')
    assert 'if !self.confirmed || !self.pairing_sent' in b
    assert 'self.pairing_code.zeroize()' in b
    assert 'WebSocket::new' not in b

def test_local_host_console_eof_is_denied_and_synthetic_cannot_grant_input():
    cli=src('crates/aegis-attended/src/main.rs')
    assert 'if bytes==0' in cli
    assert 'UnexpectedEof' in cli
    assert 'interactive host console closed; refusing unattended consent' in cli
    assert 'if !live_windows && consent==Consent::ViewAndControl' in cli
    assert 'serve_one_private_lab' in cli
    assert 'start_stop_console(stop.clone())' in cli

def test_nsis_current_m14_dev_build_requires_lock_for_strict_and_still_blocks_production():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'policy')

def test_service_and_coordinator_remain_fail_closed():
    service=src('crates/aegis-service/Cargo.toml')
    assert 'aegis-attended' not in service
    common=src('crates/aegis-common/src/lib.rs')
    assert 'remote_ready: false' in common and 'active_sessions: 0' in common
    coord=src('crates/aegis-coordinator/src/lib.rs')
    assert 'remote_ready: false' in coord
    assert 'unattended_enabled: false' in coord
    assert 'StatusCode::NOT_IMPLEMENTED' in coord

def test_cargo_workspace_local_dependencies_resolve_and_no_cycle():
    members=manifest('Cargo.toml')['workspace']['members']
    names={}
    for entry in members:
        data=manifest(f'{entry}/Cargo.toml')
        names[data['package']['name']]=entry
    deps={}
    for name,entry in names.items():
        data=manifest(f'{entry}/Cargo.toml')
        sections=[data.get('dependencies',{}),data.get('dev-dependencies',{})]
        sections.extend(x.get('dependencies',{}) for x in data.get('target',{}).values())
        direct=set()
        for section in sections:
            for key,value in section.items():
                if isinstance(value,dict) and 'path' in value:
                    assert (ROOT/entry/value['path']/'Cargo.toml').is_file(),(entry,key)
                    assert key in names,key
                    direct.add(key)
        deps[name]=direct
    def visit(name,chain):
        assert name not in chain, 'dependency cycle: ' + ' -> '.join(chain+[name])
        for child in deps[name]:visit(child,chain+[name])
    for name in deps:visit(name,[])
