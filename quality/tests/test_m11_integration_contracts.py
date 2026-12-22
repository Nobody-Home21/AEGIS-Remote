"""M11 structural regression contracts. These do NOT compile or execute Rust."""
from pathlib import Path
from quality.rust_contract import read_contract_text
import json
import re
import tomllib
import xml.etree.ElementTree as ET
import pytest

R = Path(__file__).resolve().parents[2]

def read(p):return read_contract_text(R/p, encoding='utf-8')

def test_m11_workspace_members_and_version():
    cargo=tomllib.loads(read('Cargo.toml'))
    assert tuple(map(int,cargo['workspace']['package']['version'].split('.'))) >= (3,0,0)
    members=cargo['workspace']['members']
    for name in ('aegis-attended','aegis-relay','aegis-crypto','aegis-browser-session',
                 'aegis-coordinator','aegis-host-engine','aegis-service','aegis-ui'):
        assert f'crates/{name}' in members
        assert (R/'crates'/name/'Cargo.toml').exists()
    assert len(members)==len(set(members))

def test_first_consented_encrypted_host_connection_is_real_rust_source():
    s=read('crates/aegis-attended/src/lib.rs')
    for required in ('TcpListener','ClientHello','ServerHello','accept(&client, identity)',
                     'ClientPending::new','confirm_host','confirm_client',
                     'HostEngine::with_expiry','host.approve_from_local_ui',
                     'host.capture_view','host.confirm_encrypted_delivery',
                     'host.apply_input','host.revoke','send_command','receive_command'):
        assert required in s,required
    for start, end, response in [('Command::Refresh { after, note, tools } =>', 'Command::ViewFrame =>', 'Report'),
                                 ('Command::ViewFrame =>', 'cmd @ (Command::Pointer', 'Frame')]:
        branch = s.split(start,1)[1].split(end,1)[0]
        stream = 'guarded' if response == 'Report' else 'socket'
        send = f'send_command(&mut {stream}, &mut keys, &Command::{response}'
        assert branch.index('host.check_active(') < branch.index(send) < branch.index('host.confirm_encrypted_delivery')

def test_default_attended_lab_remains_loopback_only_private_lab_opt_in():
    s=read('crates/aegis-attended/src/lib.rs')
    cli=read('crates/aegis-attended/src/main.rs')
    assert 'None if bind.is_loopback() && peer.is_loopback()' in s
    assert 'stop, None, None)' in s
    assert 'check_host_network(bind, peer.ip(), expected_controller)?' in s
    assert 'serve_one_private_lab' in s
    assert 'peer == expected' in s
    assert '!self.address.ip().is_loopback()' in s
    assert 'Ipv4Addr::LOCALHOST' in cli
    assert 'LocalHostPermit' in s and 'consent: Consent' in s
    assert 'APPROVE VIEW' in cli and 'APPROVE CONTROL' in cli
    assert 'live_windows' in cli and 'ConsoleGuard' in cli

def test_handshake_confirmation_both_directions_and_no_plaintext_pairing_secret():
    s=read('crates/aegis-attended/src/lib.rs')
    assert 'pairing_verifier(&permit.pairing_secret)' in s
    assert 'ct_eq(expected_verifier.as_bytes())' in s
    assert 'keys.open(&confirm)' in s and 'keys.seal(CLIENT_KEY_CONFIRM)' in s
    assert 'keys.seal(SERVER_KEY_CONFIRM)' in s
    assert 'grant_id.len() != 96' in s
    assert 'one_time_secret_is_not_sent_verbatim_in_client_hello' in s

def test_bounded_sessions_and_input_permission_checks():
    s=read('crates/aegis-attended/src/lib.rs')
    for val in ('COMMAND_IDLE','MAX_VIEWS','MAX_COMMANDS','IO_TIMEOUT','MAX_FRAME_BASE64',
                'Command::ViewFrame','Command::Click','Command::Text','Command::Stop',
                'self.mode!=Consent::ViewAndControl','wrong_host_identity_pin_cannot_start_session',
                'wrong_one_time_secret_is_rejected','input_only_when_locally_approved'):
        assert val in s,val
    assert 'Command::Frame' in s

def test_browser_codec_uses_shared_rust_crypto_key_confirmation():
    s=read('crates/aegis-browser-session/src/lib.rs')
    for required in ('ClientPending','SessionKeys','aegis_wire','CLIENT_KEY_CONFIRM',
                     'SERVER_KEY_CONFIRM','client_hello_frame','finish_server_frame',
                     'client_key_confirmation_frame','verify_server_key_confirmation',
                     'seal_command','open_response','approval:Option<String>',
                     'confirmation_sent','if !self.confirmed'):
        assert required in s,required
    assert 'WebSocket::new' not in s  # Don't invent browser transport.

def test_opaque_relay_local_single_pair_and_bounded_bytes():
    s=read('crates/aegis-relay/src/lib.rs')
    for name in ('MAX_PAIR_BYTES','OneUseTicket','TcpListener','copy_opaque',
                 'set_nonblocking(true)','ct_eq(&self.ticket.secret)',
                 'if !bind.ip().is_loopback()','refuses_network_listener',
                 'opaque_pair_delivers_bytes','refuses_expired_ticket'):
        assert name in s,name
    assert 'decrypt(' not in s and 'aes_gcm' not in s

def test_coordinator_rejects_bad_issuer_and_claims_not_verified_are_denied():
    s=read('crates/aegis-coordinator/src/lib.rs')
    for text in ('Url::parse(&p.issuer)','u.scheme()=="https"','u.host_str().is_some()',
                 'Algorithm::ES384','Algorithm::RS256','validation.set_issuer',
                 'validation.set_audience','required_group','remote_ready: false',
                 'StatusCode::NOT_IMPLEMENTED'):
        assert text in s,text
    assert 'Algorithm::HS256' not in s

def test_nsis_current_release_installer_versions_and_service_mandatory():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'version')

def test_three_hosting_examples_are_not_pretending_to_work():
    modes={}
    for name in ('self-hosted','hybrid','cloud'):
        obj=json.loads(read(f'deploy/coordinator.{name}.example.json'))
        modes[name]=obj['mode']
        assert obj['bind'].startswith('127.0.0.1:')
    assert len(set(modes.values()))==3
    assert 'relay_enabled: false' in read('crates/aegis-coordinator/src/lib.rs')

def test_nsis_current_windows_compilation_is_explicit_release_gate():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'ci')

def test_no_unsafe_unattended_source_claims():
    cli=read('crates/aegis-attended/src/main.rs')
    ui=read('crates/aegis-ui/src/lib.rs')
    assert 'No remote input sent by this CLI client.' in cli
    assert 'Remote sessions disabled' in ui
    assert 'Connect with host consent' in ui and 'lan_fingerprint_confirmed' in ui
    assert 'Unattended' not in cli

@pytest.mark.parametrize('crate',['aegis-attended','aegis-relay','aegis-wire','aegis-crypto','aegis-coordinator'])
def test_source_files_plain_text(crate):
    for path in (R/'crates'/crate/'src').rglob('*.rs'):
        data=path.read_bytes()
        assert b'\x00' not in data
        assert not any(b<32 and b not in (9,10,13) for b in data)
