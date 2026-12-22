"""M50 Rust-source security contracts and signed-upgrade transcript checks.

These checks DO NOT compile Rust or certify the managed relay's runtime safety.
The feature is deliberately disabled in default commercial builds.
"""
from pathlib import Path
from quality.rust_contract import read_contract_text
import hashlib
import re
import subprocess
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature

ROOT = Path(__file__).resolve().parents[2]
def read(name): return read_contract_text((ROOT / name),encoding='utf8')

SERVER = 'crates/aegis-hub/src/server.rs'
MANAGED = 'crates/aegis-hub/src/server/managed.rs'
RELAY = 'crates/aegis-hub/src/server/managed/relay.rs'
CLIENT = 'crates/aegis-hub/src/managed_relay.rs'
CONSENT = 'crates/aegis-hub/src/server/managed/consent.rs'


def test_managed_relay_compilation_requires_nondefault_feature():
    toml = read('crates/aegis-hub/Cargo.toml')
    assert re.search(r'(?m)^\[features\]\s*\ndefault\s*=\s*\[\]', toml)
    assert re.search(r'(?m)^experimental-managed-relay\s*=\s*\[\]', toml)
    assert '#[cfg(feature = "experimental-managed-relay")]' in read(MANAGED)
    assert '#[cfg(feature = "experimental-managed-relay")]' in read('crates/aegis-hub/src/lib.rs')


def test_m50_never_reuses_or_declassifies_legacy_certificate_relay():
    src = read(SERVER)
    assert '.layer(middleware::from_fn(require_legacy_certificate))' in src
    assert '.route("/v1/sessions/{id}/relay", get(websocket_relay))' in src
    assert 'WebPkiClientVerifier::builder_with_provider' in src
    assert '.with_client_cert_verifier(verifier)' in src
    assert 'mod relay;' not in src
    assert '/api/v2/sessions/{id}/relay' not in src


def test_managed_relay_has_separate_capacity_and_room_namespace():
    src = read(MANAGED)
    assert 'relays: Mutex<HashMap<String, Arc<Mutex<super::RelayRoom>>>>' in src
    assert 'upgrades: Arc::new(tokio::sync::Semaphore::new(64))' in src
    assert 'if relay_enabled { router.merge(relay::routes()) } else { router }' in src
    assert 'router.layer(DefaultBodyLimit::max(8192)).with_state(hub)' in src


def test_server_config_requires_second_explicit_opt_in_and_443():
    pki=read('crates/aegis-hub/src/pki.rs')
    runtime=read('crates/aegis-hub/src/server.rs')
    assert 'pub experimental_managed_relay: bool' in pki
    assert 'experimental_managed_relay: false' in pki
    assert 'if self.experimental_managed_relay {' in pki
    assert 'cfg!(feature = "experimental-managed-relay")' in pki
    assert 'self.quick_guest_tenant.is_none()' in pki
    assert 'self.listen.parse::<std::net::SocketAddr>()?.port() == 443' in pki
    assert '"https://aegis.securegatewaylabs.com/"' in pki
    assert 'config.experimental_managed_relay' in runtime


def test_signed_upgrade_checks_exact_device_key_and_durable_replay_nonce():
    s = read(RELAY)
    consent = read(CONSENT)
    assert 'authenticated(&h, &headers, &Bytes::new(), "GET", &route)' in s
    assert 'headers.contains_key(header::ORIGIN)' in s
    assert 'verify_device_action(device,headers,body,route,method)' in consent
    assert 'state.managed.device_nonces.insert(nonce_key' in consent
    assert 'signed request replayed' in consent


def test_attended_only_and_live_device_grants_enforced():
    s = read(RELAY)
    assert 'session.phase == ManagedConnectPhase::ConsentedTransportOnly' in s
    assert 'session.access_mode == ManagedAccessMode::Attended' in s
    assert 'session.endpoint_password_checked' in s
    assert 'managed.permits_request(&session.requester_id, &session.target_id' in s
    assert 'requester.tenant == session.tenant && target.tenant == session.tenant' in s
    assert 'requester.edition == "full"' in s
    assert 'matches!(target.edition.as_str(), "host" | "full")' in s
    assert 'present(requester) && present(target)' in s


def test_relay_one_use_record_is_durable_across_disconnect_and_reboot():
    model=read('crates/aegis-hub/src/model.rs')
    relay=read(RELAY)
    assert 'pub consumed_relay_requests: BTreeSet<String>' in model
    assert 'self.consumed_relay_requests.is_empty()' in model
    assert 'managed.consumed_relay_requests.contains(id)' in relay
    # M52 extends the durable pairing commit with the signed Host identity.
    assert 'fn consume_once(&self, id: &str, signed_host_id: &str)' in relay
    assert 'pairing_policy(&state.managed, id, signed_host_id, &now)?;' in relay
    assert 'state.managed.consumed_relay_requests.insert(id.to_owned())' in relay
    assert '"managed.relay.paired"' in relay
    assert '"managed.relay.closed"' in relay
    assert 'if self.was_consumed(&id) { break true; }' in relay
    assert 'state.managed.consumed_relay_requests.contains(&item.id)' in read(CONSENT)


def test_technician_race_does_not_mistake_target_commit_for_new_join():
    src=read(RELAY)
    assert 'let join_valid = if technician' in src
    assert '(self.was_consumed(&id) &&' in src
    assert 'self.may_attach(&id, &participant, true, false)' in src
    assert 'Only the signed target can perform the transition' in src


def test_no_arbitrary_90_second_live_session_limit():
    s = read(RELAY)
    assert '!consumed && &session.expires_at > now' in s
    assert 'while self.may_attach(&id, &participant, technician, false)' in s
    assert 'self.may_attach(&id, &participant, technician, true)' in s
    assert 'tokio::time::timeout(Duration::from_secs(45)' in s
    assert 'self.close_relay(&id, &room).await' in s


def test_remote_control_remains_disabled_for_password_and_portal():
    s = read(RELAY)
    consent = read(CONSENT)
    assert 'session.access_mode == ManagedAccessMode::Attended' in s
    assert '"remote_control_authorized":false' in consent
    assert '"password_verified":false' in consent
    assert '"relay_available":false' in consent
    assert 'WebSocketUpgrade' in s
    assert 'AsyncWebView' not in s


def test_client_uses_same_signed_device_key_transcript_as_v2_rest():
    s = read(CLIENT)
    assert 'AEGIS-M40-DEVICE-V1\\n' in s
    assert 'x-aegis-device-id' in s
    assert 'x-aegis-timestamp' in s
    assert 'x-aegis-nonce' in s
    assert 'x-aegis-signature' in s
    assert 'HeaderValue::from_str' in s
    assert 'client_async(request, tls)' in s


def test_signed_websocket_upgrade_transcript_rejects_wrong_method_route_or_key():
    key = ec.generate_private_key(ec.SECP384R1())
    other = ec.generate_private_key(ec.SECP384R1())
    device = '1234567890123456'
    timestamp = 1797312000
    nonce = 'abcdef1234567890' * 4
    route = '/api/v2/sessions/' + '0' * 32 + '/relay'
    digest = hashlib.sha256(b'').hexdigest()
    transcript = f'AEGIS-M40-DEVICE-V1\n{device}\n{timestamp}\n{nonce}\nGET\n{route}\n{digest}\n'.encode()
    signature = key.sign(transcript, ec.ECDSA(hashes.SHA384()))
    key.public_key().verify(signature, transcript, ec.ECDSA(hashes.SHA384()))
    for tampered in (transcript.replace(b'GET\n', b'POST\n'),
                     transcript.replace(b'/relay\n', b'/decision\n'),
                     transcript.replace(device.encode(), b'9999999999999999')):
        try:
            key.public_key().verify(signature, tampered, ec.ECDSA(hashes.SHA384()))
            raise AssertionError('signature replay accepted across managed route/method/actor')
        except InvalidSignature:
            pass
    try:
        other.public_key().verify(signature, transcript, ec.ECDSA(hashes.SHA384()))
        raise AssertionError('foreign managed identity accepted')
    except InvalidSignature:
        pass


def test_no_plaintext_credentials_or_untrusted_proxy_allowed():
    s = read(CLIENT)
    assert 'with_no_client_auth()' in s
    assert 'rustls::version::TLS13' in s
    assert 'rustls::NamedGroup::X25519MLKEM768' in s
    assert 'RootCertStore' in s
    assert 'verified_origin(&cfg.server_url)' in s
    assert 'load_key(&cfg.key_file)' in s
    assert 'http://aegis.securegatewaylabs.com' not in s
    assert 'danger_accept_invalid_certs' not in s
    assert 'bearer' not in s.lower()


def test_bridge_binds_controller_only_to_loopback_and_host_only_attended_ports():
    s = read(CLIENT)
    assert 'bind.ip().is_loopback()' in s
    assert 'aegis_lan::SESSION_PORTS.contains(&endpoint.port())' in s
    assert 'endpoint.ip().is_loopback()' in s
    assert 'aegis_lan::is_lan_address' not in s
    # M56 uses a managed-only deferred Host bridge; frozen legacy helper unchanged.
    assert 'managed_deferred_host(socket, endpoint)' in s
    assert 'bridge_deferred_host' in read('crates/aegis-hub/src/client.rs')
    assert 'bridge(socket, local)' in s
    assert 'EXPERIMENTAL' in read('crates/aegis-hub/src/bin/aegis-link.rs')


def test_production_gate_refuses_forced_opt_in_as_release_approval():
    gate = ROOT / 'tools/m49_release_gate.py'
    for flag in ([], ['-O']):
        p = subprocess.run([sys.executable, *flag, str(gate), '--root', str(ROOT),
                            '--require-production'], capture_output=True, text=True, timeout=12)
        assert p.returncode == 3
        assert 'NO-GO' in p.stdout


def test_hub_managed_relay_ledger_backward_compatibility_has_native_rust_tests():
    src = read('crates/aegis-hub/src/model.rs')
    assert 'mod m50_managed_relay_ledger_compatibility' in src
    assert 'fn old_managed_ledger_omits_the_new_optional_relay_marker' in src
    assert 'fn consumed_relay_id_survives_json_restore_and_request_compaction' in src
    assert 'fn invalid_relay_tombstone_fails_managed_ledger_validation' in src
    assert '#[serde(default, skip_serializing_if = "BTreeSet::is_empty")]' in src


def test_original_server_config_remains_backward_compatible_in_both_os_builds():
    pki = read('crates/aegis-hub/src/pki.rs')
    assert 'mod m50_experimental_transport_defaults' in pki
    assert 'fn legacy_config_defaults_managed_relay_off()' in pki
    assert 'fn managed_relay_cannot_activate_without_opt_in_build_or_managed_store()' in pki
    assert 'std::env::temp_dir()' in pki
    assert 'assert!(!config.experimental_managed_relay);' in pki


def test_m50_release_gate_cannot_grant_production_or_promote_password_mode():
    import json
    gates = json.loads(read('M50_RELEASE_GATES.json'))
    assert gates['status'] == 'NO-GO'
    assert gates['commercially_supported_managed_relay'] is False
    assert gates['password_modes_permitted_on_experimental_relay'] is False
    assert gates['native_compilation_verified'] is False
    assert gates['two_endpoint_encrypted_desktop_session_verified'] is False
    command = [sys.executable, '-B', str(ROOT / 'tools/m50_release_gate.py'),
               '--root', str(ROOT), '--require-production']
    result = subprocess.run(command, capture_output=True, text=True, timeout=15)
    assert result.returncode == 3
    assert 'NO-GO' in result.stdout


def test_experimental_host_bridge_cannot_forward_to_other_lan_devices():
    client = read(CLIENT)
    assert 'endpoint.ip().is_loopback()' in client
    assert 'aegis_lan::is_lan_address' not in client
    assert 'aegis_lan::SESSION_PORTS.contains(&endpoint.port())' in client
    docs = read('docs/m50/MANAGED_ATTENDED_TRANSPORT.md')
    assert 'loopback' in docs.lower()
    assert 'not a finished remote-control workflow' in docs.lower()
