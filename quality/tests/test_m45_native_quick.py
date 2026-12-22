"""M45 native Quick product-source contracts and independent crypto vectors.

These tests do NOT compile or execute the Rust Hub/Windows binary. They
check the actual source boundaries and independently verify the bytes used in
P-384 enrollment and signed device operations.
"""
import json
from pathlib import Path
from quality.rust_contract import read_contract_text
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT=Path(__file__).resolve().parents[2]

def src(name):
    return read_contract_text((ROOT/name),encoding='utf-8')


def test_guest_is_explicitly_disabled_until_operator_opts_in():
    cfg=src('crates/aegis-hub/src/pki.rs')
    assert 'pub quick_guest_tenant: Option<String>' in cfg
    assert 'quick_guest_tenant: None' in cfg
    assert 'Quick Support requires managed ledger' in cfg
    assert 'valid_name(tenant)' in cfg
    server=src('crates/aegis-hub/src/server.rs')
    assert 'config.quick_guest_tenant.clone()' in server
    assert '.layer(middleware::from_fn(require_legacy_certificate))' in server
    assert 'WebPkiClientVerifier' in server
    assert 'X25519MLKEM768' in server


def test_guest_routes_are_separate_from_managed_bootstrap_and_legacy_relay():
    rust=src('crates/aegis-hub/src/server/managed.rs')
    for path in ['/api/v2/quick/challenges','/api/v2/quick/complete',
                 '/api/v2/quick/{id}/close','/api/v2/devices/{id}/heartbeat']:
        assert path in rust
    assert 'Quick registration does not accept credentials' in rust
    assert 'Quick challenge type mismatch' in rust
    assert 'h.quick_tenant.as_deref()!=Some(challenge.tenant.as_str())' in rust
    assert 'key.verify(transcript.as_bytes(),&signature)' in rust
    assert 'remote_control_authorized":false' in rust
    assert 'MAX_CHALLENGES' in rust and 'admit_quick' in rust
    assert 'Quick registration does not accept credentials' in rust
    assert 'DefaultBodyLimit::max(8192)' in rust


def test_ephemeral_registry_has_backward_compatible_lease_and_no_reuse():
    state=src('crates/aegis-hub/src/model.rs')
    api=src('crates/aegis-hub/src/server/managed.rs')
    assert 'pub lease_expires: Option<DateTime<Utc>>' in state
    assert 'lease_expires.is_some()' in state
    assert 'Host/Full must not use a Quick lease' in state
    assert 'matches!(device.edition.as_str(), "host" | "full" | "quick")' in state
    assert 'state.managed.devices.contains_key(&candidate)' in api
    assert 'legacy_ids.contains(&candidate)' in api
    assert 'device.lease_expires=Some(Utc::now()+ChronoDuration::seconds(90))' in api
    assert 'device.disabled=true;' in api
    assert 'Quick lease expired' in api
    assert 'Quick guest tenant disabled or changed' in api
    assert 'h.quick_tenant.as_deref()==Some(d.tenant.as_str())' in api
    assert 'Quick Support lease exceeds bounded presence window' in state
    assert 'replayed recovery proof' in api


def test_client_keeps_quick_private_key_in_memory_only():
    client=src('crates/aegis-hub/src/quick_client.rs')
    for text in ('SigningKey::random', 'AEGIS-M45-QUICK-REGISTER-V1',
                 'AEGIS-M40-DEVICE-V1', 'Quick guest admission disabled or denied',
                 'recover_by_private_key', 'async fn signed_request',
                 'pub async fn heartbeat', 'pub async fn close'):
        assert text in client
    for bad in ('std::fs::write(', 'write_private_new(', 'dpapi::', 'Command::new('):
        assert bad not in client
    assert 'pub mod quick_client;' in src('crates/aegis-hub/src/lib.rs')
    assert '.no_proxy()' in src('crates/aegis-hub/src/managed_client.rs')
    assert '.redirect(reqwest::redirect::Policy::none())' in src('crates/aegis-hub/src/managed_client.rs')


def test_portable_edition_wires_background_registration_and_rotation():
    ui=src('crates/aegis-ui/src/lib.rs')
    worker=src('crates/aegis-ui/src/managed_quick.rs')
    for term in ('mod managed_quick;', 'managed_quick::start()',
                 'managed_quick::Command::Rotate', 'managed_quick::Command::Stop',
                 'quick_status: Option<managed_quick::QuickStatus>',
                 'TEMPORARY MANAGED HUB ID'):
        assert term in ui
    for term in ('quick_client::QuickIdentity','QuickIdentity::register(',
                 'aegis-quick.json','aegis-quick-ca.pem',
                 'cfg.ca_sha256==hex::encode(Sha256::digest(&ca))',
                 'public_ca()', 'std::env::current_exe()'):
        if term=='quick_client::QuickIdentity':
            assert term in worker
        else: assert term in worker
    assert 'RANDOM ROTATING CODE' in ui
    assert 'password.zeroize()' in ui
    assert 'The LAN invitation code is available while sharing' in ui
    assert 'remote-control sessions' in ui


def test_quick_password_entropy_and_no_hub_password_field():
    worker=src('crates/aegis-ui/src/managed_quick.rs')
    assert 'b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"' in worker
    assert 'let mut random=[0_u8;20]' in worker
    assert 'OsRng.fill_bytes(&mut random)' in worker
    assert '(*byte & 31) as usize' in worker
    assert len('ABCDEFGHJKLMNPQRSTUVWXYZ23456789')==32
    # 20 bytes masked onto 32 values: 20 * 5 = 100 bits of entropy.
    assert 'password' not in src('crates/aegis-hub/src/quick_client.rs').split('pub async fn register')[1].split('    /// This method')[0]


def test_example_requires_pinned_public_ca_and_no_bootstrap_token():
    example=json.loads(src('deploy/windows-managed/quick.example.json'))
    assert example['schema']=='aegis.quick.v1'
    assert example['server_url']=='https://aegis.securegatewaylabs.com'
    assert 'SHA256' in example['ca_sha256']
    assert 'enrollment_key' not in example and 'password' not in example


def test_signed_quick_enrollment_bytes_are_unambiguous_and_verify():
    key=ec.generate_private_key(ec.SECP384R1())
    challenge_id='a'*32
    nonce='b'*64
    tenant='Guest'
    alias='Quick-12345678'
    payload=(f'AEGIS-M45-QUICK-REGISTER-V1\n{challenge_id}\n{nonce}\n{tenant}\n{alias}\n').encode()
    signature=key.sign(payload,ec.ECDSA(hashes.SHA384()))
    key.public_key().verify(signature,payload,ec.ECDSA(hashes.SHA384()))
    for replacement in ('Quick-87654321', 'OtherTenant'):
        try:
            key.public_key().verify(signature,payload.replace(alias.encode(),replacement.encode())
                if replacement.startswith('Quick-') else payload.replace(tenant.encode(),replacement.encode()),
                ec.ECDSA(hashes.SHA384()))
        except Exception:
            pass
        else:
            raise AssertionError('replayed guest signature was accepted in another context')
    spki=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    assert len(spki)>90


def test_signed_quick_close_is_bound_to_exact_id_and_route():
    from hashlib import sha256
    key=ec.generate_private_key(ec.SECP384R1())
    id='1234567890123456'
    timestamp=12345678
    nonce='a'*64
    route=f'/api/v2/quick/{id}/close'
    digest=sha256(b'{}').hexdigest()
    payload=(f'AEGIS-M40-DEVICE-V1\n{id}\n{timestamp}\n{nonce}\nPOST\n{route}\n{digest}\n').encode()
    signature=key.sign(payload,ec.ECDSA(hashes.SHA384()))
    key.public_key().verify(signature,payload,ec.ECDSA(hashes.SHA384()))
    changed=payload.replace(b'/close', b'/heartbeat')
    try:key.public_key().verify(signature,changed,ec.ECDSA(hashes.SHA384()))
    except Exception:pass
    else:raise AssertionError('Quick close proof replayable as another operation')
