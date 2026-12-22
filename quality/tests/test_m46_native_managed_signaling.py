"""M46 Rust source contract checks. These are NOT native Rust runtime tests.

The native Cargo gate remains mandatory: source-text assertions cannot prove
that the Hub compiles, that WebSockets enforce authorization, or that a desktop
session is safe. This suite locks the intended fail-closed wiring against
accidental removal before cross-platform CI runs the real Rust tests.
"""
from pathlib import Path
from quality.rust_contract import read_contract_text
import re

ROOT=Path(__file__).resolve().parents[2]
HUB=read_contract_text((ROOT/'crates/aegis-hub/src/server/managed.rs'))
CONSENT=read_contract_text((ROOT/'crates/aegis-hub/src/server/managed/consent.rs'))
MODEL=read_contract_text((ROOT/'crates/aegis-hub/src/model.rs'))
CLIENT=read_contract_text((ROOT/'crates/aegis-hub/src/managed_client.rs'))
LINK=read_contract_text((ROOT/'crates/aegis-hub/src/bin/aegis-link.rs'))
SERVER=read_contract_text((ROOT/'crates/aegis-hub/src/server.rs'))


def test_managed_endpoints_are_native_rust_routes():
    assert 'mod consent;' in HUB
    assert '.merge(consent::routes())' in HUB
    for route in ['/api/v2/sessions', '/api/v2/sessions/pending',
                  '/api/v2/sessions/{id}', '/api/v2/sessions/{id}/decision',
                  '/api/v2/sessions/{id}/cancel']:
        assert route in CONSENT
    assert 'relay' not in re.sub(r'(?://[^\n]*|/\*.*?\*/)', '',
                                 CONSENT.split('pub(super) fn routes()', 1)[1].split('\n}', 1)[0],
                                 flags=re.S).lower()


def test_default_compatible_ledger_and_no_escalation():
    assert 'pub connect_requests: BTreeMap<String, ManagedConnectRequest>' in MODEL
    assert '#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]' in MODEL
    assert 'request.expires_at <= request.created_at + chrono::Duration::seconds(120)' in MODEL
    assert 'initiator.edition == "full"' in MODEL
    assert 'matches!(target.edition.as_str(), "host" | "full")' in MODEL
    assert 'request.requester_id != request.target_id' in MODEL
    assert 'request.phase.active()' in MODEL
    assert '"managed request idempotency collision"' in MODEL
    assert 'remote_control_authorized' in CONSENT
    assert '"password_verified":false' in CONSENT
    assert '"relay_available":false' in CONSENT


def test_signed_method_body_and_route_proof_and_replay():
    assert 'verify_device_action(device,headers,body,route,"POST")' in HUB
    assert 'let digest=hex::encode(Sha256::digest(body.as_ref()))' in HUB
    assert 'device.id,timestamp,nonce,method,route,digest' in HUB
    assert 'if items.iter().count()!=1' in HUB
    assert '"x-aegis-device-id"' in CONSENT
    assert '"x-aegis-signature"' in HUB
    assert 'state.managed.device_nonces.insert(nonce_key' in CONSENT
    assert 'state.managed.device_nonces.contains_key(&nonce_key)' in CONSENT
    assert 'ensure!(!current.disabled' in CONSENT
    assert 'cfg.device_id,method.as_str()' in CLIENT
    assert 'Sha256::digest(&payload)' in CLIENT
    assert '.no_proxy()' in CLIENT
    assert '.redirect(reqwest::redirect::Policy::none())' in CLIENT


def test_actor_role_tenant_scope_presence_and_consent_gates():
    assert 'actor.edition!="full"' in CONSENT
    assert 'actor.tenant==target.tenant' in CONSENT
    assert 'matches!(target.edition.as_str(),"host"|"full")' in CONSENT
    assert 'reachable(target)' in CONSENT
    assert 'v.requester_id==actor.id && v.request_id==input.request_id' in CONSENT
    assert 'previous.target_id==input.target_id && previous.scope==input.scope' in CONSENT
    assert 'entry.target_id==actor.id && entry.tenant==actor.tenant' in CONSENT
    assert 'entry.phase==ManagedConnectPhase::Pending && entry.expires_at>Utc::now()' in CONSENT
    assert 'entry.phase=ManagedConnectPhase::Cancelled' in CONSENT
    assert 'if approval {' in LINK
    assert 'Type APPROVE to consent to signaling only:' in LINK


def test_revocation_rejects_active_requests_and_legacy_relay_stays_guarded():
    assert 'state.managed.cancel_for_device(id)' in HUB
    assert 'fn cancel_for_device(&mut self, device_id: &str)' in read_contract_text((ROOT/'crates/aegis-hub/src/model.rs'))
    assert 'require_legacy_certificate' in SERVER
    assert '.layer(middleware::from_fn(require_legacy_certificate))' in SERVER
    assert 'builder.allow_unauthenticated().build()?' in SERVER
    assert 'client_cert_verifier(verifier)' in SERVER
    assert 'pub fn routes(hub: Arc<Hub>)' in SERVER
    assert '.with_state(hub)' in SERVER


def test_unsupported_password_relay_and_public_portal_are_not_falsely_claimed():
    # No false-positive production claims until the same session is authorized
    # by endpoint-only proof and an MFA-authenticated, tenant-scoped principal.
    assert '"password_verified":false' in CONSENT
    assert '"relay_available":false' in CONSENT
    assert '"remote_control_authorized":false' in CONSENT
    assert 'M46 native, durable signed attended-intent API' in CONSENT
    assert 'No anonymous admission or browser-provided bearer identity' in CONSENT
