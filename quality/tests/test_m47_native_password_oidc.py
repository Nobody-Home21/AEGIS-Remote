"""M47 static release contracts: NOT a native compiler or remote-control test.

Intentional fail-closed assertions ensure that engineering progress in
OIDC/MFA tenant authentication and endpoint password signals does not silently
promote requests into legacy desktop capture, pointer or relay access.
"""
from pathlib import Path
from quality.rust_contract import read_contract_text
import re

ROOT = Path(__file__).resolve().parents[2]
def src(rel): return read_contract_text((ROOT/rel),encoding='utf-8')

MODEL = 'crates/aegis-hub/src/model.rs'
CONSENT = 'crates/aegis-hub/src/server/managed/consent.rs'
QUICK = 'crates/aegis-hub/src/quick_client.rs'
WORKER = 'crates/aegis-ui/src/managed_quick.rs'


def test_managed_mode_is_immutable_and_m46_backward_compatible():
    model = src(MODEL)
    assert 'pub enum ManagedAccessMode' in model
    assert '#[default]\n    Attended,' in model
    assert 'FullPassword,' in model and 'QuickPassword,' in model
    assert '#[serde(default)]\n    pub access_mode:' in model
    assert '#[serde(default)]\n    pub endpoint_password_checked:' in model
    assert 'request.access_mode != ManagedAccessMode::Attended' in model
    assert 'request.password_generation > 0' in model


def test_signed_password_result_requires_actual_target_and_live_lease():
    rust = src(CONSENT)
    assert '.route("/api/v2/sessions/{id}/password-decision", post(password_decision))' in rust
    assert 'entry.phase==ManagedConnectPhase::Pending' in rust
    assert 'current.target_id==actor.id && current.tenant==actor.tenant' in rust
    assert 'input.generation>0' in rust
    assert 'actor.lease_expires' in rust
    assert 'state.managed.quick_generation_fresh(&actor.id,input.generation)' in rust
    assert 'state.managed.quick_consumed_generations.insert(actor.id.clone(),input.generation)' in rust
    assert 'state.record(Utc::now(),&actor.id,"managed.session.password_checked",&id)' in rust


def test_attended_approval_cannot_satisfy_password_required_mode():
    rust = src(CONSENT)
    assert 'entry.access_mode==ManagedAccessMode::Attended' in rust
    assert 'matches!(mode,ManagedAccessMode::FullPassword|ManagedAccessMode::QuickPassword)' in rust
    assert 'previous.access_mode==input.access_mode' in rust
    assert 'mode_compatible=match input.access_mode' in rust
    assert 'actor.edition!="full"' in rust


def test_no_managed_password_receipt_exposes_relay_authorization():
    rust = src(CONSENT)
    assert '"remote_control_authorized":false' in rust
    assert '"password_verified":false' in rust
    assert '"relay_available":false' in rust
    assert '"endpoint_password_checked":session.endpoint_password_checked' in rust
    assert 'relay::routes()' not in rust
    old = src('crates/aegis-hub/src/server.rs')
    assert '.layer(middleware::from_fn(require_legacy_certificate))' in old


def test_quick_code_generation_and_single_use_are_bound_to_ui():
    rust = src(QUICK)
    ui = src(WORKER)
    for term in ('pub struct QuickCodeGate', 'pub fn verify_local',
                 'pub fn reset_manual', 'pub fn end_and_rotate',
                 'self.active_request=Some(request_id.to_owned())',
                 'self.blocked_until=Some(Instant::now()+Duration::from_secs(300))'):
        assert term in rust
    assert 'QuickCodeGate::new(new_password())' in ui
    assert 'gate.reset_manual(new_password())' in ui
    assert 'status.password=gate.display().unwrap_or("").to_owned()' in ui
    assert 'report_local_quick_password' in rust


def test_oidc_verification_cannot_fall_back_to_laboratory_tokens():
    oidc = src('managed_control/oidc_auth.py')
    api = src('managed_control/api_server.py')
    assert "algorithms=['RS256']" in oidc
    assert 'verify_signature' in oidc
    assert "if policy.scope not in" not in oidc
    assert 'policy.scope not in scopes.split()' in oidc
    assert 'self.registry._authorize(principal' in oidc
    assert 'OidcAuthenticator.from_private_config' in src('managed_control/cli.py')
    assert 'if self.oidc is not None:' in api
    assert 'self.oidc.authenticate(token)' in api


def test_portal_does_not_trust_ui_token_shape_or_persist_credentials():
    portal = src('managed_control/portal.js')
    html = src('managed_control/portal.html')
    assert "await refresh();" in portal
    assert "opts.headers['Authorization'] = 'Bearer ' + authToken" in portal
    assert "opts.headers['X-Aegis-CSRF'] = csrfToken" in portal
    assert "authToken='';tenant='';authMode='token';csrfToken='';lastSession=null;" in portal
    assert "localStorage" not in portal and "sessionStorage" not in portal
    assert 'OIDC API access token' in html
    assert 'Sign in with single sign-on' in html
    assert 'server-side' in html
    assert 'Remote control: NOT AVAILABLE' in portal


def test_m47_is_a_source_release_not_a_production_upgrade():
    assert 'PyJWT>=2.10,<3' in src('managed_control/requirements.txt')
    assert 'NO-GO' in src('M47_RELEASE_GATES.json')
    assert 'NO-GO' in src('docs/M47_OIDC_PASSWORD_SIGNALING.md')
