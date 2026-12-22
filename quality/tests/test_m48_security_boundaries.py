"""M48 release boundary guards. Source contracts are not runtime evidence."""
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parents[2]


def content(path: str) -> str:
    return (ROOT/path).read_text()


def test_legacy_relay_still_requires_authenticated_client_certificate():
    server=content('crates/aegis-hub/src/server.rs')
    assert 'WebPkiClientVerifier' in server
    assert 'require_legacy_certificate' in server
    assert '.layer(middleware::from_fn(require_legacy_certificate))' in server
    assert 'HostApprovedTransportOnly' in server
    assert '.route("/v1/sessions/{id}/relay", get(websocket_relay))' in server


def test_m48_cookie_and_oauth_never_automatically_issue_a_relay_grant():
    browser=content('managed_control/oidc_browser.py')
    portal=content('managed_control/api_server.py')
    assert 'CSRF' in browser
    assert 'self.oidc.authenticate(access_token)' in browser
    assert 'verified_access_claims' in browser
    assert "if origin != self.origin" in browser
    assert "host != '127.0.0.1'" in portal
    assert "if not 1024 <= port <= 65535" in portal
    assert 'remote_control_authorized' not in browser
    assert 'relay_available' not in browser
    assert "'relay_available':False" in portal


def test_managed_password_signaling_reports_no_legacy_relay_access():
    managed=content('crates/aegis-hub/src/server/managed/consent.rs')
    assert '"remote_control_authorized":false' in managed
    assert '"relay_available":false' in managed
    assert '"password_verified":false' in managed


def test_release_boundary_cannot_be_promoted_by_source_check_alone():
    gates=json.loads(content('M48_RELEASE_GATES.json'))
    assert gates['release_status']=='NO-GO'
    assert gates['safe_existing_hub']=='LEAVE_UNCHANGED'
    assert len(gates['blocking'])>=5
    assert gates['verified_in_environment']['native_rust_hub_compilation'].startswith('NOT-')
