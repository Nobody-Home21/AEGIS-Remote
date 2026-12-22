"""Production gates intentionally fail until actual integrated acceptance exists."""
from pathlib import Path
from quality.m39_release_gate import evaluate, GATES

ROOT=Path(__file__).resolve().parents[2]

def test_five_next_milestones_are_explicitly_blocked():
    report=evaluate(ROOT)
    assert report['release_status']=='NO-GO'
    assert set(report['gates']) == set(GATES)
    assert all(v['status']=='BLOCKED' for v in report['gates'].values())


def test_experimental_api_can_only_bind_loopback_and_requires_tls():
    # M40 introduces a *deliberately isolated* HTTPS pilot server.
    # No anonymous internet-facing enrollment and no Rust relay authority.
    from managed_control.api_server import LoopbackServer,Service
    from managed_control.registry import Registry
    import pytest
    reg=Registry()
    try:
        with pytest.raises(ValueError):
            LoopbackServer(('0.0.0.0',0),Service(reg))
        with pytest.raises(ValueError):
            LoopbackServer(('192.168.1.10',0),Service(reg))
    finally:
        reg.close()
    assert 'relay_available' in (ROOT/'managed_control/api_server.py').read_text()


def test_existing_legacy_relay_remains_mtls_after_opt_in_v2_enrollment():
    # This historical M39 contract was superseded by M43. M43 admits optional
    # certificates for the new v2 API while preserving a mandatory certificate
    # middleware on every legacy v1 route and the existing relay.
    rust=(ROOT/'crates/aegis-hub/src/server.rs').read_text()
    assert 'with_client_cert_verifier(verifier)' in rust
    assert 'builder.allow_unauthenticated().build()?' in rust
    assert 'None => None' in rust
    assert '.layer(middleware::from_fn(require_legacy_certificate))' in rust
    assert '.route("/v1/sessions/{id}/relay", get(websocket_relay))' in rust
    assert 'if let Some(managed) = managed_ledger' in rust
    assert 'app = app.merge(managed::routes(' in rust
    assert 'config.managed_state_file.is_some()' in rust
