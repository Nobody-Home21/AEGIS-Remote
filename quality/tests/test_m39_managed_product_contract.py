"""M39 specification safety and non-regression checks (no Rust compilation)."""
from pathlib import Path
from quality.rust_contract import read_contract_text
import re

ROOT=Path(__file__).resolve().parents[2]
DOC=ROOT/'docs/m39/PRODUCT_CONTRACT.md'
CODE=ROOT/'managed_control/registry.py'


def test_complete_m39_requirements_in_release():
    s=read_contract_text(DOC)
    for term in ['Full','Host','Quick Support','Web Portal','tenant','device group',
                 'enrollment token','PAKE','MFA','TCP 443','password',
                 'signed installer','idempotent','revocation','offline domain-model']:
        assert term.lower() in s.lower(),term


def test_deployment_has_config_path_not_plaintext_cli_secret():
    src=(ROOT/'docs/m39/DEPLOYMENT.md').read_text()
    assert '/config ' in src and '/quiet' in src
    assert 'enrollment_key' in src
    assert 'the examples refer only to config' in src
    assert 'do not support these switches' in src


def test_m38_hub_is_not_accidentally_exposed_by_reference():
    server=read_contract_text((ROOT/'crates/aegis-hub/src/server.rs'))
    assert 'with_client_cert_verifier(verifier)' in server
    # M43 intentionally permits anonymous TLS ONLY for its opt-in v2
    # enrollment handlers; the existing M26 relay and browser remain mTLS.
    assert 'builder.allow_unauthenticated().build()?' in server
    assert 'None => None' in server
    assert '.layer(middleware::from_fn(require_legacy_certificate))' in server
    # M50 adds a fourth explicit non-default transport toggle. The safety
    # check must follow the CURRENT route signature rather than asserting
    # the obsolete M43 three-argument call.
    assert 'app.merge(managed::routes(managed, Arc::clone(&hub.ledger), config.quick_guest_tenant.clone(), config.experimental_managed_relay))' in server
    pki = read_contract_text((ROOT/'crates/aegis-hub/src/pki.rs'))
    assert 'experimental_managed_relay: false' in pki
    assert 'cfg!(feature = "experimental-managed-relay")' in pki
    assert 'Some(Arc::new(Ledger::open(path)?))' in server
    readme=(ROOT/'README.md').read_text()
    assert 'evaluation only' in readme


def test_managed_registry_enforces_device_and_membership_tenant_scope():
    s=read_contract_text(CODE)
    assert 'group_scope' in s
    assert 'row[\'tenant_id\']' in s or 'key[\'tenant_id\']' in s
    assert 'FROM devices WHERE id=? AND tenant_id=?' in s
    assert 'invalid enrollment credential' in s
    assert 'device does not possess private key' in s
    assert 'issue_challenge' in s and 'complete_enrollment' in s


def test_quick_code_invalidation_and_full_local_only():
    s=(ROOT/'managed_control/quick_access.py').read_text()
    assert 'self._rotate()' in s
    assert 'def close(' in s and 'def end_session(' in s
    assert 'PasswordHasher(' in s and 'type=Type.ID' in s
    assert 'do NOT transmit a password to a Hub' in s


def test_api_spec_is_design_only_and_covers_management():
    s=(ROOT/'docs/m39/openapi.yaml').read_text()
    assert 'NOT an implemented or deployed API' in s
    for path in ('/api/v2/enroll/challenges','/api/v2/enroll/complete',
                 '/api/v2/quick/registrations','/api/v2/sessions',
                 '/api/v2/tenants/{tenant_id}/devices',
                 '/api/v2/tenants/{tenant_id}/groups',
                 '/api/v2/tenants/{tenant_id}/users'):
        assert path in s
