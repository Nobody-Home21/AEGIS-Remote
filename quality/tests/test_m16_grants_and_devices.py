"""M16 source contracts only; they cannot replace native Rust tests."""
import tomllib
from pathlib import Path
from quality.rust_contract import read_contract_text
ROOT=Path(__file__).resolve().parents[2]
def src(rel):return read_contract_text(ROOT/rel, encoding='utf-8')

def test_auth_crate_is_first_class_workspace_member_and_has_negative_native_tests():
    manifest=tomllib.loads(src('Cargo.toml'))
    assert manifest['workspace']['package']['version']=='3.6.0'
    assert 'crates/aegis-authorization' in manifest['workspace']['members']
    auth=src('crates/aegis-authorization/src/lib.rs')
    for requirement in ('pub fn verify_signed_grant(', 'key.verify(&signed_message(claims)?',
        'claims.device_identity_sha384 != identity_digest',
        'claims.client_hello_sha384 != client_digest',
        'claims.pairing_verifier_sha384 != expected.pairing_verifier',
        'claims.technician_issuer != expected.technician_issuer',
        'expected.requires_control && !claims.allow_control',
        'expected.now_unix >= claims.expires_unix',
        'fn unsigned_tampering_and_foreign_coordinator_fail()',
        'fn cross_tenant_device_subject_and_hello_reuse_fail()',
        'fn early_expired_oversized_and_control_elevation_fail()',
        'pub fn verify_and_consume(&self, signed: &SignedGrant,',
        'fn process_local_replay_is_blocked_even_after_permissions_change()'):
        assert requirement in auth, requirement

def test_coordinator_rejects_unprovisioned_or_changed_device_pins():
    coordinator=src('crates/aegis-coordinator/src/lib.rs')
    store=src('crates/aegis-coordinator/src/store.rs')
    for requirement in ('pub enrolled_devices: Vec<EnrolledDevice>',
        'fn validate_enrolled_devices(devices: &[EnrolledDevice])',
        'VerifyingKey::from_sec1_bytes(&bytes)',
        '.find(|d| d.id==request.device && d.enabled)',
        '.ok_or(StatusCode::NOT_FOUND)?',
        'device_identity_sha384: fingerprint',
        'technician_issuer: principal.issuer',
        'Stored pending session uses an obsolete device key',
        'Stored pending session references a removed identity issuer'):
        assert requirement in coordinator, requirement
    for requirement in ('snapshot.schema != 2','Snapshot{schema:2,',
        'row.device_identity_sha384.len()!=96',
        'fn schema_one_snapshots_cannot_reintroduce_unpinned_devices()'):
        assert requirement in store, requirement

def test_nsis_current_windows_g0_g6_gate_remains_fail_closed_and_does_not_fake_execution():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'policy')
