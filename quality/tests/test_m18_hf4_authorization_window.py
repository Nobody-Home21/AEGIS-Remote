"""HF4 Rust error-classification regression guard; does not replace cargo test."""
from pathlib import Path
from quality.rust_contract import read_contract_text

AUTH = read_contract_text(Path(__file__).resolve().parents[2] / 'crates/aegis-authorization/src/lib.rs')


def test_time_validation_is_separate_from_structural_validation():
    fields = AUTH.split('fn valid_claim_fields(', 1)[1].split('fn valid_claim_duration(', 1)[0]
    assert 'c.expires_unix' not in fields
    duration = AUTH.split('fn valid_claim_duration(', 1)[1].split('pub fn verify_signed_grant(', 1)[0]
    assert 'c.expires_unix > c.not_before_unix' in duration
    assert 'c.expires_unix - c.not_before_unix <= MAX_VALIDITY' in duration
    assert 'if !valid_claim_duration(claims) ||' in AUTH
    assert 'return Err(GrantError::NotValidNow);' in AUTH


def test_issuer_and_verifier_keep_distinct_rejection_paths():
    assert '!valid_claim_fields(&claims) || !valid_claim_duration(&claims)' in AUTH
    assert 'if !valid_claim_fields(claims) { return Err(GrantError::Malformed); }' in AUTH
    assert 'fn invalid_time_windows_report_not_valid_now_without_bypassing_signing_policy()' in AUTH
    assert 'initial.not_before_unix + MAX_VALIDITY + 1' in AUTH
    assert '(u64::MAX, 0)' in AUTH
    assert 'Err(GrantError::ControlNotPermitted)' in AUTH
