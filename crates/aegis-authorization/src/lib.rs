//! M17 signed authorization grants: issuance and host-local verification foundations.
//!
//! A grant is an *additional* restriction, never a replacement for host-local
//! consent, a trusted enrollment channel, revocation or a secured transport.
//! Coordinator issuance is explicitly opt-in and still requires host consent,
//! trusted device enrollment, durable revocation and audited deployment.
use p384::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::{collections::HashMap, sync::Mutex};

const DOMAIN: &[u8] = b"AEGIS-M16-DEVICE-TECHNICIAN-GRANT-P384-SHA384-v1\0";
const MAX_VALIDITY: u64 = 300;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantClaims {
    pub version: u16,
    pub key_id: String,
    pub grant_id: String,
    pub tenant: String,
    pub device: String,
    /// SHA-384 of the pinned host P-384 SEC1 uncompressed public key.
    pub device_identity_sha384: String,
    pub technician_issuer: String,
    pub technician_subject: String,
    /// SHA-384 of the typed, re-serialized ClientHello; unique nonce included.
    pub client_hello_sha384: String,
    /// The one-time public session verifier from the ClientHello context.
    pub pairing_verifier_sha384: String,
    pub allow_control: bool,
    pub not_before_unix: u64,
    pub expires_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedGrant {
    pub claims: GrantClaims,
    /// P-384 ECDSA compact signature (96 bytes), lowercase hex.
    pub signature_hex: String,
}

pub struct GrantExpectation<'a> {
    pub coordinator_public_sec1: &'a [u8],
    pub coordinator_key_id: &'a str,
    pub tenant: &'a str,
    pub device: &'a str,
    pub device_public_sec1: &'a [u8],
    pub technician_issuer: &'a str,
    pub technician_subject: &'a str,
    pub client_hello_bytes: &'a [u8],
    pub pairing_verifier: &'a str,
    pub requires_control: bool,
    pub now_unix: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantError {
    Malformed,
    ScopeMismatch,
    NotValidNow,
    SignatureRejected,
    ControlNotPermitted,
    Replay,
    Capacity,
    LockUnavailable,
}

/// Evidence that a matching issuer-signed grant passed checks. The fields are
/// intentionally private, so callers cannot directly construct this value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGrant {
    id: String,
    control_allowed: bool,
    expires_unix: u64,
}
impl VerifiedGrant {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn control_allowed(&self) -> bool {
        self.control_allowed
    }
    pub fn expires_unix(&self) -> u64 {
        self.expires_unix
    }
}

/// Process-local denial of repeated grant IDs, including concurrent claims.
/// Not a durable revocation or HA store: fail over to a persistent one-use
/// ledger before any production remote-control capability can be enabled.
pub struct ProcessLocalGrantLedger {
    used: Mutex<HashMap<String, u64>>,
    capacity: usize,
}
impl ProcessLocalGrantLedger {
    pub fn new(capacity: usize) -> Result<Self, GrantError> {
        if capacity == 0 || capacity > 100_000 {
            return Err(GrantError::Capacity);
        }
        Ok(Self {
            used: Mutex::new(HashMap::new()),
            capacity,
        })
    }
    pub fn verify_and_consume(
        &self,
        signed: &SignedGrant,
        expected: &GrantExpectation<'_>,
    ) -> Result<VerifiedGrant, GrantError> {
        let grant = verify_signed_grant(signed, expected)?;
        let mut used = self.used.lock().map_err(|_| GrantError::LockUnavailable)?;
        used.retain(|_, expires| *expires > expected.now_unix);
        if used.contains_key(grant.id()) {
            return Err(GrantError::Replay);
        }
        if used.len() >= self.capacity {
            return Err(GrantError::Capacity);
        }
        used.insert(grant.id().to_string(), grant.expires_unix());
        Ok(grant)
    }
}

fn lowercase_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn clean_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
fn clean_value(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// Stable serialization: exact Rust struct field order, no arbitrary maps, with
/// distinct application/domain prefix and an explicit length. Verifiers operate
/// on typed claims rather than trusting attacker-controlled byte formatting.
fn signed_message(claims: &GrantClaims) -> Result<Vec<u8>, GrantError> {
    let body = serde_json::to_vec(claims).map_err(|_| GrantError::Malformed)?;
    if body.len() > 4096 {
        return Err(GrantError::Malformed);
    }
    let mut output = Vec::with_capacity(DOMAIN.len() + 4 + body.len());
    output.extend_from_slice(DOMAIN);
    output.extend_from_slice(&(body.len() as u32).to_be_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

/// Signing authority is provisioned separately from public IdP configuration.
/// Never send this value to a host or controller; only the public SEC1 pin is distributed.
/// The library provides no persistent key management or HSM support.
pub struct GrantIssuer {
    key_id: String,
    signing_key: SigningKey,
}
impl GrantIssuer {
    pub fn new(key_id: String, signing_key: SigningKey) -> Result<Self, GrantError> {
        if !clean_id(&key_id) {
            return Err(GrantError::Malformed);
        }
        Ok(Self {
            key_id,
            signing_key,
        })
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    pub fn public_sec1(&self) -> Vec<u8> {
        self.signing_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }
    pub fn sign(&self, claims: GrantClaims) -> Result<SignedGrant, GrantError> {
        if claims.key_id != self.key_id
            || !valid_claim_fields(&claims)
            || !valid_claim_duration(&claims)
        {
            return Err(GrantError::Malformed);
        }
        let signature: Signature = self.signing_key.sign(&signed_message(&claims)?);
        Ok(SignedGrant {
            claims,
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }
}

fn valid_claim_fields(c: &GrantClaims) -> bool {
    c.version == 1
        && clean_id(&c.key_id)
        && lowercase_hex(&c.grant_id, 32)
        && lowercase_hex(&c.device_identity_sha384, 96)
        && lowercase_hex(&c.client_hello_sha384, 96)
        && lowercase_hex(&c.pairing_verifier_sha384, 96)
        && clean_value(&c.tenant, 128)
        && clean_value(&c.device, 128)
        && clean_value(&c.technician_issuer, 256)
        && clean_value(&c.technician_subject, 256)
}

/// Keep time-window errors distinct from structurally invalid claims.
/// Subtract only after checking ordering so a malformed interval cannot
/// underflow, including for inputs near u64::MAX.
fn valid_claim_duration(c: &GrantClaims) -> bool {
    c.expires_unix > c.not_before_unix && c.expires_unix - c.not_before_unix <= MAX_VALIDITY
}

pub fn verify_signed_grant(
    signed: &SignedGrant,
    expected: &GrantExpectation<'_>,
) -> Result<VerifiedGrant, GrantError> {
    let claims = &signed.claims;
    if !valid_claim_fields(claims) {
        return Err(GrantError::Malformed);
    }
    if claims.version != 1
        || !clean_id(&claims.key_id)
        || !lowercase_hex(&claims.grant_id, 32)
        || !lowercase_hex(&claims.device_identity_sha384, 96)
        || !lowercase_hex(&claims.client_hello_sha384, 96)
        || !lowercase_hex(&claims.pairing_verifier_sha384, 96)
        || !lowercase_hex(&signed.signature_hex, 192)
        || !clean_value(&claims.tenant, 128)
        || !clean_value(&claims.device, 128)
        || !clean_value(&claims.technician_issuer, 256)
        || !clean_value(&claims.technician_subject, 256)
        || !lowercase_hex(expected.pairing_verifier, 96)
        || expected.client_hello_bytes.len() > 8192
    {
        return Err(GrantError::Malformed);
    }
    if !valid_claim_duration(claims)
        || expected.now_unix < claims.not_before_unix
        || expected.now_unix >= claims.expires_unix
    {
        return Err(GrantError::NotValidNow);
    }
    // Both the device identity and coordinator key are P-384 SEC1 points.
    VerifyingKey::from_sec1_bytes(expected.device_public_sec1)
        .map_err(|_| GrantError::Malformed)?;
    let key = VerifyingKey::from_sec1_bytes(expected.coordinator_public_sec1)
        .map_err(|_| GrantError::SignatureRejected)?;
    let identity_digest = hex::encode(Sha384::digest(expected.device_public_sec1));
    let client_digest = hex::encode(Sha384::digest(expected.client_hello_bytes));
    if claims.key_id != expected.coordinator_key_id
        || claims.tenant != expected.tenant
        || claims.device != expected.device
        || claims.technician_issuer != expected.technician_issuer
        || claims.technician_subject != expected.technician_subject
        || claims.device_identity_sha384 != identity_digest
        || claims.client_hello_sha384 != client_digest
        || claims.pairing_verifier_sha384 != expected.pairing_verifier
    {
        return Err(GrantError::ScopeMismatch);
    }
    // No elevation from a signed view-only grant to a control session.
    if expected.requires_control && !claims.allow_control {
        return Err(GrantError::ControlNotPermitted);
    }
    let signature_bytes = hex::decode(&signed.signature_hex).map_err(|_| GrantError::Malformed)?;
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| GrantError::SignatureRejected)?;
    key.verify(&signed_message(claims)?, &signature)
        .map_err(|_| GrantError::SignatureRejected)?;
    Ok(VerifiedGrant {
        id: claims.grant_id.clone(),
        control_allowed: claims.allow_control,
        expires_unix: claims.expires_unix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::ecdsa::{signature::Signer, SigningKey};
    use rand_core::OsRng;

    struct Fixture {
        issuer: SigningKey,
        coordinator_pub: Vec<u8>,
        device_pub: Vec<u8>,
        hello: Vec<u8>,
        signed: SignedGrant,
    }
    impl Fixture {
        fn new() -> Self {
            let issuer = SigningKey::random(&mut OsRng);
            let device = SigningKey::random(&mut OsRng);
            let coordinator_pub = issuer
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec();
            let device_pub = device
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec();
            let hello = b"unique authenticated client hello nonce".to_vec();
            let claims = GrantClaims {
                version: 1,
                key_id: "key-2026-12".into(),
                grant_id: "0123456789abcdef0123456789abcdef".into(),
                tenant: "tenant-a".into(),
                device: "host-1".into(),
                device_identity_sha384: hex::encode(Sha384::digest(&device_pub)),
                technician_issuer: "https://issuer.test/".into(),
                technician_subject: "tech-42".into(),
                client_hello_sha384: hex::encode(Sha384::digest(&hello)),
                pairing_verifier_sha384: "ab".repeat(48),
                allow_control: false,
                not_before_unix: 1_800_000_000,
                expires_unix: 1_800_000_120,
            };
            let signature: Signature = issuer.sign(&signed_message(&claims).unwrap());
            let signed = SignedGrant {
                claims,
                signature_hex: hex::encode(signature.to_bytes()),
            };
            Self {
                issuer,
                coordinator_pub,
                device_pub,
                hello,
                signed,
            }
        }
        fn expected(&self) -> GrantExpectation<'_> {
            GrantExpectation {
                coordinator_public_sec1: &self.coordinator_pub,
                coordinator_key_id: "key-2026-12",
                tenant: "tenant-a",
                device: "host-1",
                device_public_sec1: &self.device_pub,
                technician_issuer: "https://issuer.test/",
                technician_subject: "tech-42",
                client_hello_bytes: &self.hello,
                pairing_verifier: &self.signed.claims.pairing_verifier_sha384,
                requires_control: false,
                now_unix: 1_800_000_060,
            }
        }
        fn resign(&mut self) {
            let signature: Signature = self
                .issuer
                .sign(&signed_message(&self.signed.claims).unwrap());
            self.signed.signature_hex = hex::encode(signature.to_bytes());
        }
    }
    #[test]
    fn m17_issuer_signs_exact_fields_and_refuses_wrong_key_or_bad_grants() {
        let mut f = Fixture::new();
        let issuer = GrantIssuer::new("key-2026-12".into(), f.issuer.clone()).unwrap();
        let signed = issuer.sign(f.signed.claims.clone()).unwrap();
        assert_eq!(signed.claims, f.signed.claims);
        assert!(verify_signed_grant(&signed, &f.expected()).is_ok());
        assert_eq!(issuer.public_sec1(), f.coordinator_pub);
        f.signed.claims.key_id = "untrusted".into();
        assert!(issuer.sign(f.signed.claims.clone()).is_err());
        f.signed.claims.key_id = "key-2026-12".into();
        f.signed.claims.expires_unix = f.signed.claims.not_before_unix;
        assert!(issuer.sign(f.signed.claims).is_err());
    }
    #[test]
    fn m17_reissued_grant_identity_cannot_bypass_process_replay_ledger() {
        let f = Fixture::new();
        let issuer = GrantIssuer::new("key-2026-12".into(), f.issuer.clone()).unwrap();
        let signed = issuer.sign(f.signed.claims.clone()).unwrap();
        let ledger = ProcessLocalGrantLedger::new(8).unwrap();
        assert!(ledger.verify_and_consume(&signed, &f.expected()).is_ok());
        assert_eq!(
            ledger.verify_and_consume(&signed, &f.expected()),
            Err(GrantError::Replay)
        );
    }
    #[test]
    fn correct_signature_and_exact_scope_are_required() {
        let f = Fixture::new();
        let ok = verify_signed_grant(&f.signed, &f.expected()).unwrap();
        assert_eq!(ok.id(), "0123456789abcdef0123456789abcdef");
        assert!(!ok.control_allowed());
    }
    #[test]
    fn unsigned_tampering_and_foreign_coordinator_fail() {
        let mut f = Fixture::new();
        f.signed.claims.allow_control = true;
        assert_eq!(
            verify_signed_grant(&f.signed, &f.expected()),
            Err(GrantError::SignatureRejected)
        );
        let other = SigningKey::random(&mut OsRng);
        f.resign();
        let other_pub = other.verifying_key().to_encoded_point(false);
        let mut expected = f.expected();
        expected.coordinator_public_sec1 = other_pub.as_bytes();
        assert_eq!(
            verify_signed_grant(&f.signed, &expected),
            Err(GrantError::SignatureRejected)
        );
    }
    #[test]
    fn cross_tenant_device_subject_and_hello_reuse_fail() {
        let f = Fixture::new();
        let mut e = f.expected();
        e.tenant = "other-tenant";
        assert_eq!(
            verify_signed_grant(&f.signed, &e),
            Err(GrantError::ScopeMismatch)
        );
        let mut e = f.expected();
        e.device = "another-host";
        assert_eq!(
            verify_signed_grant(&f.signed, &e),
            Err(GrantError::ScopeMismatch)
        );
        let mut e = f.expected();
        e.technician_subject = "impostor";
        assert_eq!(
            verify_signed_grant(&f.signed, &e),
            Err(GrantError::ScopeMismatch)
        );
        let mut e = f.expected();
        e.client_hello_bytes = b"replayed hello";
        assert_eq!(
            verify_signed_grant(&f.signed, &e),
            Err(GrantError::ScopeMismatch)
        );
    }
    #[test]
    fn early_expired_oversized_and_control_elevation_fail() {
        let mut f = Fixture::new();
        let mut e = f.expected();
        e.requires_control = true;
        assert_eq!(
            verify_signed_grant(&f.signed, &e),
            Err(GrantError::ControlNotPermitted)
        );
        let mut e = f.expected();
        e.now_unix = 1_799_999_999;
        assert_eq!(
            verify_signed_grant(&f.signed, &e),
            Err(GrantError::NotValidNow)
        );
        let mut e = f.expected();
        e.now_unix = 1_800_000_120;
        assert_eq!(
            verify_signed_grant(&f.signed, &e),
            Err(GrantError::NotValidNow)
        );
        f.signed.claims.expires_unix = 1_800_000_301;
        f.resign();
        assert_eq!(
            verify_signed_grant(&f.signed, &f.expected()),
            Err(GrantError::NotValidNow)
        );
    }
    #[test]
    fn invalid_time_windows_report_not_valid_now_without_bypassing_signing_policy() {
        let mut f = Fixture::new();
        let issuer = GrantIssuer::new("key-2026-12".into(), f.issuer.clone()).unwrap();
        let initial = f.signed.claims.clone();
        // Exactly 300 seconds is still allowed (and appropriately signed).
        f.signed.claims.expires_unix = initial.not_before_unix + MAX_VALIDITY;
        assert!(issuer.sign(f.signed.claims.clone()).is_ok());
        f.resign();
        assert!(verify_signed_grant(&f.signed, &f.expected()).is_ok());

        for (not_before, expires) in [
            (initial.not_before_unix, initial.not_before_unix),
            (initial.not_before_unix + 1, initial.not_before_unix),
            (
                initial.not_before_unix,
                initial.not_before_unix + MAX_VALIDITY + 1,
            ),
            (u64::MAX, 0),
        ] {
            f.signed.claims.not_before_unix = not_before;
            f.signed.claims.expires_unix = expires;
            // The restricted issuer never signs an invalid validity period.
            assert!(issuer.sign(f.signed.claims.clone()).is_err());
            // An already-presented invalid grant is rejected as NotValidNow.
            // Simulate a forged issuance path only in this negative test.
            f.resign();
            assert_eq!(
                verify_signed_grant(&f.signed, &f.expected()),
                Err(GrantError::NotValidNow)
            );
        }

        // Malformed fields must remain Malformed regardless of the time window.
        f.signed.claims = initial;
        f.signed.claims.grant_id = "NOT_HEX".into();
        f.resign();
        assert_eq!(
            verify_signed_grant(&f.signed, &f.expected()),
            Err(GrantError::Malformed)
        );
    }

    #[test]
    fn process_local_replay_is_blocked_even_after_permissions_change() {
        let f = Fixture::new();
        let cache = ProcessLocalGrantLedger::new(1).unwrap();
        let e = f.expected();
        assert!(cache.verify_and_consume(&f.signed, &e).is_ok());
        assert_eq!(
            cache.verify_and_consume(&f.signed, &e),
            Err(GrantError::Replay)
        );
        let mut forged = f.signed.clone();
        forged.claims.grant_id = "cdef0123456789abcdef0123456789ab".into();
        // A changed grant ID without a valid coordinator signature never
        // consumes capacity and cannot bypass the one-use record.
        assert_eq!(
            cache.verify_and_consume(&forged, &e),
            Err(GrantError::SignatureRejected)
        );
        assert_eq!(
            cache.verify_and_consume(&f.signed, &e),
            Err(GrantError::Replay)
        );
    }
    #[test]
    fn malformed_signature_or_key_metadata_fails_closed() {
        let mut f = Fixture::new();
        f.signed.signature_hex = "zz".into();
        assert_eq!(
            verify_signed_grant(&f.signed, &f.expected()),
            Err(GrantError::Malformed)
        );
        let mut f = Fixture::new();
        f.signed.claims.key_id = "other-key".into();
        f.resign();
        assert_eq!(
            verify_signed_grant(&f.signed, &f.expected()),
            Err(GrantError::ScopeMismatch)
        );
        let mut f = Fixture::new();
        f.signed.claims.version = 0;
        f.resign();
        assert_eq!(
            verify_signed_grant(&f.signed, &f.expected()),
            Err(GrantError::Malformed)
        );
    }
}
