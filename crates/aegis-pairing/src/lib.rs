//! M14 shared Rust proof-of-possession codec for the *experimental* attended lab.
//!
//! A public verifier may route a request, but MUST NOT authorize it. The host
//! checks a one-use HMAC of the *signed* ephemeral handshake under the secret
//! that was handed to the locally consenting user. Proofs travel only through
//! encrypted authenticated records after host-pin verification and AEAD key
//! confirmation. This is NOT PAKE, identity enrollment, MFA or production auth.

use aegis_crypto::{ClientHello, ServerHello};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairError {
    InvalidCode,
    Encoding,
}

pub fn valid_code(secret: &str) -> bool {
    secret.len() == 64 && secret.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Public hello routing only. Codes are canonicalized so case does not change
/// their meaning. M14 uses a new domain tag: M13 clients cannot connect.
/// Relay scope includes the approved request and requesting technician.
/// The public routing value is independent of the personal credential.
pub fn personal_scope(
    id: &str,
    technician: &str,
    web: bool,
    pointer: bool,
) -> Result<String, PairError> {
    if id.len() != 32 || !valid_code(technician) || !id.bytes().all(|v| v.is_ascii_hexdigit()) {
        return Err(PairError::InvalidCode);
    }
    Ok(format!(
        "personal:{}:{}:{id}:{technician}",
        if web { "web" } else { "full" },
        if pointer { "pointer" } else { "view" }
    ))
}

pub fn personal_route(host: &[u8]) -> String {
    // Public routing data is independent of the password and its derived key.
    let mut h = Sha384::new();
    h.update(b"AEGIS-PERSONAL-HOST-V1\0");
    h.update(host);
    hex::encode(h.finalize())
}

pub fn pairing_verifier(secret: &str) -> String {
    let mut hash = Sha384::new();
    hash.update(b"AEGIS-M14-GRANT-VERIFIER-v2");
    for byte in secret.bytes() {
        hash.update([byte.to_ascii_lowercase()]);
    }
    hex::encode(hash.finalize())
}

/// Domain-separated digest of both serialized handshake messages, including
/// the host's signature, client ephemeral keys, public verifier and nonces.
pub fn handshake_binding(
    client: &ClientHello,
    server: &ServerHello,
) -> Result<[u8; 48], PairError> {
    let transcript = serde_json::to_vec(&(client, server)).map_err(|_| PairError::Encoding)?;
    let mut hash = Sha384::new();
    hash.update(b"AEGIS-M14-ATTESTED-TRANSCRIPT-v2");
    hash.update((transcript.len() as u32).to_be_bytes());
    hash.update(transcript);
    let mut out = [0u8; 48];
    out.copy_from_slice(&hash.finalize());
    Ok(out)
}

/// 48-byte secret proof. The raw code is hex-encoded random 256-bit input;
/// decoding and HMAC intermediates are cleared using Zeroizing on drop.
pub fn pairing_proof(secret: &str, transcript: &[u8; 48]) -> Result<[u8; 48], PairError> {
    if !valid_code(secret) {
        return Err(PairError::InvalidCode);
    }
    let key = Zeroizing::new(hex::decode(secret).map_err(|_| PairError::InvalidCode)?);
    if key.len() != 32 {
        return Err(PairError::InvalidCode);
    }
    let mut mac =
        <Hmac<Sha384> as Mac>::new_from_slice(&key).map_err(|_| PairError::InvalidCode)?;
    mac.update(b"AEGIS-M14-LAB-PAIRING-PROOF-v1");
    mac.update(transcript);
    let mut out = [0u8; 48];
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

/// A device owner issues one random capability for one public host key.
/// The encoded capability is exchanged out of band. It never goes in Hub JSON.
pub fn access_key(support: &str, host_sec1: &[u8], seed: &[u8; 32]) -> Zeroizing<String> {
    use std::fmt::Write;
    let mut out = Zeroizing::new(format!(
        "A36.{support}.{}.",
        hex::encode(sha2::Sha256::digest(host_sec1))
    ));
    for b in seed {
        write!(&mut *out, "{b:02x}").expect("string write");
    }
    out
}

/// Both sides must independently calculate this pair-specific secret.
/// The new connection still requires key confirmation and a transcript proof.
pub fn preapproved_secret(
    capability: &str,
    support: &str,
    host_sec1: &[u8],
    technician: &str,
    session: &str,
    web: bool,
    pointer: bool,
) -> Result<String, PairError> {
    let mut fields = capability.split('.');
    if fields.next() != Some("A36")
        || fields.next() != Some(support)
        || support.len() != 16
        || !support.bytes().all(|x| x.is_ascii_digit())
        || host_sec1.len() != 97
        || host_sec1[0] != 4
        || fields.next() != Some(hex::encode(sha2::Sha256::digest(host_sec1)).as_str())
        || !valid_code(technician)
        || session.len() != 32
        || !session.bytes().all(|x| x.is_ascii_hexdigit())
    {
        return Err(PairError::InvalidCode);
    }
    let encoded = fields.next().ok_or(PairError::InvalidCode)?;
    if !valid_code(encoded) || fields.next().is_some() {
        return Err(PairError::InvalidCode);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(encoded, &mut seed[..]).map_err(|_| PairError::InvalidCode)?;
    let mut mac = Hmac::<Sha384>::new_from_slice(&seed[..]).map_err(|_| PairError::InvalidCode)?;
    mac.update(b"AEGIS-M36-PREAPPROVED-SESSION-1\0");
    mac.update(support.as_bytes());
    mac.update(host_sec1);
    mac.update(technician.as_bytes());
    mac.update(session.as_bytes());
    mac.update(&[web as u8, pointer as u8]);
    let key = Zeroizing::new(<[u8; 48]>::from(mac.finalize().into_bytes()));
    Ok(hex::encode(&key[..32]))
}

#[cfg(test)]
#[test]
fn capability_checks_pin_device_actor_session_channel_and_scope() {
    let mut host = [1u8; 97];
    host[0] = 4;
    let id = "1234567890123456";
    let secret = access_key(id, &host, &[7; 32]);
    let derive = |h: &[u8], dev: &str, t: &str, s: &str, w, p| {
        preapproved_secret(&secret, dev, h, t, s, w, p)
    };
    let t = "a".repeat(64);
    let s = "c".repeat(32);
    let baseline = derive(&host, id, &t, &s, true, false).unwrap();
    assert!(valid_code(&baseline));
    assert_ne!(baseline, derive(&host, id, &t, &s, false, false).unwrap());
    assert_ne!(baseline, derive(&host, id, &t, &s, true, true).unwrap());
    assert_ne!(
        baseline,
        derive(&host, id, &"b".repeat(64), &s, true, false).unwrap()
    );
    assert_ne!(
        baseline,
        derive(&host, id, &t, &"d".repeat(32), true, false).unwrap()
    );
    assert!(derive(&host, "1234567890123457", &t, &s, true, false).is_err());
    host[96] ^= 1;
    assert!(derive(&host, id, &t, &s, true, false).is_err());
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_crypto::{Context, SUITE};
    fn pair(counter: u8) -> (ClientHello, ServerHello) {
        let context = Context {
            tenant: "lab".into(),
            endpoint: "device".into(),
            technician: "operator".into(),
            grant_id: "a".repeat(96),
        };
        let client = ClientHello {
            version: 1,
            suite: SUITE.into(),
            context: context.clone(),
            p384_public: vec![4; 97],
            kem_public: vec![counter; 1568],
            nonce: [counter; 32],
        };
        let server = ServerHello {
            version: 1,
            suite: SUITE.into(),
            context,
            p384_public: vec![4; 97],
            kem_ciphertext: vec![counter; 1568],
            identity_public: vec![4; 97],
            nonce: [counter; 32],
            signature: vec![counter; 96],
        };
        (client, server)
    }
    #[test]
    fn full_width_cryptographic_code_is_required() {
        assert!(valid_code(&"ca".repeat(32)));
        for bad in ["", "1234", "zzzz", "g1", "aa\n", "1234567890"] {
            assert!(pairing_proof(bad, &[0; 48]).is_err());
        }
    }
    #[test]
    fn secret_and_transcript_both_required_to_match() {
        let code = "ab".repeat(32);
        let (client, server) = pair(1);
        let first = handshake_binding(&client, &server).unwrap();
        let (client2, server2) = pair(2);
        let second = handshake_binding(&client2, &server2).unwrap();
        assert_ne!(first, second);
        assert_ne!(
            pairing_proof(&code, &first).unwrap(),
            pairing_proof(&code, &second).unwrap()
        );
        assert_ne!(
            pairing_proof(&code, &first).unwrap(),
            pairing_proof(&"cd".repeat(32), &first).unwrap()
        );
    }
    #[test]
    fn public_verifier_is_not_a_usable_code() {
        let code = "ba".repeat(32);
        let verifier = pairing_verifier(&code);
        assert_eq!(verifier.len(), 96);
        assert_ne!(verifier, code);
        assert!(!valid_code(&verifier));
        assert!(pairing_proof(&verifier, &[0; 48]).is_err());
    }
    #[test]
    fn m14_public_verifier_is_hex_case_independent() {
        let lower = "ab".repeat(32);
        let upper = lower.to_ascii_uppercase();
        assert_eq!(pairing_verifier(&lower), pairing_verifier(&upper));
        assert_eq!(pairing_verifier(&lower),
            "d4f920aecf309e90827290bf64d815003605727117a51e27c70b6efda24cf93bb0e82b7edc890f7986f3f003c2810d1a");
    }
    #[test]
    fn hmac_sha384_known_answer_vector() {
        let binding = std::array::from_fn(|i| i as u8);
        let calculated = pairing_proof(&"ab".repeat(32), &binding).unwrap();
        assert_eq!(hex::encode(calculated),
            "b98c24646ce81cb76b21280b02db97fe7b42193079a60d78c55532831105db5ffd3d22885658101df4501bf0542606b3");
    }
}
