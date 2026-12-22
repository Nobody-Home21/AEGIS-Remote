//! AEGIS M10 experimental hybrid E2E security layer (NOT RFC 10024 TLS).
//! The handshake uses ephemeral NIST P-384 ECDH + ML-KEM-1024, a pinned P-384
//! ECDSA host identity, transcript-bound HKDF-SHA384, AES-256-GCM, and strict
//! per-direction replay counters. No fallback cipher suite exists.
//!
//! SECURITY LIMIT: the caller must verify the technician identity, device
//! enrollment and one-time support grant independently BEFORE admitting a
//! session. This crate cannot turn an unverified string into authorization.
//! This implementation is not audited or FIPS validated; never expose on the
//! public internet or use to bypass OS consent/UI privilege checks.
use aegis_wire::{Frame, Kind};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
    EncapsulationKey1024, MlKem1024,
};
use p384::{
    ecdh::EphemeralSecret,
    ecdsa::{
        signature::{Signer, Verifier},
        Signature, SigningKey, VerifyingKey,
    },
    PublicKey,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use zeroize::Zeroize;

pub const SUITE: &str = "AEGIS-P384-MLKEM1024-AES256GCM-HKDFSHA384-v1";
const DOMAIN: &[u8] = b"AEGIS-REMOTE-M10-HANDSHAKE-v1";
const MAX_RECORD: usize = 7 * 1024 * 1024;
const REKEY_BOUND: u64 = 1 << 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub tenant: String,
    pub endpoint: String,
    pub technician: String,
    pub grant_id: String,
}
impl Context {
    pub fn validate(&self) -> Result<(), CryptoError> {
        for field in [
            &self.tenant,
            &self.endpoint,
            &self.technician,
            &self.grant_id,
        ] {
            if field.is_empty() || field.len() > 128 || field.chars().any(char::is_control) {
                return Err(CryptoError::InvalidContext);
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientHello {
    pub version: u16,
    pub suite: String,
    pub context: Context,
    pub p384_public: Vec<u8>,
    pub kem_public: Vec<u8>,
    pub nonce: [u8; 32],
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerHello {
    pub version: u16,
    pub suite: String,
    pub context: Context,
    pub p384_public: Vec<u8>,
    pub kem_ciphertext: Vec<u8>,
    pub identity_public: Vec<u8>,
    pub nonce: [u8; 32],
    pub signature: Vec<u8>,
}
#[derive(Debug, Clone, Serialize)]
struct UnsignedServer<'a> {
    version: u16,
    suite: &'a str,
    context: &'a Context,
    p384_public: &'a [u8],
    kem_ciphertext: &'a [u8],
    identity_public: &'a [u8],
    nonce: &'a [u8; 32],
}
fn canonical_transcript(
    client: &ClientHello,
    server: &ServerHello,
) -> Result<Vec<u8>, CryptoError> {
    let unsigned = UnsignedServer {
        version: server.version,
        suite: &server.suite,
        context: &server.context,
        p384_public: &server.p384_public,
        kem_ciphertext: &server.kem_ciphertext,
        identity_public: &server.identity_public,
        nonce: &server.nonce,
    };
    let mut result = DOMAIN.to_vec();
    result.extend_from_slice(
        &serde_json::to_vec(&(client, unsigned)).map_err(|_| CryptoError::Encoding)?,
    );
    Ok(result)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidContext,
    UnsupportedSuite,
    InvalidPeerKey,
    IdentityMismatch,
    InvalidSignature,
    InvalidCiphertext,
    Encoding,
    Kdf,
    Replay,
    ExpiredKey,
}

pub struct ClientPending {
    hello: ClientHello,
    ecdh: EphemeralSecret,
    kem_dec: <MlKem1024 as Kem>::DecapsulationKey,
}
impl ClientPending {
    pub fn new(context: Context) -> Result<Self, CryptoError> {
        context.validate()?;
        let ecdh = EphemeralSecret::random(&mut OsRng);
        let (kem_dec, kem_enc) = MlKem1024::generate_keypair();
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut nonce);
        let hello = ClientHello {
            version: 1,
            suite: SUITE.into(),
            context,
            p384_public: ecdh.public_key().to_sec1_bytes().to_vec(),
            kem_public: kem_enc.to_bytes().to_vec(),
            nonce,
        };
        Ok(Self {
            hello,
            ecdh,
            kem_dec,
        })
    }
    pub fn hello(&self) -> &ClientHello {
        &self.hello
    }
    pub fn finish(
        self,
        server: &ServerHello,
        pinned_host_key: &[u8],
    ) -> Result<SessionKeys, CryptoError> {
        check_hello(&self.hello)?;
        if server.version != 1 || server.suite != SUITE || server.context != self.hello.context {
            return Err(CryptoError::UnsupportedSuite);
        }
        if server.identity_public != pinned_host_key || pinned_host_key.len() != 97 {
            return Err(CryptoError::IdentityMismatch);
        }
        if server.p384_public.len() != 97
            || server.kem_ciphertext.len() != 1568
            || server.signature.len() != 96
        {
            return Err(CryptoError::InvalidPeerKey);
        }
        let identity = VerifyingKey::from_sec1_bytes(pinned_host_key)
            .map_err(|_| CryptoError::InvalidPeerKey)?;
        let signature =
            Signature::from_slice(&server.signature).map_err(|_| CryptoError::InvalidSignature)?;
        let transcript = canonical_transcript(&self.hello, server)?;
        identity
            .verify(&transcript, &signature)
            .map_err(|_| CryptoError::InvalidSignature)?;
        let peer = PublicKey::from_sec1_bytes(&server.p384_public)
            .map_err(|_| CryptoError::InvalidPeerKey)?;
        let classical = self.ecdh.diffie_hellman(&peer);
        let ct = ml_kem::array::Array::try_from_iter(server.kem_ciphertext.iter().copied())
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        let pq = self.kem_dec.decapsulate(&ct);
        derive_session(
            &classical.raw_secret_bytes()[..],
            pq.as_slice(),
            &transcript,
            true,
        )
    }
}
fn check_hello(hello: &ClientHello) -> Result<(), CryptoError> {
    hello.context.validate()?;
    if hello.version != 1 || hello.suite != SUITE {
        return Err(CryptoError::UnsupportedSuite);
    }
    if hello.p384_public.len() != 97 || hello.kem_public.len() != 1568 || hello.nonce == [0u8; 32] {
        return Err(CryptoError::InvalidPeerKey);
    }
    Ok(())
}
/// Host identity must be provisioned and pinned by a trusted enrollment channel.
/// Do not persist SigningKey with world-readable filesystem permissions.
pub fn accept(
    client: &ClientHello,
    host_identity: &SigningKey,
) -> Result<(ServerHello, SessionKeys), CryptoError> {
    check_hello(client)?;
    let client_p384 =
        PublicKey::from_sec1_bytes(&client.p384_public).map_err(|_| CryptoError::InvalidPeerKey)?;
    let encoded = ml_kem::array::Array::try_from_iter(client.kem_public.iter().copied())
        .map_err(|_| CryptoError::InvalidPeerKey)?;
    let kem_public =
        EncapsulationKey1024::new(&encoded).map_err(|_| CryptoError::InvalidPeerKey)?;
    let (kem_ct, pq) = kem_public.encapsulate();
    let server_eph = EphemeralSecret::random(&mut OsRng);
    let shared = server_eph.diffie_hellman(&client_p384);
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let mut reply = ServerHello {
        version: 1,
        suite: SUITE.into(),
        context: client.context.clone(),
        p384_public: server_eph.public_key().to_sec1_bytes().to_vec(),
        kem_ciphertext: kem_ct.to_vec(),
        identity_public: host_identity
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        nonce,
        signature: Vec::new(),
    };
    let transcript = canonical_transcript(client, &reply)?;
    let signature: Signature = host_identity.sign(&transcript);
    reply.signature = signature.to_bytes().to_vec();
    let keys = derive_session(
        &shared.raw_secret_bytes()[..],
        pq.as_slice(),
        &transcript,
        false,
    )?;
    Ok((reply, keys))
}

/// Directional keys and strictly increasing counters, not clonable.
/// Sensitive key buffers are zeroed on drop.
pub struct SessionKeys {
    sender_key: [u8; 32],
    receiver_key: [u8; 32],
    sender_prefix: [u8; 4],
    receiver_prefix: [u8; 4],
    tx_direction: u8,
    rx_direction: u8,
    transcript_hash: [u8; 48],
    next_send: u64,
    next_receive: u64,
}
impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.sender_key.zeroize();
        self.receiver_key.zeroize();
        self.sender_prefix.zeroize();
        self.receiver_prefix.zeroize();
    }
}
fn derive_session(
    classical: &[u8],
    pq: &[u8],
    transcript: &[u8],
    client: bool,
) -> Result<SessionKeys, CryptoError> {
    if classical.len() != 48 || pq.len() != 32 {
        return Err(CryptoError::Kdf);
    }
    let digest = Sha384::digest(transcript);
    let mut transcript_hash = [0u8; 48];
    transcript_hash.copy_from_slice(&digest);
    let mut ikm = [0u8; 80];
    ikm[..48].copy_from_slice(classical);
    ikm[48..].copy_from_slice(pq);
    let hkdf = Hkdf::<Sha384>::new(Some(&transcript_hash), &ikm);
    ikm.zeroize();
    let mut material = [0u8; 72];
    hkdf.expand(b"AEGIS-M10-c2s-s2c-key-and-nonce-prefix-v1", &mut material)
        .map_err(|_| CryptoError::Kdf)?;
    let mut c2s = [0u8; 32];
    c2s.copy_from_slice(&material[..32]);
    let mut s2c = [0u8; 32];
    s2c.copy_from_slice(&material[32..64]);
    let mut cp = [0u8; 4];
    cp.copy_from_slice(&material[64..68]);
    let mut sp = [0u8; 4];
    sp.copy_from_slice(&material[68..72]);
    material.zeroize();
    let (sender_key, receiver_key, sender_prefix, receiver_prefix, tx_direction, rx_direction) =
        if client {
            (c2s, s2c, cp, sp, 1, 2)
        } else {
            (s2c, c2s, sp, cp, 2, 1)
        };
    Ok(SessionKeys {
        sender_key,
        receiver_key,
        sender_prefix,
        receiver_prefix,
        tx_direction,
        rx_direction,
        transcript_hash,
        next_send: 1,
        next_receive: 1,
    })
}
impl SessionKeys {
    fn nonce(prefix: &[u8; 4], sequence: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(prefix);
        nonce[4..].copy_from_slice(&sequence.to_be_bytes());
        nonce
    }
    fn aad(&self, direction: u8, sequence: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(57);
        aad.extend_from_slice(b"AEGIS-M10-RECORD");
        aad.extend_from_slice(&self.transcript_hash);
        aad.push(direction);
        aad.extend_from_slice(&sequence.to_be_bytes());
        aad
    }
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Frame, CryptoError> {
        if plaintext.len() > MAX_RECORD {
            return Err(CryptoError::Encoding);
        }
        if self.next_send >= REKEY_BOUND {
            return Err(CryptoError::ExpiredKey);
        }
        let sequence = self.next_send;
        let cipher = Aes256Gcm::new_from_slice(&self.sender_key).map_err(|_| CryptoError::Kdf)?;
        let nonce_bytes = Self::nonce(&self.sender_prefix, sequence);
        let mut nonce = Nonce::default();
        nonce.copy_from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &self.aad(self.tx_direction, sequence),
                },
            )
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        self.next_send += 1;
        Ok(Frame {
            kind: Kind::Encrypted,
            sequence,
            payload: ct,
        })
    }
    pub fn open(&mut self, frame: &Frame) -> Result<Vec<u8>, CryptoError> {
        if frame.kind != Kind::Encrypted
            || frame.sequence != self.next_receive
            || frame.sequence >= REKEY_BOUND
        {
            return Err(CryptoError::Replay);
        }
        if frame.payload.len() > MAX_RECORD + 16 {
            return Err(CryptoError::InvalidCiphertext);
        }
        let cipher = Aes256Gcm::new_from_slice(&self.receiver_key).map_err(|_| CryptoError::Kdf)?;
        let nonce_bytes = Self::nonce(&self.receiver_prefix, frame.sequence);
        let mut nonce = Nonce::default();
        nonce.copy_from_slice(&nonce_bytes);
        let clear = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &frame.payload,
                    aad: &self.aad(self.rx_direction, frame.sequence),
                },
            )
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        self.next_receive += 1;
        Ok(clear)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context() -> Context {
        Context {
            tenant: "lab".into(),
            endpoint: "host1".into(),
            technician: "tech1".into(),
            grant_id: "one-use-approved-grant".into(),
        }
    }
    fn pair() -> (SessionKeys, SessionKeys) {
        let identity = SigningKey::random(&mut OsRng);
        let pending = ClientPending::new(context()).unwrap();
        let (reply, server) = accept(pending.hello(), &identity).unwrap();
        let client = pending.finish(&reply, &reply.identity_public).unwrap();
        (client, server)
    }
    #[test]
    fn hybrid_key_schedule_and_bidirectional_aead() {
        let (mut client, mut server) = pair();
        let packet = client.seal(b"client request").unwrap();
        assert_eq!(server.open(&packet).unwrap(), b"client request");
        let response = server.seal(b"server response").unwrap();
        assert_eq!(client.open(&response).unwrap(), b"server response");
    }
    #[test]
    fn rejects_replays_and_modified_records() {
        let (mut client, mut server) = pair();
        let a = client.seal(b"sensitive").unwrap();
        assert_eq!(server.open(&a).unwrap(), b"sensitive");
        assert_eq!(server.open(&a), Err(CryptoError::Replay));
        let mut b = client.seal(b"next").unwrap();
        b.payload[0] ^= 0x80;
        assert_eq!(server.open(&b), Err(CryptoError::InvalidCiphertext));
    }
    #[test]
    fn handshake_rejects_identity_mismatch_and_signature_tamper() {
        let key = SigningKey::random(&mut OsRng);
        let init = ClientPending::new(context()).unwrap();
        let (response, _) = accept(init.hello(), &key).unwrap();
        assert!(matches!(
            init.finish(&response, &[1; 97]),
            Err(CryptoError::IdentityMismatch)
        ));
        let init = ClientPending::new(context()).unwrap();
        let (mut response, _) = accept(init.hello(), &key).unwrap();
        response.nonce[0] ^= 1;
        assert!(matches!(
            init.finish(&response, &response.identity_public),
            Err(CryptoError::InvalidSignature)
        ));
    }
    // Regression for ml-kem 0.3.7: its EncapsulationKey::new() performs
    // FIPS-203 public-key encoding validation; malformed peers must fail closed.
    #[test]
    fn rejects_noncanonical_ml_kem_public_key() {
        let key = SigningKey::random(&mut OsRng);
        let mut hello = ClientPending::new(context()).unwrap().hello().clone();
        hello.kem_public.fill(0xFF);
        assert!(matches!(
            accept(&hello, &key),
            Err(CryptoError::InvalidPeerKey)
        ));
    }
    #[test]
    fn enforces_explicit_suite_and_grant_binding() {
        let key = SigningKey::random(&mut OsRng);
        let init = ClientPending::new(context()).unwrap();
        let mut hello = init.hello().clone();
        hello.suite = "P384-ONLY".into();
        assert!(matches!(
            accept(&hello, &key),
            Err(CryptoError::UnsupportedSuite)
        ));
        let (mut reply, _) = accept(init.hello(), &key).unwrap();
        reply.context.grant_id = "someone-else".into();
        assert!(matches!(
            init.finish(&reply, &reply.identity_public),
            Err(CryptoError::UnsupportedSuite)
        ));
    }
}
