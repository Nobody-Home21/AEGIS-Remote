//! Ephemeral native Quick Support enrollment over the real Rust Hub TLS socket.
//! No bootstrap token, persisted identity key, unattended execution or relay
//! authorization. The Hub must explicitly enable anonymous Quick admission.
use crate::managed_client::{http_client, recover_by_private_key, verified_origin};
use crate::model::{fresh_id, valid_name, valid_support_id};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use p384::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    pkcs8::EncodePublicKey,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

pub struct QuickIdentity {
    signing: SigningKey,
    origin: String,
    ca_file: PathBuf,
    pub device_id: String,
    pub tenant_id: String,
    pub alias: String,
}

fn verify_reply(value: &Value, alias: &str) -> Result<(String, String)> {
    let id = value["device_id"].as_str().context("Quick ID missing")?;
    let tenant = value["tenant_id"]
        .as_str()
        .context("Quick tenant missing")?;
    ensure!(
        valid_support_id(id) && valid_name(tenant),
        "invalid Quick registration identity"
    );
    ensure!(
        value["edition"].as_str() == Some("quick") && value["alias"].as_str() == Some(alias),
        "Quick registration response mismatch"
    );
    ensure!(
        value["remote_control_authorized"].as_bool() == Some(false),
        "unexpected Quick relay authorization"
    );
    Ok((id.to_owned(), tenant.to_owned()))
}

impl QuickIdentity {
    /// All sensitive key material remains in this Rust object's process memory.
    /// A new Quick process always creates a different key and Support ID.
    pub async fn register(server_url: &str, ca_file: &Path, alias: &str) -> Result<Self> {
        ensure!(valid_name(alias), "invalid Quick alias");
        let origin = verified_origin(server_url)?;
        let http = http_client(ca_file)?;
        let signing = SigningKey::random(&mut p384::elliptic_curve::rand_core::OsRng);
        let public = p384::PublicKey::from(signing.verifying_key());
        let der = public.to_public_key_der()?;
        let spki = URL_SAFE_NO_PAD.encode(der.as_bytes());
        let response = http
            .post(format!("{origin}/api/v2/quick/challenges"))
            .json(&json!({"alias":alias,"public_key_spki":spki}))
            .send()
            .await?;
        ensure!(
            response.status().is_success(),
            "Quick guest admission disabled or denied: {}",
            response.status()
        );
        let body = response.bytes().await?;
        ensure!(body.len() <= 4096, "oversized Quick challenge");
        let challenge: Value = serde_json::from_slice(&body)?;
        let id = challenge["challenge_id"]
            .as_str()
            .context("Quick challenge ID missing")?;
        let nonce = challenge["nonce"]
            .as_str()
            .context("Quick challenge nonce missing")?;
        let tenant = challenge["tenant_id"]
            .as_str()
            .context("Quick tenant missing")?;
        ensure!(
            crate::model::valid_request_id(id)
                && nonce.len() == 64
                && nonce
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && valid_name(tenant)
                && challenge["edition"].as_str() == Some("quick"),
            "invalid Quick admission challenge"
        );
        let transcript = format!("AEGIS-M45-QUICK-REGISTER-V1\n{id}\n{nonce}\n{tenant}\n{alias}\n");
        let signature: Signature = signing.sign(transcript.as_bytes());
        let answer = http
            .post(format!("{origin}/api/v2/quick/complete"))
            .json(&json!({"challenge_id":id,"public_key_spki":spki,
            "signature":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())}))
            .send()
            .await;
        let receipt = match answer {
            Ok(response) if response.status().is_success() => {
                let body = response.bytes().await?;
                ensure!(body.len() <= 4096, "oversized Quick enrollment receipt");
                serde_json::from_slice::<Value>(&body)?
            }
            _ => recover_by_private_key(&http, &origin, &signing)
                .await?
                .context("Quick enrollment failed or response lost; no active receipt")?,
        };
        let (device_id, tenant_id) = verify_reply(&receipt, alias)?;
        ensure!(tenant_id == tenant, "Quick registration tenant changed");
        Ok(Self {
            signing,
            origin,
            ca_file: ca_file.to_owned(),
            device_id,
            tenant_id,
            alias: alias.into(),
        })
    }

    /// This method is only a signed-control-plane assertion. It cannot grant
    /// desktop control; the encrypted media channel must independently check
    /// the exact session, technician identity, scope and current code proof.
    pub async fn report_local_quick_password(
        &self,
        gate: &mut QuickCodeGate,
        request_id: &str,
        candidate: &str,
    ) -> Result<Value> {
        ensure!(
            crate::model::valid_request_id(request_id),
            "invalid Quick request ID"
        );
        let valid = gate.verify_local(candidate, request_id)?;
        let route = format!("/api/v2/sessions/{request_id}/password-decision");
        let data = serde_json::to_vec(&json!({"valid":valid,"generation":gate.generation()}))?;
        self.signed_action(reqwest::Method::POST, &route, &data)
            .await
    }

    /// Signed request polling; no password or private key appears on the wire.
    pub async fn pending_password_requests(&self) -> Result<Value> {
        self.signed_action(reqwest::Method::GET, "/api/v2/sessions/pending", b"")
            .await
    }

    async fn signed_action(
        &self,
        method: reqwest::Method,
        route: &str,
        payload: &[u8],
    ) -> Result<Value> {
        ensure!(
            route.starts_with("/api/v2/")
                && route.len() < 150
                && !route.contains('?')
                && !route.contains('#')
                && payload.len() < 1024,
            "invalid Quick signed action"
        );
        let timestamp = Utc::now().timestamp();
        let nonce = format!("{}{}", fresh_id(), fresh_id());
        let digest = hex::encode(Sha256::digest(payload));
        let transcript = format!(
            "AEGIS-M40-DEVICE-V1\n{}\n{timestamp}\n{nonce}\n{}\n{route}\n{digest}\n",
            self.device_id,
            method.as_str()
        );
        let signature: Signature = self.signing.sign(transcript.as_bytes());
        let http = http_client(&self.ca_file)?;
        let mut request = http
            .request(method.clone(), format!("{}{route}", self.origin))
            .header("x-aegis-device-id", &self.device_id)
            .header("x-aegis-timestamp", timestamp.to_string())
            .header("x-aegis-nonce", nonce)
            .header(
                "x-aegis-signature",
                URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
            );
        if method == reqwest::Method::POST {
            request = request.header(reqwest::header::CONTENT_TYPE, "application/json");
        }
        let response = request.body(payload.to_vec()).send().await?;
        ensure!(
            response.status().is_success(),
            "Quick signed request rejected: {}",
            response.status()
        );
        let bytes = response.bytes().await?;
        ensure!(bytes.len() <= 16_384, "oversized Quick signed response");
        let reply: Value = serde_json::from_slice(&bytes)?;
        if !reply["device_id"].is_null() {
            ensure!(
                reply["device_id"].as_str() == Some(self.device_id.as_str()),
                "Quick identity mismatch"
            );
        }
        ensure!(
            reply["remote_control_authorized"].as_bool() != Some(true),
            "unexpected native Quick relay authorization"
        );
        Ok(reply)
    }

    async fn signed_request(&self, route: &str) -> Result<Value> {
        self.signed_action(reqwest::Method::POST, route, b"{}")
            .await
    }

    /// Renew a finite guest lease; an expired lease cannot be resurrected.
    pub async fn heartbeat(&self) -> Result<i64> {
        let route = format!("/api/v2/devices/{}/heartbeat", self.device_id);
        let reply = self.signed_request(&route).await?;
        let lease = reply["lease_expires"]
            .as_i64()
            .context("Quick lease acknowledgement missing")?;
        ensure!(
            lease > Utc::now().timestamp(),
            "Quick presence lease already expired"
        );
        Ok(lease)
    }

    /// Best-effort when the process exits normally. A crash is contained by
    /// server-side lease expiry; there is no persistent Quick reconnect key.
    pub async fn close(self) -> Result<()> {
        let route = format!("/api/v2/quick/{}/close", self.device_id);
        let result = self.signed_request(&route).await?;
        ensure!(
            result["revoked"].as_bool() == Some(true),
            "Quick closure not acknowledged"
        );
        Ok(())
    }
}

/// The portable client never sends its random display code to the Hub.
/// The code is locally verified with bounded attempts, consumed once, and
/// rotated only after the authenticated native session worker reports end.
/// The stored secret is process-only, and zeroized on consumption or drop.
pub struct QuickCodeGate {
    secret: Zeroizing<String>,
    generation: u64,
    failed: u8,
    blocked_until: Option<Instant>,
    active_request: Option<String>,
}
impl QuickCodeGate {
    pub fn new(secret: String) -> Result<Self> {
        ensure!(
            secret.len() == 20
                && secret
                    .bytes()
                    .all(|b| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(&b)),
            "Quick display code must be 20 characters from the approved alphabet"
        );
        Ok(Self {
            secret: Zeroizing::new(secret),
            generation: 1,
            failed: 0,
            blocked_until: None,
            active_request: None,
        })
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn display(&self) -> Option<&str> {
        if self.active_request.is_some() {
            None
        } else {
            Some(self.secret.as_str())
        }
    }
    pub fn verify_local(&mut self, candidate: &str, request_id: &str) -> Result<bool> {
        ensure!(
            crate::model::valid_request_id(request_id),
            "invalid Quick request binding"
        );
        ensure!(self.active_request.is_none(), "Quick code already consumed");
        ensure!(
            !self.blocked_until.is_some_and(|time| Instant::now() < time),
            "Quick code locked after repeated failed attempts"
        );
        // Compare exactly 20 bytes, even for an invalid-length guess, without
        // leaking the first mismatching character. The code has 100 bits of
        // entropy, so no offline password stretching is needed for this case.
        let guessed = candidate.as_bytes();
        let saved = self.secret.as_bytes();
        let mut diff = u8::from(guessed.len() != 20);
        for (i, &expected) in saved.iter().enumerate().take(20) {
            diff |= guessed.get(i).copied().unwrap_or(0) ^ expected;
        }
        if diff != 0 {
            self.failed = self.failed.saturating_add(1);
            if self.failed >= 5 {
                self.blocked_until = Some(Instant::now() + Duration::from_secs(300));
            }
            return Ok(false);
        }
        self.secret.zeroize();
        self.active_request = Some(request_id.to_owned());
        self.failed = 0;
        Ok(true)
    }
    /// An explicit local reset invalidates the displayed code and advances
    /// its generation. It is forbidden while a password has been consumed by
    /// an active request; only end_and_rotate may reset after that event.
    pub fn reset_manual(&mut self, next: String) -> Result<()> {
        ensure!(
            self.active_request.is_none(),
            "cannot reset code during an active Quick request"
        );
        let generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("Quick generation exhausted"))?;
        let replacement = Self::new(next)?;
        self.secret.zeroize();
        self.secret = replacement.secret;
        self.generation = generation;
        self.failed = 0;
        self.blocked_until = None;
        Ok(())
    }

    pub fn end_and_rotate(&mut self, request_id: &str, next: String) -> Result<()> {
        ensure!(
            self.active_request.as_deref() == Some(request_id),
            "only the active Quick request may trigger a password rotation"
        );
        let next_generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("Quick generation exhausted"))?;
        let replacement = Self::new(next)?;
        self.secret.zeroize();
        self.secret = replacement.secret;
        self.generation = next_generation;
        self.failed = 0;
        self.blocked_until = None;
        self.active_request = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_quick_password_consumption_and_rotation() {
        // Excludes ambiguous I and O; generate a valid 20-symbol code.
        let first = "ABCDEFGHJKLMNPQRSTUV".to_owned();
        let mut gate = QuickCodeGate::new(first.clone()).expect("valid Quick code");
        assert_eq!(gate.generation(), 1);
        let id = "a".repeat(32);
        assert!(!gate.verify_local("WRONG", &id).expect("wrong code"));
        assert!(gate.verify_local(&first, &id).expect("correct code"));
        assert!(gate.display().is_none());
        assert!(gate.verify_local(&first, &id).is_err());
        gate.end_and_rotate(&id, "ABCDEFGHJKLMNPQRSTVW".into())
            .expect("after session end");
        assert_eq!(gate.generation(), 2);
        assert!(gate.display().is_some());
        gate.reset_manual("ABCDEFGHJKLMNPQRSTVX".into())
            .expect("manual reset when idle");
        assert_eq!(gate.generation(), 3);
        let id2 = "b".repeat(32);
        assert!(gate
            .verify_local("ABCDEFGHJKLMNPQRSTVX", &id2)
            .expect("new code"));
        assert!(
            gate.reset_manual("ABCDEFGHJKLMNPQRSTVY".into()).is_err(),
            "active password cannot be silently reset"
        );
    }
    #[test]
    fn client_registration_is_not_a_relay_grant() {
        let sample = json!({"device_id":"1234567890123456","tenant_id":"Pilot",
            "edition":"quick","alias":"Quick01","remote_control_authorized":false});
        assert!(verify_reply(&sample, "Quick01").is_ok());
        assert!(verify_reply(&sample, "Different").is_err());
        let mut tampered = sample.clone();
        tampered["remote_control_authorized"] = json!(true);
        assert!(verify_reply(&tampered, "Quick01").is_err());
    }
}
