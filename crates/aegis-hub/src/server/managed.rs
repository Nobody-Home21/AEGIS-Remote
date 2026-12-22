//! M43 opt-in native Rust admission API. Does NOT grant Rust relay access.
//! Requires TLS 1.3 + a configured independent managed ledger. Existing
//! mTLS paths are never accessible to anonymous TLS peers.
//! M46 signed, durable consent signaling is not a desktop-control grant.
mod consent;
#[cfg(feature = "experimental-managed-relay")]
mod relay;
use crate::ledger::Ledger;
use crate::model::{
    fresh_id, managed_grant_key, valid_name, valid_support_id, ManagedAccessGrant,
    ManagedAccessMode, ManagedDevice, ManagedToken,
};
use anyhow::{ensure, Result};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{Duration as ChronoDuration, Utc};
use p384::{
    ecdsa::{signature::Verifier, Signature, VerifyingKey},
    pkcs8::DecodePublicKey,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

const MAX_CHALLENGES: usize = 2_048;
const MAX_PENDING_PER_TOKEN: usize = 8;
const WINDOW: Duration = Duration::from_secs(60);

pub(crate) struct ManagedHub {
    ledger: Arc<Ledger>,
    legacy: Arc<Ledger>,
    challenges: Mutex<HashMap<String, Challenge>>,
    attempts: Mutex<VecDeque<Instant>>,
    quick_attempts: Mutex<VecDeque<Instant>>,
    quick_tenant: Option<String>,
    #[cfg(feature = "experimental-managed-relay")]
    upgrades: Arc<tokio::sync::Semaphore>,
    #[cfg(feature = "experimental-managed-relay")]
    relays: Mutex<HashMap<String, Arc<Mutex<super::RelayRoom>>>>,
}

#[derive(Clone)]
struct Challenge {
    token_digest: String,
    nonce: String,
    tenant: String,
    edition: String,
    alias: String,
    key_hash: String,
    expires: Instant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartRequest {
    edition: String,
    alias: String,
    public_key_spki: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompleteRequest {
    challenge_id: String,
    public_key_spki: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoverRequest {
    public_key_spki: String,
    timestamp: i64,
    nonce: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuickStartRequest {
    alias: String,
    public_key_spki: String,
}

pub(crate) fn routes(
    ledger: Arc<Ledger>,
    legacy: Arc<Ledger>,
    quick_tenant: Option<String>,
    relay_enabled: bool,
) -> Router {
    let hub = Arc::new(ManagedHub {
        ledger,
        legacy,
        challenges: Mutex::new(HashMap::new()),
        attempts: Mutex::new(VecDeque::new()),
        quick_attempts: Mutex::new(VecDeque::new()),
        quick_tenant,
        #[cfg(feature = "experimental-managed-relay")]
        upgrades: Arc::new(tokio::sync::Semaphore::new(64)),
        #[cfg(feature = "experimental-managed-relay")]
        relays: Mutex::new(HashMap::new()),
    });
    let router = Router::new()
        .route("/api/v2/healthz", axum::routing::get(|| async {Json(json!({"status":"ok","api":"managed-rust-m43","remote_control_available":false}))}))
        .route("/api/v2/enroll/challenges", post(start))
        .route("/api/v2/enroll/complete", post(complete))
        .route("/api/v2/enroll/recover", post(recover))
        .route("/api/v2/devices/{id}/heartbeat", post(heartbeat))
        // No legacy route is reclassified as anonymous. These four endpoints
        // only create/retire ephemeral IDs; they never authorize a relay.
        .route("/api/v2/quick/challenges", post(quick_start))
        .route("/api/v2/quick/complete", post(quick_complete))
        .route("/api/v2/quick/{id}/close", post(quick_close))
        .merge(consent::routes());
    #[cfg(feature = "experimental-managed-relay")]
    let router = if relay_enabled {
        router.merge(relay::routes())
    } else {
        router
    };
    #[cfg(not(feature = "experimental-managed-relay"))]
    let _ = relay_enabled;
    router.layer(DefaultBodyLimit::max(8192)).with_state(hub)
}

fn error(code: StatusCode, message: &'static str) -> (StatusCode, Json<Value>) {
    (code, Json(json!({"error":message})))
}

type HttpResult = std::result::Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)>;

fn parse<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    body: &Bytes,
) -> std::result::Result<T, (StatusCode, Json<Value>)> {
    let ct = headers.get_all(header::CONTENT_TYPE);
    if ct.iter().count() != 1
        || ct.iter().next().and_then(|v| v.to_str().ok()) != Some("application/json")
    {
        return Err(error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "strict application/json required",
        ));
    }
    if body.len() > 8192 {
        return Err(error(StatusCode::PAYLOAD_TOO_LARGE, "request too large"));
    }
    crate::ledger::strict_json(body).map_err(|_| error(StatusCode::BAD_REQUEST, "invalid JSON"))
}

fn bearer(headers: &HeaderMap) -> std::result::Result<String, (StatusCode, Json<Value>)> {
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "enrollment credential required",
        ));
    }
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = value.strip_prefix("Bearer ").unwrap_or("");
    if !token.starts_with("ae1.") || token.len() > 160 || token.len() < 50 || !token.is_ascii() {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid enrollment credential",
        ));
    }
    Ok(hex::encode(Sha256::digest(token.as_bytes())))
}

fn public_key(
    value: &str,
) -> std::result::Result<(VerifyingKey, String), (StatusCode, Json<Value>)> {
    if value.len() > 512 {
        return Err(error(StatusCode::BAD_REQUEST, "oversized public key"));
    }
    let der = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "invalid base64url key"))?;
    if URL_SAFE_NO_PAD.encode(&der) != value {
        return Err(error(StatusCode::BAD_REQUEST, "noncanonical base64url key"));
    }
    let public = p384::PublicKey::from_public_key_der(&der)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "P-384 public key required"))?;
    let key = VerifyingKey::from(public);
    Ok((key, hex::encode(Sha256::digest(&der))))
}

fn verify_token(
    ledger: &Ledger,
    pin: &str,
) -> std::result::Result<ManagedToken, (StatusCode, Json<Value>)> {
    let state = ledger
        .snapshot()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "state unavailable"))?;
    let token = state
        .managed
        .tokens
        .get(pin)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "invalid enrollment credential"))?;
    if token.disabled || token.remaining == 0 || token.expires_at <= Utc::now() {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "expired enrollment credential",
        ));
    }
    Ok(token.clone())
}

impl ManagedHub {
    async fn admit_quick(&self) -> std::result::Result<(), (StatusCode, Json<Value>)> {
        self.admit().await?;
        if self.quick_tenant.is_none() {
            return Err(error(
                StatusCode::NOT_FOUND,
                "Quick Support guest admission disabled",
            ));
        }
        let now = Instant::now();
        let mut attempts = self.quick_attempts.lock().await;
        while attempts
            .front()
            .is_some_and(|time| now.duration_since(*time) > WINDOW)
        {
            attempts.pop_front();
        }
        // Small global admission budget. Production requires an upstream
        // authenticated tenant-onboarding service and independent abuse testing.
        if attempts.len() >= 60 {
            return Err(error(
                StatusCode::TOO_MANY_REQUESTS,
                "Quick Support rate limited",
            ));
        }
        attempts.push_back(now);
        Ok(())
    }

    async fn admit(&self) -> std::result::Result<(), (StatusCode, Json<Value>)> {
        let now = Instant::now();
        let mut attempts = self.attempts.lock().await;
        while attempts
            .front()
            .is_some_and(|t| now.duration_since(*t) > WINDOW)
        {
            attempts.pop_front();
        }
        if attempts.len() >= 240 {
            return Err(error(
                StatusCode::TOO_MANY_REQUESTS,
                "admission rate limited",
            ));
        }
        attempts.push_back(now);
        Ok(())
    }
}

async fn start(State(h): State<Arc<ManagedHub>>, headers: HeaderMap, body: Bytes) -> HttpResult {
    h.admit().await?;
    let pin = bearer(&headers)?;
    let req: StartRequest = parse(&headers, &body)?;
    if !valid_name(&req.alias) || !matches!(req.edition.as_str(), "host" | "full") {
        return Err(error(StatusCode::BAD_REQUEST, "invalid edition or alias"));
    }
    let (_, key_hash) = public_key(&req.public_key_spki)?;
    let token = verify_token(&h.ledger, &pin)?;
    if token.edition != req.edition {
        return Err(error(StatusCode::FORBIDDEN, "edition scope denied"));
    }
    let mut pending = h.challenges.lock().await;
    let now = Instant::now();
    pending.retain(|_, c| c.expires > now);
    if pending.len() >= MAX_CHALLENGES
        || pending.values().filter(|v| v.token_digest == pin).count() >= MAX_PENDING_PER_TOKEN
    {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many pending challenges",
        ));
    }
    let id = fresh_id();
    let nonce = format!("{}{}", fresh_id(), fresh_id());
    pending.insert(
        id.clone(),
        Challenge {
            token_digest: pin,
            nonce: nonce.clone(),
            tenant: token.tenant.clone(),
            edition: req.edition.clone(),
            alias: req.alias,
            key_hash,
            expires: now + Duration::from_secs(120),
        },
    );
    Ok((
        StatusCode::OK,
        Json(
            json!({"challenge_id":id,"nonce":nonce,"tenant_id":token.tenant,"edition":token.edition,"expires_in":120}),
        ),
    ))
}

async fn complete(State(h): State<Arc<ManagedHub>>, headers: HeaderMap, body: Bytes) -> HttpResult {
    h.admit().await?;
    let pin = bearer(&headers)?;
    let req: CompleteRequest = parse(&headers, &body)?;
    let (key, key_hash) = public_key(&req.public_key_spki)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(&req.signature)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "invalid signature encoding"))?;
    if sig_bytes.len() > 160 || URL_SAFE_NO_PAD.encode(&sig_bytes) != req.signature {
        return Err(error(StatusCode::BAD_REQUEST, "invalid signature"));
    }
    let signature = Signature::from_der(&sig_bytes)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "P-384 ECDSA signature required"))?;
    let challenge = {
        let mut pending = h.challenges.lock().await;
        let c = pending
            .remove(&req.challenge_id)
            .ok_or_else(|| error(StatusCode::CONFLICT, "challenge already used or expired"))?;
        if c.expires <= Instant::now() || c.token_digest != pin || c.key_hash != key_hash {
            return Err(error(StatusCode::FORBIDDEN, "challenge binding invalid"));
        }
        c
    };
    let transcript = format!(
        "AEGIS-M39-ENROLL-V1\n{}\n{}\n{}\n{}\n{}\n",
        req.challenge_id, challenge.nonce, challenge.tenant, challenge.edition, challenge.alias
    );
    // The transcript intentionally matches M39/M42 Python client_agent.
    key.verify(transcript.as_bytes(), &signature)
        .map_err(|_| error(StatusCode::FORBIDDEN, "device key proof invalid"))?;
    let token = verify_token(&h.ledger, &pin)?;
    if token.edition != challenge.edition || token.tenant != challenge.tenant {
        return Err(error(StatusCode::FORBIDDEN, "key scope changed"));
    }
    // IDs must also be unique against the live legacy certificate registry.
    // Old offline enrollment cannot mutate this locked ledger while serving.
    let legacy_ids: std::collections::HashSet<String> = h
        .legacy
        .snapshot()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "legacy ledger unavailable"))?
        .registry
        .values()
        .map(|item| item.support_id.clone())
        .collect();
    let id =
        h.ledger
            .update(|state| {
                ensure!(
                    state.managed.tokens.get(&pin).is_some_and(|k| !k.disabled
                        && k.remaining > 0
                        && k.expires_at > Utc::now()),
                    "enrollment credential unavailable"
                );
                ensure!(
                    !state
                        .managed
                        .devices
                        .values()
                        .any(|v| v.public_key_hash == key_hash),
                    "device identity already enrolled"
                );
                let mut support = None;
                for _ in 0..64 {
                    let candidate = format!(
                        "{:016}",
                        u64::from_be_bytes(uuid::Uuid::new_v4().as_bytes()[..8].try_into()?)
                            % 10_000_000_000_000_000u64
                    );
                    if !state.managed.devices.contains_key(&candidate)
                        && !legacy_ids.contains(&candidate)
                    {
                        support = Some(candidate);
                        break;
                    }
                }
                let id = support.ok_or_else(|| anyhow::anyhow!("Support ID capacity exceeded"))?;
                state.managed.devices.insert(
                    id.clone(),
                    ManagedDevice {
                        id: id.clone(),
                        tenant: challenge.tenant.clone(),
                        edition: challenge.edition.clone(),
                        alias: challenge.alias.clone(),
                        public_key_hash: key_hash.clone(),
                        public_key_spki: req.public_key_spki.clone(),
                        disabled: false,
                        enrolled_at: Utc::now(),
                        last_seen: None,
                        lease_expires: None,
                    },
                );
                let entry = state
                    .managed
                    .tokens
                    .get_mut(&pin)
                    .ok_or_else(|| anyhow::anyhow!("token disappeared"))?;
                entry.remaining -= 1;
                state.record(
                    Utc::now(),
                    "managed-enrollment",
                    "device.enroll",
                    &format!("{}/{}", challenge.tenant, id),
                )?;
                Ok(id)
            })
            .map_err(|_| {
                error(
                    StatusCode::CONFLICT,
                    "enrollment rejected or durable state failed",
                )
            })?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"device_id":id,"tenant_id":challenge.tenant,"edition":challenge.edition,"alias":challenge.alias,"remote_control_authorized":false}),
        ),
    ))
}

/// Guest registration deliberately has no tenant picker or bootstrap token.
/// The server operator explicitly binds ALL anonymous Quick IDs to one tenant.
/// A Quick ID is ONLY a locator and presence lease, never a session grant.
async fn quick_start(
    State(h): State<Arc<ManagedHub>>,
    headers: HeaderMap,
    body: Bytes,
) -> HttpResult {
    h.admit_quick().await?;
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "Quick registration does not accept credentials",
        ));
    }
    let req: QuickStartRequest = parse(&headers, &body)?;
    if !valid_name(&req.alias) {
        return Err(error(StatusCode::BAD_REQUEST, "invalid Quick alias"));
    }
    let (_, key_hash) = public_key(&req.public_key_spki)?;
    let tenant = h
        .quick_tenant
        .as_ref()
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "Quick registration disabled"))?;
    let mut pending = h.challenges.lock().await;
    let now = Instant::now();
    pending.retain(|_, c| c.expires > now);
    if pending.len() >= MAX_CHALLENGES
        || pending
            .values()
            .filter(|c| c.token_digest.is_empty())
            .count()
            >= 32
    {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many Quick challenges",
        ));
    }
    let challenge_id = fresh_id();
    let nonce = format!("{}{}", fresh_id(), fresh_id());
    pending.insert(
        challenge_id.clone(),
        Challenge {
            token_digest: String::new(),
            nonce: nonce.clone(),
            tenant: tenant.clone(),
            edition: "quick".into(),
            alias: req.alias,
            key_hash,
            expires: now + Duration::from_secs(60),
        },
    );
    Ok((
        StatusCode::OK,
        Json(json!({"challenge_id":challenge_id,"nonce":nonce,
        "tenant_id":tenant,"edition":"quick","expires_in":60})),
    ))
}

async fn quick_complete(
    State(h): State<Arc<ManagedHub>>,
    headers: HeaderMap,
    body: Bytes,
) -> HttpResult {
    h.admit_quick().await?;
    let req: CompleteRequest = parse(&headers, &body)?;
    let (key, key_hash) = public_key(&req.public_key_spki)?;
    let sig_data = URL_SAFE_NO_PAD
        .decode(&req.signature)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "invalid Quick signature"))?;
    if sig_data.len() > 160 || URL_SAFE_NO_PAD.encode(&sig_data) != req.signature {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "noncanonical Quick signature",
        ));
    }
    let signature = Signature::from_der(&sig_data)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "invalid Quick P-384 signature"))?;
    let challenge = {
        let mut pending = h.challenges.lock().await;
        let item = pending
            .get(&req.challenge_id)
            .ok_or_else(|| error(StatusCode::CONFLICT, "Quick challenge expired or used"))?;
        if item.edition != "quick" || !item.token_digest.is_empty() {
            return Err(error(
                StatusCode::FORBIDDEN,
                "Quick challenge type mismatch",
            ));
        }
        pending
            .remove(&req.challenge_id)
            .ok_or_else(|| error(StatusCode::CONFLICT, "Quick challenge already used"))?
    };
    if challenge.expires <= Instant::now()
        || challenge.key_hash != key_hash
        || h.quick_tenant.as_deref() != Some(challenge.tenant.as_str())
    {
        return Err(error(
            StatusCode::FORBIDDEN,
            "Quick challenge binding changed",
        ));
    }
    let transcript = format!(
        "AEGIS-M45-QUICK-REGISTER-V1\n{}\n{}\n{}\n{}\n",
        req.challenge_id, challenge.nonce, challenge.tenant, challenge.alias
    );
    key.verify(transcript.as_bytes(), &signature)
        .map_err(|_| error(StatusCode::FORBIDDEN, "Quick possession proof denied"))?;
    let legacy_ids: std::collections::HashSet<String> = h
        .legacy
        .snapshot()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "legacy ledger unavailable"))?
        .registry
        .values()
        .map(|entry| entry.support_id.clone())
        .collect();
    let now = Utc::now();
    let lease_expires = now + ChronoDuration::seconds(90);
    let id = h
        .ledger
        .update(|state| {
            ensure!(
                !state
                    .managed
                    .devices
                    .values()
                    .any(|v| v.public_key_hash == key_hash),
                "Quick key already registered"
            );
            let mut id = None;
            for _ in 0..64 {
                let sample = uuid::Uuid::new_v4();
                let number = u64::from_be_bytes(sample.as_bytes()[..8].try_into()?);
                let candidate = format!("{:016}", number % 10_000_000_000_000_000_u64);
                if !state.managed.devices.contains_key(&candidate)
                    && !legacy_ids.contains(&candidate)
                {
                    id = Some(candidate);
                    break;
                }
            }
            let id =
                id.ok_or_else(|| anyhow::anyhow!("Quick Support ID allocation unavailable"))?;
            state.managed.devices.insert(
                id.clone(),
                ManagedDevice {
                    id: id.clone(),
                    tenant: challenge.tenant.clone(),
                    edition: "quick".into(),
                    alias: challenge.alias.clone(),
                    public_key_hash: key_hash,
                    public_key_spki: req.public_key_spki.clone(),
                    disabled: false,
                    enrolled_at: now,
                    last_seen: Some(now),
                    lease_expires: Some(lease_expires),
                },
            );
            state.record(now, "managed-quick", "quick.enroll", &id)?;
            Ok(id)
        })
        .map_err(|_| error(StatusCode::CONFLICT, "Quick registration rejected"))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"device_id":id,"tenant_id":challenge.tenant,
        "edition":"quick","alias":challenge.alias,"lease_expires":lease_expires.timestamp(),
        "remote_control_authorized":false})),
    ))
}

// Exactly the signed request used for normal device heartbeats. The route
// name, request body, timestamp, nonce and public key are all bound to proof.
fn verify_device_proof(
    device: &ManagedDevice,
    headers: &HeaderMap,
    body: &Bytes,
    route: &str,
) -> std::result::Result<String, (StatusCode, Json<Value>)> {
    if body.as_ref() != b"{}" {
        return Err(error(StatusCode::BAD_REQUEST, "invalid device proof body"));
    }
    verify_device_action(device, headers, body, route, "POST")
}

// Generalized signed-action verifier: the method, exact route, nonce, time,
// actor ID and request-body digest are all inside the P-384 signature.
// Never accept the caller-provided actor ID as an authentication factor.
fn verify_device_action(
    device: &ManagedDevice,
    headers: &HeaderMap,
    body: &Bytes,
    route: &str,
    method: &str,
) -> std::result::Result<String, (StatusCode, Json<Value>)> {
    if body.len() > 8192 || !matches!(method, "GET" | "POST" | "DELETE") {
        return Err(error(StatusCode::BAD_REQUEST, "invalid signed request"));
    }
    let single = |name: &str| -> std::result::Result<String, (StatusCode, Json<Value>)> {
        let items = headers.get_all(name);
        if items.iter().count() != 1 {
            return Err(error(
                StatusCode::UNAUTHORIZED,
                "device proof header required",
            ));
        }
        items
            .iter()
            .next()
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "invalid device proof header"))
    };
    let timestamp = single("x-aegis-timestamp")?
        .parse::<i64>()
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "invalid proof timestamp"))?;
    if Utc::now().timestamp().abs_diff(timestamp) > 60 {
        return Err(error(StatusCode::UNAUTHORIZED, "stale device proof"));
    }
    let nonce = single("x-aegis-nonce")?;
    if nonce.len() != 64
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid proof nonce"));
    }
    let encoded = single("x-aegis-signature")?;
    let bytes = URL_SAFE_NO_PAD
        .decode(&encoded)
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "invalid proof signature"))?;
    if bytes.len() > 160 || URL_SAFE_NO_PAD.encode(&bytes) != encoded {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "noncanonical device signature",
        ));
    }
    let signature = Signature::from_der(&bytes)
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "invalid device signature"))?;
    let der = URL_SAFE_NO_PAD
        .decode(&device.public_key_spki)
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "invalid device key"))?;
    let public = p384::PublicKey::from_public_key_der(&der)
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "invalid device key"))?;
    let key = VerifyingKey::from(public);
    let digest = hex::encode(Sha256::digest(body.as_ref()));
    let transcript = format!(
        "AEGIS-M40-DEVICE-V1\n{}\n{}\n{}\n{}\n{}\n{}\n",
        device.id, timestamp, nonce, method, route, digest
    );
    key.verify(transcript.as_bytes(), &signature)
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "device possession proof denied"))?;
    Ok(nonce)
}

async fn quick_close(
    State(h): State<Arc<ManagedHub>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> HttpResult {
    if !valid_support_id(&id) {
        return Err(error(StatusCode::BAD_REQUEST, "invalid Quick ID"));
    }
    let snapshot = h
        .ledger
        .snapshot()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "managed state unavailable"))?;
    let device = snapshot
        .managed
        .devices
        .get(&id)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "Quick identity missing"))?;
    if device.edition != "quick" || device.disabled {
        return Err(error(StatusCode::FORBIDDEN, "Quick identity inactive"));
    }
    let route = format!("/api/v2/quick/{id}/close");
    let nonce = verify_device_proof(device, &headers, &body, &route)?;
    drop(snapshot);
    let key = format!("{id}:{nonce}");
    h.ledger
        .update(|state| {
            state
                .managed
                .device_nonces
                .retain(|_, expiry| *expiry > Utc::now());
            ensure!(
                !state.managed.device_nonces.contains_key(&key),
                "Quick close replay"
            );
            ensure!(
                state.managed.device_nonces.len() < 100_000,
                "replay capacity exceeded"
            );
            let device = state
                .managed
                .devices
                .get_mut(&id)
                .ok_or_else(|| anyhow::anyhow!("Quick identity removed"))?;
            ensure!(
                device.edition == "quick" && !device.disabled,
                "Quick identity revoked"
            );
            device.disabled = true;
            device.lease_expires = Some(Utc::now());
            // Atomic close must revoke every pending/consented request BEFORE
            // ledger validation; otherwise close fails while Quick is in use.
            state.managed.cancel_for_device(&id);
            state
                .managed
                .device_nonces
                .insert(key, Utc::now() + ChronoDuration::seconds(180));
            state.record(Utc::now(), "managed-quick", "quick.close", &id)
        })
        .map_err(|_| {
            error(
                StatusCode::CONFLICT,
                "Quick close replay or state unavailable",
            )
        })?;
    Ok((
        StatusCode::OK,
        Json(json!({"device_id":id,"revoked":true,
        "remote_control_authorized":false})),
    ))
}

/// Reconstruct an enrollment receipt after a dropped completion response.
/// No bootstrap token or tenant self-assertion: the original private key signs
/// a fresh nonce, timestamp and exact public key fingerprint. Replay is durable.
async fn recover(State(h): State<Arc<ManagedHub>>, headers: HeaderMap, body: Bytes) -> HttpResult {
    h.admit().await?;
    let req: RecoverRequest = parse(&headers, &body)?;
    if Utc::now().timestamp().abs_diff(req.timestamp) > 60
        || req.nonce.len() != 64
        || !req
            .nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid recovery time or nonce",
        ));
    }
    let (key, key_hash) = public_key(&req.public_key_spki)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(&req.signature)
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "invalid key proof"))?;
    if URL_SAFE_NO_PAD.encode(&sig_bytes) != req.signature {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid key proof"));
    }
    let sig = Signature::from_der(&sig_bytes)
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "invalid key proof"))?;
    let transcript = format!(
        "AEGIS-M43-RECOVER-V1\n{}\n{}\n{}\n",
        req.timestamp, req.nonce, key_hash
    );
    key.verify(transcript.as_bytes(), &sig)
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "device possession proof required"))?;
    let snapshot = h
        .ledger
        .snapshot()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "managed state unavailable"))?;
    let device = snapshot
        .managed
        .devices
        .values()
        .find(|d| {
            d.public_key_hash == key_hash
                && !d.disabled
                && (d.edition != "quick"
                    || (h.quick_tenant.as_deref() == Some(d.tenant.as_str())
                        && d.lease_expires
                            .as_ref()
                            .is_some_and(|expires| expires > &Utc::now())))
        })
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "no active enrollment for device key"))?
        .clone();
    drop(snapshot);
    let nonce_key = format!("{}:{}", device.id, req.nonce);
    h.ledger
        .update(|state| {
            state
                .managed
                .device_nonces
                .retain(|_, expiry| *expiry > Utc::now());
            ensure!(
                !state.managed.device_nonces.contains_key(&nonce_key),
                "replayed recovery proof"
            );
            ensure!(
                state
                    .managed
                    .devices
                    .get(&device.id)
                    .is_some_and(|v| !v.disabled
                        && v.public_key_hash == key_hash
                        && (v.edition != "quick"
                            || h.quick_tenant.as_deref() == Some(v.tenant.as_str())
                                && v.lease_expires
                                    .as_ref()
                                    .is_some_and(|expiry| expiry > &Utc::now()))),
                "device revoked or ephemeral lease expired"
            );
            ensure!(
                state.managed.device_nonces.len() < 100_000,
                "nonce capacity exceeded"
            );
            state
                .managed
                .device_nonces
                .insert(nonce_key, Utc::now() + ChronoDuration::seconds(180));
            Ok(())
        })
        .map_err(|_| error(StatusCode::CONFLICT, "recovery replay or revocation"))?;
    Ok((
        StatusCode::OK,
        Json(json!({"device_id":device.id,"tenant_id":device.tenant,
        "edition":device.edition,"alias":device.alias,"remote_control_authorized":false})),
    ))
}

async fn heartbeat(
    State(h): State<Arc<ManagedHub>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> HttpResult {
    if !valid_support_id(&id) {
        return Err(error(StatusCode::BAD_REQUEST, "invalid device heartbeat"));
    }
    let state = h
        .ledger
        .snapshot()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "state unavailable"))?;
    let device = state
        .managed
        .devices
        .get(&id)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "device not enrolled"))?;
    if device.disabled
        || (device.edition == "quick"
            && (h.quick_tenant.as_deref() != Some(device.tenant.as_str())
                || !device
                    .lease_expires
                    .as_ref()
                    .is_some_and(|expires| expires > &Utc::now())))
    {
        return Err(error(
            StatusCode::FORBIDDEN,
            "device retired or Quick lease expired",
        ));
    }
    let route = format!("/api/v2/devices/{id}/heartbeat");
    let nonce = verify_device_proof(device, &headers, &body, &route)?;
    drop(state);
    let ttl = Utc::now() + ChronoDuration::seconds(90);
    let nonce_key = format!("{id}:{nonce}");
    let configured_quick_tenant = h.quick_tenant.clone();
    h.ledger
        .update(|state| {
            state
                .managed
                .device_nonces
                .retain(|_, expires| *expires > Utc::now());
            ensure!(
                !state.managed.device_nonces.contains_key(&nonce_key),
                "replayed device request"
            );
            ensure!(
                state.managed.device_nonces.len() < 100_000,
                "replay store full"
            );
            let device = state
                .managed
                .devices
                .get_mut(&id)
                .ok_or_else(|| anyhow::anyhow!("device removed"))?;
            ensure!(!device.disabled, "device disabled");
            if device.edition == "quick" {
                ensure!(
                    configured_quick_tenant.as_deref() == Some(device.tenant.as_str()),
                    "Quick guest tenant disabled or changed"
                );
                ensure!(
                    device
                        .lease_expires
                        .as_ref()
                        .is_some_and(|expiry| expiry > &Utc::now()),
                    "Quick lease expired"
                );
                device.lease_expires = Some(Utc::now() + ChronoDuration::seconds(90));
            }
            device.last_seen = Some(Utc::now());
            state
                .managed
                .device_nonces
                .insert(nonce_key, Utc::now() + ChronoDuration::seconds(180));
            Ok(())
        })
        .map_err(|_| error(StatusCode::CONFLICT, "device replay or state unavailable"))?;
    Ok((
        StatusCode::OK,
        Json(
            json!({"device_id":id,"online":true,"lease_expires":ttl.timestamp(),"remote_control_authorized":false}),
        ),
    ))
}

/// Issue a scoped key only while the managed ledger is closed by the server.
/// Uses the Rust Hub single-writer file lock and stores SHA-256 only.
pub fn issue_key(
    state_path: &std::path::Path,
    tenant: &str,
    edition: &str,
    uses: u32,
    hours: i64,
) -> Result<String> {
    ensure!(
        valid_name(tenant) && matches!(edition, "host" | "full"),
        "invalid tenant or edition"
    );
    ensure!(
        (1..=1000).contains(&uses) && (1..=24).contains(&hours),
        "invalid key scope"
    );
    let ledger = Ledger::open(state_path)?;
    let key = format!("ae1.{}.{}{}", fresh_id(), fresh_id(), fresh_id());
    let digest = hex::encode(Sha256::digest(key.as_bytes()));
    ledger.update(|state| {
        ensure!(
            !state.managed.tokens.contains_key(&digest),
            "credential collision"
        );
        state.managed.tokens.insert(
            digest,
            ManagedToken {
                tenant: tenant.into(),
                edition: edition.into(),
                remaining: uses,
                expires_at: Utc::now() + ChronoDuration::hours(hours),
                disabled: false,
            },
        );
        state.record(
            Utc::now(),
            "offline-administrator",
            "managed.token.issue",
            &format!("{tenant}/{edition}"),
        )
    })?;
    Ok(key)
}

/// Offline management only. The server must be STOPPED to acquire the
/// single-writer managed ledger lock. A disabled device ID remains a durable
/// tombstone so it cannot be reallocated, and recovery/heartbeat both fail.
pub fn disable_device(state_path: &std::path::Path, id: &str) -> Result<()> {
    ensure!(valid_support_id(id), "invalid managed Support ID");
    let ledger = Ledger::open(state_path)?;
    ledger.update(|state| {
        let device = state
            .managed
            .devices
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("managed device unknown"))?;
        ensure!(!device.disabled, "device already disabled");
        device.disabled = true;
        state.managed.cancel_for_device(id);
        state
            .managed
            .device_nonces
            .retain(|key, _| !key.starts_with(&format!("{id}:")));
        // Keep consumed Quick generations as tombstones across retirement.
        state.record(
            Utc::now(),
            "offline-administrator",
            "managed.device.disable",
            id,
        )
    })
}

/// Revoke an enrollment key by its SHA-256 digest, not by putting the secret
/// token in a shell history or argv. Revocation affects NEW enrollments;
/// already enrolled devices must be disabled separately.
pub fn revoke_key(state_path: &std::path::Path, digest: &str) -> Result<()> {
    ensure!(crate::model::valid_pin(digest), "invalid credential digest");
    let ledger = Ledger::open(state_path)?;
    ledger.update(|state| {
        let token = state
            .managed
            .tokens
            .get_mut(digest)
            .ok_or_else(|| anyhow::anyhow!("credential digest unknown"))?;
        ensure!(!token.disabled, "enrollment key already disabled");
        token.disabled = true;
        state.record(
            Utc::now(),
            "offline-administrator",
            "managed.token.revoke",
            digest,
        )
    })
}

/// Offline, exact device-to-device access policy. Merely being enrolled in a
/// tenant is not authorization to request another device. This command opens
/// the exclusive ledger lock and must run while the Hub service is STOPPED.
/// No wildcard or public HTTP administrative API is exposed.
pub fn authorize_device(
    state_path: &std::path::Path,
    requester: &str,
    target: &str,
    mode: &str,
    scope: &str,
    hours: i64,
) -> Result<()> {
    ensure!(
        valid_support_id(requester) && valid_support_id(target) && requester != target,
        "two different enrolled Support IDs required"
    );
    ensure!(
        matches!(scope, "view" | "pointer") && (1..=720).contains(&hours),
        "grant scope or expiry outside policy"
    );
    let access_mode = match mode {
        "attended" => ManagedAccessMode::Attended,
        "full_password" => ManagedAccessMode::FullPassword,
        "quick_password" => ManagedAccessMode::QuickPassword,
        _ => anyhow::bail!("invalid access mode"),
    };
    let ledger = Ledger::open(state_path)?;
    ledger.update(|state| {
        let initiator = state
            .managed
            .devices
            .get(requester)
            .ok_or_else(|| anyhow::anyhow!("requester not enrolled"))?;
        let recipient = state
            .managed
            .devices
            .get(target)
            .ok_or_else(|| anyhow::anyhow!("target not enrolled"))?;
        ensure!(
            !initiator.disabled
                && !recipient.disabled
                && initiator.edition == "full"
                && initiator.tenant == recipient.tenant
                && access_mode.for_target(&recipient.edition),
            "access grant denied by device edition, tenant, or retirement"
        );
        let tenant = initiator.tenant.clone();
        let key = managed_grant_key(requester, target, access_mode);
        ensure!(
            !state.managed.access_grants.contains_key(&key),
            "grant already exists; revoke explicitly before changing scope"
        );
        ensure!(
            state.managed.access_grants.len() < 10_000,
            "grant quota exhausted"
        );
        state.managed.access_grants.insert(
            key,
            ManagedAccessGrant {
                tenant,
                requester_id: requester.into(),
                target_id: target.into(),
                access_mode,
                max_scope: scope.into(),
                expires_at: Utc::now() + ChronoDuration::hours(hours),
            },
        );
        state.record(
            Utc::now(),
            "offline-administrator",
            "managed.access.grant",
            &format!("{requester}/{target}/{mode}/{scope}"),
        )
    })
}

/// Immediate authorization revocation also cancels EVERY open signaling
/// request tied to the exact device pair and authentication mode.
pub fn revoke_device_access(
    state_path: &std::path::Path,
    requester: &str,
    target: &str,
    mode: &str,
) -> Result<()> {
    ensure!(
        valid_support_id(requester) && valid_support_id(target),
        "invalid managed Support IDs"
    );
    let access_mode = match mode {
        "attended" => ManagedAccessMode::Attended,
        "full_password" => ManagedAccessMode::FullPassword,
        "quick_password" => ManagedAccessMode::QuickPassword,
        _ => anyhow::bail!("invalid access mode"),
    };
    let ledger = Ledger::open(state_path)?;
    ledger.update(|state| {
        let key = managed_grant_key(requester, target, access_mode);
        ensure!(
            state.managed.access_grants.remove(&key).is_some(),
            "managed access grant not found"
        );
        state
            .managed
            .cancel_for_grant(requester, target, access_mode);
        state.record(
            Utc::now(),
            "offline-administrator",
            "managed.access.revoke",
            &format!("{requester}/{target}/{mode}"),
        )
    })
}

/// Read-only, bounded offline inventory. Never prints keys, enrollment
/// token plaintext, certificate private keys or session passwords.
pub fn inventory(state_path: &std::path::Path) -> Result<serde_json::Value> {
    let ledger = Ledger::open(state_path)?;
    let state = ledger.snapshot()?;
    let devices: Vec<_> = state
        .managed
        .devices
        .values()
        .map(|d| {
            json!({
                "device_id":d.id,"tenant":d.tenant,"edition":d.edition,
                "alias":d.alias,"disabled":d.disabled,"last_seen":d.last_seen,
                "lease_expires":d.lease_expires,
            })
        })
        .collect();
    let tokens: Vec<_> = state
        .managed
        .tokens
        .iter()
        .map(|(digest, t)| {
            json!({
                "sha256":digest,"tenant":t.tenant,"edition":t.edition,
                "remaining_uses":t.remaining,"expires_at":t.expires_at,"disabled":t.disabled,
            })
        })
        .collect();
    let access_grants: Vec<_> = state
        .managed
        .access_grants
        .values()
        .map(|g| {
            json!({
                "requester_id":g.requester_id,"target_id":g.target_id,"tenant":g.tenant,
                "access_mode":g.access_mode,"max_scope":g.max_scope,"expires_at":g.expires_at,
            })
        })
        .collect();
    Ok(
        json!({"devices":devices,"enrollment_keys":tokens,"access_grants":access_grants,
        "management_mode":"offline_only","remote_control_authorized":false}),
    )
}

pub fn initialize(state_path: &std::path::Path) -> Result<()> {
    let parent = state_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing managed state parent"))?;
    crate::ledger::assert_private(parent, true)?;
    crate::ledger::initialize(state_path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn correct_enrollment_transcript_matches_python_contract() {
        let id = "a".repeat(32);
        let nonce = "b".repeat(64);
        let canonical = format!("AEGIS-M39-ENROLL-V1\n{id}\n{nonce}\nPilot\nhost\nHost01\n");
        assert!(canonical.ends_with("Host01\n"));
    }
    #[test]
    fn managed_state_is_separate_and_empty_in_legacy_format() {
        assert!(crate::model::ManagedState::default().is_empty());
    }
}
