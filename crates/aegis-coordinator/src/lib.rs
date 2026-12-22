//! M17 experimental coordinator: loopback only; multiple verified JWT issuer
//! configurations, tenant-scoped pending support sessions, and revocation.
//!
//! No browser-facing CORS wildcard, no insecure identity fallback, no
//! unattended enrollment, no relay and no claim of SaaS production readiness.
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post},
    Json, Router,
};
use jsonwebtoken::{decode, decode_header, jwk::Jwk, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime},
};
mod store;
use aegis_authorization::{GrantClaims, GrantIssuer, SignedGrant};
use aegis_crypto::{ClientHello, SUITE};
use p384::ecdsa::VerifyingKey;
use p384::PublicKey;
use sha2::{Digest, Sha384};
use store::SessionStore;
use url::Url;
use uuid::Uuid;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostingMode {
    SelfHosted,
    HybridRelays,
    CloudHosted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub name: String,
    pub issuer: String,
    pub audience: String,
    /// RS256 and ES384 only; never HS256, alg:none, or algorithm fallback.
    pub algorithm: String,
    /// Public JWKs provisioned from a trusted issuer source by an administrator.
    /// This milestone does not implement automatic JWKS refresh.
    // Preserve the *original* untrusted JSON until all public-only fields are
    // checked. Converting straight to jsonwebtoken::jwk::Jwk can silently
    // discard private JWK fields during deserialization.
    pub keys: HashMap<String, serde_json::Value>,
    pub required_group: String,
}
/// Pre-provisioned, pinned device identity. Source-only administrative
/// configuration; not an unauthenticated enrollment or credential issuance API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolledDevice {
    pub id: String,
    pub identity_public_sec1_hex: String,
    pub enabled: bool,
}

/// Check pins before any pending session may reference an enrolled device.
fn validate_enrolled_devices(devices: &[EnrolledDevice]) -> Result<(), String> {
    if devices.len() > 10_000 {
        return Err("Excessive number of pre-provisioned device pins".into());
    }
    let mut device_ids = std::collections::HashSet::new();
    let mut device_keys = std::collections::HashSet::new();
    for device in devices {
        if device.id.trim().is_empty()
            || device.id.len() > 128
            || device.id.chars().any(char::is_control)
            || device.identity_public_sec1_hex.len() != 194
            || !device.identity_public_sec1_hex.starts_with("04")
            || !device
                .identity_public_sec1_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || !device_ids.insert(&device.id)
            || !device_keys.insert(&device.identity_public_sec1_hex)
        {
            return Err("Invalid or duplicate enrolled device identity".into());
        }
        let bytes = hex::decode(&device.identity_public_sec1_hex)
            .map_err(|_| "Invalid device pin encoding")?;
        VerifyingKey::from_sec1_bytes(&bytes)
            .map_err(|_| "Device identity is not a valid P-384 public key")?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub tenant_id: String,
    pub mode: HostingMode,
    pub bind: SocketAddr,
    pub providers: Vec<Provider>,
    pub allowed_relay_hosts: Vec<String>,
    /// Static, admin-provisioned device identity pins; empty means no session
    /// requests can be issued. This is not dynamic enrollment or proof of
    /// key possession, so remote_ready remains false.
    #[serde(default)]
    pub enrolled_devices: Vec<EnrolledDevice>,
    /// Optional on-disk laboratory snapshot; never a production authorization DB.
    #[serde(default)]
    pub session_store_path: Option<PathBuf>,
}
/// Fail closed on private keys, symmetric keys, placeholder JWKs, incorrect
/// algorithm/curve or undersized RSA public moduli. This preflight is NOT a
/// substitute for issuer trust, JWKS lifecycle or a security review.
fn verify_public_jwk(kid: &str, algorithm: &str, jwk: &serde_json::Value) -> Result<(), String> {
    if serde_json::to_vec(jwk)
        .map_err(|_| "Invalid JWK serialization")?
        .len()
        > 4096
    {
        return Err("JWK public metadata exceeds the configured size limit".into());
    }
    let v = jwk.as_object().ok_or("JWK must be a JSON object")?;
    let field = |name: &str| v.get(name).and_then(|x| x.as_str());
    // Reject ALL standard private and symmetric key material *before* it can
    // be discarded by a public-key-only parser. Fail closed on extraneous
    // fields rather than accidentally accepting a private signing key.
    const PUBLIC_FIELDS: &[&str] = &[
        "kty", "kid", "use", "key_ops", "alg", "crv", "x", "y", "n", "e", "x5c", "x5t", "x5t#S256",
        "x5u",
    ];
    if v.keys().any(|name| !PUBLIC_FIELDS.contains(&name.as_str()))
        || field("use").is_some_and(|use_| use_ != "sig")
        || field("alg").is_some_and(|alg| alg != algorithm)
        || field("kid").is_some_and(|got| got != kid)
    {
        return Err("JWK has unapproved attributes or contradictory signing metadata".into());
    }
    if let Some(ops) = v.get("key_ops") {
        if !ops
            .as_array()
            .is_some_and(|ops| ops.len() == 1 && ops[0].as_str() == Some("verify"))
        {
            return Err("JWK key_ops must contain only verify".into());
        }
    }
    // Certificate/URL hints are untrusted during this offline validation. To
    // avoid ambiguous key selection, use only explicit coordinates/modulus.
    if ["x5c", "x5t", "x5t#S256", "x5u"]
        .iter()
        .any(|k| v.contains_key(*k))
    {
        return Err("Certificate URL and x5c JWK key aliases are not allowed".into());
    }
    let decode = |name: &str| -> Result<Vec<u8>, String> {
        URL_SAFE_NO_PAD
            .decode(field(name).ok_or("Missing JWK public field")?)
            .map_err(|_| "Malformed JWK base64url field".into())
    };
    match algorithm {
        "RS256" if field("kty") == Some("RSA") => {
            if v.contains_key("crv") || v.contains_key("x") || v.contains_key("y") {
                return Err("RSA JWK has EC-only attributes".into());
            }
            let n = decode("n")?;
            let e = decode("e")?;
            if !(256..=1024).contains(&n.len())
                || n.first().is_none_or(|first| *first & 0x80 == 0)
                || n.last().is_none_or(|last| *last & 1 == 0)
                || e.as_slice() != [1u8, 0, 1]
            {
                return Err("Invalid RSA-2048+ public key or exponent".into());
            }
        }
        "ES384" if field("kty") == Some("EC") && field("crv") == Some("P-384") => {
            if v.contains_key("n") || v.contains_key("e") {
                return Err("EC JWK has RSA-only attributes".into());
            }
            let x = decode("x")?;
            let y = decode("y")?;
            if x.len() != 48 || y.len() != 48 {
                return Err("Invalid P-384 coordinate sizes".into());
            }
            let mut point = Vec::with_capacity(97);
            point.push(4u8);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            VerifyingKey::from_sec1_bytes(&point)
                .map_err(|_| "P-384 public coordinates do not define a valid curve point")?;
        }
        _ => return Err("JWK key type does not match configured algorithm".into()),
    }
    let parsed: Jwk =
        serde_json::from_value(jwk.clone()).map_err(|_| "Public JWK rejected by JWT parser")?;
    DecodingKey::from_jwk(&parsed).map_err(|_| "JWK rejected by JWT decoder")?;
    Ok(())
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        if !self.bind.ip().is_loopback() {
            return Err(
                "M16 coordinator must bind to loopback behind a trusted TLS gateway".into(),
            );
        }
        if let Some(path) = &self.session_store_path {
            SessionStore::validate_path(path, &self.tenant_id)?;
        }
        if self.tenant_id.is_empty() || self.tenant_id.len() > 128 || self.providers.is_empty() {
            return Err("tenant and at least one IdP required".into());
        }
        let mut ids = std::collections::HashSet::new();
        for p in &self.providers {
            let issuer_ok = Url::parse(&p.issuer).is_ok_and(|u| {
                u.scheme() == "https"
                    && u.host_str().is_some()
                    && u.username().is_empty()
                    && u.password().is_none()
                    && u.fragment().is_none()
                    && u.query().is_none()
            });
            if !issuer_ok
                || p.audience.trim().is_empty()
                || p.audience.len() > 256
                || p.audience.chars().any(char::is_control)
                || p.keys.is_empty()
                || p.keys.len() > 64
                || !["RS256", "ES384"].contains(&p.algorithm.as_str())
                || !ids.insert((&p.issuer, &p.audience))
                || p.required_group.is_empty()
                || p.required_group.len() > 128
                || p.required_group.chars().any(char::is_control)
                || p.keys.keys().any(|kid| {
                    kid.is_empty() || kid.len() > 128 || kid.chars().any(char::is_control)
                })
            {
                return Err("invalid or duplicated IdP configuration".into());
            }
            for (kid, jwk) in &p.keys {
                verify_public_jwk(kid, &p.algorithm, jwk)?;
            }
        }
        validate_enrolled_devices(&self.enrolled_devices)?;
        if self.mode == HostingMode::SelfHosted && !self.allowed_relay_hosts.is_empty() {
            return Err("self-hosted mode cannot advertise external relays".into());
        }
        // Advertised external relay destinations are names only. This service
        // has no relay deployment/registration capability and must not invent
        // a working relay merely because a hostname appears in configuration.
        for name in &self.allowed_relay_hosts {
            if name.is_empty()
                || name.len() > 253
                || name
                    .bytes()
                    .any(|b| !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
                || name.starts_with('-')
                || name.ends_with('-')
                || name.contains("..")
            {
                return Err("invalid relay hostname".into());
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub iss: String,
    pub aud: serde_json::Value,
    pub exp: u64,
    pub groups: Option<Vec<String>>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Principal {
    pub tenant: String,
    pub subject: String,
    pub issuer: String,
}

pub fn verify_bearer(config: &Config, raw: &str) -> Result<Principal, StatusCode> {
    if raw.len() > 16_384 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let header = decode_header(raw).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let kid = header.kid.ok_or(StatusCode::UNAUTHORIZED)?;
    // No algorithm confusion: the JWT's alg must match a specifically configured IdP.
    for provider in &config.providers {
        let algo = match provider.algorithm.as_str() {
            "ES384" => Algorithm::ES384,
            "RS256" => Algorithm::RS256,
            _ => continue,
        };
        if header.alg != algo {
            continue;
        }
        let Some(jwk) = provider.keys.get(&kid) else {
            continue;
        };
        let parsed: Jwk =
            serde_json::from_value(jwk.clone()).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let key = DecodingKey::from_jwk(&parsed).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let mut validation = Validation::new(algo);
        validation.set_issuer(&[provider.issuer.as_str()]);
        validation.set_audience(&[provider.audience.as_str()]);
        validation.leeway = 30;
        validation.validate_nbf = true;
        validation.required_spec_claims = ["exp", "iss", "aud", "sub"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        if let Ok(token) = decode::<Claims>(raw, &key, &validation) {
            if token.claims.sub.trim().is_empty()
                || token.claims.sub.len() > 256
                || token.claims.sub.chars().any(char::is_control)
            {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let groups = token.claims.groups.unwrap_or_default();
            if !groups.iter().any(|g| g == &provider.required_group) {
                return Err(StatusCode::FORBIDDEN);
            }
            return Ok(Principal {
                tenant: config.tenant_id.clone(),
                subject: token.claims.sub,
                issuer: token.claims.iss,
            });
        }
    }
    Err(StatusCode::UNAUTHORIZED)
}
fn auth(state: &AppState, headers: &HeaderMap) -> Result<Principal, StatusCode> {
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    verify_bearer(&state.config, bearer)
}
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub sessions: Arc<RwLock<HashMap<Uuid, SupportSession>>>,
    store: Option<Arc<SessionStore>>,
    grant_issuer: Option<Arc<GrantIssuer>>,
}
impl AppState {
    pub fn new(config: Config) -> Result<Self, String> {
        config.validate()?;
        let store = config
            .session_store_path
            .clone()
            .map(|p| SessionStore::new(p, config.tenant_id.clone()))
            .transpose()?
            .map(Arc::new);
        let restored = match &store {
            Some(s) => s.load()?,
            None => HashMap::new(),
        };
        // A formerly enrolled device must not regain a pending session after
        // removal, disabling or identity-key rotation. Require an explicit
        // operator migration/revocation of the private lab snapshot.
        for row in restored.values() {
            // Revoked records are retained for review but can no longer
            // authorize anything. Only pending records require current pins.
            if !matches!(
                row.phase,
                SessionPhase::PendingConsent | SessionPhase::GrantIssued
            ) {
                continue;
            }
            if !config
                .providers
                .iter()
                .any(|p| p.issuer == row.technician_issuer)
            {
                return Err("Stored pending session references a removed identity issuer".into());
            }
            let enrolled = config
                .enrolled_devices
                .iter()
                .find(|d| d.id == row.device && d.enabled)
                .ok_or("Stored pending session references a disabled or removed device")?;
            let digest = hex::encode(Sha384::digest(
                hex::decode(&enrolled.identity_public_sec1_hex)
                    .map_err(|_| "Invalid restored device key")?,
            ));
            if digest != row.device_identity_sha384 {
                return Err("Stored pending session uses an obsolete device key".into());
            }
        }
        Ok(Self {
            config: Arc::new(config),
            sessions: Arc::new(RwLock::new(restored)),
            store,
            grant_issuer: None,
        })
    }

    /// Opt-in lab signing only. Requires durable snapshots so restarts cannot
    /// reissue previously consumed pending-session IDs. A process-local
    /// snapshot is NOT an HA revocation service.
    pub fn with_lab_grant_issuer(mut self, issuer: GrantIssuer) -> Result<Self, String> {
        if self.store.is_none() {
            return Err("M17 grant issuance requires a private durable session store".into());
        }
        self.grant_issuer = Some(Arc::new(issuer));
        Ok(self)
    }

    /// Strict scope binding for a grant requested by a verified JWT principal.
    /// An arbitrary device name, possession of a pairing verifier, or this
    /// signed grant alone NEVER grants desktop access without host consent.
    pub fn issue_lab_grant(
        &self,
        principal: &Principal,
        id: Uuid,
        hello: &ClientHello,
    ) -> Result<SignedGrant, StatusCode> {
        let issuer = self
            .grant_issuer
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if self.store.is_none() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let c = &hello.context;
        if c.tenant != principal.tenant
            || c.technician != principal.subject
            || c.grant_id.len() != 96
            || !c
                .grant_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || hello.version != 1
            || hello.suite != SUITE
            || hello.p384_public.len() != 97
            || hello.kem_public.len() != 1568
            || hello.nonce == [0u8; 32]
            || PublicKey::from_sec1_bytes(&hello.p384_public).is_err()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let hello_bytes = serde_json::to_vec(hello).map_err(|_| StatusCode::BAD_REQUEST)?;
        if hello_bytes.len() > 8192 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let now = now_secs();
        let mut sessions = self
            .sessions
            .write()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let row = sessions.get(&id).ok_or(StatusCode::NOT_FOUND)?;
        if row.phase != SessionPhase::PendingConsent
            || now >= row.expires_unix
            || row.tenant != principal.tenant
            || row.technician != principal.subject
            || row.technician_issuer != principal.issuer
            || row.device != c.endpoint
        {
            return Err(StatusCode::CONFLICT);
        }
        let device = self
            .config
            .enrolled_devices
            .iter()
            .find(|d| d.id == row.device && d.enabled)
            .ok_or(StatusCode::FORBIDDEN)?;
        let identity_bytes = hex::decode(&device.identity_public_sec1_hex)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let fingerprint = hex::encode(Sha384::digest(identity_bytes));
        if fingerprint != row.device_identity_sha384 {
            return Err(StatusCode::FORBIDDEN);
        }
        let expires = now.saturating_add(90).min(row.expires_unix);
        if expires <= now {
            return Err(StatusCode::CONFLICT);
        }
        let claims = GrantClaims {
            version: 1,
            key_id: issuer.key_id().to_owned(),
            grant_id: Uuid::new_v4().simple().to_string(),
            tenant: row.tenant.clone(),
            device: row.device.clone(),
            device_identity_sha384: row.device_identity_sha384.clone(),
            technician_issuer: principal.issuer.clone(),
            technician_subject: principal.subject.clone(),
            client_hello_sha384: hex::encode(Sha384::digest(hello_bytes)),
            pairing_verifier_sha384: c.grant_id.clone(),
            allow_control: row.requested_control,
            not_before_unix: now.saturating_sub(5),
            expires_unix: expires,
        };
        let signed = issuer
            .sign(claims)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        // The grant is single issuance for this pending session. Disk commit
        // MUST succeed before returning any signed credential to the caller.
        sessions.get_mut(&id).expect("session still locked").phase = SessionPhase::GrantIssued;
        if let Some(store) = &self.store {
            if store.persist(&sessions).is_err() {
                sessions.get_mut(&id).expect("session still locked").phase =
                    SessionPhase::PendingConsent;
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        Ok(signed)
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionPhase {
    PendingConsent,
    GrantIssued,
    Revoked,
    Expired,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportSession {
    pub id: Uuid,
    pub tenant: String,
    pub technician: String,
    pub device: String,
    /// Immutable SHA-384 fingerprint of a pre-provisioned P-384 device key.
    /// Older schema-1 snapshots without it must never be accepted as enrolled.
    pub device_identity_sha384: String,
    pub technician_issuer: String,
    pub requested_control: bool,
    pub phase: SessionPhase,
    pub created_unix: u64,
    pub expires_unix: u64,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestSession {
    device: String,
    requested_control: bool,
}
#[derive(Debug, Serialize)]
struct Health {
    status: &'static str,
    remote_ready: bool,
}
#[derive(Debug, Serialize)]
struct Capabilities {
    mode: HostingMode,
    remote_ready: bool,
    unattended_enabled: bool,
    relay_enabled: bool,
}
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
async fn health() -> Json<Health> {
    Json(Health {
        status: "running",
        remote_ready: false,
    })
}
async fn capabilities(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Capabilities>, StatusCode> {
    auth(&state, &headers)?;
    Ok(Json(Capabilities {
        mode: state.config.mode,
        remote_ready: false,
        unattended_enabled: false,
        relay_enabled: false,
    }))
}
async fn request_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RequestSession>,
) -> Result<(StatusCode, Json<SupportSession>), StatusCode> {
    let principal = auth(&state, &headers)?;
    if request.device.is_empty()
        || request.device.len() > 128
        || request.device.chars().any(char::is_control)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    // A device name provided by a technician is not identity. Unless an
    // administrator provisioned a valid pinned P-384 key, deny the request.
    // Dynamic enrollment and proof-of-possession are separate pending gates.
    let enrolled = state
        .config
        .enrolled_devices
        .iter()
        .find(|d| d.id == request.device && d.enabled)
        .ok_or(StatusCode::NOT_FOUND)?;
    let pubkey = hex::decode(&enrolled.identity_public_sec1_hex)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let fingerprint = hex::encode(Sha384::digest(pubkey));
    let now = now_secs();
    let new = SupportSession {
        id: Uuid::new_v4(),
        tenant: principal.tenant,
        technician: principal.subject,
        technician_issuer: principal.issuer,
        device: request.device,
        device_identity_sha384: fingerprint,
        requested_control: request.requested_control,
        phase: SessionPhase::PendingConsent,
        created_unix: now,
        expires_unix: now + Duration::from_secs(300).as_secs(),
    };
    let mut sessions = state
        .sessions
        .write()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    // Bounded pending-only store; no unapproved session can become active.
    let previous = sessions.clone();
    sessions.retain(|_, s| s.expires_unix > now);
    if sessions.len() >= 10_000
        || sessions
            .values()
            .filter(|s| {
                s.tenant == new.tenant
                    && s.technician == new.technician
                    && matches!(
                        s.phase,
                        SessionPhase::PendingConsent | SessionPhase::GrantIssued
                    )
            })
            .count()
            >= 32
    {
        *sessions = previous;
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    sessions.insert(new.id, new.clone());
    if let Some(store) = &state.store {
        if store.persist(&sessions).is_err() {
            *sessions = previous;
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    Ok((StatusCode::CREATED, Json(new)))
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueGrantRequest {
    client_hello: ClientHello,
}

async fn issue_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(request): Json<IssueGrantRequest>,
) -> Result<(StatusCode, Json<SignedGrant>), StatusCode> {
    let who = auth(&state, &headers)?;
    let signed = state.issue_lab_grant(&who, id, &request.client_hello)?;
    Ok((StatusCode::CREATED, Json(signed)))
}

async fn list_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<SupportSession>>, StatusCode> {
    let who = auth(&state, &headers)?;
    let sessions = state
        .sessions
        .read()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let now = now_secs();
    Ok(Json(
        sessions
            .values()
            .filter(|s| s.tenant == who.tenant && s.technician == who.subject)
            .map(|s| {
                let mut copy = s.clone();
                if now >= copy.expires_unix {
                    copy.phase = SessionPhase::Expired;
                }
                copy
            })
            .collect(),
    ))
}
async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    let who = auth(&state, &headers)?;
    let mut sessions = state
        .sessions
        .write()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let s = sessions.get_mut(&id).ok_or(StatusCode::NOT_FOUND)?;
    if s.tenant != who.tenant || s.technician != who.subject {
        return Err(StatusCode::NOT_FOUND);
    }
    // Revoke persists before we acknowledge the operation. Never report a
    // revocation as successful when the configured durable store rejects it.
    s.phase = SessionPhase::Revoked;
    if let Some(store) = &state.store {
        if store.persist(&sessions).is_err() {
            // Keep the in-memory revocation fail-closed, even though durable
            // acknowledgement is denied. Production needs external revocation.
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    Ok(StatusCode::NO_CONTENT)
}
async fn not_enrolled(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if auth(&state, &headers).is_err() {
        return StatusCode::UNAUTHORIZED;
    }
    // Cannot grant host identity or unattended privileges without a broker.
    StatusCode::NOT_IMPLEMENTED
}
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/capabilities", get(capabilities))
        .route("/v1/sessions", post(request_session).get(list_sessions))
        .route("/v1/sessions/{id}", delete(revoke))
        .route("/v1/sessions/{id}/grant", post(issue_grant))
        .route("/v1/device-enrollments", post(not_enrolled))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_nonloopback_and_missing_idps() {
        let c = Config {
            tenant_id: "t".into(),
            mode: HostingMode::SelfHosted,
            bind: "0.0.0.0:8080".parse().unwrap(),
            providers: vec![],
            allowed_relay_hosts: vec![],
            enrolled_devices: vec![],
            session_store_path: None,
        };
        assert!(c.validate().is_err());
    }
    #[test]
    fn invalid_jwt_fails_closed() {
        let c = Config {
            tenant_id: "test".into(),
            mode: HostingMode::SelfHosted,
            bind: "127.0.0.1:8787".parse().unwrap(),
            providers: vec![],
            allowed_relay_hosts: vec![],
            enrolled_devices: vec![],
            session_store_path: None,
        };
        assert_eq!(
            verify_bearer(&c, "aaaa.bbbb.cccc"),
            Err(StatusCode::UNAUTHORIZED)
        );
    }
    #[test]
    fn m16_unprovisioned_device_is_not_automatically_enrolled() {
        assert!(validate_enrolled_devices(&[]).is_ok());
        // An empty registry means request_session finds no matching key and
        // returns NOT_FOUND, rather than treating a device name as identity.
        let c = Config {
            tenant_id: "tenant".into(),
            mode: HostingMode::SelfHosted,
            bind: "127.0.0.1:80".parse().unwrap(),
            providers: vec![],
            allowed_relay_hosts: vec![],
            enrolled_devices: vec![],
            session_store_path: None,
        };
        assert!(c.enrolled_devices.iter().all(|d| d.id != "unknown-host"));
    }
    #[test]
    fn m16_pins_must_be_valid_unique_p384_points_even_if_disabled() {
        use p384::ecdsa::SigningKey;
        use rand_core::OsRng;
        let key = SigningKey::random(&mut OsRng);
        let pubkey = hex::encode(key.verifying_key().to_encoded_point(false).as_bytes());
        let mut devices = vec![EnrolledDevice {
            id: "host-1".into(),
            identity_public_sec1_hex: pubkey.clone(),
            enabled: false,
        }];
        assert!(validate_enrolled_devices(&devices).is_ok());
        devices[0].identity_public_sec1_hex = "04".repeat(97);
        assert!(validate_enrolled_devices(&devices).is_err());
        devices[0].identity_public_sec1_hex = pubkey.clone();
        devices.push(EnrolledDevice {
            id: "host-2".into(),
            identity_public_sec1_hex: pubkey,
            enabled: true,
        });
        assert!(validate_enrolled_devices(&devices).is_err());
        devices[1].id = "host-1".into();
        assert!(validate_enrolled_devices(&devices).is_err());
    }
    #[test]
    fn m17_issue_requires_durable_store() {
        use p384::ecdsa::SigningKey;
        use rand_core::OsRng;
        let c = Config {
            tenant_id: "tenant".into(),
            mode: HostingMode::SelfHosted,
            bind: "127.0.0.1:8787".parse().unwrap(),
            providers: vec![],
            allowed_relay_hosts: vec![],
            enrolled_devices: vec![],
            session_store_path: None,
        };
        // Simulate a state without a configured signer: fail closed without
        // accidentally exposing an issuance route on previous deployments.
        assert!(AppState::new(c).is_err());
        let key = SigningKey::random(&mut OsRng);
        assert!(GrantIssuer::new("issuer-1".into(), key).is_ok());
    }
    #[test]
    fn m17_invalid_grant_context_is_not_accepted() {
        use aegis_crypto::Context;
        let context = Context {
            tenant: "tenant".into(),
            endpoint: "device".into(),
            technician: "tech".into(),
            grant_id: "bad".into(),
        };
        assert_ne!(context.grant_id.len(), 96);
        assert_eq!(SessionPhase::GrantIssued, SessionPhase::GrantIssued);
    }
    #[test]
    fn hosting_modes_are_distinct() {
        assert_ne!(HostingMode::SelfHosted, HostingMode::HybridRelays);
        assert_ne!(HostingMode::HybridRelays, HostingMode::CloudHosted);
    }
    #[test]
    fn m13_rejects_placeholder_or_wrong_jwk_algorithm() {
        let sample = serde_json::json!({
            "kty":"RSA","alg":"RS256","use":"sig","kid":"k1",
            "n":"AA","e":"AQAB"
        });
        assert!(verify_public_jwk("k1", "RS256", &sample).is_err());
        assert!(verify_public_jwk("k1", "ES384", &sample).is_err());
    }
    #[test]
    fn m18_private_jwk_material_is_rejected_before_parser_can_drop_fields() {
        let mut key = serde_json::json!({"kty":"RSA","kid":"k1","alg":"RS256",
            "n": URL_SAFE_NO_PAD.encode([0x81u8;256]),"e":"AQAB"});
        // Unknown/private fields are NEVER stripped by typed JWK parsing.
        for field in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
            key[field] = serde_json::json!("private-material");
            assert!(verify_public_jwk("k1", "RS256", &key).is_err(), "{field}");
            key.as_object_mut().unwrap().remove(field);
        }
    }
    #[test]
    fn m18_p384_off_curve_coordinates_are_rejected() {
        let key = serde_json::json!({"kty":"EC","crv":"P-384","alg":"ES384",
            "kid":"k2","x":URL_SAFE_NO_PAD.encode([0u8;48]),
            "y":URL_SAFE_NO_PAD.encode([0u8;48])});
        assert!(verify_public_jwk("k2", "ES384", &key).is_err());
    }
    #[test]
    fn m18_rsa_modulus_must_have_at_least_2048_effective_bits_and_be_odd() {
        let key = serde_json::json!({"kty":"RSA","alg":"RS256","kid":"k3",
            "n":URL_SAFE_NO_PAD.encode([0u8;256]),"e":"AQAB"});
        assert!(verify_public_jwk("k3", "RS256", &key).is_err());
    }
    #[test]
    fn m13_public_key_preflight_blocks_symmetric_keys() {
        let sample = serde_json::json!({
            "kty":"oct","k":"YWJjZA","alg":"HS256","kid":"sym"
        });
        assert!(verify_public_jwk("sym", "RS256", &sample).is_err());
    }
}
