//! TLS 1.3 Hub: legacy relay remains client-certificate-only; opt-in v2
//! enrollment APIs use verified device-key possession and scoped admission.
//! TLS peer identity comes exclusively from the verified connection, never an
//! HTTP header. A Hub transport approval is NOT a desktop capture/input grant.
#[cfg(feature = "attended-assist")]
mod assist;
mod edge;
pub mod identity;
pub mod managed;
mod shield;
mod team_api;
mod traffic;
mod web;
use crate::ledger::{private_read, Ledger};
use crate::model::{
    attended_fingerprint, fresh_id, valid_request_id, valid_support_id, AuditEvent, Enrollment,
    Session, SessionPhase, APPROVED_SECONDS, MAX_REQUESTS, MAX_SESSIONS, PENDING_SECONDS,
    PRESENCE_SECONDS,
};
use crate::pki::{certificate_spki, ServerConfig};
use anyhow::{Context, Result};
use axum::body::{Body, Bytes};
use axum::extract::{
    ws::{Message, WebSocket, WebSocketUpgrade},
    DefaultBodyLimit, Path, State,
};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, Instant};
pub use team_api::serve_team;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Mutex, Semaphore};
use tokio_rustls::rustls::{self, server::WebPkiClientVerifier, RootCertStore};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
struct ClientFingerprint(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerRole {
    Host,
    Technician,
}

// Each endpoint owns its own receive queue. Never broadcast ciphertext back
// to its sender. Backpressure suspends the reader without dropping a record.
struct RelayEnd {
    peer: mpsc::Sender<Message>,
    pong: mpsc::Sender<Message>,
    receive: mpsc::Receiver<Message>,
}

struct RelayRoom {
    created: Instant,
    host: Option<RelayEnd>,
    technician: Option<RelayEnd>,
    ready: watch::Sender<bool>,
    stop: watch::Sender<bool>,
}

impl RelayRoom {
    fn new() -> Self {
        let (to_host, host_rx) = mpsc::channel(16);
        let (to_tech, tech_rx) = mpsc::channel(16);
        let host = RelayEnd {
            peer: to_tech.clone(),
            pong: to_host.clone(),
            receive: host_rx,
        };
        let technician = RelayEnd {
            peer: to_host,
            pong: to_tech,
            receive: tech_rx,
        };
        let (ready, _) = watch::channel(false);
        let (stop, _) = watch::channel(false);
        Self {
            created: Instant::now(),
            host: Some(host),
            technician: Some(technician),
            ready,
            stop,
        }
    }
    fn attach(&mut self, role: PeerRole) -> Option<RelayEnd> {
        if *self.stop.borrow() {
            return None;
        }
        let endpoint = match role {
            PeerRole::Host => self.host.take(),
            PeerRole::Technician => self.technician.take(),
        }?;
        if self.host.is_none() && self.technician.is_none() {
            self.ready.send_replace(true);
        }
        Some(endpoint)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum HostMode {
    Local,
    Web,
    ById,
    Password,
    PasswordControl,
    Dual,
    DualControl,
}
#[derive(Clone)]
struct Presence {
    by_id: bool,
    password_control: bool,
    personal: bool,
    rule: Option<crate::model::AccessRule>,
    until: chrono::DateTime<Utc>,
    web: bool,
}
pub struct Hub {
    web_enabled: bool,
    upgrades: Arc<Semaphore>,
    // Per-certificate admission control for both attended and unattended
    // requests. This does not impose a session duration limit.
    session_requests: Mutex<HashMap<String, VecDeque<Instant>>>,
    pub ledger: Arc<Ledger>,
    presence: Mutex<HashMap<String, Presence>>,
    linked_activity: Mutex<HashMap<String, Instant>>,
    relays: Mutex<HashMap<String, Arc<Mutex<RelayRoom>>>>,
}

impl Hub {
    pub fn new(ledger: Ledger) -> Arc<Self> {
        Arc::new(Self {
            ledger: Arc::new(ledger),
            web_enabled: false,
            upgrades: Arc::new(Semaphore::new(64)),
            session_requests: Mutex::new(HashMap::new()),
            presence: Mutex::new(HashMap::new()),
            linked_activity: Default::default(),
            relays: Mutex::new(HashMap::new()),
        })
    }

    /// Bound request creation attempts per authenticated enrollment key.
    /// Scopes every request path, including invalid/offline destinations.
    /// No IP-only trust or user-controlled header is consulted.
    async fn admit_session_request(&self, fingerprint: &str) -> ApiResult<()> {
        const WINDOW: Duration = Duration::from_secs(60);
        const LIMIT: usize = 20;
        const MAX_IDENTITIES: usize = 10_000;
        let now = Instant::now();
        let mut entries = self.session_requests.lock().await;
        if entries.len() >= MAX_IDENTITIES {
            entries.retain(|_, times| {
                times.retain(|at| now.duration_since(*at) < WINDOW);
                !times.is_empty()
            });
        }
        if !entries.contains_key(fingerprint) && entries.len() >= MAX_IDENTITIES {
            return Err(ApiError::too_many_requests());
        }
        let times = entries.entry(fingerprint.to_owned()).or_default();
        times.retain(|at| now.duration_since(*at) < WINDOW);
        if times.len() >= LIMIT {
            return Err(ApiError::too_many_requests());
        }
        times.push_back(now);
        Ok(())
    }

    async fn principal(&self, peer: &ClientFingerprint) -> ApiResult<Enrollment> {
        let state = self
            .ledger
            .snapshot()
            .map_err(|_| ApiError::unavailable())?;
        let entry = state
            .registry
            .get(&peer.0)
            .ok_or_else(ApiError::unauthorized)?;
        if entry.disabled {
            return Err(ApiError::unauthorized());
        }
        Ok(entry.clone())
    }

    #[cfg(test)]
    async fn is_online(&self, key: &str) -> bool {
        self.presence
            .lock()
            .await
            .get(key)
            .is_some_and(|t| t.until > Utc::now())
    }

    async fn close_all(&self) {
        let ids: Vec<_> = self.relays.lock().await.keys().cloned().collect();
        for id in ids {
            self.close_relay(&id).await;
        }
    }
    async fn close_relay(&self, id: &str) {
        if let Some(room) = self.relays.lock().await.remove(id) {
            room.lock().await.stop.send_replace(true);
        }
    }

    pub async fn sweep(&self) -> Result<()> {
        let now = Utc::now();
        let state = self.ledger.snapshot()?;
        if state
            .ip_bans
            .values()
            .any(|end| *end <= now.timestamp_millis())
        {
            let ledger = self.ledger.clone();
            tokio::task::spawn_blocking(move || {
                ledger.update(|s| {
                    s.ip_bans.retain(|_, end| *end > now.timestamp_millis());
                    Ok(())
                })
            })
            .await??;
        }
        let expired_devices: std::collections::HashSet<_> = state
            .team
            .machines
            .iter()
            .filter(|(_, v)| !v.revoked && v.expires <= now)
            .flat_map(|(k, d)| std::iter::once(k).chain(d.operator.iter()))
            .collect();
        if !expired_devices.is_empty() {
            self.presence
                .lock()
                .await
                .retain(|k, _| !expired_devices.contains(k));
        }
        let stale = |s: &Session| {
            !s.open_at(now)
                || expired_devices.contains(&s.host_key)
                || expired_devices.contains(&s.technician_key)
        };
        let expired: Vec<String> = self
            .ledger
            .snapshot()?
            .sessions
            .values()
            .filter(|s| s.phase.active() && stale(s))
            .map(|s| s.id.clone())
            .collect();
        if !expired.is_empty() {
            self.ledger.update(|state| {
                for id in &expired {
                    if let Some(s) = state.sessions.get_mut(id) {
                        if s.phase.active() && stale(s) {
                            s.phase = SessionPhase::Expired;
                            s.approved_control = false;
                        }
                    }
                }
                state.record(
                    now,
                    "hub",
                    "expired_sessions",
                    &format!("system/{}", expired.len()),
                )
            })?;
            for id in &expired {
                self.close_relay(id).await;
            }
        }
        self.presence.lock().await.retain(|_, t| t.until > now);
        let rooms: Vec<String> = self.relays.lock().await.keys().cloned().collect();
        for id in rooms {
            let room = self.relays.lock().await.get(&id).cloned();
            if let Some(room) = room {
                let elapsed = room.lock().await.created.elapsed();
                let expired_unpaired = {
                    let guard = room.lock().await;
                    elapsed > Duration::from_secs(310) && !*guard.ready.borrow()
                };
                if expired_unpaired {
                    self.close_relay(&id).await;
                }
            }
        }
        Ok(())
    }

    async fn revoke_after_disconnect(&self, id: &str) {
        let now = Utc::now();
        let needs = self
            .ledger
            .snapshot()
            .ok()
            .and_then(|s| s.sessions.get(id).cloned())
            .is_some_and(|s| s.phase == SessionPhase::HostApprovedTransportOnly);
        if needs {
            let _ = self.ledger.update(|state| {
                if let Some(s) = state.sessions.get_mut(id) {
                    if s.phase == SessionPhase::HostApprovedTransportOnly {
                        s.phase = SessionPhase::Revoked;
                        s.approved_control = false;
                        let object = format!("{}/{}/{}", s.tenant, s.support_id, id);
                        return state.record(now, "hub", "relay_disconnected", &object);
                    }
                }
                Ok(())
            });
        }
        self.close_relay(id).await;
    }
}

#[derive(Debug)]
pub struct ApiError(StatusCode, &'static str);

impl ApiError {
    fn unauthorized() -> Self {
        Self(StatusCode::UNAUTHORIZED, "enrollment required")
    }
    fn forbidden() -> Self {
        Self(StatusCode::FORBIDDEN, "role or tenant denied")
    }
    fn not_found() -> Self {
        Self(StatusCode::NOT_FOUND, "session or device unavailable")
    }
    fn conflict() -> Self {
        Self(StatusCode::CONFLICT, "request conflicts with current state")
    }
    fn unavailable() -> Self {
        Self(StatusCode::SERVICE_UNAVAILABLE, "durable state unavailable")
    }
    fn too_many_requests() -> Self {
        Self(StatusCode::TOO_MANY_REQUESTS, "request rate limit exceeded")
    }
}

type ApiResult<T> = std::result::Result<T, ApiError>;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

// Reject duplicate or case-conflicting JSON members in security-sensitive
// requests. Axum's ordinary Json<T> extractor accepts duplicate members,
// while the durable ledger correctly refuses them; enforce one policy at
// both boundaries. Bytes remains subject to DefaultBodyLimit::max(2048).
fn strict_request_body<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    body: &Bytes,
) -> ApiResult<T> {
    if headers.get_all(header::CONTENT_TYPE).iter().count() != 1 {
        return Err(ApiError(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "one application/json Content-Type required",
        ));
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !content_type.eq_ignore_ascii_case("application/json")
        && !content_type.eq_ignore_ascii_case("application/json; charset=utf-8")
    {
        return Err(ApiError(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "application/json required",
        ));
    }
    crate::ledger::strict_json(body)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid or ambiguous JSON fields"))
}

fn deny_if_role(p: &Enrollment, role: &str) -> ApiResult<()> {
    if p.role != role {
        return Err(ApiError::forbidden());
    }
    Ok(())
}

fn can_see(s: &Session, p: &Enrollment) -> bool {
    (p.role == "host" && p.fingerprint == s.host_key && (s.tenant == p.tenant || s.external))
        || (p.role == "technician" && s.tenant == p.tenant && p.fingerprint == s.technician_key)
}

/// The Hub portal is deliberately read-only. WebSocket relay attachment is
/// for native, certificate-bound Rust connectors, never ambient browser
/// credentials supplied on cross-origin WebSocket requests.
fn validate_relay_origin(headers: &HeaderMap) -> ApiResult<()> {
    if headers.contains_key(header::ORIGIN) {
        return Err(ApiError::forbidden());
    }
    Ok(())
}

fn approved_relay_session(h: &Hub, id: &str) -> bool {
    h.ledger
        .snapshot()
        .ok()
        .and_then(|state| state.sessions.get(id).cloned())
        .is_some_and(|s| {
            s.phase == SessionPhase::HostApprovedTransportOnly && s.open_at(Utc::now())
        })
}

async fn headers(request: Request<Body>, next: Next) -> Response {
    let browser = request.headers().contains_key(header::ORIGIN)
        || request.headers().contains_key("sec-fetch-site");
    let mut reply = if browser
        && !matches!(
            *request.method(),
            axum::http::Method::GET | axum::http::Method::HEAD
        ) {
        StatusCode::FORBIDDEN.into_response()
    } else {
        next.run(request).await
    };
    let h = reply.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "strict-transport-security",
        HeaderValue::from_static("max-age=31536000"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "x-permitted-cross-domain-policies",
        HeaderValue::from_static("none"),
    );
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    h.insert("content-security-policy", HeaderValue::from_static("default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"));
    reply
}

async fn healthz(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
) -> ApiResult<Json<Value>> {
    h.principal(&peer).await?;
    Ok(Json(
        json!({"status":"ok","scope":"certificate-authenticated","release":"engineering","implementation":"rust"}),
    ))
}

async fn claim_invitation(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    body: Bytes,
) -> ApiResult<Json<crate::join::Delivery>> {
    let request = crate::ledger::strict_json::<crate::join::Claim>(&body)
        .map_err(|_| ApiError::forbidden())?;
    crate::join::claim(&h.ledger, &peer.0, request, Utc::now())
        .map(Json)
        .map_err(|_| ApiError::forbidden())
}
async fn confirm_invitation(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
) -> ApiResult<Json<Value>> {
    let owner = h.principal(&peer).await?;
    crate::join::finish(&h.ledger, &owner.fingerprint).map_err(|_| ApiError::unavailable())?;
    Ok(Json(json!({"confirmed":true})))
}

async fn identity(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
) -> ApiResult<Json<Enrollment>> {
    Ok(Json(h.principal(&peer).await?))
}

async fn heartbeat(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    advertise(h, peer, body, HostMode::Local).await
}
async fn heartbeat_web(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    advertise(h, peer, body, HostMode::Web).await
}
async fn heartbeat_personal(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    advertise(h, peer, body, HostMode::Password).await
}
async fn heartbeat_by_id(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    advertise(h, peer, body, HostMode::ById).await
}
async fn heartbeat_dual(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    advertise(h, peer, body, HostMode::Dual).await
}
async fn heartbeat_dual_control(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    advertise(h, peer, body, HostMode::DualControl).await
}
async fn heartbeat_password_control(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    advertise(h, peer, body, HostMode::PasswordControl).await
}
async fn heartbeat_managed(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let owner = h.principal(&peer).await?;
    deny_if_role(&owner, "host")?;
    let rule: crate::model::AccessRule = strict_request_body(&headers, &body)?;
    if !rule.valid()
        || !h
            .ledger
            .snapshot()
            .map_err(|_| ApiError::unavailable())?
            .registry
            .get(&rule.technician_key)
            .is_some_and(|tech| {
                !tech.disabled && tech.role == "technician" && tech.tenant == owner.tenant
            })
    {
        return Err(ApiError::forbidden());
    }
    let mut presence = h.presence.lock().await;
    if !presence
        .get(&owner.fingerprint)
        .is_some_and(|p| p.until > Utc::now() && p.rule.as_ref() == Some(&rule))
    {
        h.ledger
            .update(|state| {
                state.record(
                    Utc::now(),
                    &owner.fingerprint,
                    "unattended_enabled",
                    &format!(
                        "{}/{}/{}/{}",
                        owner.tenant,
                        owner.support_id,
                        rule.technician_key,
                        if rule.pointer { "click" } else { "view" }
                    ),
                )
            })
            .map_err(|_| ApiError::unavailable())?;
    }
    presence.insert(
        owner.fingerprint,
        Presence {
            by_id: false,
            password_control: false,
            personal: false,
            rule: Some(rule),
            web: true,
            until: Utc::now() + ChronoDuration::seconds(20),
        },
    );
    Ok(Json(json!({"support_id":owner.support_id,"online":true})))
}
async fn advertise(
    h: Arc<Hub>,
    peer: ClientFingerprint,
    body: Bytes,
    mode: HostMode,
) -> ApiResult<Json<Value>> {
    let p = h.principal(&peer).await?;
    deny_if_role(&p, "host")?;
    if !body.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "heartbeat body must be empty",
        ));
    }
    h.presence.lock().await.insert(
        p.fingerprint,
        Presence {
            by_id: matches!(
                mode,
                HostMode::ById | HostMode::Dual | HostMode::DualControl
            ),
            password_control: matches!(mode, HostMode::PasswordControl | HostMode::DualControl),
            personal: matches!(
                mode,
                HostMode::Password
                    | HostMode::PasswordControl
                    | HostMode::Dual
                    | HostMode::DualControl
            ),
            until: Utc::now() + ChronoDuration::seconds(PRESENCE_SECONDS),
            web: mode != HostMode::Local,
            rule: None,
        },
    );
    Ok(Json(json!({"support_id":p.support_id,"online":true})))
}

/// An enrolled Host explicitly stops advertising when foreground sharing ends.
/// The presence mutex is held through the ledger commit, so no concurrently
/// submitted request can race in after an offline transition completes.
async fn host_offline(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let p = h.principal(&peer).await?;
    deny_if_role(&p, "host")?;
    if !body.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "offline body must be empty",
        ));
    }
    let mut presence = h.presence.lock().await;
    let disarmed = presence
        .remove(&p.fingerprint)
        .is_some_and(|v| v.rule.is_some());
    let now = Utc::now();
    let closed = h
        .ledger
        .update(|state| {
            let mut ids = Vec::new();
            for (id, session) in &mut state.sessions {
                if session.host_key == p.fingerprint && session.phase.active() {
                    session.phase = SessionPhase::Revoked;
                    session.approved_control = false;
                    ids.push(id.clone());
                }
            }
            if disarmed || !ids.is_empty() {
                state.record(
                    now,
                    &p.fingerprint,
                    if disarmed {
                        "unattended_disabled"
                    } else {
                        "foreground_host_offline"
                    },
                    &format!("{}/{}", p.tenant, p.support_id),
                )?;
            }
            Ok(ids)
        })
        .map_err(|_| ApiError::unavailable())?;
    drop(presence);
    for id in &closed {
        h.close_relay(id).await;
    }
    Ok(Json(
        json!({"online":false,"revoked_sessions":closed.len()}),
    ))
}

#[derive(Serialize)]
struct DeviceView {
    access_id: String,
    unattended_pointer: bool,
    alias: String,
    support_id: String,
    online: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    busy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    personal: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    personal_control: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    one_time: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_online: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    edition: Option<String>,
}

async fn visible_hosts(h: &Hub, s: &crate::model::State, p: &Enrollment) -> Vec<DeviceView> {
    let activity = h.linked_activity.lock().await;
    let presence = h.presence.lock().await;
    let now = Utc::now();
    let busy = s.busy_hosts(now);
    let mut list: Vec<_> = s
        .registry
        .values()
        .filter(|e| {
            e.role == "host"
                && e.tenant == p.tenant
                && !e.disabled
                && (p.role == "technician" || p.fingerprint == e.fingerprint)
        })
        .map(|entry| {
            let linked = s.team.machines.get(&entry.fingerprint);
            let live = presence.get(&entry.fingerprint).filter(|t| {
                linked.is_none_or(|d| d.expires > now)
                    && t.until > now
                    && t.rule.as_ref().is_none_or(|r| {
                        r.technician_key == p.fingerprint || entry.fingerprint == p.fingerprint
                    })
            });
            let rule = live.and_then(|t| t.rule.as_ref());
            let occupied = linked.map(|_| busy.contains(entry.fingerprint.as_str()));
            DeviceView {
                alias: entry.alias.clone(),
                support_id: entry.support_id.clone(),
                online: live.is_some() && occupied != Some(true),
                busy: occupied,
                one_time: linked.and_then(|_| live.filter(|p| p.personal && p.by_id).map(|_| true)),
                personal_control: linked
                    .and_then(|_| live.filter(|p| p.password_control).map(|_| true)),
                personal: linked.map(|_| live.is_some_and(|p| p.personal)),
                account_online: linked.map(|d| {
                    d.expires > now
                        && activity
                            .get(&entry.fingerprint)
                            .is_some_and(|v| v.elapsed().as_secs() < 65)
                }),
                edition: linked.map(|d| d.edition.clone()),
                access_id: rule.map(|r| r.access_id.clone()).unwrap_or_default(),
                unattended_pointer: rule.is_some_and(|r| r.pointer),
            }
        })
        .collect();
    drop(presence);
    drop(activity);
    list.sort_by_cached_key(|e| (!e.online, e.alias.to_lowercase(), e.support_id.clone()));
    list
}

async fn devices(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
) -> ApiResult<Json<Value>> {
    let p = h.principal(&peer).await?;
    deny_if_role(&p, "technician")?;
    let s = h.ledger.snapshot().map_err(|_| ApiError::unavailable())?;
    let list = visible_hosts(&h, &s, &p).await;
    Ok(Json(json!({"devices":list})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRequest {
    #[serde(default)]
    by_id: bool,
    #[serde(default)]
    access_id: String,
    support_id: String,
    allow_control: bool,
    request_id: String,
}

async fn create_session(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Session>)> {
    create_scoped_session(h, peer, headers, body, false).await
}
async fn create_scoped_session(
    h: Arc<Hub>,
    peer: ClientFingerprint,
    headers: HeaderMap,
    body: Bytes,
    web_client: bool,
) -> ApiResult<(StatusCode, Json<Session>)> {
    let p = h.principal(&peer).await?;
    deny_if_role(&p, "technician")?;
    let input: SessionRequest = strict_request_body(&headers, &body)?;
    if !valid_support_id(&input.support_id) || !valid_request_id(&input.request_id) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "invalid Support ID or request ID",
        ));
    }
    h.admit_session_request(&p.fingerprint).await?;
    let lookup = h.ledger.snapshot().map_err(|_| ApiError::unavailable())?;
    // Only a deliberate, exact-ID invitation can cross a company boundary.
    // No directory, personal-password or managed-key fallback.
    let mut candidates = lookup.registry.values().filter(|e| {
        e.role == "host"
            && e.support_id == input.support_id
            && lookup.team.device_visible(&p.fingerprint, &e.support_id)
            && !e.disabled
            && (e.tenant == p.tenant
                || (lookup.team.federation.is_none()
                    && input.by_id
                    && input.access_id.is_empty()
                    && lookup.team.active(&e.tenant)
                    && lookup
                        .team
                        .machines
                        .get(&e.fingerprint)
                        .is_some_and(|m| !m.revoked && m.expires > Utc::now())))
    });
    let host = candidates.next().cloned().ok_or_else(ApiError::not_found)?;
    if candidates.next().is_some() {
        return Err(ApiError::not_found());
    }
    let external = host.tenant != p.tenant;
    let replay_key = format!("{}\0{}\0{}", p.tenant, p.fingerprint, input.request_id);
    if lookup.is_retired(&replay_key) {
        return Err(ApiError::conflict());
    }
    if let Some(old) = lookup.requests.get(&replay_key) {
        let original = lookup.sessions.get(old).ok_or_else(ApiError::conflict)?;
        if (input.by_id && original.personal)
            || original.external != external
            || original.host_key != host.fingerprint
            || original.access_id != input.access_id
            || original.web_client != web_client
            || original.support_id != input.support_id
            || original.requested_control != input.allow_control
        {
            return Err(ApiError::conflict());
        }
        return Ok((StatusCode::OK, Json(original.clone())));
    }
    // Hold the presence lock until the durable session record is committed.
    // An offline Host cannot be reauthorized by an in-flight request.
    let present = h.presence.lock().await;
    if input.by_id
        && !present.get(&host.fingerprint).is_some_and(|v| {
            v.by_id && v.rule.is_none() && v.until > Utc::now() && input.access_id.is_empty()
        })
    {
        return Err(ApiError::not_found());
    }
    if !present.get(&host.fingerprint).is_some_and(|t| {
        t.until > Utc::now()
            && (!web_client || t.web)
            && match &t.rule {
                Some(r) => r.permits(&p.fingerprint, &input.access_id, input.allow_control),
                None => input.access_id.is_empty(),
            }
    }) {
        return Err(ApiError(StatusCode::CONFLICT, "Host is offline"));
    }
    let now = Utc::now();
    // Only count committed creations. Retries of the same request above stay idempotent.
    if lookup
        .sessions
        .values()
        .filter(|s| {
            s.technician_key == p.fingerprint
                && s.host_key == host.fingerprint
                && s.created_at > now - ChronoDuration::seconds(30)
        })
        .take(3)
        .count()
        >= 3
    {
        return Err(ApiError::too_many_requests());
    }
    if (web_client || !input.access_id.is_empty())
        && h.ledger
            .snapshot()
            .map_err(|_| ApiError::unavailable())?
            .sessions
            .values()
            .filter(|s| {
                (s.web_client || !s.access_id.is_empty())
                    && s.technician_key == p.fingerprint
                    && s.created_at > now - ChronoDuration::minutes(1)
            })
            .take(10)
            .count()
            >= 10
    {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "request limit reached",
        ));
    }
    let session = Session {
        external,
        personal: !input.by_id && present.get(&host.fingerprint).is_some_and(|v| v.personal),
        access_id: input.access_id,
        relay_started: false,
        web_client,
        id: fresh_id(),
        request_id: input.request_id,
        tenant: p.tenant.clone(),
        support_id: host.support_id,
        host_key: host.fingerprint,
        technician_key: p.fingerprint.clone(),
        requested_control: input.allow_control,
        approved_control: false,
        attended_public_key: String::new(),
        attended_fingerprint: String::new(),
        phase: SessionPhase::Pending,
        created_at: now,
        expires_at: now + ChronoDuration::seconds(PENDING_SECONDS),
    };
    #[derive(Debug)]
    struct HostBusy;
    impl std::fmt::Display for HostBusy {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("host busy")
        }
    }
    impl std::error::Error for HostBusy {}
    // All replay and capacity decisions are repeated under the durable writer lock.
    let submitted = h
        .ledger
        .update(|s| {
            anyhow::ensure!(!s.is_retired(&replay_key), "retired request");
            if let Some(id) = s.requests.get(&replay_key) {
                let original = s
                    .sessions
                    .get(id)
                    .context("missing session replay target")?;
                anyhow::ensure!(
                    original.external == session.external
                        && original.host_key == session.host_key
                        && original.access_id == session.access_id
                        && original.personal == session.personal
                        && original.web_client == session.web_client
                        && original.support_id == session.support_id
                        && original.requested_control == session.requested_control,
                    "replay conflict"
                );
                return Ok((original.clone(), false));
            }
            anyhow::ensure!(
                s.sessions.len() < MAX_SESSIONS && s.requests.len() < MAX_REQUESTS,
                "ledger at capacity"
            );
            let active = s
                .sessions
                .values()
                .filter(|s| s.technician_key == p.fingerprint && s.open_at(now))
                .count();
            anyhow::ensure!(active < 16, "technician session quota exceeded");
            if !s.team.is_empty() || session.web_client || !session.access_id.is_empty() {
                anyhow::ensure!(
                    !s.sessions
                        .values()
                        .any(|a| a.host_key == session.host_key && a.open_at(now)),
                    HostBusy
                );
            }
            if session.external {
                let recent =
                    |a: &&Session| a.external && a.created_at > now - ChronoDuration::minutes(5);
                let mut from = 0;
                let mut to = 0;
                for a in s.sessions.values().filter(recent) {
                    if a.technician_key == session.technician_key {
                        from += 1;
                    }
                    if a.host_key == session.host_key {
                        to += 1;
                    }
                }
                anyhow::ensure!(from < 6 && to < 3, HostBusy);
            }
            s.sessions.insert(session.id.clone(), session.clone());
            s.requests.insert(replay_key, session.id.clone());
            s.record(
                now,
                &p.fingerprint,
                if session.external {
                    "request_external_invitation"
                } else if !session.access_id.is_empty() {
                    "request_unattended"
                } else if web_client {
                    "request_web_session"
                } else {
                    "request_session"
                },
                &format!("{}/{}/{}", p.tenant, session.support_id, session.id),
            )?;
            Ok((session.clone(), true))
        })
        .map_err(|e| {
            if e.is::<HostBusy>() {
                ApiError(
                    StatusCode::CONFLICT,
                    "Host is busy. Wait for the current request or session to end.",
                )
            } else {
                ApiError::unavailable()
            }
        })?;
    drop(present);
    Ok((
        if submitted.1 {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(submitted.0),
    ))
}

async fn pending(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
) -> ApiResult<Json<Value>> {
    let p = h.principal(&peer).await?;
    deny_if_role(&p, "host")?;
    let now = Utc::now();
    let snapshot = h.ledger.snapshot().map_err(|_| ApiError::unavailable())?;
    let items: Vec<Session> = snapshot
        .sessions
        .values()
        .filter(|s| {
            s.host_key == p.fingerprint && s.phase == SessionPhase::Pending && s.expires_at > now
        })
        .cloned()
        .collect();
    if !snapshot.team.is_empty() {
        let requesters: HashMap<_, _> = items
            .iter()
            .filter_map(|i| {
                snapshot
                    .registry
                    .get(&i.technician_key)
                    .filter(|u| u.tenant == i.tenant && u.role == "technician" && !u.disabled)
                    .map(|u| (&i.id, &u.alias))
            })
            .collect();
        return Ok(Json(json!({"sessions":items,"requesters":requesters})));
    }
    Ok(Json(json!({"sessions":items})))
}

async fn get_session(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    Path(id): Path<String>,
) -> ApiResult<Json<Session>> {
    let p = h.principal(&peer).await?;
    if !valid_request_id(&id) {
        return Err(ApiError::not_found());
    }
    let s = h
        .ledger
        .snapshot()
        .map_err(|_| ApiError::unavailable())?
        .sessions
        .get(&id)
        .cloned()
        .ok_or_else(ApiError::not_found)?;
    if !can_see(&s, &p) {
        return Err(ApiError::not_found());
    }
    Ok(Json(s))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostDecision {
    approve: bool,
    allow_control: bool,
    #[serde(default)]
    host_identity_sec1: String,
}

async fn decide(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Session>> {
    let p = h.principal(&peer).await?;
    deny_if_role(&p, "host")?;
    if !valid_request_id(&id) {
        return Err(ApiError::not_found());
    }
    let decision: HostDecision = strict_request_body(&headers, &body)?;
    if decision.allow_control && !decision.approve {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "denial cannot authorize control",
        ));
    }
    // Accept transport only for a real foreground attended identity.
    let fingerprint = if decision.approve {
        attended_fingerprint(&decision.host_identity_sec1).map_err(|_| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "valid active P-384 Host identity required",
            )
        })?
    } else {
        if !decision.host_identity_sec1.is_empty() {
            return Err(ApiError::conflict());
        }
        String::new()
    };
    let now = Utc::now();
    let advertised = h.presence.lock().await;
    let approved = h
        .ledger
        .update(|state| {
            let item = state.sessions.get_mut(&id).context("session missing")?;
            anyhow::ensure!(
                item.host_key == p.fingerprint && (item.tenant == p.tenant || item.external),
                "host identity mismatch"
            );
            anyhow::ensure!(
                item.phase == SessionPhase::Pending && item.expires_at > now,
                "not awaiting approval"
            );
            anyhow::ensure!(
                !decision.allow_control || item.requested_control,
                "control scope escalation"
            );
            anyhow::ensure!(
                !item.web_client
                    || !decision.approve
                    || decision.allow_control == item.requested_control,
                "permission mismatch"
            );
            if decision.approve && !item.access_id.is_empty() {
                let rule = advertised
                    .get(&p.fingerprint)
                    .filter(|v| v.until > now)
                    .and_then(|v| v.rule.as_ref())
                    .context("local grant offline")?;
                anyhow::ensure!(
                    rule.accepts(&p, item)
                        && item.requested_control == decision.allow_control
                        && hex::encode(Sha256::digest(hex::decode(&decision.host_identity_sec1)?))
                            == item.access_id,
                    "wrong device grant"
                );
            }
            if decision.approve && item.external {
                anyhow::ensure!(
                    advertised.get(&p.fingerprint).is_some_and(|v| v.by_id
                        && !v.personal
                        && v.rule.is_none()
                        && v.until > now),
                    "external invitations disabled"
                );
            }
            if decision.approve && item.web_client && item.access_id.is_empty() {
                anyhow::ensure!(
                    advertised
                        .get(&p.fingerprint)
                        .is_some_and(|v| v.web && v.rule.is_none() && v.until > now),
                    "no active web host presence"
                );
            }
            if decision.approve && !state.team.is_empty() {
                anyhow::ensure!(
                    advertised
                        .get(&p.fingerprint)
                        .is_some_and(|v| v.until > now && v.personal == item.personal),
                    "receiver mode changed"
                );
            }
            if decision.approve && item.access_id.is_empty() {
                anyhow::ensure!(
                    !advertised
                        .get(&p.fingerprint)
                        .is_some_and(|v| v.rule.is_some()),
                    "wrong mode"
                );
            }
            item.phase = if decision.approve {
                SessionPhase::HostApprovedTransportOnly
            } else {
                SessionPhase::Denied
            };
            item.approved_control = decision.approve && decision.allow_control;
            item.attended_public_key = if decision.approve {
                decision.host_identity_sec1.clone()
            } else {
                String::new()
            };
            item.attended_fingerprint = fingerprint;
            if decision.approve {
                item.expires_at = now + ChronoDuration::seconds(APPROVED_SECONDS);
            }
            let result = item.clone();
            state.record(
                now,
                &p.fingerprint,
                if decision.approve && !result.access_id.is_empty() {
                    "preapproved_transport"
                } else if decision.approve {
                    "host_approved_transport"
                } else {
                    "host_denied"
                },
                &format!("{}/{}/{}", p.tenant, result.support_id, id),
            )?;
            Ok(result)
        })
        .map_err(|_| ApiError::conflict())?;
    Ok(Json(approved))
}

async fn revoke(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    Path(id): Path<String>,
) -> ApiResult<Json<Session>> {
    let p = h.principal(&peer).await?;
    if !valid_request_id(&id) {
        return Err(ApiError::not_found());
    }
    let now = Utc::now();
    let result = h
        .ledger
        .update(|state| {
            let item = state.sessions.get_mut(&id).context("session missing")?;
            anyhow::ensure!(can_see(item, &p), "participant denied");
            let changed = item.phase.active();
            if changed {
                item.phase = SessionPhase::Revoked;
                item.approved_control = false;
            }
            let reply = item.clone();
            if changed {
                state.record(
                    now,
                    &p.fingerprint,
                    "revoke",
                    &format!("{}/{}/{}", p.tenant, reply.support_id, id),
                )?;
            }
            Ok(reply)
        })
        .map_err(|_| ApiError::not_found())?;
    h.close_relay(&id).await;
    Ok(Json(result))
}

async fn audit(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
) -> ApiResult<Json<Value>> {
    let p = h.principal(&peer).await?;
    deny_if_role(&p, "technician")?;
    let records: Vec<AuditEvent> = h
        .ledger
        .snapshot()
        .map_err(|_| ApiError::unavailable())?
        .audit
        .iter()
        .filter(|e| e.object.starts_with(&format!("{}/", p.tenant)))
        .rev()
        .take(200)
        .cloned()
        .collect();
    Ok(Json(
        json!({"events":records.into_iter().rev().collect::<Vec<_>>()}),
    ))
}

#[derive(Copy, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Visibility {
    #[default]
    All,
    Online,
    Offline,
}
impl Visibility {
    fn query(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Online => "online",
            Self::Offline => "offline",
        }
    }
    fn includes(self, online: bool) -> bool {
        match self {
            Self::All => true,
            Self::Online => online,
            Self::Offline => !online,
        }
    }
}
#[derive(Copy, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Overview {
    show: Visibility,
    live: bool,
    open: bool,
    page: usize,
    history: usize,
}
impl Overview {
    fn link(self) -> String {
        format!(
            "/?show={}&amp;live={}&amp;open={}&amp;page={}&amp;history={}",
            self.show.query(),
            self.live,
            self.open,
            self.page,
            self.history
        )
    }
}
fn paging(page: usize, total: usize, capacity: usize) -> (usize, usize) {
    let count = total.div_ceil(capacity).max(1);
    (page.clamp(1, count), count)
}
fn pager(body: &mut String, view: Overview, history: bool, page: usize, count: usize) {
    if count <= 1 {
        return;
    }
    let link = |n| {
        if history {
            Overview { history: n, ..view }.link() + "#sessions"
        } else {
            Overview { page: n, ..view }.link() + "#computers"
        }
    };
    body.push_str("<div class=\"pager\">");
    if page > 1 {
        body.push_str(&format!(r#"<a href="{}">Previous</a>"#, link(page - 1)));
    }
    body.push_str(&format!("<span>Page {page} of {count}</span>"));
    if page < count {
        body.push_str(&format!(r#"<a href="{}">Next</a>"#, link(page + 1)));
    }
    body.push_str("</div>");
}
async fn portal(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    axum::extract::Query(mut view): axum::extract::Query<Overview>,
) -> ApiResult<Html<String>> {
    let p = h.principal(&peer).await?;
    let s = h.ledger.snapshot().map_err(|_| ApiError::unavailable())?;
    let hosts = visible_hosts(&h, &s, &p).await;
    let now = Utc::now();
    let mut sessions: Vec<_> = s
        .sessions
        .values()
        .filter(|session| can_see(session, &p))
        .collect();
    let pending = sessions
        .iter()
        .filter(|entry| entry.phase == SessionPhase::Pending && entry.expires_at > now)
        .count();
    if view.open {
        sessions.retain(|entry| entry.open_at(now));
    }
    sessions.sort_unstable_by(|l, r| {
        r.created_at
            .cmp(&l.created_at)
            .then_with(|| l.id.cmp(&r.id))
    });
    let online = hosts.iter().filter(|item| item.online).count();
    let selected: Vec<_> = hosts
        .iter()
        .filter(|item| view.show.includes(item.online))
        .collect();
    let (page, pages) = paging(view.page, selected.len(), 24);
    let (history, history_pages) = paging(view.history, sessions.len(), 16);
    view.page = page;
    view.history = history;
    let mut body = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">{}<title>AEGIS Hub · Overview</title><link rel="stylesheet" href="/app.css"></head><body>
<header><nav><strong><b>A</b> AEGIS Hub</strong><span>{} · {} · {}</span></nav></header><main>
<div class="intro"><div><small>CERTIFICATE AUTHENTICATED</small><h1>Support overview</h1><p>Updated {} UTC. Request or end a session in the Windows app.</p></div>
<div class="actions"><a class="toggle" href="{}">{}</a><a href="{}">Refresh</a></div></div>
<section class="stats"><article><span>Enrolled hosts</span><strong>{}</strong></article><article><span>Online</span><strong>{online}</strong></article><article><span>Pending requests</span><strong>{pending}</strong></article></section>
<div class="section" id="computers"><h2>Computers</h2><div class="filters">"#,
        if view.live {
            r#"<meta http-equiv="refresh" content="15">"#
        } else {
            ""
        },
        html_escape(&p.tenant),
        html_escape(&p.role),
        html_escape(&p.alias),
        now.format("%Y-%m-%d %H:%M:%S"),
        Overview {
            live: !view.live,
            ..view
        }
        .link(),
        if view.live {
            "Pause auto-refresh"
        } else {
            "Update every 15s"
        },
        view.link(),
        hosts.len()
    );
    for (mode, label, count) in [
        (Visibility::All, "All", hosts.len()),
        (Visibility::Online, "Online", online),
        (Visibility::Offline, "Offline", hosts.len() - online),
    ] {
        body.push_str(&format!(
            r#"<a aria-current="{}" href="{}#computers">{label} · {count}</a>"#,
            view.show == mode,
            Overview {
                show: mode,
                page: 1,
                ..view
            }
            .link()
        ));
    }
    body.push_str("</div></div><section class=\"computers\">");
    if selected.is_empty() {
        body.push_str(if hosts.is_empty() {
            "<article>No computers are enrolled for this identity.</article>"
        } else {
            "<article>No computers match the selected filter.</article>"
        });
    }
    for item in selected.into_iter().skip((page - 1) * 24).take(24) {
        body.push_str(&format!(
            r#"<article><strong>{}</strong><span class="{}">{}</span><code>{}</code></article>"#,
            html_escape(&item.alias),
            if item.online { "online" } else { "offline" },
            if item.online { "Online" } else { "Offline" },
            html_escape(&item.support_id)
        ));
    }
    body.push_str("</section>");
    pager(&mut body, view, false, page, pages);
    body.push_str(
        r#"<div class="section" id="sessions"><h2>Recent sessions</h2><div class="filters">"#,
    );
    for (open, label) in [(false, "All requests"), (true, "Open only")] {
        body.push_str(&format!(
            r#"<a aria-current="{}" href="{}#sessions">{label}</a>"#,
            view.open == open,
            Overview {
                open,
                history: 1,
                ..view
            }
            .link()
        ));
    }
    body.push_str("</div></div><section class=history>");
    if sessions.is_empty() {
        body.push_str("<article>No matching session requests.</article>");
    }
    for item in sessions.into_iter().skip((history - 1) * 16).take(16) {
        let state = match item.phase {
            _ if item.phase.active() && !item.open_at(now) => "Expired",
            SessionPhase::Pending => "Waiting for host",
            SessionPhase::HostApprovedTransportOnly => "Transport approved",
            SessionPhase::Revoked => "Revoked",
            SessionPhase::Expired => "Expired",
            SessionPhase::Denied => "Denied",
        };
        body.push_str(&format!("<article><time>{} UTC</time><code>{}</code><strong>{state}</strong><span>{}</span></article>",
            item.created_at.format("%Y-%m-%d %H:%M:%S"),html_escape(&item.support_id),
            if item.requested_control{"Pointer requested"}else{"View requested"}));
    }
    body.push_str("</section>");
    pager(&mut body, view, true, history, history_pages);
    body.push_str("<footer>AEGIS Hub M36 · Read-only overview. Transport approval alone does not grant desktop access. Each session requires local consent.</footer></main></body></html>");
    if h.web_enabled && p.role == "technician" {
        body = body.replacen(
            r#"<div class="actions">"#,
            r#"<div class="actions"><a class="toggle" href="/web/">Open Web client</a>"#,
            1,
        );
    }
    Ok(Html(body))
}
fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn css(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
) -> ApiResult<impl IntoResponse> {
    h.principal(&peer).await?;
    Ok((
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("portal.css"),
    ))
}

async fn websocket_relay(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<impl IntoResponse> {
    validate_relay_origin(&headers)?;
    let p = h.principal(&peer).await?;
    if !valid_request_id(&id) {
        return Err(ApiError::not_found());
    }
    let s = h
        .ledger
        .snapshot()
        .map_err(|_| ApiError::unavailable())?
        .sessions
        .get(&id)
        .cloned()
        .ok_or_else(ApiError::not_found)?;
    if !can_see(&s, &p)
        || s.phase != SessionPhase::HostApprovedTransportOnly
        || s.relay_started
        || s.expires_at <= Utc::now()
    {
        return Err(ApiError::forbidden());
    }
    if p.role != "host" && s.web_client {
        return Err(ApiError::forbidden());
    }
    let permit = h
        .upgrades
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::unavailable())?;
    let role = if p.role == "host" {
        PeerRole::Host
    } else {
        PeerRole::Technician
    };
    Ok(ws
        .max_message_size(256 * 1024)
        .max_frame_size(256 * 1024)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            h.relay_socket(id, role, socket).await;
        }))
}

impl Hub {
    async fn relay_socket(self: Arc<Self>, id: String, role: PeerRole, socket: WebSocket) {
        if !approved_relay_session(&self, &id) {
            return;
        }
        let room = {
            let mut entries = self.relays.lock().await;
            // Revocation and room creation race across async tasks. Recheck
            // the durable state under the room-map lock: a revoked session
            // cannot create a fresh relay after close_relay removed its room.
            if !approved_relay_session(&self, &id) {
                return;
            }
            entries
                .entry(id.clone())
                .or_insert_with(|| Arc::new(Mutex::new(RelayRoom::new())))
                .clone()
        };
        let (
            RelayEnd {
                peer,
                pong,
                mut receive,
            },
            mut ready,
            mut stop,
        ) = {
            let mut room = room.lock().await;
            let Some(end) = room.attach(role) else {
                return;
            };
            // Neither half may pass data until the transition commits.
            if *room.ready.borrow()
                && self
                    .ledger
                    .update(|state| {
                        let item = state.sessions.get_mut(&id).context("session disappeared")?;
                        anyhow::ensure!(
                            item.phase == SessionPhase::HostApprovedTransportOnly
                                && !item.relay_started
                                && item.expires_at > Utc::now(),
                            "approval is not attachable"
                        );
                        item.relay_started = true;
                        Ok(())
                    })
                    .is_err()
            {
                room.stop.send_replace(true);
                drop(room);
                self.revoke_after_disconnect(&id).await;
                return;
            }
            (end, room.ready.subscribe(), room.stop.subscribe())
        };
        let paired = tokio::select! {
            biased;
            _=stop.changed()=>false,
            result=tokio::time::timeout(Duration::from_secs(310),ready.wait_for(|v|*v))=>matches!(result,Ok(Ok(_))),
        };
        if !paired {
            self.revoke_after_disconnect(&id).await;
            return;
        }
        if *room.lock().await.stop.borrow() || !approved_relay_session(&self, &id) {
            self.close_relay(&id).await;
            return;
        }
        let (mut outbound, mut inbound) = socket.split();
        const STALL: Duration = Duration::from_secs(10);
        let read = async {
            // Lifetime byte totals never determine access. Bound each chunk,
            // queue, write stall, and interval without peer messages instead.
            while let Ok(Some(Ok(packet))) =
                tokio::time::timeout(Duration::from_secs(75), inbound.next()).await
            {
                let send = match packet {
                    Message::Binary(bytes) if !bytes.is_empty() && bytes.len() <= 256 * 1024 => {
                        peer.send(Message::Binary(bytes))
                    }
                    Message::Ping(bytes) => pong.send(Message::Pong(bytes)),
                    Message::Pong(_) => continue,
                    Message::Close(_) => {
                        // An orderly close follows the last encrypted record.
                        // Queue it in order, giving the other writer time to
                        // flush that record before disconnect revokes the room.
                        // Explicit revocation still wins the outer select.
                        let _ = tokio::time::timeout(Duration::from_secs(2), async {
                            if peer.send(Message::Close(None)).await.is_ok() {
                                peer.closed().await;
                            }
                        })
                        .await;
                        break;
                    }
                    _ => break,
                };
                if !matches!(tokio::time::timeout(STALL, send).await, Ok(Ok(()))) {
                    break;
                }
            }
        };
        let write = async {
            while let Some(packet) = receive.recv().await {
                let closing = matches!(packet, Message::Close(_));
                if !matches!(
                    tokio::time::timeout(STALL, outbound.send(packet)).await,
                    Ok(Ok(()))
                ) || closing
                {
                    break;
                }
            }
        };
        let expired = async {
            while approved_relay_session(&self, &id) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        // A stalled write can never delay local revocation. Dropping the losing
        // futures discards all queued data before this room can be reused.
        tokio::select! {
            biased;
            _=stop.changed()=>{},
            ()=expired=>{},
            ()=read=>{},
            ()=write=>{},
        }
        let _ = tokio::time::timeout(
            Duration::from_millis(200),
            outbound.send(Message::Close(None)),
        )
        .await;
        self.revoke_after_disconnect(&id).await;
    }
}

fn load_certificates(
    path: &std::path::Path,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let bytes = private_read(path, 65_536)?;
    let parsed: Vec<_> =
        rustls_pemfile::certs(&mut Cursor::new(bytes)).collect::<std::result::Result<_, _>>()?;
    anyhow::ensure!(!parsed.is_empty(), "no X509 certificates");
    Ok(parsed)
}

fn load_server_tls(c: &ServerConfig, managed_enabled: bool) -> Result<rustls::ServerConfig> {
    c.validate()?;
    let certificates = load_certificates(&c.tls_cert)?;
    let key_bytes = Zeroizing::new(private_read(&c.tls_key, 32_768)?);
    let key = rustls_pemfile::private_key(&mut Cursor::new(key_bytes.as_slice()))?
        .context("missing server private key")?;
    let mut roots = RootCertStore::empty();
    for der in load_certificates(&c.client_ca)? {
        roots.add(der)?;
    }
    // Fail closed: only the RFC 10024 hybrid group may negotiate. rustls
    // otherwise offers classical groups as a silent fallback.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
    anyhow::ensure!(
        provider.kx_groups.len() == 1,
        "hybrid TLS group unavailable"
    );
    let provider = Arc::new(provider);
    let builder =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider));
    // Explicit opt-in enables certificate-free v2 registration ONLY. All
    // legacy handlers below still require a validated mTLS peer identity.
    let verifier = if managed_enabled {
        builder.allow_unauthenticated().build()?
    } else {
        builder.build()?
    };
    // The default rustls builder also enables TLS 1.2. AEGIS requires
    // TLS 1.3 for all control-plane and relay connections.
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

async fn require_legacy_certificate(request: Request<Body>, next: Next) -> Response {
    if request.extensions().get::<ClientFingerprint>().is_none() {
        return ApiError::unauthorized().into_response();
    }
    next.run(request).await
}

fn broker_routes() -> Router<Arc<Hub>> {
    Router::new()
        .route("/v1/self", get(identity))
        .route("/v1/hosts/heartbeat", put(heartbeat))
        .route("/v1/hosts/heartbeat/web", put(heartbeat_web))
        .route("/v1/hosts/heartbeat/invitations", put(heartbeat_by_id))
        .route("/v1/hosts/heartbeat/dual", put(heartbeat_dual))
        .route(
            "/v1/hosts/heartbeat/dual-control",
            put(heartbeat_dual_control),
        )
        .route(
            "/v1/hosts/heartbeat/password-control",
            put(heartbeat_password_control),
        )
        .route("/v1/hosts/offline", put(host_offline))
        .route("/v1/devices", get(devices))
        .route("/v1/sessions", post(create_session))
        .route("/v1/sessions/pending", get(pending))
        .route("/v1/sessions/{id}", get(get_session).delete(revoke))
        .route("/v1/sessions/{id}/decision", post(decide))
        .route("/v1/sessions/{id}/relay", get(websocket_relay))
}
pub fn routes(hub: Arc<Hub>) -> Router {
    broker_routes()
        .route("/healthz", get(healthz))
        .route("/v1/invitations/claim", post(claim_invitation))
        .route("/v1/invitations/confirm", post(confirm_invitation))
        .route("/v1/hosts/heartbeat/managed", put(heartbeat_managed))
        .route("/v1/audit", get(audit))
        .route("/", get(portal))
        .route("/app.css", get(css))
        .layer(DefaultBodyLimit::max(2048))
        .layer(middleware::from_fn(headers))
        .layer(middleware::from_fn(require_legacy_certificate))
        .with_state(hub)
}

// Docker and systemd terminate with SIGTERM, while interactive Windows
// consoles signal Ctrl+C. Ensure both shut down active relay rooms gracefully.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn assert_offline_ca_not_deployed(c: &ServerConfig) -> Result<()> {
    // Standard bootstrap puts the server TLS key in <root>/server and the
    // signing key in <root>/pki. Refuse to serve if both remain on disk.
    // Administrators must STILL verify no CA private key exists elsewhere.
    if let Some(root) = c.tls_key.parent().and_then(std::path::Path::parent) {
        let signing_key = root.join("pki/ca-key.pem");
        anyhow::ensure!(!signing_key.exists(),
            "Offline enrollment CA private key is still deployed beside the Hub. Move it to separately secured offline storage before serving.");
    }
    Ok(())
}

pub async fn serve(config: ServerConfig) -> Result<()> {
    run_server(config, None, false).await
}
pub async fn serve_web(config: ServerConfig, dir: &std::path::Path) -> Result<()> {
    let web = web::Web::load(&config, dir)?;
    run_server(config, Some(web), false).await
}
#[cfg(feature = "attended-assist")]
pub async fn serve_assist(config: ServerConfig) -> Result<()> {
    anyhow::ensure!(
        config.managed_state_file.is_none()
            && config.quick_guest_tenant.is_none()
            && !config.experimental_managed_relay,
        "Assist requires a dedicated mTLS listener with no managed registration"
    );
    run_server(config, None, true).await
}
async fn run_server(
    config: ServerConfig,
    web: Option<Arc<web::Web>>,
    assist_only: bool,
) -> Result<()> {
    assert_offline_ca_not_deployed(&config)?;
    let managed_ledger = if let Some(path) = &config.managed_state_file {
        // Separate, locked managed state. Never reinitialize/rewrite M26 ledger.
        Some(Arc::new(Ledger::open(path)?))
    } else {
        None
    };
    let tls = load_server_tls(&config, managed_ledger.is_some())?;
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let ledger = Ledger::open(&config.state_file)?;
    anyhow::ensure!(
        ledger.snapshot()?.team.is_empty(),
        "Use serve-team for an account database"
    );
    let mut hub = Hub::new(ledger);
    Arc::get_mut(&mut hub)
        .context("shared startup")?
        .web_enabled = web.is_some();
    #[cfg(not(feature = "attended-assist"))]
    anyhow::ensure!(!assist_only, "Assist feature unavailable");
    let mut app = routes(hub.clone());
    #[cfg(feature = "attended-assist")]
    if assist_only {
        app = assist::router(hub.clone(), &config)?;
    }
    if let Some(web) = web {
        app = app.merge(
            web::router(hub.clone(), web).layer(middleware::from_fn(require_legacy_certificate)),
        );
    }
    if let Some(managed) = managed_ledger {
        app = app.merge(managed::routes(
            managed,
            Arc::clone(&hub.ledger),
            config.quick_guest_tenant.clone(),
            config.experimental_managed_relay,
        ));
    }
    drive(config, hub, app, acceptor).await
}
async fn drive(
    config: ServerConfig,
    hub: Arc<Hub>,
    app: Router,
    acceptor: TlsAcceptor,
) -> Result<()> {
    let address = config.listen.parse::<std::net::SocketAddr>()?;
    let listener = TcpListener::bind(address).await?;
    eprintln!(
        "AEGIS Rust Hub TLS 1.3 listening on {address}, authentication mode {}, managed enrollment explicitly configured {}",
        if hub.ledger.snapshot()?.team.is_empty() {
            "certificate"
        } else {
            "tenant account"
        },config.managed_state_file.is_some()
    );
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    // A slow or malicious mTLS peer must not spawn unbounded TLS tasks and
    // exhaust memory/file handles. Overload fails closed before TLS negotiation.
    let connection_slots = Arc::new(Semaphore::new(128));
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (socket, source) = match accepted {
                    Ok(pair)=>pair,
                    Err(error) if matches!(error.kind(),std::io::ErrorKind::ConnectionAborted|std::io::ErrorKind::ConnectionReset|std::io::ErrorKind::Interrupted)=>continue,
                    Err(error) if !matches!(error.kind(),std::io::ErrorKind::InvalidInput|std::io::ErrorKind::PermissionDenied|std::io::ErrorKind::NotConnected)=>{
                        traffic::accept_error();
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        continue
                    },
                    Err(error)=>return Err(error.into()),
                };
                if socket.set_nodelay(true).is_err(){continue;}
                let permit = match connection_slots.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => { traffic::transport(source.ip(),"capacity");drop(socket); continue; },
                };
                let acceptor = acceptor.clone();
                let router = app.clone();
                tokio::spawn(async move {
                    let _connection_permit = permit;
                    let handshake_start=Instant::now();
                    let tls = match tokio::time::timeout(Duration::from_secs(8), acceptor.accept(socket)).await {
                        Ok(Ok(tls)) => tls,
                        Ok(Err(error)) => {traffic::handshake(source.ip(),handshake_start,Some(&error));return},
                        Err(_)=>{traffic::handshake(source.ip(),handshake_start,None);return},
                    };
                    let identity = match tls.get_ref().1.peer_certificates().and_then(|v| v.first()) {
                        Some(der) => match certificate_spki(der.as_ref()) {
                            Ok(spki) => Some(ClientFingerprint(hex::encode(Sha256::digest(spki)))),
                            Err(_) => return,
                        },
                        None => None,
                    };
                    let service = service_fn(move |req: Request<Incoming>| {
                        let mut req = req.map(Body::new);
                        req.extensions_mut().insert(source.ip());
                        if let Some(identity) = &identity {
                            req.extensions_mut().insert(identity.clone());
                        }
                        let router = router.clone();
                        async move { router.oneshot(req).await }
                    });
                    let mut http = hyper::server::conn::http1::Builder::new();
                    http.max_buf_size(16 * 1024)
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(12));
                    if http.serve_connection(TokioIo::new(tls), service).with_upgrades().await.is_err(){traffic::transport(source.ip(),"http_interrupted");}
                });
            }
            _ = ticker.tick() => {
                // A ledger failure is fatal. Never continue accepting new
                // approvals after losing durable revocation capability.
                if let Err(error)=hub.sweep().await{
                    hub.close_all().await;
                    return Err(error);
                }
            }
            _ = &mut shutdown => {
                let rooms: Vec<String> = hub.relays.lock().await.keys().cloned().collect();
                for id in rooms { hub.close_relay(&id).await; }
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn offline_enrollment_ca_key_must_not_be_on_serving_host() {
        let root = std::env::temp_dir().join(format!("aegis-ca-offline-{}", fresh_id()));
        crate::pki::bootstrap(&root, "127.0.0.1", "demo").expect("bootstrap");
        let cfg = crate::pki::load_server(&root.join("server/server.json")).expect("config");
        assert!(assert_offline_ca_not_deployed(&cfg).is_err());
        std::fs::remove_file(root.join("pki/ca-key.pem")).expect("transfer signing key offline");
        assert!(assert_offline_ca_not_deployed(&cfg).is_ok());
        std::fs::remove_dir_all(root).expect("cleanup");
    }

    #[tokio::test]
    async fn per_enrollment_api_request_rate_is_bounded() {
        let root = std::env::temp_dir().join(format!("aegis-rate-{}", uuid::Uuid::new_v4()));
        // Use a normal private ledger rather than mock an untrusted principal.
        let state = root.join("ledger.json");
        crate::ledger::create_private_dir(&root).expect("private temporary directory");
        crate::ledger::initialize(&state).expect("ledger init");
        let ledger = Ledger::open(&state).expect("ledger");
        let hub = Hub::new(ledger);
        for _ in 0..20 {
            hub.admit_session_request("enrolled-key-a")
                .await
                .expect("within limit");
        }
        assert!(matches!(
            hub.admit_session_request("enrolled-key-a").await,
            Err(ApiError(StatusCode::TOO_MANY_REQUESTS, _))
        ));
        hub.admit_session_request("enrolled-key-b")
            .await
            .expect("independent key");
        drop(hub);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn cross_site_websocket_origins_are_always_denied() {
        let mut headers = HeaderMap::new();
        assert!(validate_relay_origin(&headers).is_ok());
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://attacker.example"),
        );
        assert!(validate_relay_origin(&headers).is_err());
        headers.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(validate_relay_origin(&headers).is_err());
    }

    #[test]
    fn duplicate_json_and_wrong_content_types_are_rejected_before_authorization() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let valid = Bytes::from_static(br#"{"support_id":"1234567890123456","allow_control":false,"request_id":"0123456789abcdef0123456789abcdef"}"#);
        assert!(strict_request_body::<SessionRequest>(&headers, &valid).is_ok());
        for payload in [
            br#"{"support_id":"1234567890123456","allow_control":false,"allow_control":true,"request_id":"0123456789abcdef0123456789abcdef"}"#.as_slice(),
            br#"{"support_id":"1234567890123456","allow_control":false,"Allow_Control":true,"request_id":"0123456789abcdef0123456789abcdef"}"#.as_slice(),
            br#"{"support_id":"1234567890123456","allow_control":false,"request_id":"0123456789abcdef0123456789abcdef","extra":1}"#.as_slice(),
        ] {
            assert!(strict_request_body::<SessionRequest>(&headers, &Bytes::copy_from_slice(payload)).is_err());
        }
        let malformed_decision =
            Bytes::from_static(br#"{"approve":true,"approve":false,"allow_control":false}"#);
        assert!(strict_request_body::<HostDecision>(&headers, &malformed_decision).is_err());
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert!(strict_request_body::<SessionRequest>(&headers, &valid).is_err());
        headers.append(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert!(
            strict_request_body::<SessionRequest>(&headers, &valid).is_err(),
            "duplicate Content-Type headers cannot alter security parsing"
        );
    }

    fn sample_pending() -> Session {
        let at = Utc::now();
        Session {
            external: false,
            id: "c".repeat(32),
            request_id: "d".repeat(32),
            tenant: "demo".into(),
            support_id: "1234567890123456".into(),
            host_key: "a".repeat(64),
            technician_key: "b".repeat(64),
            personal: false,
            web_client: false,
            access_id: String::new(),
            relay_started: false,
            requested_control: false,
            approved_control: false,
            attended_public_key: String::new(),
            attended_fingerprint: String::new(),
            phase: SessionPhase::Pending,
            created_at: at,
            expires_at: at + ChronoDuration::seconds(PENDING_SECONDS),
        }
    }
    #[test]
    fn join_deadline_never_ends_a_paired_relay_but_revocation_does() {
        let mut s = sample_pending();
        let later = s.expires_at + ChronoDuration::days(90);
        assert!(!s.open_at(later));
        s.phase = SessionPhase::HostApprovedTransportOnly;
        assert!(!s.open_at(later));
        s.relay_started = true;
        assert!(s.open_at(later));
        s.phase = SessionPhase::Revoked;
        assert!(!s.open_at(later));
    }
    #[test]
    fn transport_visibility_cannot_cross_tenants_or_participants() {
        let session = sample_pending();
        let at = session.created_at;
        let mut actor = Enrollment {
            fingerprint: "b".repeat(64),
            tenant: "demo".into(),
            role: "technician".into(),
            alias: "operator".into(),
            support_id: String::new(),
            disabled: false,
            enrolled_at: at,
        };
        assert!(can_see(&session, &actor));
        actor.tenant = "other".into();
        assert!(!can_see(&session, &actor));
        actor.tenant = "demo".into();
        actor.fingerprint = "e".repeat(64);
        assert!(!can_see(&session, &actor));
        actor.fingerprint = "a".repeat(64);
        actor.role = "host".into();
        assert!(can_see(&session, &actor));
    }
    #[tokio::test]
    async fn foreground_host_offline_revokes_pending_sessions_and_prevents_new_requests() {
        let root = std::env::temp_dir().join(format!("aegis-m28-host-offline-{}", fresh_id()));
        crate::pki::bootstrap(&root, "127.0.0.1", "demo").expect("offline bootstrap");
        let host = crate::pki::enroll(&root, "demo", "host", "host01").expect("enroll host");
        let _other = crate::pki::enroll(&root, "demo", "host", "anotherhost").expect("second host");
        let tech = crate::pki::enroll(&root, "demo", "technician", "support01")
            .expect("enroll technician");
        let config =
            crate::pki::load_server(&root.join("server/server.json")).expect("server config");
        let ledger = crate::ledger::Ledger::open(&config.state_file).expect("state ledger");
        let hub = Hub::new(ledger);
        let host_pin = ClientFingerprint(host.fingerprint.clone());
        let tech_pin = ClientFingerprint(tech.fingerprint);
        let heartbeat_response = heartbeat(
            State(hub.clone()),
            Extension(host_pin.clone()),
            Bytes::new(),
        )
        .await
        .expect("foreground sharing heartbeat");
        assert_eq!(heartbeat_response.0["online"].as_bool(), Some(true));
        assert_eq!(
            heartbeat_response.0["support_id"].as_str(),
            Some(host.support_id.as_str())
        );
        assert!(hub.is_online(&host.fingerprint).await);
        let own = portal(
            State(hub.clone()),
            Extension(host_pin.clone()),
            axum::extract::Query(super::Overview::default()),
        )
        .await
        .unwrap()
        .0;
        assert!(own.contains("host01") && !own.contains("anotherhost"));
        let team = portal(
            State(hub.clone()),
            Extension(tech_pin.clone()),
            axum::extract::Query(super::Overview::default()),
        )
        .await
        .unwrap()
        .0;
        assert!(team.contains("anotherhost") && team.contains("host01"));
        assert!(team.find("host01").unwrap() < team.find("anotherhost").unwrap());
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let request_id = fresh_id();
        let body = Bytes::from(
            json!({
                "support_id":host.support_id.clone(),
                "allow_control":false,
                "request_id":request_id,
            })
            .to_string(),
        );
        let (_, requested) = create_session(
            State(hub.clone()),
            Extension(tech_pin.clone()),
            headers.clone(),
            body,
        )
        .await
        .expect("registered Host accepts pending request");
        assert_eq!(requested.0.phase, SessionPhase::Pending);
        let response = host_offline(State(hub.clone()), Extension(host_pin), Bytes::new())
            .await
            .expect("explicit foreground stop");
        assert_eq!(response.0["online"], false);
        assert_eq!(response.0["revoked_sessions"], 1);
        assert!(!hub.is_online(&host.fingerprint).await);
        let stored = hub.ledger.snapshot().expect("durable snapshot");
        assert_eq!(
            stored.sessions[&requested.0.id].phase,
            SessionPhase::Revoked
        );
        let second = Bytes::from(
            json!({
                "support_id":host.support_id.clone(),
                "allow_control":false,
                "request_id":fresh_id(),
            })
            .to_string(),
        );
        let denied = create_session(State(hub.clone()), Extension(tech_pin), headers, second).await;
        assert!(matches!(denied, Err(ApiError(StatusCode::CONFLICT, _))));
        drop(hub);
        std::fs::remove_dir_all(root).expect("dispose isolated PKI fixture");
    }
    #[test]
    fn portal_filters_and_extreme_pages_are_bounded() {
        use super::{paging, Overview, Visibility};
        assert_eq!(paging(usize::MAX, 0, 24), (1, 1));
        assert_eq!(paging(usize::MAX, 25, 24), (2, 2));
        assert_eq!(paging(0, 16, 16), (1, 1));
        assert!(!Visibility::Offline.includes(true));
        assert!(Visibility::Offline.includes(false));
        let view = Overview {
            show: Visibility::Online,
            live: true,
            page: 3,
            history: 1,
            open: false,
        };
        assert_eq!(
            view.link(),
            "/?show=online&amp;live=true&amp;open=false&amp;page=3&amp;history=1"
        );
    }
}
