//! M46 native, durable signed attended-intent API. This module is deliberately
//! not a remote-control or relay-grant API. All four actions require a fresh
//! device-bound P-384 request proof and reject replay across restarts.
//! A Full identity can request an online Host or Full in its own tenant.
//! The target must explicitly consent; Quick Support is unavailable until
//! one-time password proof is bound to the encrypted native session protocol.
use super::{error, parse, verify_device_action, ManagedHub};
use crate::model::{
    fresh_id, valid_request_id, valid_support_id, ManagedAccessMode, ManagedConnectPhase,
    ManagedConnectRequest, ManagedDevice,
};
use anyhow::ensure;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

// No anonymous admission or browser-provided bearer identity is accepted.
// Native operator devices currently supply the authenticated Full identity.
type Failure = (StatusCode, Json<Value>);
type ApiResult = std::result::Result<(StatusCode, Json<Value>), Failure>;
pub(super) type Check<T> = std::result::Result<T, Failure>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestInput {
    target_id: String,
    scope: String,
    request_id: String,
    #[serde(default)]
    access_mode: ManagedAccessMode,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionInput {
    approve: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordDecisionInput {
    valid: bool,
    generation: u64,
}

pub(super) fn routes() -> Router<Arc<ManagedHub>> {
    Router::new()
        .route("/api/v2/sessions", post(create))
        .route("/api/v2/sessions/pending", get(pending))
        .route("/api/v2/sessions/{id}", get(status))
        .route("/api/v2/sessions/{id}/decision", post(decision))
        .route(
            "/api/v2/sessions/{id}/password-decision",
            post(password_decision),
        )
        .route("/api/v2/sessions/{id}/cancel", post(cancel))
}

/// Validates the enrolled device key *and* writes a single-use signed-request
/// nonce before a handler may make a management decision. The actor header is
/// only a locator; the corresponding pinned public key verifies the proof.
pub(super) fn authenticated(
    h: &Arc<ManagedHub>,
    headers: &HeaderMap,
    body: &Bytes,
    method: &str,
    route: &str,
) -> Check<ManagedDevice> {
    let ids = headers.get_all("x-aegis-device-id");
    if ids.iter().count() != 1 {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "exactly one device ID required",
        ));
    }
    let id = ids
        .iter()
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "invalid device ID"))?;
    if !valid_support_id(id) {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid device ID"));
    }
    let state = h
        .ledger
        .snapshot()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "state unavailable"))?;
    let device = state
        .managed
        .devices
        .get(id)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "device not enrolled"))?;
    if device.disabled
        || !matches!(device.edition.as_str(), "host" | "full" | "quick")
        || (device.edition == "quick"
            && (h.quick_tenant.as_deref() != Some(device.tenant.as_str())
                || !device
                    .lease_expires
                    .as_ref()
                    .is_some_and(|expires| expires > &Utc::now())))
    {
        return Err(error(
            StatusCode::FORBIDDEN,
            "active Host, Full, or leased Quick required",
        ));
    }
    let nonce = verify_device_action(device, headers, body, route, method)?;
    let result = device.clone();
    drop(state);
    let nonce_key = format!("{id}:{nonce}");
    h.ledger
        .update(|state| {
            let now = Utc::now();
            state
                .managed
                .device_nonces
                .retain(|_, expiry| *expiry > now);
            ensure!(
                state.managed.device_nonces.len() < 100_000,
                "managed replay store full"
            );
            ensure!(
                !state.managed.device_nonces.contains_key(&nonce_key),
                "signed request replayed"
            );
            let current = state
                .managed
                .devices
                .get(id)
                .ok_or_else(|| anyhow::anyhow!("device retired"))?;
            ensure!(
                !current.disabled
                    && current.public_key_hash == result.public_key_hash
                    && current.tenant == result.tenant
                    && current.edition == result.edition,
                "device identity changed or revoked"
            );
            state
                .managed
                .device_nonces
                .insert(nonce_key, now + ChronoDuration::seconds(180));
            Ok(())
        })
        .map_err(|_| error(StatusCode::CONFLICT, "signed request replayed or revoked"))?;
    Ok(result)
}

fn reachable(device: &ManagedDevice) -> bool {
    !device.disabled
        && device.last_seen.as_ref().is_some_and(|at| {
            *at > Utc::now() - ChronoDuration::seconds(90)
                && *at <= Utc::now() + ChronoDuration::seconds(30)
        })
}

fn published(session: &ManagedConnectRequest) -> Value {
    let phase = if session.phase.active() && session.expires_at <= Utc::now() {
        json!("expired")
    } else {
        json!(session.phase)
    };
    json!({"id":session.id,"request_id":session.request_id,"requester_id":session.requester_id,
        "target_id":session.target_id,"scope":session.scope,"phase":phase,
        "expires_at":session.expires_at,"remote_control_authorized":false,
        "password_verified":false,"endpoint_password_checked":session.endpoint_password_checked,
        "access_mode":session.access_mode,"password_generation":session.password_generation,
        "relay_available":false})
}

async fn create(State(h): State<Arc<ManagedHub>>, headers: HeaderMap, body: Bytes) -> ApiResult {
    h.admit().await?;
    let actor = authenticated(&h, &headers, &body, "POST", "/api/v2/sessions")?;
    let input: RequestInput = parse(&headers, &body)?;
    if actor.edition != "full"
        || !valid_support_id(&input.target_id)
        || !valid_request_id(&input.request_id)
        || !matches!(input.scope.as_str(), "view" | "pointer")
    {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "valid Full connection intent required",
        ));
    }
    let now = Utc::now();
    let (session, created) = h
        .ledger
        .update(|state| {
            let initiator = state
                .managed
                .devices
                .get(&actor.id)
                .ok_or_else(|| anyhow::anyhow!("initiator removed"))?;
            ensure!(
                !initiator.disabled && initiator.edition == "full",
                "Full revoked"
            );
            let target = state
                .managed
                .devices
                .get(&input.target_id)
                .ok_or_else(|| anyhow::anyhow!("target unavailable"))?;
            // Quick requires an explicit guest tenant and an unexpired process
            // lease. A device ID does not authorize control or bypass a password.
            let mode_compatible = match input.access_mode {
                ManagedAccessMode::Attended => matches!(target.edition.as_str(), "host" | "full"),
                ManagedAccessMode::FullPassword => target.edition == "full",
                ManagedAccessMode::QuickPassword => {
                    target.edition == "quick"
                        && h.quick_tenant.as_deref() == Some(target.tenant.as_str())
                        && target
                            .lease_expires
                            .as_ref()
                            .is_some_and(|e| e > &Utc::now())
                }
            };
            ensure!(
                actor.id != target.id
                    && actor.tenant == target.tenant
                    && mode_compatible
                    && reachable(target),
                "target unavailable for the requested authentication mode"
            );
            // Device enrollment, tenant equality and a known Support ID are
            // NOT authorization. Require an explicit, unexpired, exact offline
            // policy grant before any request, including an idempotent retry.
            ensure!(
                state.managed.permits_request(
                    &actor.id,
                    &input.target_id,
                    input.access_mode,
                    &input.scope,
                    &now
                ),
                "requester lacks explicit target and scope authorization"
            );
            // Exact idempotent retry. The caller may not reuse a request ID to
            // switch its target or escalate scope after it is recorded.
            if let Some(previous) = state
                .managed
                .connect_requests
                .values()
                .find(|v| v.requester_id == actor.id && v.request_id == input.request_id)
            {
                ensure!(
                    previous.target_id == input.target_id
                        && previous.scope == input.scope
                        && previous.access_mode == input.access_mode,
                    "request ID reused with different authorization"
                );
                return Ok((previous.clone(), false));
            }
            ensure!(
                state.managed.connect_requests.len() < 10_000,
                "request capacity exceeded"
            );
            ensure!(
                state
                    .managed
                    .connect_requests
                    .values()
                    .filter(|v| v.requester_id == actor.id
                        && v.phase == ManagedConnectPhase::Pending
                        && v.expires_at > now)
                    .count()
                    < 5,
                "requester concurrency limit reached"
            );
            ensure!(
                state
                    .managed
                    .connect_requests
                    .values()
                    .filter(|v| v.target_id == input.target_id
                        && v.phase == ManagedConnectPhase::Pending
                        && v.expires_at > now)
                    .count()
                    < 3,
                "recipient request limit reached"
            );
            let item = ManagedConnectRequest {
                id: fresh_id(),
                request_id: input.request_id.clone(),
                tenant: actor.tenant.clone(),
                requester_id: actor.id.clone(),
                target_id: input.target_id.clone(),
                scope: input.scope,
                access_mode: input.access_mode,
                endpoint_password_checked: false,
                password_generation: 0,
                phase: ManagedConnectPhase::Pending,
                created_at: now,
                expires_at: now + ChronoDuration::seconds(90),
            };
            ensure!(
                !state.managed.connect_requests.contains_key(&item.id)
                    && !state.managed.consumed_relay_requests.contains(&item.id),
                "managed connection ID collision"
            );
            state
                .managed
                .connect_requests
                .insert(item.id.clone(), item.clone());
            state.record(now, &actor.id, "managed.session.request", &item.id)?;
            Ok((item, true))
        })
        .map_err(|_| {
            error(
                StatusCode::CONFLICT,
                "request denied, stale or replay conflict",
            )
        })?;
    Ok((
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(published(&session)),
    ))
}

async fn pending(State(h): State<Arc<ManagedHub>>, headers: HeaderMap, body: Bytes) -> ApiResult {
    h.admit().await?;
    if !body.is_empty() {
        return Err(error(StatusCode::BAD_REQUEST, "GET must have no body"));
    }
    let actor = authenticated(&h, &headers, &body, "GET", "/api/v2/sessions/pending")?;
    let snapshot = h
        .ledger
        .snapshot()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "state unavailable"))?;
    let now = Utc::now();
    let requests: Vec<_> = snapshot
        .managed
        .connect_requests
        .values()
        .filter(|s| {
            s.target_id == actor.id
                && s.tenant == actor.tenant
                && s.phase == ManagedConnectPhase::Pending
                && s.expires_at > now
        })
        .take(20)
        .map(published)
        .collect();
    Ok((
        StatusCode::OK,
        Json(json!({"requests":requests,"relay_available":false})),
    ))
}

async fn status(
    State(h): State<Arc<ManagedHub>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    h.admit().await?;
    if !valid_request_id(&id) || !body.is_empty() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "invalid request status lookup",
        ));
    }
    let route = format!("/api/v2/sessions/{id}");
    let actor = authenticated(&h, &headers, &body, "GET", &route)?;
    let snapshot = h
        .ledger
        .snapshot()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "state unavailable"))?;
    let item = snapshot
        .managed
        .connect_requests
        .get(&id)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "connection request not found"))?;
    if item.tenant != actor.tenant || (item.requester_id != actor.id && item.target_id != actor.id)
    {
        return Err(error(StatusCode::NOT_FOUND, "connection request not found"));
    }
    Ok((StatusCode::OK, Json(published(item))))
}

async fn decision(
    State(h): State<Arc<ManagedHub>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    h.admit().await?;
    if !valid_request_id(&id) {
        return Err(error(StatusCode::BAD_REQUEST, "invalid request ID"));
    }
    let route = format!("/api/v2/sessions/{id}/decision");
    let actor = authenticated(&h, &headers, &body, "POST", &route)?;
    let input: DecisionInput = parse(&headers, &body)?;
    let item=h.ledger.update(|state| {
        let current=state.managed.connect_requests.get(&id)
            .ok_or_else(||anyhow::anyhow!("request no longer active"))?;
        ensure!(state.managed.permits_request(&current.requester_id,&current.target_id,
            current.access_mode,&current.scope,&Utc::now()),
            "access grant revoked or expired before consent");
        let entry=state.managed.connect_requests.get_mut(&id)
            .ok_or_else(||anyhow::anyhow!("request no longer active"))?;
        ensure!(entry.target_id==actor.id && entry.tenant==actor.tenant &&
            entry.phase==ManagedConnectPhase::Pending && entry.expires_at>Utc::now() &&
            entry.access_mode==ManagedAccessMode::Attended,
            "only attended requests permit direct consent; password modes require local verification");
        entry.phase=if input.approve {ManagedConnectPhase::ConsentedTransportOnly}
                    else{ManagedConnectPhase::Denied};
        let item=entry.clone();
        state.record(Utc::now(),&actor.id,"managed.session.decision",&id)?;
        Ok(item)
    }).map_err(|_|error(StatusCode::CONFLICT,"consent declined or request expired"))?;
    Ok((StatusCode::OK, Json(published(&item))))
}

/// An enrolled target reports LOCAL password-verification outcome using its
/// device key. A verified report is NOT a remote media grant: the E2EE
/// authorization/handshake must separately bind the exact request, scope,
/// endpoint key and password verifier. The Hub never receives a password.
async fn password_decision(
    State(h): State<Arc<ManagedHub>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    h.admit().await?;
    if !valid_request_id(&id) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "invalid password request ID",
        ));
    }
    let route = format!("/api/v2/sessions/{id}/password-decision");
    let actor = authenticated(&h, &headers, &body, "POST", &route)?;
    let input: PasswordDecisionInput = parse(&headers, &body)?;
    let item = h
        .ledger
        .update(|state| {
            // Check immutable request and target BEFORE mutating. The signature
            // replay marker was already durably committed by authenticated().
            let current = state
                .managed
                .connect_requests
                .get(&id)
                .ok_or_else(|| anyhow::anyhow!("password request absent"))?;
            ensure!(
                current.target_id == actor.id
                    && current.tenant == actor.tenant
                    && current.phase == ManagedConnectPhase::Pending
                    && current.expires_at > Utc::now(),
                "only live target may confirm a password challenge"
            );
            let mode = current.access_mode;
            ensure!(
                state.managed.permits_request(
                    &current.requester_id,
                    &current.target_id,
                    current.access_mode,
                    &current.scope,
                    &Utc::now()
                ),
                "managed access grant revoked or expired before password decision"
            );
            ensure!(
                matches!(
                    mode,
                    ManagedAccessMode::FullPassword | ManagedAccessMode::QuickPassword
                ),
                "an attended request cannot be promoted by a password assertion"
            );
            ensure!(
                (mode == ManagedAccessMode::FullPassword
                    && actor.edition == "full"
                    && input.generation == 0)
                    || (mode == ManagedAccessMode::QuickPassword
                        && actor.edition == "quick"
                        && input.generation > 0
                        && actor
                            .lease_expires
                            .as_ref()
                            .is_some_and(|expires| expires > &Utc::now())),
                "target edition, generation, or Quick lease invalid"
            );
            if mode == ManagedAccessMode::QuickPassword && input.valid {
                // Durable generation high-water remains effective even when old
                // session records are compacted away.
                ensure!(
                    state
                        .managed
                        .quick_generation_fresh(&actor.id, input.generation),
                    "Quick code generation already consumed"
                );
            }
            let entry = state
                .managed
                .connect_requests
                .get_mut(&id)
                .ok_or_else(|| anyhow::anyhow!("password request disappeared"))?;
            if input.valid {
                entry.endpoint_password_checked = true;
                entry.password_generation = input.generation;
                entry.phase = ManagedConnectPhase::ConsentedTransportOnly;
            } else {
                entry.phase = ManagedConnectPhase::Denied;
            }
            let item = entry.clone();
            if mode == ManagedAccessMode::QuickPassword && input.valid {
                state
                    .managed
                    .quick_consumed_generations
                    .insert(actor.id.clone(), input.generation);
            }
            state.record(
                Utc::now(),
                &actor.id,
                "managed.session.password_checked",
                &id,
            )?;
            Ok(item)
        })
        .map_err(|_| {
            error(
                StatusCode::CONFLICT,
                "password decision denied, expired or replayed",
            )
        })?;
    Ok((StatusCode::OK, Json(published(&item))))
}

async fn cancel(
    State(h): State<Arc<ManagedHub>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    h.admit().await?;
    if !valid_request_id(&id) || body.as_ref() != b"{}" {
        return Err(error(StatusCode::BAD_REQUEST, "invalid cancellation"));
    }
    let route = format!("/api/v2/sessions/{id}/cancel");
    let actor = authenticated(&h, &headers, &body, "POST", &route)?;
    let item = h
        .ledger
        .update(|state| {
            let entry = state
                .managed
                .connect_requests
                .get_mut(&id)
                .ok_or_else(|| anyhow::anyhow!("unknown request"))?;
            ensure!(
                entry.tenant == actor.tenant
                    && (entry.requester_id == actor.id || entry.target_id == actor.id),
                "not a participant"
            );
            ensure!(entry.phase.active(), "request already final");
            entry.phase = ManagedConnectPhase::Cancelled;
            let item = entry.clone();
            state.record(Utc::now(), &actor.id, "managed.session.cancel", &id)?;
            Ok(item)
        })
        .map_err(|_| error(StatusCode::CONFLICT, "request cannot be cancelled"))?;
    Ok((StatusCode::OK, Json(published(&item))))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn immutable_scope_and_no_relay_authorization() {
        let item = ManagedConnectRequest {
            id: fresh_id(),
            request_id: fresh_id(),
            tenant: "Pilot".into(),
            requester_id: "1111111111111111".into(),
            target_id: "2222222222222222".into(),
            scope: "view".into(),
            access_mode: ManagedAccessMode::Attended,
            endpoint_password_checked: false,
            password_generation: 0,
            phase: ManagedConnectPhase::ConsentedTransportOnly,
            created_at: Utc::now(),
            expires_at: Utc::now() + ChronoDuration::seconds(90),
        };
        let serialized = published(&item);
        assert_eq!(serialized["remote_control_authorized"], false);
        assert_eq!(serialized["password_verified"], false);
        assert_eq!(serialized["relay_available"], false);
        let mut expired = item;
        expired.expires_at = Utc::now() - ChronoDuration::seconds(1);
        assert_eq!(
            published(&expired)["phase"],
            "expired",
            "expired consent cannot remain valid"
        );
    }
}
