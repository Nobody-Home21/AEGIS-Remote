//! EXPERIMENTAL native managed attended relay. Intentionally disabled in
//! production/default builds. The target-side attended engine MUST still
//! authenticate an end-to-end ClientHello, verify the host key, and demand
//! local screen-sharing consent. No password/unattended modes can attach here.
//! This forwards opaque records and never emits desktop authorization tokens.
use super::super::{PeerRole, RelayEnd, RelayRoom};
use super::{consent::authenticated, error, ManagedHub};
use crate::model::{
    valid_request_id, ManagedAccessMode, ManagedConnectPhase, ManagedConnectRequest, ManagedState,
};
use anyhow::ensure;
use axum::{
    body::Bytes,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::Mutex;

pub(super) fn routes() -> Router<Arc<ManagedHub>> {
    Router::new().route("/api/v2/sessions/{id}/relay", get(relay))
}

/// The user-controlled header is *never* an identity. A signed GET request
/// is verified against the Hub-pinned P-384 key and consumes a durable nonce
/// before this handler considers opening any socket.
async fn relay(
    State(h): State<Arc<ManagedHub>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, (StatusCode, axum::Json<serde_json::Value>)> {
    h.admit().await?;
    if !valid_request_id(&id) || headers.contains_key(header::ORIGIN) {
        return Err(error(
            StatusCode::FORBIDDEN,
            "invalid or browser-origin relay request",
        ));
    }
    let route = format!("/api/v2/sessions/{id}/relay");
    let actor = authenticated(&h, &headers, &Bytes::new(), "GET", &route)?;
    let role = if h.may_attach(&id, &actor.id, true, true) {
        PeerRole::Technician
    } else if h.may_attach(&id, &actor.id, false, true) {
        PeerRole::Host
    } else {
        return Err(error(
            StatusCode::FORBIDDEN,
            "managed attended session is not attachable",
        ));
    };
    let slot = h
        .upgrades
        .clone()
        .try_acquire_owned()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "relay capacity exhausted"))?;
    Ok(ws
        .max_message_size(256 * 1024)
        .max_frame_size(256 * 1024)
        .on_upgrade(move |socket| async move {
            let _slot = slot;
            h.relay_socket(id, actor.id, role, socket).await;
        }))
}

/// M52: the definitive pre-pairing policy check. Run this against the exact
/// ledger revision that will durably consume the request ID; an earlier
/// WebSocket admission check cannot safely substitute for this.
fn pairing_policy(
    managed: &ManagedState,
    id: &str,
    signed_host_id: &str,
    now: &chrono::DateTime<Utc>,
) -> anyhow::Result<()> {
    let request = managed
        .connect_requests
        .get(id)
        .ok_or_else(|| anyhow::anyhow!("managed request missing"))?;
    ensure!(
        request.access_mode == ManagedAccessMode::Attended
            && request.phase == ManagedConnectPhase::ConsentedTransportOnly
            && !request.endpoint_password_checked
            && &request.expires_at > now
            && request.target_id == signed_host_id,
        "managed transport consent or signed Host identity no longer valid"
    );
    ensure!(
        !managed.consumed_relay_requests.contains(id),
        "managed relay join replay"
    );
    ensure!(
        managed.permits_request(
            &request.requester_id,
            &request.target_id,
            request.access_mode,
            &request.scope,
            now
        ),
        "managed access grant revoked or expired before relay commit"
    );
    let requester = managed
        .devices
        .get(&request.requester_id)
        .ok_or_else(|| anyhow::anyhow!("managed requester missing"))?;
    let target = managed
        .devices
        .get(&request.target_id)
        .ok_or_else(|| anyhow::anyhow!("managed target missing"))?;
    let min_seen = now.to_owned() - chrono::Duration::seconds(90);
    let max_seen = now.to_owned() + chrono::Duration::seconds(30);
    let fresh = |device: &crate::model::ManagedDevice| {
        device
            .last_seen
            .as_ref()
            .is_some_and(|seen| seen > &min_seen && seen <= &max_seen)
    };
    ensure!(
        !requester.disabled
            && !target.disabled
            && requester.id == request.requester_id
            && target.id == request.target_id
            && requester.edition == "full"
            && matches!(target.edition.as_str(), "host" | "full")
            && requester.tenant == request.tenant
            && target.tenant == request.tenant
            && fresh(requester)
            && fresh(target),
        "managed endpoint revoked, offline or outside authorized tenant"
    );
    Ok(())
}

/// Session admission and live forwarding have deliberately different replay
/// requirements. Before a join, the pairing ID MUST be unused and its short
/// consent window still open. Once paired, the session MUST carry its durable
/// one-use marker; the original join window is no longer a session time cap.
/// A restored/truncated ledger without the marker fails closed for live I/O.
fn relay_stage_allows(
    session: &ManagedConnectRequest,
    consumed: bool,
    joining: bool,
    now: &chrono::DateTime<Utc>,
) -> bool {
    let stage = if joining {
        !consumed && &session.expires_at > now
    } else {
        consumed
    };
    stage
        && session.phase == ManagedConnectPhase::ConsentedTransportOnly
        && session.access_mode == ManagedAccessMode::Attended
        && !session.endpoint_password_checked
}

/// Remove only the room that belongs to the closing socket. This is a
/// deliberately pure helper so the stale teardown behavior can be tested
/// without starting any listening sockets or authenticating a lab Hub.
fn take_matching_room(
    rooms: &mut HashMap<String, Arc<Mutex<RelayRoom>>>,
    id: &str,
    room: &Arc<Mutex<RelayRoom>>,
) -> Option<Arc<Mutex<RelayRoom>>> {
    if rooms
        .get(id)
        .is_some_and(|active| Arc::ptr_eq(active, room))
    {
        rooms.remove(id)
    } else {
        None
    }
}

impl ManagedHub {
    /// The 90-second request window controls JOIN only, not the duration of an
    /// already paired relay. Live relays remain subject to revocation, tenant
    /// policy, device disablement and the explicit grant expiry.
    /// Explicitly denies password sessions. The endpoint-side password
    /// verifier is not yet channel-bound to the AEGIS hybrid E2EE handshake.
    fn may_attach(&self, id: &str, device_id: &str, technician: bool, joining: bool) -> bool {
        let Ok(snapshot) = self.ledger.snapshot() else {
            return false;
        };
        let managed = &snapshot.managed;
        let Some(session) = managed.connect_requests.get(id) else {
            return false;
        };
        let now = Utc::now();
        // A post-pair socket must have a durable one-use marker. A pre-pair
        // socket must NOT have one. Refuse malformed ledger rollback/replay.
        let consumed = managed.consumed_relay_requests.contains(id);
        if !relay_stage_allows(session, consumed, joining, &now)
            || !managed.permits_request(
                &session.requester_id,
                &session.target_id,
                session.access_mode,
                &session.scope,
                &now,
            )
        {
            return false;
        }
        let Some(requester) = managed.devices.get(&session.requester_id) else {
            return false;
        };
        let Some(target) = managed.devices.get(&session.target_id) else {
            return false;
        };
        let participant = if technician { requester } else { target };
        let present = |device: &crate::model::ManagedDevice| {
            device.last_seen.as_ref().is_some_and(|seen| {
                *seen > now - chrono::Duration::seconds(90)
                    && *seen <= now + chrono::Duration::seconds(30)
            })
        };
        participant.id == device_id
            && !requester.disabled
            && !target.disabled
            && requester.tenant == session.tenant
            && target.tenant == session.tenant
            && requester.edition == "full"
            && matches!(target.edition.as_str(), "host" | "full")
            && present(requester)
            && present(target)
    }

    /// Only the target Host/Full commits the pairing after both signed
    /// endpoints have attached. The ledger transaction is atomic with audit;
    /// a second join after a crash or disconnect is always rejected.
    fn consume_once(&self, id: &str, signed_host_id: &str) -> bool {
        // M52: admission must be checked inside the SAME durable ledger
        // transaction as the one-use pairing marker. A grant may be revoked,
        // a device disabled, or its lease expire after initial WS admission.
        // Rechecking only phase and expiry previously left a TOCTOU window.
        self.ledger
            .update(|state| {
                let now = Utc::now();
                pairing_policy(&state.managed, id, signed_host_id, &now)?;
                state.managed.consumed_relay_requests.insert(id.to_owned());
                state.record(now, "hub", "managed.relay.paired", id)?;
                Ok(())
            })
            .is_ok()
    }

    fn was_consumed(&self, id: &str) -> bool {
        self.ledger
            .snapshot()
            .is_ok_and(|state| state.managed.consumed_relay_requests.contains(id))
    }

    /// Commit only while the current room is still registered, not stopped,
    /// and has BOTH independently signed participants. Lock order is always
    /// registry -> room -> (synchronous) ledger update. This serializes a
    /// join against room teardown without changing the legacy /v1 relay.
    async fn consume_registered_room(
        &self,
        id: &str,
        signed_host_id: &str,
        room: &Arc<Mutex<RelayRoom>>,
    ) -> bool {
        let entries = self.relays.lock().await;
        if !entries
            .get(id)
            .is_some_and(|active| Arc::ptr_eq(active, room))
        {
            return false;
        }
        let guard = room.lock().await;
        if *guard.stop.borrow() || !*guard.ready.borrow() {
            return false;
        }
        self.consume_once(id, signed_host_id)
    }

    /// A teardown from an OLD socket must never remove a NEW room registered
    /// under the same pre-consumption request ID. Removing by ID alone races
    /// with reconnect and can terminate a healthy replacement pair.
    async fn close_relay(&self, id: &str, room: &Arc<Mutex<RelayRoom>>) {
        let removed = {
            let mut entries = self.relays.lock().await;
            take_matching_room(&mut entries, id, room)
        };
        let Some(current) = removed else {
            return;
        };
        current.lock().await.stop.send_replace(true);
        // A consumed request is permanently exhausted. Mark signaling final;
        // no stale room can cancel a newer in-flight pre-consumption room.
        let _ = self.ledger.update(|state| {
            if state.managed.consumed_relay_requests.contains(id) {
                if let Some(request) = state.managed.connect_requests.get_mut(id) {
                    if request.phase.active() {
                        request.phase = ManagedConnectPhase::Cancelled;
                        state.record(Utc::now(), "hub", "managed.relay.closed", id)?;
                    }
                }
            }
            Ok(())
        });
    }

    async fn relay_socket(
        self: Arc<Self>,
        id: String,
        participant: String,
        role: PeerRole,
        socket: WebSocket,
    ) {
        let technician = role == PeerRole::Technician;
        // The actor was verified against its P-384 enrolled key when the
        // HTTP Upgrade was admitted. Never replace that signed identity with
        // an identity read later from a mutable session record.
        let bound_to_signed_actor = self.ledger.snapshot().is_ok_and(|snapshot| {
            snapshot
                .managed
                .connect_requests
                .get(&id)
                .is_some_and(|session| {
                    let expected = if technician {
                        &session.requester_id
                    } else {
                        &session.target_id
                    };
                    expected == &participant
                })
        });
        if !bound_to_signed_actor || !self.may_attach(&id, &participant, technician, true) {
            return;
        }
        let room = {
            let mut entries = self.relays.lock().await;
            if !self.may_attach(&id, &participant, technician, true) {
                return;
            }
            if entries.len() >= 64 && !entries.contains_key(&id) {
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
            (end, room.ready.subscribe(), room.stop.subscribe())
        };
        let joined = tokio::select! {
            biased;
            _ = stop.changed() => false,
            result = tokio::time::timeout(Duration::from_secs(45), ready.wait_for(|r| *r)) =>
                matches!(result, Ok(Ok(_))),
        };
        // Target may win the commit race before the controller reaches this
        // check. A controller already attached before consumption is allowed
        // to wait for that exact durable commit, but no new upgrade can join.
        let join_valid = if technician {
            self.may_attach(&id, &participant, true, true)
                || (self.was_consumed(&id) && self.may_attach(&id, &participant, true, false))
        } else {
            self.may_attach(&id, &participant, false, true)
        };
        if !joined || !join_valid {
            self.close_relay(&id, &room).await;
            return;
        }
        // Do not forward even a single byte until one durable one-use join
        // has committed. Only the signed target can perform the transition.
        let admitted = if role == PeerRole::Host {
            self.consume_registered_room(&id, &participant, &room).await
        } else {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if self.was_consumed(&id) {
                        break true;
                    }
                    if !self.may_attach(&id, &participant, technician, true) {
                        break false;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap_or(false)
        };
        if !admitted || !self.may_attach(&id, &participant, technician, false) {
            self.close_relay(&id, &room).await;
            return;
        }
        let (mut outbound, mut inbound) = socket.split();
        const STALL: Duration = Duration::from_secs(10);
        let read = async {
            while let Ok(Some(Ok(packet))) =
                tokio::time::timeout(Duration::from_secs(75), inbound.next()).await
            {
                let channel = match packet {
                    Message::Binary(bytes) if !bytes.is_empty() && bytes.len() <= 256 * 1024 => {
                        peer.send(Message::Binary(bytes))
                    }
                    Message::Ping(bytes) => pong.send(Message::Pong(bytes)),
                    Message::Pong(_) => continue,
                    Message::Close(_) => break,
                    _ => break,
                };
                if !matches!(tokio::time::timeout(STALL, channel).await, Ok(Ok(()))) {
                    break;
                }
            }
        };
        // M51: a genuinely idle encrypted desktop should not be disconnected
        // merely because no image damage or pointer events were generated.
        // WebSocket PING/PONG verifies transport liveness every 25 seconds;
        // the inbound 75-second watchdog still closes dead or wedged peers.
        // This is a network health timer, not a session-duration cap.
        let write = async {
            let period = Duration::from_secs(25);
            let mut keepalive =
                tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let packet = tokio::select! {
                    biased;
                    // Heartbeats take precedence even under a saturated media
                    // queue; otherwise a view-only receiver could lose the
                    // connection while encrypted images keep arriving.
                    _ = keepalive.tick() => Message::Ping(Bytes::new()),
                    message = receive.recv() => match message {
                        Some(message) => message,
                        None => break,
                    },
                };
                if !matches!(
                    tokio::time::timeout(STALL, outbound.send(packet)).await,
                    Ok(Ok(()))
                ) {
                    break;
                }
            }
        };
        let revoked = async {
            while self.may_attach(&id, &participant, technician, false) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        tokio::select! {
            biased;
            _ = stop.changed() => {},
            () = revoked => {},
            () = read => {},
            () = write => {},
        };
        self.close_relay(&id, &room).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        managed_grant_key, ManagedAccessGrant, ManagedConnectRequest, ManagedDevice,
    };

    fn fixture() -> (ManagedState, String, String, chrono::DateTime<Utc>) {
        let now = Utc::now();
        let requester = "1111111111111111";
        let target = "2222222222222222";
        let id = "0123456789abcdef0123456789abcdef".to_owned();
        let mut managed = ManagedState::default();
        for (device_id, edition) in [(requester, "full"), (target, "host")] {
            managed.devices.insert(
                device_id.to_owned(),
                ManagedDevice {
                    id: device_id.to_owned(),
                    tenant: "pilot".into(),
                    edition: edition.into(),
                    alias: device_id.into(),
                    public_key_hash: "a".repeat(64),
                    public_key_spki: String::new(),
                    disabled: false,
                    enrolled_at: now,
                    last_seen: Some(now),
                    lease_expires: None,
                },
            );
        }
        managed.access_grants.insert(
            managed_grant_key(requester, target, ManagedAccessMode::Attended),
            ManagedAccessGrant {
                tenant: "pilot".into(),
                requester_id: requester.into(),
                target_id: target.into(),
                access_mode: ManagedAccessMode::Attended,
                max_scope: "pointer".into(),
                expires_at: now + chrono::Duration::hours(1),
            },
        );
        managed.connect_requests.insert(
            id.clone(),
            ManagedConnectRequest {
                id: id.clone(),
                request_id: "fedcba9876543210fedcba9876543210".into(),
                tenant: "pilot".into(),
                requester_id: requester.into(),
                target_id: target.into(),
                scope: "view".into(),
                access_mode: ManagedAccessMode::Attended,
                endpoint_password_checked: false,
                password_generation: 0,
                phase: ManagedConnectPhase::ConsentedTransportOnly,
                created_at: now,
                expires_at: now + chrono::Duration::seconds(90),
            },
        );
        (managed, id, target.to_owned(), now)
    }

    #[test]
    fn default_build_does_not_contain_managed_relay() {
        const { assert!(cfg!(feature = "experimental-managed-relay")) };
    }

    #[test]
    fn stale_room_teardown_never_closes_a_new_registered_room() {
        let old_room = Arc::new(Mutex::new(RelayRoom::new()));
        let new_room = Arc::new(Mutex::new(RelayRoom::new()));
        let id = "0123456789abcdef0123456789abcdef";
        let mut registry = HashMap::from([(id.to_owned(), new_room.clone())]);
        assert!(take_matching_room(&mut registry, id, &old_room).is_none());
        assert!(registry.get(id).is_some_and(|r| Arc::ptr_eq(r, &new_room)));
        assert!(take_matching_room(&mut registry, id, &new_room).is_some());
        assert!(!registry.contains_key(id));
    }

    #[test]
    fn relay_state_requires_durable_one_use_commit_for_live_forwarding() {
        let (mut state, id, _, now) = fixture();
        let request = state.connect_requests.get(&id).unwrap().clone();
        assert!(relay_stage_allows(&request, false, true, &now));
        assert!(!relay_stage_allows(&request, false, false, &now));
        assert!(!relay_stage_allows(&request, true, true, &now));
        // A successful pairing is uncapped by the short initial join window.
        assert!(relay_stage_allows(
            &request,
            true,
            false,
            &(now + chrono::Duration::hours(8))
        ));
        assert!(!relay_stage_allows(
            &request,
            false,
            true,
            &(now + chrono::Duration::minutes(3))
        ));
        state.connect_requests.get_mut(&id).unwrap().phase = ManagedConnectPhase::Cancelled;
        let cancelled = state.connect_requests.get(&id).unwrap();
        assert!(!relay_stage_allows(cancelled, true, false, &now));
    }

    #[test]
    fn atomic_join_policy_accepts_only_matching_unconsumed_attended_request() {
        let (mut state, id, host, now) = fixture();
        assert!(pairing_policy(&state, &id, &host, &now).is_ok());
        assert!(pairing_policy(&state, &id, "3333333333333333", &now).is_err());
        state.consumed_relay_requests.insert(id.clone());
        assert!(pairing_policy(&state, &id, &host, &now).is_err());
    }

    #[test]
    fn atomic_join_policy_denies_expired_consent_or_scope_escalation() {
        let (mut state, id, host, now) = fixture();
        state.connect_requests.get_mut(&id).unwrap().phase = ManagedConnectPhase::Pending;
        assert!(pairing_policy(&state, &id, &host, &now).is_err());
        state.connect_requests.get_mut(&id).unwrap().phase =
            ManagedConnectPhase::ConsentedTransportOnly;
        state
            .connect_requests
            .get_mut(&id)
            .unwrap()
            .endpoint_password_checked = true;
        assert!(pairing_policy(&state, &id, &host, &now).is_err());
        state
            .connect_requests
            .get_mut(&id)
            .unwrap()
            .endpoint_password_checked = false;
        assert!(pairing_policy(&state, &id, &host, &(now + chrono::Duration::minutes(3))).is_err());
        state.connect_requests.get_mut(&id).unwrap().scope = "pointer".into();
        state.access_grants.values_mut().next().unwrap().max_scope = "view".into();
        assert!(pairing_policy(&state, &id, &host, &now).is_err());
        state.connect_requests.get_mut(&id).unwrap().access_mode = ManagedAccessMode::FullPassword;
        assert!(pairing_policy(&state, &id, &host, &now).is_err());
    }

    #[test]
    fn atomic_join_policy_denies_revocation_disablement_or_cross_tenant() {
        let (mut state, id, host, now) = fixture();
        let key = managed_grant_key("1111111111111111", &host, ManagedAccessMode::Attended);
        let grant = state.access_grants.remove(&key).unwrap();
        assert!(pairing_policy(&state, &id, &host, &now).is_err());
        state.access_grants.insert(key, grant);
        state.devices.get_mut(&host).unwrap().disabled = true;
        assert!(pairing_policy(&state, &id, &host, &now).is_err());
        state.devices.get_mut(&host).unwrap().disabled = false;
        state.devices.get_mut(&host).unwrap().tenant = "other".into();
        assert!(pairing_policy(&state, &id, &host, &now).is_err());
        state.devices.get_mut(&host).unwrap().tenant = "pilot".into();
        state.devices.get_mut(&host).unwrap().last_seen = Some(now - chrono::Duration::minutes(3));
        assert!(pairing_policy(&state, &id, &host, &now).is_err());
        state.devices.get_mut(&host).unwrap().last_seen = Some(now);
        state.access_grants.values_mut().next().unwrap().expires_at = now;
        assert!(pairing_policy(&state, &id, &host, &now).is_err());
    }
}
