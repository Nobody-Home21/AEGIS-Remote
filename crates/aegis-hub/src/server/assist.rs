//! Explicit, mTLS-only Assist listener. Reuses the Hub ledger, approval,
//! replay protection, participant checks, opaque relay and revocation path.
//! This listener deliberately does not mount legacy or managed API routes.
use super::*;
use axum::http::Method;

struct Ticket {
    value: String,
    until: Instant,
}
struct Access {
    origin: String,
    authority: String,
    csp: HeaderValue,
    tickets: Mutex<HashMap<(String, String), Ticket>>,
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let values = headers.get_all(name);
    let mut all = values.iter();
    let first = all.next()?.to_str().ok()?;
    all.next().is_none().then_some(first)
}

fn permitted(req: &Request<Body>, access: &Access) -> bool {
    let headers = req.headers();
    let path = req.uri().path();
    let api = path.starts_with("/assist/api/");
    let stream = api && path.ends_with("/stream");
    let origin_needed = stream || !matches!(*req.method(), Method::GET | Method::HEAD);
    req.uri().query().is_none()
        && single(headers, "host") == Some(access.authority.as_str())
        && ((!origin_needed && !headers.contains_key("origin"))
            || single(headers, "origin") == Some(access.origin.as_str()))
        && (!headers.contains_key("sec-fetch-site")
            || single(headers, "sec-fetch-site") == Some("same-origin")
            || (!api && single(headers, "sec-fetch-site") == Some("none")))
        && (!api || stream || single(headers, "x-aegis-web") == Some("58"))
}

async fn guard(
    State((hub, access)): State<(Arc<Hub>, Arc<Access>)>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    if !permitted(&req, &access) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(peer) = req.extensions().get::<ClientFingerprint>() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(principal) = hub.principal(peer).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    req.extensions_mut().insert(principal);
    let mut response = next.run(req).await;
    let h = response.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, access.csp.clone());
    for (k, v) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("strict-transport-security", "max-age=31536000"),
        ("cross-origin-resource-policy", "same-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(self), microphone=(self), display-capture=(self), geolocation=()",
        ),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    response
}

async fn desk(
    State(h): State<Arc<Hub>>,
    Extension(p): Extension<Enrollment>,
) -> ApiResult<Json<Value>> {
    let state = h.ledger.snapshot().map_err(|_| ApiError::unavailable())?;
    let now = Utc::now();
    let mut devices = Vec::new();
    if p.role == "technician" {
        let live = h.presence.lock().await;
        for device in state
            .registry
            .values()
            .filter(|e| e.tenant == p.tenant && e.role == "host" && !e.disabled)
        {
            let online = live
                .get(&device.fingerprint)
                .is_some_and(|v| v.web && v.until > now && v.rule.is_none());
            devices
                .push(json!({"alias":device.alias,"support_id":device.support_id,"online":online}));
        }
    }
    let mut sessions: Vec<_> = state
        .sessions
        .values()
        .filter(|s| s.web_client && s.access_id.is_empty() && can_see(s, &p))
        .collect();
    sessions.sort_unstable_by_key(|s| std::cmp::Reverse(s.created_at));
    let mut recent = Vec::new();
    for session in sessions.into_iter().take(60) {
        let other = if p.role == "host" {
            &session.technician_key
        } else {
            &session.host_key
        };
        let name = state
            .registry
            .get(other)
            .map_or("Former device", |e| e.alias.as_str());
        let mut entry = serde_json::to_value(session).map_err(|_| ApiError::unavailable())?;
        entry["peer"] = json!(name);
        if session.phase.active() && !session.open_at(now) {
            entry["phase"] = json!("expired");
        }
        recent.push(entry);
    }
    Ok(Json(json!({"me":p,"devices":devices,"recent":recent})))
}

async fn request(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Session>)> {
    let input: SessionRequest = strict_request_body(&headers, &body)?;
    if !input.access_id.is_empty() {
        return Err(ApiError::forbidden());
    }
    create_scoped_session(h, peer, headers, body, true).await
}

fn eligible(h: &Hub, p: &Enrollment, id: &str) -> ApiResult<Session> {
    if !valid_request_id(id) {
        return Err(ApiError::not_found());
    }
    h.ledger
        .snapshot()
        .map_err(|_| ApiError::unavailable())?
        .sessions
        .get(id)
        .filter(|s| s.web_client && s.access_id.is_empty() && can_see(s, p))
        .cloned()
        .ok_or_else(ApiError::not_found)
}

async fn decision(
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    Extension(p): Extension<Enrollment>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Session>> {
    eligible(&h, &p, &id)?;
    decide(State(h), Extension(peer), Path(id), headers, body).await
}

fn can_join(h: &Hub, p: &Enrollment, id: &str) -> ApiResult<()> {
    let s = eligible(h, p, id)?;
    if s.relay_started
        || s.phase != SessionPhase::HostApprovedTransportOnly
        || s.approved_control != s.requested_control
        || s.expires_at <= Utc::now()
    {
        return Err(ApiError::forbidden());
    }
    Ok(())
}

async fn ticket(
    State(h): State<Arc<Hub>>,
    Extension(p): Extension<Enrollment>,
    Extension(a): Extension<Arc<Access>>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    can_join(&h, &p, &id)?;
    let key = (id, p.fingerprint);
    let mut tickets = a.tickets.lock().await;
    let now = Instant::now();
    tickets.retain(|_, t| t.until > now);
    if tickets.len() >= 256 || tickets.contains_key(&key) {
        return Err(ApiError::conflict());
    }
    let value = format!("{}{}", fresh_id(), fresh_id());
    tickets.insert(
        key,
        Ticket {
            value: value.clone(),
            until: now + Duration::from_secs(12),
        },
    );
    Ok(Json(json!({"ticket":value})))
}

fn redeem(
    tickets: &mut HashMap<(String, String), Ticket>,
    key: (String, String),
    offered: &str,
) -> bool {
    let mut fields = offered.split(',').map(str::trim);
    if fields.next() != Some("aegis.v58") {
        return false;
    }
    let Some(secret) = fields.next() else {
        return false;
    };
    if fields.next().is_some()
        || !tickets
            .get(&key)
            .is_some_and(|t| t.until > Instant::now() && t.value == secret)
    {
        return false;
    }
    tickets.remove(&key);
    true
}

async fn stream(
    State(h): State<Arc<Hub>>,
    Extension(p): Extension<Enrollment>,
    Extension(a): Extension<Arc<Access>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<impl IntoResponse> {
    can_join(&h, &p, &id)?;
    let protocols = single(&headers, "sec-websocket-protocol").ok_or_else(ApiError::forbidden)?;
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
    if !redeem(
        &mut *a.tickets.lock().await,
        (id.clone(), p.fingerprint),
        protocols,
    ) {
        return Err(ApiError::forbidden());
    }
    Ok(ws
        .protocols(["aegis.v58"])
        .max_frame_size(256 * 1024)
        .max_message_size(256 * 1024)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            h.relay_socket(id, role, socket).await;
        }))
}

pub(super) fn router(h: Arc<Hub>, config: &ServerConfig) -> Result<Router> {
    let origin = url::Url::parse(&config.public_url)?
        .origin()
        .ascii_serialization();
    let authority = origin
        .strip_prefix("https://")
        .context("HTTPS required")?
        .to_owned();
    let csp = HeaderValue::from_str(&format!(
        "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' blob:; media-src 'self' blob:; worker-src 'self'; connect-src 'self' wss://{authority}; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; manifest-src 'self'; object-src 'none'"
    ))?;
    let access = Arc::new(Access {
        authority,
        origin,
        csp,
        tickets: Mutex::new(HashMap::new()),
    });
    let mut routes = Router::new()
        .route(
            "/",
            get(|| async { axum::response::Redirect::temporary("/assist/") }),
        )
        .route("/healthz", get(healthz))
        .route("/assist/api/desk", get(desk))
        .route("/assist/api/online", put(heartbeat_web))
        .route("/assist/api/offline", put(host_offline))
        .route("/assist/api/sessions", post(request))
        .route("/assist/api/sessions/{id}", get(get_session).delete(revoke))
        .route("/assist/api/sessions/{id}/decision", post(decision))
        .route("/assist/api/sessions/{id}/ticket", post(ticket))
        .route("/assist/api/sessions/{id}/stream", get(stream));
    macro_rules! asset {
        ($path:literal, $mime:literal, $file:literal) => {
            routes = routes.route(
                $path,
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, $mime)],
                        include_bytes!(concat!("../../../../assist/web/", $file)).as_slice(),
                    )
                }),
            );
        };
    }
    asset!("/assist/", "text/html; charset=utf-8", "index.html");
    asset!("/assist/bulk.mjs", "text/javascript", "bulk.mjs");
    asset!("/assist/print.mjs", "text/javascript", "print.mjs");
    asset!("/assist/input.mjs", "text/javascript", "input.mjs");
    asset!("/assist/pdf.min.mjs", "text/javascript", "pdf.min.mjs");
    asset!(
        "/assist/pdf.worker.min.mjs",
        "text/javascript",
        "pdf.worker.min.mjs"
    );
    asset!("/assist/app-180.png", "image/png", "app-180.png");
    asset!("/assist/app-192.png", "image/png", "app-192.png");
    asset!("/assist/app-512.png", "image/png", "app-512.png");
    asset!("/assist/desk.css", "text/css", "desk.css");
    asset!("/assist/room.mjs", "text/javascript", "room.mjs");
    asset!("/assist/sound.mjs", "text/javascript", "sound.mjs");
    asset!("/assist/library.mjs", "text/javascript", "library.mjs");
    asset!("/assist/app.mjs", "text/javascript", "app.mjs");
    asset!("/assist/channel.mjs", "text/javascript", "channel.mjs");
    asset!(
        "/assist/app.webmanifest",
        "application/manifest+json",
        "app.webmanifest"
    );
    asset!("/assist/mark.svg", "image/svg+xml", "mark.svg");
    asset!("/assist/workspace.svg", "image/svg+xml", "workspace.svg");
    asset!("/assist/inter-400.woff", "font/woff", "inter-400.woff");
    asset!("/assist/inter-700.woff", "font/woff", "inter-700.woff");
    Ok(routes
        .layer(DefaultBodyLimit::max(2048))
        .layer(Extension(access.clone()))
        .layer(middleware::from_fn_with_state((h.clone(), access), guard))
        .with_state(h))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_is_bound_to_one_participant_and_spent_once() {
        let mut t = HashMap::new();
        let key = ("session".to_string(), "host".to_string());
        t.insert(
            key.clone(),
            Ticket {
                value: "proof".into(),
                until: Instant::now() + Duration::from_secs(5),
            },
        );
        let offer = "aegis.v58, proof";
        assert!(!redeem(&mut t, ("session".into(), "other".into()), offer));
        assert!(!redeem(&mut t, key.clone(), "aegis.v58, proof, extra"));
        assert!(redeem(&mut t, key.clone(), offer));
        assert!(!redeem(&mut t, key, offer));
    }

    #[test]
    fn same_origin_and_version_required() {
        let a = Access {
            origin: "https://hub.test".into(),
            authority: "hub.test".into(),
            csp: HeaderValue::from_static("default-src 'none'"),
            tickets: Mutex::new(HashMap::new()),
        };
        let req = |origin: &str| {
            Request::builder()
                .method("POST")
                .uri("/assist/api/sessions")
                .header("host", "hub.test")
                .header("origin", origin)
                .header("x-aegis-web", "58")
                .body(Body::empty())
                .unwrap()
        };
        assert!(permitted(&req("https://hub.test"), &a));
        assert!(!permitted(&req("https://other.test"), &a));
    }
}
