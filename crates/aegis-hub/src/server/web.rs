//! Same-origin Web client. The relay accepts ciphertext only after both
//! identities and an individual, short-lived upgrade ticket are verified.
use super::*;
use axum::http::Method;
struct Ticket {
    principal: String,
    secret: String,
    expires: Instant,
}
pub(super) struct Web {
    authority: String,
    pub(super) team: bool,
    origin: String,
    glue: Bytes,
    wasm: Bytes,
    tickets: Mutex<HashMap<String, Ticket>>,
}
impl Web {
    pub(super) fn load(c: &ServerConfig, dir: &std::path::Path) -> Result<Arc<Self>> {
        c.validate()?;
        let origin = url::Url::parse(&c.public_url)?
            .origin()
            .ascii_serialization();
        let authority = origin
            .strip_prefix("https://")
            .context("HTTPS required")?
            .to_string();
        anyhow::ensure!(
            dir.is_absolute() && std::fs::symlink_metadata(dir)?.is_dir(),
            "absolute assets directory required"
        );
        let load = |name: &str, max: u64| -> Result<Bytes> {
            let p = dir.join(name);
            let meta = std::fs::symlink_metadata(&p)?;
            anyhow::ensure!(
                meta.is_file() && (1..=max).contains(&meta.len()),
                "invalid asset"
            );
            Ok(Bytes::from(std::fs::read(p)?))
        };
        let wasm = load("codec_bg.wasm", 4194304)?;
        let glue = load("codec.js", 262144)?;
        anyhow::ensure!(
            wasm.starts_with(b"\0asm\x01\0\0\0")
                && std::str::from_utf8(&glue)?.contains("BrowserCrypto"),
            "wrong Web bundle"
        );
        // A standalone native-only build does not implicitly trust a Web bundle.
        // Build with pins derived from this release's two generated files.
        for (file, pin) in [
            (&glue, option_env!("AEGIS_CODEC_JS_SHA256")),
            (&wasm, option_env!("AEGIS_CODEC_WASM_SHA256")),
        ] {
            let expected =
                pin.context("build Hub with the Web asset SHA-256 pins to use serve-web")?;
            anyhow::ensure!(
                hex::encode(Sha256::digest(file)) == expected,
                "Web asset digest mismatch"
            );
        }
        Ok(Arc::new(Self {
            origin,
            authority,
            team: false,
            wasm,
            glue,
            tickets: Mutex::new(HashMap::new()),
        }))
    }
}
fn one<'a>(h: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let mut values = h.get_all(key).iter();
    let first = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(first)
}
fn accepts(h: &HeaderMap, origin: &str, authority: &str, write: bool, ws: bool, api: bool) -> bool {
    one(h, "host") == Some(authority)
        && (!h.contains_key("origin") || one(h, "origin") == Some(origin))
        && (!(write || ws) || one(h, "origin") == Some(origin))
        && (!h.contains_key("sec-fetch-site")
            || one(h, "sec-fetch-site") == Some("same-origin")
            || (!api && one(h, "sec-fetch-site") == Some("none")))
        && (!api || ws || one(h, "x-aegis-web") == Some("36"))
}
async fn guard(
    State((hub, web)): State<(Arc<Hub>, Arc<Web>)>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let api = path.starts_with("/web/api/");
    let ws = api && path.ends_with("/stream");
    let write = !matches!(*req.method(), Method::GET | Method::HEAD);
    if req.uri().query().is_some()
        || !accepts(req.headers(), &web.origin, &web.authority, write, ws, api)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(peer) = req.extensions().get::<ClientFingerprint>() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(p) = hub.principal(peer).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if p.role != "technician" {
        return StatusCode::FORBIDDEN.into_response();
    }
    req.extensions_mut().insert(p);
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    for (key,value) in [("cache-control","no-store, max-age=0"),("x-frame-options","DENY"),("x-content-type-options","nosniff"),("referrer-policy","no-referrer"),("strict-transport-security","max-age=31536000"),("cross-origin-resource-policy","same-origin"),("cross-origin-opener-policy","same-origin"),("permissions-policy","camera=(), microphone=(), display-capture=(), geolocation=(), clipboard-read=(self), clipboard-write=(self), usb=(), payment=()")]{h.insert(key,HeaderValue::from_static(value));}
    h.entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        ));
    res
}
async fn desk(Extension(web): Extension<Arc<Web>>) -> Response {
    let nonce = fresh_id();
    let html = include_str!("../../../aegis-web/desk.html").replace("__NONCE__", &nonce);
    let html = if web.team {
        html.replace("</nav>","<a class=\"backTeam\" href=\"/\">Team console</a></nav>")
            .replace("Authenticated session", "Signed in to Hub")
            .replace("Managed key access requires a device key issued by the owner for your exact certificate. Never send this key to the Hub or through chat.", "Use the password for the remote PC only after checking its fingerprint.")
    } else {
        html
    };
    let mut res = Html(html).into_response();
    let policy=format!("default-src 'none'; script-src 'nonce-{nonce}' 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self' wss://{}; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'; worker-src 'none'",web.authority);
    let Ok(value) = HeaderValue::from_str(&policy) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    res.headers_mut()
        .insert(header::CONTENT_SECURITY_POLICY, value);
    res
}
#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DeskPage {
    query: String,
    filter: String,
    page: usize,
    limit: usize,
    cursor: String,
}
async fn directory(
    method: Method,
    headers: HeaderMap,
    login: Option<Extension<team_api::DeskLogin>>,
    Extension(web): Extension<Arc<Web>>,
    State(h): State<Arc<Hub>>,
    Extension(p): Extension<Enrollment>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    use sha2::{Digest, Sha256};
    let req: DeskPage = if method == Method::POST {
        strict_request_body(&headers, &body)?
    } else {
        Default::default()
    };
    if req.query.len() > 320
        || req.filter.len() > 10
        || !matches!(req.filter.as_str(), "" | "all" | "online" | "offline")
        || req.page > 10000
        || req.limit > 50
        || req.cursor.len() > 64
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid directory page"));
    }
    let limit = if req.limit == 0 { 50 } else { req.limit };
    let search = req.query.trim().to_ascii_lowercase();
    let digits = search.replace([' ', '-'], "");
    let number = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    if web.team && login.is_none() {
        return Err(ApiError::unavailable());
    }
    let state = h.ledger.snapshot().map_err(|_| ApiError::unavailable())?;
    let presence = h.presence.lock().await.clone();
    let now = Utc::now();
    let busy = state.busy_hosts(now);
    let grants = state
        .team
        .federation
        .as_ref()
        .map(|f| f.grants(&p.fingerprint));
    let visible = |id: &str| grants.as_ref().is_none_or(|g| g.contains(id));
    let mut aliases = HashMap::new();
    let mut rows = vec![];
    for e in state.registry.values().filter(|e| {
        e.role == "host" && e.tenant == p.tenant && !e.disabled && visible(&e.support_id)
    }) {
        aliases.insert(e.support_id.as_str(), e.alias.as_str());
        if !search.is_empty()
            && !(number && e.support_id.contains(&digits))
            && ((number && digits.len() == 16) || !e.alias.to_ascii_lowercase().contains(&search))
        {
            continue;
        }
        let live = presence.get(&e.fingerprint).filter(|v| {
            v.until > now
                && v.rule
                    .as_ref()
                    .is_none_or(|r| r.technician_key == p.fingerprint)
        });
        if (req.filter == "online" && live.is_none()) || (req.filter == "offline" && live.is_some())
        {
            continue;
        }
        let occupied = !state.team.is_empty() && busy.contains(e.fingerprint.as_str());
        let rank = if !occupied && live.is_some_and(|v| v.web) {
            0u8
        } else if live.is_some() {
            1
        } else {
            2
        };
        rows.push((rank, e, live, occupied));
    }
    rows.sort_unstable_by(|x, y| {
        (x.0, &x.1.alias, &x.1.support_id).cmp(&(y.0, &y.1.alias, &y.1.support_id))
    });
    let mut stamp = Sha256::new();
    stamp.update(p.fingerprint.as_bytes());
    stamp.update(
        serde_json::to_vec(&(&search, &req.filter, limit)).map_err(|_| ApiError::unavailable())?,
    );
    for (rank, e, _, _) in &rows {
        stamp.update([*rank]);
        stamp.update(e.support_id.as_bytes());
    }
    let cursor = hex::encode(stamp.finalize());
    let reset = !req.cursor.is_empty() && cursor != req.cursor;
    let matches = rows.len();
    let page = if reset {
        0
    } else {
        req.page.min(matches.saturating_sub(1) / limit)
    };
    let mut devices = vec![];
    for (_, e, live, occupied) in rows.into_iter().skip(page * limit).take(limit) {
        let grant = live.and_then(|v| v.rule.as_ref());
        devices.push(json!({"access_id":grant.map(|r|r.access_id.as_str()).unwrap_or(""),"unattended_pointer":grant.is_some_and(|r|r.pointer),"alias":e.alias,"support_id":e.support_id,"online":live.is_some(),"busy":occupied,"personal":live.is_some_and(|p|p.personal),"personal_control":live.is_some_and(|p|p.password_control),"one_time":live.is_some_and(|p|p.personal&&p.by_id),"web":!occupied && live.is_some_and(|v|v.web)}));
    }

    let mut history: Vec<_> = state
        .sessions
        .values()
        .filter(|s| s.web_client && can_see(s, &p) && visible(&s.support_id))
        .collect();
    history.sort_unstable_by_key(|s| std::cmp::Reverse(s.created_at));
    let recent:Vec<_>=history.into_iter().take(40).map(|s|json!({"alias":aliases.get(s.support_id.as_str()),"closeable":login.as_ref().is_none_or(|l|l.owned.contains(&s.id)),"unattended":!s.access_id.is_empty(),"support_id":s.support_id,"created_at":s.created_at,"pointer":s.requested_control,"phase":if s.phase.active()&&!s.open_at(now){SessionPhase::Expired}else{s.phase.clone()},"id":s.id})).collect();
    Ok(Json(
        json!({"stats":{"cursor":cursor,"page":page,"matches":matches,"total":aliases.len(),"reset":reset},"login":login.map(|l|l.0.context),"devices":devices,"recent":recent,"alias":p.alias,"tenant":p.tenant,"fingerprint":p.fingerprint}),
    ))
}
async fn request(
    team: Option<Extension<Arc<team_api::Team>>>,
    State(h): State<Arc<Hub>>,
    Extension(peer): Extension<ClientFingerprint>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Session>)> {
    if let Some(Extension(team)) = team {
        return team_api::create(team, peer, headers, body).await;
    }
    create_scoped_session(h, peer, headers, body, true).await
}
fn scoped(h: &Hub, p: &Enrollment, id: &str) -> ApiResult<Session> {
    if !valid_request_id(id) || p.role != "technician" {
        return Err(ApiError::not_found());
    }
    h.ledger
        .snapshot()
        .map_err(|_| ApiError::unavailable())?
        .sessions
        .get(id)
        .filter(|s| s.web_client && can_see(s, p))
        .cloned()
        .ok_or_else(ApiError::not_found)
}
async fn status(
    State(h): State<Arc<Hub>>,
    Extension(p): Extension<Enrollment>,
    Path(id): Path<String>,
) -> ApiResult<Json<Session>> {
    Ok(Json(scoped(&h, &p, &id)?))
}
async fn end(
    State(h): State<Arc<Hub>>,
    Extension(p): Extension<Enrollment>,
    Path(id): Path<String>,
) -> ApiResult<Json<Session>> {
    scoped(&h, &p, &id)?;
    revoke(
        State(h),
        Extension(ClientFingerprint(p.fingerprint)),
        Path(id),
    )
    .await
}
fn approved(h: &Hub, p: &Enrollment, id: &str) -> ApiResult<()> {
    let s = scoped(h, p, id)?;
    if s.phase != SessionPhase::HostApprovedTransportOnly
        || s.relay_started
        || s.expires_at <= Utc::now()
        || s.approved_control != s.requested_control
    {
        return Err(ApiError::forbidden());
    }
    Ok(())
}
async fn ticket(
    State(h): State<Arc<Hub>>,
    Extension(p): Extension<Enrollment>,
    Extension(web): Extension<Arc<Web>>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    approved(&h, &p, &id)?;
    let mut tickets = web.tickets.lock().await;
    let now = Instant::now();
    tickets.retain(|_, v| v.expires > now);
    if tickets.len() >= 128 || tickets.contains_key(&id) {
        return Err(ApiError::conflict());
    }
    let secret = format!("{}{}", fresh_id(), fresh_id());
    tickets.insert(
        id,
        Ticket {
            principal: p.fingerprint,
            secret: secret.clone(),
            expires: now + Duration::from_secs(12),
        },
    );
    Ok(Json(json!({"ticket":secret})))
}
fn redeem(
    tickets: &mut HashMap<String, Ticket>,
    id: &str,
    principal: &str,
    protocols: &str,
) -> bool {
    let mut offered = protocols.split(',').map(str::trim);
    if offered.next() != Some("aegis.v36") {
        return false;
    }
    let Some(secret) = offered.next() else {
        return false;
    };
    if offered.next().is_some()
        || !tickets.get(id).is_some_and(|t| {
            t.principal == principal && t.expires > Instant::now() && t.secret == secret
        })
    {
        return false;
    }
    tickets.remove(id);
    true
}
async fn stream(
    State(h): State<Arc<Hub>>,
    Extension(p): Extension<Enrollment>,
    Extension(web): Extension<Arc<Web>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<impl IntoResponse> {
    approved(&h, &p, &id)?;
    let offered = one(&headers, "sec-websocket-protocol").ok_or_else(ApiError::forbidden)?;
    let permit = h
        .upgrades
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::unavailable())?;
    if !redeem(&mut *web.tickets.lock().await, &id, &p.fingerprint, offered) {
        return Err(ApiError::forbidden());
    }
    Ok(ws
        .protocols(["aegis.v36"])
        .max_frame_size(16384)
        .max_message_size(16384)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            h.relay_socket(id, PeerRole::Technician, socket).await;
        }))
}
pub(super) fn router(h: Arc<Hub>, web: Arc<Web>) -> Router {
    Router::new()
        .route(
            "/web",
            get(|| async { axum::response::Redirect::temporary("/web/") }),
        )
        .route("/web/", get(desk))
        .route(
            "/web/desk.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../../../aegis-web/desk.css"),
                )
            }),
        )
        .route(
            "/web/inter-400.woff",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "font/woff")],
                    include_bytes!("../../../aegis-web/inter-400.woff").as_slice(),
                )
            }),
        )
        .route(
            "/web/inter-700.woff",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "font/woff")],
                    include_bytes!("../../../aegis-web/inter-700.woff").as_slice(),
                )
            }),
        )
        .route(
            "/web/codec.js",
            get(|Extension(w): Extension<Arc<Web>>| async move {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    w.glue.clone(),
                )
            }),
        )
        .route(
            "/web/codec_bg.wasm",
            get(|Extension(w): Extension<Arc<Web>>| async move {
                ([(header::CONTENT_TYPE, "application/wasm")], w.wasm.clone())
            }),
        )
        .route("/web/api/desk", get(directory).post(directory))
        .route("/web/api/sessions", post(request))
        .route("/web/api/sessions/{id}", get(status).delete(end))
        .route("/web/api/sessions/{id}/ticket", post(ticket))
        .route("/web/api/sessions/{id}/stream", get(stream))
        .layer(DefaultBodyLimit::max(2048))
        .layer(Extension(web.clone()))
        .layer(middleware::from_fn_with_state((h.clone(), web), guard))
        .with_state(h)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn same_origin_browser_only() {
        let mut headers = HeaderMap::new();
        headers.insert("host", "localhost:8443".parse().unwrap());
        let ok = |h: &HeaderMap| {
            accepts(
                h,
                "https://localhost:8443",
                "localhost:8443",
                true,
                false,
                true,
            )
        };
        assert!(!ok(&headers));
        headers.insert("origin", "https://localhost:8443".parse().unwrap());
        assert!(!ok(&headers));
        headers.insert("x-aegis-web", "36".parse().unwrap());
        assert!(ok(&headers));
        headers.append("origin", "https://localhost:8443".parse().unwrap());
        assert!(!ok(&headers));
    }
    #[test]
    fn tickets_are_scoped_and_single_use() {
        let mut t = HashMap::new();
        let key = "aegis.v36, secret";
        for seconds in [0, 10] {
            t.insert(
                "a".into(),
                Ticket {
                    principal: "alex".into(),
                    secret: "secret".into(),
                    expires: Instant::now() + Duration::from_secs(seconds),
                },
            );
            assert!(!redeem(&mut t, "a", "other", key));
            assert!(!redeem(&mut t, "b", "alex", key));
            assert!(!redeem(&mut t, "a", "alex", "secret"));
            assert_eq!(redeem(&mut t, "a", "alex", key), seconds == 10);
            assert!(!redeem(&mut t, "a", "alex", key));
        }
    }
}
