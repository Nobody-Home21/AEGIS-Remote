//! Account Hub request firewall. Peer comes from the accepted socket, never a header.
//! Check portal pages, assets, APIs and handshakes. Preserve shutdown paths and existing streams.
use super::*;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
const MIN: Duration = Duration::from_secs(60);
const BAN: Duration = Duration::from_secs(600);
const FAILURES: usize = 5;
const STARTS: usize = 15;
const BURST: u16 = 160;
const INTERVAL: Duration = Duration::from_secs(10);
const CAP: usize = crate::model::MAX_PEERS;
#[derive(Default)]
struct Peer {
    burst: Option<(Instant, u16)>,
    failures: VecDeque<Instant>,
    starts: VecDeque<Instant>,
    violations: VecDeque<Instant>,
    blocked: Option<Instant>,
    last: Option<Instant>,
}
fn trim(q: &mut VecDeque<Instant>, now: Instant) {
    while q
        .front()
        .is_some_and(|at| now.saturating_duration_since(*at) >= MIN)
    {
        q.pop_front();
    }
}
impl Peer {
    fn retry(&mut self, now: Instant) -> Option<u64> {
        if let Some(end) = self.blocked {
            if end > now {
                return Some((end - now).as_millis().div_ceil(1000).max(1) as u64);
            }
            *self = Self::default();
        }
        None
    }
    fn check(&mut self, now: Instant, start: bool, failure: bool, violation: bool) -> Option<u64> {
        if let Some(secs) = self.retry(now) {
            return Some(secs);
        }
        self.last = Some(now);
        // A request is counted once at admission, never again for its result.
        if !failure && !violation {
            let (since, count) = self.burst.get_or_insert((now, 0));
            if now.saturating_duration_since(*since) >= INTERVAL {
                *since = now;
                *count = 0;
            }
            *count += 1;
            if *count > BURST {
                self.blocked = Some(now + BAN);
                return Some(BAN.as_secs());
            }
        }
        for (q, b) in [
            (&mut self.starts, start),
            (&mut self.failures, failure),
            (&mut self.violations, violation),
        ] {
            trim(q, now);
            if b {
                q.push_back(now)
            }
        }
        if self.failures.len() >= FAILURES
            || self.starts.len() > STARTS
            || self.violations.len() >= 3
        {
            self.blocked = Some(now + BAN);
            return Some(600);
        }
        None
    }
}
pub(super) struct Shield {
    pub(super) database: crate::geo::Database,
    pub(super) edge_enabled: bool,
    // In-memory counters only. No IP or path is emitted in public diagnostics.
    blocked: AtomicU64,
    observed: AtomicU64,
    invalid: AtomicU64,
    peers: Arc<Mutex<HashMap<IpAddr, Peer>>>,
    ledger: Arc<Ledger>,
}

impl Shield {
    // The ledger is already locked for this writer. UTC includes downtime.
    // Use monotonic time after startup to avoid extending a running penalty.
    pub(super) fn open(ledger: Arc<Ledger>) -> Result<Self> {
        let snapshot = ledger.snapshot()?;
        let stamp = Utc::now().timestamp_millis();
        let now = Instant::now();
        let mut peers = HashMap::new();
        for (ip, until) in &snapshot.ip_bans {
            if *until <= stamp {
                continue;
            }
            let left = Duration::from_millis(until.saturating_sub(stamp) as u64);
            anyhow::ensure!(
                left <= BAN,
                "IP ban expiry exceeds policy. Check the system clock and protected backup."
            );
            peers.insert(
                ip.parse()?,
                Peer {
                    blocked: Some(now + left),
                    ..Peer::default()
                },
            );
        }
        if peers.len() < snapshot.ip_bans.len() {
            ledger.update(|s| {
                s.ip_bans.retain(|_, until| *until > stamp);
                Ok(())
            })?;
        }
        Ok(Self {
            database: Default::default(),
            edge_enabled: false,
            blocked: Default::default(),
            observed: Default::default(),
            invalid: Default::default(),
            peers: Arc::new(Mutex::new(peers)),
            ledger,
        })
    }
    pub(super) fn counts(&self) -> Value {
        json!({"blocked":self.blocked.load(Ordering::Relaxed),"observed":self.observed.load(Ordering::Relaxed),"invalid":self.invalid.load(Ordering::Relaxed)})
    }
    pub(super) async fn policy(&self, ip: IpAddr) -> Value {
        let retry = self
            .peers
            .lock()
            .await
            .get_mut(&ip.to_canonical())
            .and_then(|p| p.retry(Instant::now()))
            .unwrap_or(0);
        json!({"request_filter":true,"persistent_bans":true,"retry_after":retry,"ban_seconds":BAN.as_secs(),"window_seconds":MIN.as_secs(),"failure_limit":FAILURES,"start_limit":STARTS,"burst_limit":BURST,"burst_seconds":INTERVAL.as_secs()})
    }
    async fn check(
        &self,
        ip: IpAddr,
        start: bool,
        failure: bool,
        violation: bool,
    ) -> ApiResult<Option<u64>> {
        let ip = ip.to_canonical();
        let mut peers = self.peers.clone().lock_owned().await;
        self.ledger
            .snapshot()
            .map_err(|_| ApiError::unavailable())?;
        let now = Instant::now();
        if peers.len() >= CAP && !peers.contains_key(&ip) {
            peers.retain(|_, p| {
                p.blocked.is_some_and(|until| until > now)
                    || p.last.is_some_and(|last| now.duration_since(last) < MIN)
            });
            if peers.len() >= CAP {
                return Ok(Some(60));
            }
        }
        let peer = peers.entry(ip).or_default();
        if let Some(seconds) = peer.retry(now) {
            return Ok(Some(seconds));
        }
        let wait = peer.check(now, start, failure, violation);
        if wait.is_some() {
            let ledger = self.ledger.clone();
            let stamp = Utc::now().timestamp_millis();
            let until = stamp + BAN.as_millis() as i64;
            // Keep the admission lock through fsync, even if this HTTP request is cancelled.
            // No other request may observe a successful ban ahead of the durable commit.
            tokio::task::spawn_blocking(move || {
                let _held=peers;
                let committed = ledger.update(|s| {
                    s.ip_bans.retain(|_, end| *end > stamp);
                    s.ip_bans.insert(ip.to_string(),until);
                    Ok(())
                });
                if committed.is_err(){
                    ledger.stop_writes();
                    eprintln!("AEGIS could not persist a connection block. Admission stopped. Check the state volume.");
                }
                committed
            }).await.map_err(|_|ApiError::unavailable())?.map_err(|_|ApiError::unavailable())?;
        }
        Ok(wait)
    }
}
fn limited(seconds: u64) -> Response {
    let m = seconds.div_ceil(60);
    let mut r=(StatusCode::TOO_MANY_REQUESTS,Json(json!({"error":format!("Too many attempts. Try again in {m} minute(s)."),"retry_after":seconds}))).into_response();
    let h = r.headers_mut();
    h.insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        "strict-transport-security",
        HeaderValue::from_static("max-age=31536000"),
    );
    r
}
fn denied(seconds: u64, page: bool) -> Response {
    let mut r = limited(seconds);
    if page {
        let m = seconds.div_ceil(60);
        let unit = if m == 1 { "minute" } else { "minutes" };
        let body = format!(
            r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AEGIS · Access paused</title>
<style>body{{font:16px/1.55 system-ui;background:#eef3f8;color:#132f48;margin:0;padding:12vh 5vw}}main{{margin:auto;background:white;border:1px solid #d2dfea;max-width:30rem;border-radius:18px;padding:clamp(22px,5vw,48px)}}strong{{color:#087166;letter-spacing:.08em;font-size:.8rem}}h1{{font-size:1.65rem;margin:.7rem 0}}p{{margin:.3rem 0 1rem}}small{{color:#47647b}}</style>
<main><strong>AEGIS &nbsp; / &nbsp; NETWORK PROTECTION</strong><h1>Access temporarily blocked</h1><p>Too many requests from this address. Try again in {m} {unit}.</p><small>{seconds} seconds remaining. Refresh to check the time left.</small></main></html>"#
        );
        *r.body_mut() = Body::from(body);
        let h = r.headers_mut();
        h.remove(header::CONTENT_LENGTH);
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        h.insert("content-security-policy",HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"));
    }
    r.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    r
}
pub(super) fn has_proxy_headers(h: &HeaderMap) -> bool {
    [
        "forwarded",
        "x-real-ip",
        "x-forwarded-for",
        "cf-connecting-ip",
        "true-client-ip",
    ]
    .iter()
    .any(|name| h.contains_key(*name))
}
fn malformed(req: &Request<Body>) -> bool {
    let h = req.headers();
    let path = req.uri().path();
    let sensitive = [
        "host",
        "origin",
        "content-length",
        "content-type",
        "authorization",
        "cookie",
        "x-aegis-device",
        "x-aegis-side",
        "x-aegis-web",
        "x-aegis-team",
    ];
    req.uri().scheme().is_some()
        || req.uri().query().is_some()
        || path.len() > 256
        || path.contains("//")
        || path.contains("..")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._".contains(&b))
        || !matches!(
            req.method().as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "DELETE"
        )
        || h.len() > 64
        || h.contains_key("transfer-encoding")
        || h.contains_key("content-encoding")
        || h.contains_key("x-http-method-override")
        || h.contains_key("x-original-url")
        || h.contains_key("x-rewrite-url")
        || sensitive.iter().any(|k| h.get_all(*k).iter().count() > 1)
        || h.get("content-length").is_some_and(|len| {
            len.to_str()
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .is_none_or(|v| {
                    v > 4096 || (v > 0 && matches!(req.method().as_str(), "GET" | "HEAD"))
                })
        })
}
pub(super) async fn inspect(
    State(state): State<Arc<Shield>>,
    Extension(ip): Extension<IpAddr>,
    req: Request<Body>,
    next: Next,
) -> ApiResult<Response> {
    let ip = ip.to_canonical();
    let path = req.uri().path();
    // This middleware covers the console, desktop APIs, static assets, and
    // websocket handshakes. Only shutdown operations and local probes are exempt.
    let matched = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .is_some();
    let safety = matched
        && ((req.method() == "POST" && matches!(path, "/team/logout" | "/v1/team/unlink"))
            || (req.method() == "DELETE"
                && (path.starts_with("/web/api/sessions/") || path.starts_with("/v1/sessions/")))
            || (ip.is_loopback()
                && req.method() == "GET"
                && matches!(path, "/healthz" | "/livez" | "/readyz")));
    if !safety {
        let snapshot = state
            .ledger
            .snapshot()
            .map_err(|_| ApiError::unavailable())?;
        if let Some(p) = &snapshot.geo {
            // An internal reverse proxy must not turn every external visitor into a LAN client.
            // No value supplied by a client is trusted as the origin address.
            let ambiguous = edge::ambiguous(state.edge_enabled, ip, req.headers());
            if p.enforce && ambiguous {
                state.blocked.fetch_add(1, Ordering::Relaxed);
                return Ok(traffic::deny("ambiguous_proxy","Forwarded connection rejected by network policy. Connect directly or enforce geographic rules at the edge."));
            }
            if ambiguous || !p.permits_ip(ip, state.database.lookup(ip)) {
                if p.enforce {
                    state.blocked.fetch_add(1, Ordering::Relaxed);
                    return Ok((
                        StatusCode::FORBIDDEN,
                        Extension(traffic::Reason("geo_block")),
                        [
                            ("cache-control", "no-store"),
                            ("x-content-type-options", "nosniff"),
                            ("strict-transport-security", "max-age=31536000"),
                            (
                                "content-security-policy",
                                "default-src 'none'; frame-ancestors 'none'",
                            ),
                            ("connection", "close"),
                        ],
                        "Access denied by this Hub’s network policy. Contact the administrator.",
                    )
                        .into_response());
                }
                state.observed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    let auth = matches!(
        path,
        "/team/login" | "/team/sso" | "/team/bind" | "/team/manage" | "/team/geo"
    );
    let start = matches!(path, "/web/api/sessions" | "/v1/sessions");
    let protected = auth || start;
    let page = req.method() == "GET" && matches!(path, "/" | "/web" | "/web/");
    let probe = !safety
        && (!matched || (!path.starts_with("/v1/") && !path.starts_with("/web/api/")))
        && !matches!(path, "/favicon.ico" | "/robots.txt");
    if !safety {
        // A NAT may carry many agent heartbeats. Apply the burst budget to
        // the portal and admissions, and enforce current bans on device APIs.
        let wait = if matched && path.starts_with("/v1/") && !protected {
            state
                .peers
                .lock()
                .await
                .get_mut(&ip)
                .and_then(|p| p.retry(Instant::now()))
        } else {
            state.check(ip, start, false, false).await?
        };
        if let Some(s) = wait {
            return Ok(denied(s, page));
        }
    }
    if malformed(&req) {
        state.invalid.fetch_add(1, Ordering::Relaxed);
        let blocked = if !safety {
            state.check(ip, false, true, false).await?
        } else {
            None
        };
        if let Some(s) = blocked {
            return Ok(denied(s, page));
        }
        return Ok(StatusCode::BAD_REQUEST.into_response());
    }
    if !safety && traffic::crawler(&req) {
        return Ok(traffic::deny(
            "crawler",
            "Automated crawling is restricted.",
        ));
    }
    // Read a declared body within a bounded interval. A peer that completes
    // TLS and headers must not retain an admission slot by stalling a POST.
    let req = if req.headers().contains_key(header::CONTENT_LENGTH) {
        let (parts, body) = req.into_parts();
        let read = axum::body::to_bytes(body, 4096);
        match tokio::time::timeout(Duration::from_secs(10), read).await {
            Ok(Ok(bytes)) => Request::from_parts(parts, Body::from(bytes)),
            failed => {
                if !safety {
                    if let Some(s) = state.check(ip, false, true, false).await? {
                        return Ok(denied(s, page));
                    }
                }
                let code = if failed.is_err() {
                    StatusCode::REQUEST_TIMEOUT
                } else {
                    StatusCode::BAD_REQUEST
                };
                return Ok((code, [(header::CONNECTION, "close")]).into_response());
            }
        }
    } else {
        req
    };
    let r = next.run(req).await;
    if probe
        && matches!(
            r.status(),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        )
    {
        if let Some(s) = state.check(ip, false, true, false).await? {
            return Ok(denied(s, page));
        }
    }
    if protected {
        let status = r.status();
        let limit = status == StatusCode::TOO_MANY_REQUESTS;
        let invalid = matches!(
            status,
            StatusCode::UNAUTHORIZED
                | StatusCode::BAD_REQUEST
                | StatusCode::UNSUPPORTED_MEDIA_TYPE
                | StatusCode::PAYLOAD_TOO_LARGE
        );
        if let Some(s) = if invalid || limit {
            state.check(ip, false, invalid, limit).await?
        } else {
            None
        } {
            return Ok(limited(s));
        }
        if limit {
            return Ok(limited(60));
        }
    }
    Ok(r)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn burst_tracks_admissions_once_and_expires() {
        let mut p = Peer::default();
        let t = Instant::now();
        for _ in 0..BURST {
            assert_eq!(p.check(t, false, false, false), None)
        }
        assert_eq!(p.check(t + INTERVAL, false, false, false), None);
        for _ in 1..BURST {
            assert_eq!(p.check(t + INTERVAL, false, false, false), None)
        }
        assert_eq!(p.check(t + INTERVAL, false, false, false), Some(600));
        assert_eq!(p.retry(t + INTERVAL + BAN), None);
    }
    #[test]
    fn fixed_penalty_and_boundary() {
        let mut p = Peer::default();
        let t = Instant::now();
        for _ in 0..4 {
            assert_eq!(p.check(t, false, true, false), None);
        }
        assert_eq!(p.check(t, false, true, false), Some(600));
        for n in [1, 60, 187, 599] {
            assert_eq!(
                p.check(t + Duration::from_secs(n), true, true, true),
                Some(600 - n)
            );
        }
        assert_eq!(p.check(t + BAN, true, false, false), None);
        for i in 1..=5 {
            assert_eq!(p.check(t + BAN + MIN * i, false, true, false), None);
        }
    }
    #[test]
    fn separate_rolling_limits() {
        let mut p = Peer::default();
        let t = Instant::now();
        for _ in 0..15 {
            assert_eq!(p.check(t, true, false, false), None);
        }
        assert_eq!(p.check(t, true, false, false), Some(600));
        for i in 0..3 {
            assert_eq!(
                p.check(t + BAN, false, false, true),
                if i == 2 { Some(600) } else { None }
            );
        }
    }
    #[test]
    fn ambiguous_requests_denied() {
        for path in [
            "/team/%61",
            "/../",
            "/web//",
            "/team/login?test",
            "/web/api/x%00",
        ] {
            assert!(malformed(
                &Request::builder().uri(path).body(Body::empty()).unwrap()
            ))
        }
        for name in [
            "x-http-method-override",
            "content-encoding",
            "transfer-encoding",
            "authorization",
        ] {
            assert!(malformed(
                &Request::builder()
                    .header(name, "a")
                    .header(name, "b")
                    .body(Body::empty())
                    .unwrap()
            ))
        }
        assert!(!malformed(
            &Request::builder()
                .uri("/web/codec_bg.wasm")
                .body(Body::empty())
                .unwrap()
        ));
    }

    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn init() -> Self {
            let dir = std::env::temp_dir().join(format!("aegis-block-{}", fresh_id()));
            crate::ledger::create_private_dir(&dir).unwrap();
            let path = dir.join("team.json");
            crate::ledger::initialize(&path).unwrap();
            Self(path)
        }
        fn open(&self) -> Arc<Ledger> {
            Arc::new(Ledger::open(&self.0).unwrap())
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    #[tokio::test]
    async fn durable_ipv4_mapped_ipv6_and_simultaneous_starts() {
        let disk = Scratch::init();
        let firewall = Arc::new(Shield::open(disk.open()).unwrap());
        let mapped = "::ffff:192.0.2.10".parse().unwrap();
        let v4 = "192.0.2.10".parse().unwrap();
        let v6 = "2001:db8::1".parse().unwrap();
        let mut joins = Vec::new();
        for _ in 0..28 {
            let shared = firewall.clone();
            joins.push(tokio::spawn(async move {
                shared.check(mapped, true, false, false).await.unwrap()
            }));
        }
        let mut allowed = 0;
        for j in joins {
            if j.await.unwrap().is_none() {
                allowed += 1;
            }
        }
        assert_eq!(allowed, STARTS);
        for _ in 0..3 {
            firewall.check(v6, false, false, true).await.unwrap();
        }
        let bans = firewall.ledger.snapshot().unwrap().ip_bans.clone();
        assert_eq!(bans.len(), 2);
        assert!(bans.contains_key("192.0.2.10"));
        drop(firewall);
        let reboot = Shield::open(disk.open()).unwrap();
        for ip in [v4, mapped, v6] {
            assert!(reboot
                .check(ip, false, false, false)
                .await
                .unwrap()
                .is_some());
            assert!(reboot.policy(ip).await["retry_after"].as_u64().unwrap() > 0);
        }
        assert_eq!(reboot.ledger.snapshot().unwrap().ip_bans, bans);
    }
    #[tokio::test]
    async fn stale_rows_pruned_and_invalid_deadlines_rejected() {
        let disk = Scratch::init();
        let ledger = disk.open();
        let key = "203.0.113.1";
        let now = Utc::now().timestamp_millis();
        ledger
            .update(|s| {
                s.ip_bans.insert(key.into(), now - 100);
                Ok(())
            })
            .unwrap();
        let firewall = Shield::open(ledger.clone()).unwrap();
        assert!(ledger.snapshot().unwrap().ip_bans.is_empty());
        assert_eq!(
            firewall
                .check(key.parse().unwrap(), false, false, false)
                .await
                .unwrap(),
            None
        );
        for invalid in ["invalid", "::ffff:192.0.2.10", "2001:0db8::1"] {
            let mut s = crate::model::State::default();
            s.ip_bans.insert(invalid.into(), now);
            assert!(s.validate().is_err());
        }
        ledger
            .update(|s| {
                s.ip_bans.insert(key.into(), now + 900_000);
                Ok(())
            })
            .unwrap();
        assert!(Shield::open(ledger).is_err());
    }
    #[tokio::test]
    async fn failed_persistence_is_never_reported_as_success() {
        let disk = Scratch::init();
        let firewall = Shield::open(disk.open()).unwrap();
        let ip = "192.0.2.40".parse().unwrap();
        for _ in 0..4 {
            assert_eq!(firewall.check(ip, false, true, false).await.unwrap(), None);
        }
        std::fs::rename(&disk.0, disk.0.with_extension("saved")).unwrap();
        assert_eq!(
            firewall.check(ip, false, true, false).await.unwrap_err().0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(firewall.ledger.snapshot().is_err());
        assert!(firewall
            .check("192.0.2.41".parse().unwrap(), false, false, false)
            .await
            .is_err());
    }
}
