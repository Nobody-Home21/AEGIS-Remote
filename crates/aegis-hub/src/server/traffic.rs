//! Privacy-limited request telemetry. A blocked journal must never block the runtime.
use super::*;
use std::io::Write;
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    mpsc::{sync_channel, SyncSender},
    OnceLock,
};

static SINK: OnceLock<Option<SyncSender<String>>> = OnceLock::new();
static LOST: AtomicU64 = AtomicU64::new(0);
fn record(entry: Value) {
    let sink=SINK.get_or_init(||{
        let (tx,rx)=sync_channel::<String>(2048);
        std::thread::Builder::new().name("aegis-journal".into()).spawn(move||{
            for line in rx{
                let mut out=std::io::stderr().lock();
                let lost=LOST.swap(0,Ordering::Relaxed);
                if lost!=0{
                    let _=writeln!(out,"{}",json!({"source":"aegis","event":"queue_overflow","utc":Utc::now(),"dropped":lost}));
                }
                if writeln!(out,"{line}").is_err(){LOST.fetch_add(1,Ordering::Relaxed);}
            }
        }).ok().map(|_|tx)
    });
    if sink
        .as_ref()
        .is_none_or(|s| s.try_send(entry.to_string()).is_err())
    {
        LOST.fetch_add(1, Ordering::Relaxed);
    }
}
// Preserve the typed cause without serializing untrusted strings, hello buffers or names.
fn tls_detail(error: &std::io::Error) -> &'static str {
    use rustls::{AlertDescription as Alert, Error as Tls, PeerIncompatible as Peer};
    use std::io::ErrorKind;
    match error.get_ref().and_then(|e| e.downcast_ref::<Tls>()) {
        Some(Tls::PeerIncompatible(
            Peer::NoKxGroupsInCommon
            | Peer::NamedGroupsExtensionRequired
            | Peer::KeyShareExtensionRequired,
        )) => "no_common_group",
        Some(Tls::PeerIncompatible(Peer::NoCipherSuitesInCommon)) => "no_common_cipher",
        Some(Tls::PeerIncompatible(
            Peer::NoSignatureSchemesInCommon | Peer::SignatureAlgorithmsExtensionRequired,
        )) => "no_common_signature",
        Some(Tls::PeerIncompatible(
            Peer::SupportedVersionsExtensionRequired
            | Peer::Tls12NotOffered
            | Peer::Tls12NotOfferedOrEnabled,
        )) => "version_mismatch",
        Some(Tls::PeerIncompatible(_)) => "client_incompatible",
        Some(Tls::AlertReceived(Alert::UnknownCA)) => "peer_unknown_ca",
        Some(Tls::AlertReceived(Alert::CertificateExpired)) => "peer_certificate_expired",
        Some(Tls::AlertReceived(
            Alert::BadCertificate
            | Alert::CertificateUnknown
            | Alert::UnsupportedCertificate
            | Alert::CertificateRevoked,
        )) => "peer_rejected_certificate",
        Some(Tls::AlertReceived(Alert::UserCanceled | Alert::CloseNotify)) => "peer_closed",
        Some(Tls::AlertReceived(_)) => "peer_alert",
        Some(Tls::NoApplicationProtocol) => "alpn_mismatch",
        Some(Tls::NoCertificatesPresented | Tls::InvalidCertificate(_)) => "client_certificate",
        Some(Tls::InvalidMessage(_)) => "invalid_tls_record",
        Some(_) => "handshake_error",
        None => match error.kind() {
            ErrorKind::UnexpectedEof | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe => {
                "peer_closed"
            }
            ErrorKind::ConnectionReset => "peer_reset",
            ErrorKind::TimedOut => "io_timeout",
            _ => "transport_io",
        },
    }
}
pub(super) fn handshake(ip: IpAddr, start: Instant, error: Option<&std::io::Error>) {
    let reason = if error.is_some() {
        "tls_failed"
    } else {
        "tls_timeout"
    };
    let ip = ip.to_canonical();
    record(
        json!({"source":"aegis","event":"transport","utc":Utc::now(),"peer":ip,
        "internal":crate::geo::internal(ip),"reason":reason,"detail":error.map(tls_detail).unwrap_or("handshake_timeout"),
        "elapsed_ms":start.elapsed().as_millis() as u64}),
    );
}
pub(super) fn accept_error() {
    record(json!({"source":"aegis","event":"listener","utc":Utc::now(),"reason":"accept_retry"}));
}

pub(super) fn transport(ip: IpAddr, reason: &'static str) {
    record(
        json!({"source":"aegis","event":"transport","utc":Utc::now(),"peer":ip.to_canonical(),"reason":reason}),
    );
}
#[derive(Clone, Copy)]
pub(super) struct Reason(pub &'static str);
pub(super) fn deny(reason: &'static str, message: &'static str) -> Response {
    let mut r = (
        StatusCode::FORBIDDEN,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONNECTION, "close"),
        ],
        message,
    )
        .into_response();
    r.extensions_mut().insert(Reason(reason));
    r
}
pub(super) const ROBOTS:&str="User-agent: Googlebot\nUser-agent: Bingbot\nUser-agent: DuckDuckBot\nUser-agent: Applebot\nAllow: /$\nDisallow: /\n\nUser-agent: *\nDisallow: /\n";
pub(super) fn crawler(req: &Request<Body>) -> bool {
    let path = req.uri().path();
    if path == "/robots.txt" && matches!(req.method().as_str(), "GET" | "HEAD") {
        return false;
    }
    let Some(v) = req.headers().get(header::USER_AGENT) else {
        return false;
    };
    let agent = v.to_str().unwrap_or_default().to_ascii_lowercase();
    if ["googlebot", "bingbot", "duckduckbot", "applebot"]
        .iter()
        .any(|s| agent.contains(s))
    {
        return !(path == "/" && matches!(req.method().as_str(), "GET" | "HEAD"));
    }
    [
        "bot",
        "spider",
        "crawl",
        "slurp",
        "headlesscrawler",
        "facebookexternalhit",
        "bytespider",
        "anthropic-ai",
        "chatgpt-user",
        "claude-user",
        "semrush",
        "ahrefs",
        "petalbot",
        "archive.org_bot",
    ]
    .iter()
    .any(|s| agent.contains(s))
}
pub(super) async fn observe(
    State((edge, firewall)): State<(Arc<edge::Edge>, Arc<shield::Shield>)>,
    Extension(ip): Extension<IpAddr>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let started = std::time::Instant::now();
    let public = req.uri().path() == "/"
        && req.uri().query().is_none()
        && matches!(req.method().as_str(), "GET" | "HEAD")
        && !req.headers().contains_key(header::COOKIE)
        && !req.headers().contains_key(header::AUTHORIZATION);
    // Only framework templates are trusted. Never copy raw paths, query strings,
    // cookies, user agents, request bodies or authentication data into logs.
    let route = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_else(|| "unmatched".into());
    let method = match req.method().as_str() {
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS" => req.method().to_string(),
        _ => "OTHER".into(),
    };
    let socket = ip.to_canonical();
    let trusted = !edge::ambiguous(edge.enabled(), socket, req.headers());
    let visitor = edge.apply(socket, &mut req);
    let ip = visitor.unwrap_or(socket);
    let mut res = if visitor.is_some() {
        next.run(req).await
    } else {
        deny(
            "unverified_edge",
            "Network policy requires a verified connection.",
        )
    };
    let status = res.status().as_u16();
    let result = res
        .extensions()
        .get::<Reason>()
        .map(|x| x.0)
        .unwrap_or(match status {
            429 => "rate_limited",
            401 => "unauthorized",
            403 => "forbidden",
            404 => "not_found",
            400..=499 => "invalid_request",
            500..=599 => "service_error",
            101 => "upgrade",
            _ => "served",
        });
    let index = if public && status == 200 {
        "index, nofollow, noarchive"
    } else {
        "noindex, nofollow, noarchive, nosnippet"
    };
    res.headers_mut()
        .insert("x-robots-tag", HeaderValue::from_static(index));
    // Middleware-generated denials must also get the response protections.
    let h = res.headers_mut();
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("strict-transport-security", "max-age=31536000"),
        ("x-frame-options", "DENY"),
    ] {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    }
    if status >= 400 {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        h.entry("content-security-policy")
            .or_insert(HeaderValue::from_static(
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            ));
    }
    let ip = ip.to_canonical();
    let mut entry = json!({"source":"aegis","event":"request","utc":Utc::now(),"peer":ip,
        "internal":crate::geo::internal(ip),"method":method,"route":route,"status":status,
        "reason":result,"elapsed_ms":started.elapsed().as_millis() as u64});
    if visitor.is_some() && !crate::geo::internal(ip) && firewall.database.count() > 0 && trusted {
        entry["country"] = json!(firewall.database.lookup(ip).unwrap_or("unknown"));
    }
    if socket != ip {
        entry["via"] = json!(socket);
    }
    record(entry);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classification_uses_types_only() {
        use rustls::{AlertDescription as A, Error as E, PeerIncompatible as P};
        for (e, label) in [
            (E::AlertReceived(A::UnknownCA), "peer_unknown_ca"),
            (
                E::AlertReceived(A::BadCertificate),
                "peer_rejected_certificate",
            ),
            (
                E::AlertReceived(A::CertificateExpired),
                "peer_certificate_expired",
            ),
            (
                E::PeerIncompatible(P::NoKxGroupsInCommon),
                "no_common_group",
            ),
            (
                E::PeerIncompatible(P::Tls12NotOfferedOrEnabled),
                "version_mismatch",
            ),
            (E::General("SECRET".into()), "handshake_error"),
        ] {
            assert_eq!(tls_detail(&std::io::Error::other(e)), label);
        }
        assert_eq!(
            tls_detail(&std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            "peer_closed"
        );
    }
}
