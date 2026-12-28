//! Optional authenticated Cloudflare ingress for the Team listener only.
//! Source ranges are a second check. Shared CDN addresses alone never grant trust.
use super::*;
use ipnet::IpNet;
use std::net::IpAddr;
use subtle::ConstantTimeEq;

const KEY: &str = "x-aegis-origin";
const VISITOR: &str = "cf-connecting-ip";
// https://www.cloudflare.com/ips/ · refresh and retest before each release
const NETWORKS:&str="103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 104.16.0.0/13 104.24.0.0/14 108.162.192.0/18 131.0.72.0/22 141.101.64.0/18 162.158.0.0/15 172.64.0.0/13 173.245.48.0/20 188.114.96.0/20 190.93.240.0/20 197.234.240.0/22 198.41.128.0/17 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32";
pub(super) struct Edge {
    secret: Option<Zeroizing<Vec<u8>>>,
}
fn one<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a HeaderValue> {
    let mut it = h.get_all(name).iter();
    let v = it.next()?;
    it.next().is_none().then_some(v)
}
fn networks() -> &'static [IpNet] {
    static NETS: std::sync::OnceLock<Vec<IpNet>> = std::sync::OnceLock::new();
    NETS.get_or_init(|| {
        NETWORKS
            .split_ascii_whitespace()
            .map(|v| v.parse().expect("embedded Cloudflare CIDR"))
            .collect()
    })
}
pub(super) fn ambiguous(enabled: bool, ip: IpAddr, h: &HeaderMap) -> bool {
    !enabled
        && (shield::has_proxy_headers(h)
            || networks().iter().any(|n| n.contains(&ip.to_canonical())))
}
impl Edge {
    pub(super) fn load() -> Result<Self> {
        let secret = std::env::var_os("AEGIS_CLOUDFLARE_KEY_FILE")
            .map(|file| private_read(std::path::Path::new(&file), 66))
            .transpose()?
            .map(Zeroizing::new);
        Self::new(secret)
    }
    fn new(mut secret: Option<Zeroizing<Vec<u8>>>) -> Result<Self> {
        if let Some(k) = &mut secret {
            if k.last() == Some(&b'\n') {
                k.pop();
                if k.last() == Some(&b'\r') {
                    k.pop();
                }
            }
            anyhow::ensure!(
                k.len() == 64 && k.iter().all(u8::is_ascii_hexdigit),
                "Expected a 64-digit hex origin secret"
            );
        }
        Ok(Self { secret })
    }
    pub(super) fn enabled(&self) -> bool {
        self.secret.is_some()
    }
    fn edge_ip(&self, ip: IpAddr) -> bool {
        networks().iter().any(|n| n.contains(&ip))
    }
    pub(super) fn resolve(&self, peer: IpAddr, h: &HeaderMap) -> Option<IpAddr> {
        let peer = peer.to_canonical();
        let Some(key) = &self.secret else {
            return Some(peer);
        };
        if crate::geo::internal(peer) {
            return (!shield::has_proxy_headers(h) && !h.contains_key(KEY)).then_some(peer);
        }
        if !self.edge_ip(peer)
            || !bool::from(key.as_slice().ct_eq(one(h, KEY)?.as_bytes()))
            || h.contains_key("cf-connecting-ipv6")
        {
            return None;
        }
        let ip = one(h, VISITOR)?
            .to_str()
            .ok()?
            .parse::<IpAddr>()
            .ok()?
            .to_canonical();
        if crate::geo::internal(ip) || ip.is_unspecified() || ip.is_multicast() || self.edge_ip(ip)
        {
            return None;
        }
        match ip {
            IpAddr::V4(v) if v.is_link_local() || v.octets()[0] >= 240 || v.octets()[0] == 0 => {
                None
            }
            IpAddr::V6(v) if v.is_unicast_link_local() => None,
            _ => Some(ip),
        }
    }
    pub(super) fn apply(&self, peer: IpAddr, req: &mut Request<Body>) -> Option<IpAddr> {
        let ip = self.resolve(peer, req.headers())?;
        req.headers_mut().remove(KEY);
        req.extensions_mut().insert(ip);
        Some(ip)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn origin_and_visitor_require_independent_checks() {
        let k = Zeroizing::new(vec![b'a'; 64]);
        let edge = Edge::new(Some(k.clone())).unwrap();
        let direct = Edge::new(None).unwrap();
        assert!(Edge::new(Some(Zeroizing::new(vec![b'x'; 64]))).is_err());
        assert_eq!(networks().len(), 22);
        let public = "192.0.2.7".parse().unwrap();
        let lan = "192.168.10.51".parse().unwrap();
        let cf = "104.21.33.20".parse().unwrap();
        let mut h = HeaderMap::new();
        assert_eq!(edge.resolve(lan, &h), Some(lan));
        assert_eq!(edge.resolve(cf, &h), None);
        h.insert(VISITOR, "192.0.2.7".parse().unwrap());
        assert_eq!(edge.resolve(cf, &h), None);
        h.insert(KEY, "wrong".parse().unwrap());
        assert_eq!(edge.resolve(cf, &h), None);
        h.insert(KEY, HeaderValue::from_bytes(&k).unwrap());
        assert_eq!(edge.resolve(public, &h), None);
        assert_eq!(edge.resolve(lan, &h), None);
        assert_eq!(direct.resolve(cf, &h), Some(cf));
        h.insert("x-forwarded-for", "127.0.0.1".parse().unwrap());
        for src in ["104.21.33.20", "::ffff:104.21.33.20", "2606:4700::1"] {
            assert_eq!(edge.resolve(src.parse().unwrap(), &h), Some(public));
        }
        let mut req = Request::new(Body::empty());
        *req.headers_mut() = h.clone();
        assert_eq!(edge.apply(cf, &mut req), Some(public));
        assert_eq!(req.extensions().get::<IpAddr>(), Some(&public));
        assert!(!req.headers().contains_key(KEY));
        h.append(KEY, HeaderValue::from_bytes(&k).unwrap());
        assert!(edge.resolve(cf, &h).is_none());
        h.insert(KEY, HeaderValue::from_bytes(&k).unwrap());
        h.append(VISITOR, "192.0.2.7".parse().unwrap());
        assert!(edge.resolve(cf, &h).is_none());
        for bad in [
            "::1",
            "192.168.1.1",
            "::ffff:127.0.0.1",
            "fd05::1",
            "240.0.0.1",
            "1.1.1.1, 8.8.8.8",
            "2a06:98c0:3600::103",
            "invalid",
        ] {
            h.insert(VISITOR, bad.parse().unwrap());
            assert!(edge.resolve(cf, &h).is_none());
        }
        h.insert(VISITOR, "2001:db8::1".parse().unwrap());
        assert_eq!(edge.resolve(cf, &h), Some("2001:db8::1".parse().unwrap()));
        h.insert("cf-connecting-ipv6", "2001:db8::1".parse().unwrap());
        assert!(edge.resolve(cf, &h).is_none());
    }

    #[tokio::test]
    async fn visitor_policy_routes() {
        use crate::ledger;
        let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        ledger::create_private_dir(&root).unwrap();
        let db = root.join("state");
        let csv = root.join("test.csv");
        ledger::initialize(&db).unwrap();
        std::fs::write(
            &csv,
            "3221225984,3221226239,US,United States\n3325256704,3325256959,CA,Canada\n",
        )
        .unwrap();
        let ledger = Arc::new(Ledger::open(&db).unwrap());
        let mut policy = crate::geo::Policy {
            owner: "a".repeat(64),
            database: "b".repeat(64),
            imported: 1,
            revision: 1,
            enforce: true,
            allow_only: true,
            countries: vec!["US".to_owned()],
        };
        ledger
            .update(|s| {
                s.geo = Some(policy.clone());
                Ok(())
            })
            .unwrap();
        let mut sh = shield::Shield::open(ledger.clone()).unwrap();
        sh.database = crate::geo::read_csv(&csv, None).unwrap();
        sh.edge_enabled = true;
        let sh = Arc::new(sh);
        let edge = Arc::new(Edge::new(Some(Zeroizing::new(vec![b'b'; 64]))).unwrap());
        let app = Router::new()
            .route(
                "/",
                get(|Extension(ip): Extension<IpAddr>| async move { ip.to_string() }),
            )
            .layer(middleware::from_fn_with_state(sh.clone(), shield::inspect))
            .layer(middleware::from_fn_with_state((edge, sh), traffic::observe));
        let probe = async |peer: &str, visitor: &str, expected: u16| {
            let mut req = Request::get("/").body(Body::empty()).unwrap();
            req.extensions_mut().insert(peer.parse::<IpAddr>().unwrap());
            if !visitor.is_empty() {
                req.headers_mut()
                    .insert(KEY, "b".repeat(64).parse().unwrap());
                req.headers_mut().insert(VISITOR, visitor.parse().unwrap());
                req.headers_mut()
                    .insert("x-forwarded-for", "127.0.0.1".parse().unwrap());
            }
            let r = app.clone().oneshot(req).await.unwrap();
            assert_eq!(r.status(), expected, "{peer} {visitor}");
            if expected == 200 {
                let actual = axum::body::to_bytes(r.into_body(), 100).await.unwrap();
                assert_eq!(
                    &actual[..],
                    if visitor.is_empty() { peer } else { visitor }.as_bytes()
                );
            }
        };
        let cf = "104.21.33.20";
        probe(cf, "192.0.2.8", 200).await;
        probe(cf, "198.51.100.2", 403).await;
        probe(cf, "2001:db8::1", 403).await;
        probe(cf, "10.0.0.1", 403).await;
        probe(cf, "", 403).await;
        probe("192.0.2.8", "192.0.2.8", 403).await;
        probe("192.168.10.51", "", 200).await;
        probe("::1", "", 200).await;
        policy.allow_only = false;
        ledger
            .update(|s| {
                s.geo = Some(policy.clone());
                Ok(())
            })
            .unwrap();
        probe(cf, "192.0.2.8", 403).await;
        probe(cf, "198.51.100.2", 200).await;
        probe(cf, "203.0.113.3", 403).await;
        policy.enforce = false;
        ledger
            .update(|s| {
                s.geo = Some(policy);
                Ok(())
            })
            .unwrap();
        probe(cf, "192.0.2.8", 200).await;
        drop(app);
        drop(ledger);
        std::fs::remove_dir_all(root).unwrap();
    }
}
