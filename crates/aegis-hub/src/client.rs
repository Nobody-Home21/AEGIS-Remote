//! Rust enrolled-client connector. Never sends pairing secrets or desktop
//! frames through the Hub JSON API. Relay carries inner encrypted frames.
mod account;
use crate::client_key::load_client_key;
use crate::ledger::private_read;
use crate::model::{fresh_id, valid_request_id, valid_support_id, Enrollment, Session};
use crate::pki::{load_client, ClientConfig};
use anyhow::{bail, ensure, Context, Result};
use futures_util::{SinkExt, StreamExt};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Cursor;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::{self, pki_types::ServerName, RootCertStore};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use url::Url;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Client {
    cfg: ClientConfig,
    http: reqwest::Client,
    account: Option<Arc<account::Auth>>,
}

/// Prepared mTLS+WebSocket relay; the caller can bind a loopback listener,
/// complete the Hub handshake, then safely launch the synchronous encrypted
/// attended viewer without spending its short handshake timeout on WAN TLS.
type RelaySocket = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

pub struct PreparedRelay {
    socket: RelaySocket,
}
impl PreparedRelay {
    pub async fn bridge(self, local: TcpStream) -> Result<()> {
        bridge(self.socket, local).await
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct DeviceView {
    #[serde(default)]
    pub access_id: String,
    #[serde(default)]
    pub unattended_pointer: bool,
    pub alias: String,
    pub support_id: String,
    pub online: bool,
    #[serde(default)]
    pub account_online: Option<bool>,
    #[serde(default)]
    pub busy: bool,
    #[serde(default)]
    pub personal: bool,
    #[serde(default)]
    pub personal_control: bool,
    #[serde(default)]
    pub one_time: bool,
    #[serde(default)]
    pub edition: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct DeviceList {
    devices: Vec<DeviceView>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PendingList {
    pub sessions: Vec<Session>,
    #[serde(default)]
    pub requesters: std::collections::HashMap<String, String>,
}

#[derive(Serialize)]
struct NewSession<'a> {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    by_id: bool,
    #[serde(skip_serializing_if = "str::is_empty")]
    access_id: &'a str,
    support_id: &'a str,
    allow_control: bool,
    request_id: String,
}

#[derive(Serialize)]
struct Decision<'a> {
    approve: bool,
    allow_control: bool,
    host_identity_sec1: &'a str,
}

impl Client {
    pub fn from_config(path: &Path) -> Result<Self> {
        if path.file_name().is_some_and(|v| v == "team.device") {
            return Self::from_team(path, false);
        }
        Self::new(load_client(path)?)
    }

    pub fn new(cfg: ClientConfig) -> Result<Self> {
        cfg.validate()?;
        let cert = private_read(&cfg.cert, 65_536)?;
        let key = load_client_key(&cfg.key)?;
        let ca = private_read(&cfg.ca, 65_536)?;
        let http = Self::transport(&cert, &key, &ca)?;
        Ok(Self {
            cfg,
            http,
            account: None,
        })
    }

    pub(crate) fn transport(cert: &[u8], key: &[u8], ca: &[u8]) -> Result<reqwest::Client> {
        // reqwest 0.12's `rustls-tls` feature unconditionally pulls in ring,
        // even if our direct tokio-rustls dependency opts into aws-lc-rs.
        // Use `rustls-tls-no-provider` and establish one explicit PQ-capable
        // process default for the REST client before reqwest constructs TLS.
        // Merely OFFERING a hybrid group does not prevent a connection from
        // negotiating classical-only ECDH. Restrict the process default used
        // by reqwest to the hybrid group; fail closed if another crate has
        // already installed a more permissive global provider.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider
                .kx_groups
                .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
            ensure!(
                provider.kx_groups.len() == 1,
                "hybrid TLS group unavailable"
            );
            let _ = provider.install_default();
        }
        let active = rustls::crypto::CryptoProvider::get_default()
            .context("AEGIS Hub REST TLS cryptographic provider unavailable")?;
        ensure!(
            active.kx_groups.len() == 1
                && active.kx_groups[0].name() == rustls::NamedGroup::X25519MLKEM768,
            "AEGIS Hub REST TLS provider must allow ONLY X25519MLKEM768; classical TLS downgrade forbidden"
        );
        // PEM private key material must not remain in allocator buffers after
        // the TLS identity is parsed, including on early-return/error paths.
        let mut combined = Zeroizing::new(Vec::with_capacity(cert.len() + key.len() + 2));
        combined.extend_from_slice(cert);
        combined.push(b'\n');
        combined.extend_from_slice(key);
        let identity = reqwest::Identity::from_pem(&combined)?;
        let root = reqwest::Certificate::from_pem(ca)?;
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            // This is a self-hosted private control plane. Public WebPKI or
            // machine-wide roots MUST NOT silently expand trust beyond the
            // operator-supplied AEGIS enrollment CA. Match the relay verifier.
            .tls_built_in_root_certs(false)
            .identity(identity)
            .add_root_certificate(root)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(12))
            .build()?;
        Ok(http)
    }

    pub(crate) async fn send<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<T> {
        let target = format!("{}{}", self.cfg.server_url.trim_end_matches('/'), path);
        let mut request = self.http.request(method, target);
        if let Some(a) = &self.account {
            request = request.headers(a.headers()?);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request.send().await?;
        let status = response.status();
        let limit = if status.is_success() {
            8 * 1024 * 1024
        } else {
            16 * 1024
        };
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                body.len().saturating_add(chunk.len()) <= limit,
                "Hub response exceeds limit"
            );
            body.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            let diagnostic = String::from_utf8_lossy(&body);
            bail!(
                "AEGIS Hub status {status}: {}",
                diagnostic.chars().take(250).collect::<String>()
            );
        }
        Ok(serde_json::from_slice(&body)?)
    }

    pub async fn identity(&self) -> Result<Enrollment> {
        self.send(Method::GET, "/v1/self", None).await
    }

    pub async fn devices(&self) -> Result<Vec<DeviceView>> {
        let reply: DeviceList = self.send(Method::GET, "/v1/devices", None).await?;
        Ok(reply.devices)
    }

    pub async fn managed_heartbeat(&self, rule: &crate::model::AccessRule) -> Result<String> {
        ensure!(rule.valid(), "invalid access scope");
        let reply: Value = self
            .send(
                Method::PUT,
                "/v1/hosts/heartbeat/managed",
                Some(serde_json::to_value(rule)?),
            )
            .await?;
        Ok(reply["support_id"]
            .as_str()
            .context("missing host identity")?
            .to_owned())
    }
    pub async fn personal_heartbeat(&self) -> Result<String> {
        ensure!(
            self.account.is_some(),
            "Personal Hub access needs an enrolled account"
        );
        let r: Value = self
            .send(Method::PUT, "/v1/hosts/heartbeat/personal", None)
            .await?;
        Ok(r["support_id"]
            .as_str()
            .context("Missing support ID")?
            .to_owned())
    }
    pub async fn interactive_heartbeat(
        &self,
        personal: bool,
        invites: bool,
        control: bool,
    ) -> Result<String> {
        ensure!(self.account.is_some(), "This mode needs account enrollment");
        let route = if personal && invites {
            if control {
                "/v1/hosts/heartbeat/dual-control"
            } else {
                "/v1/hosts/heartbeat/dual"
            }
        } else if personal {
            "/v1/hosts/heartbeat/password-control"
        } else {
            "/v1/hosts/heartbeat/invitations"
        };
        let r: Value = self.send(Method::PUT, route, None).await?;
        Ok(r["support_id"]
            .as_str()
            .context("Missing support ID")?
            .to_owned())
    }
    pub async fn web_capable_heartbeat(&self) -> Result<String> {
        let reply: Value = self
            .send(Method::PUT, "/v1/hosts/heartbeat/web", None)
            .await?;
        Ok(reply["support_id"]
            .as_str()
            .context("missing Support ID")?
            .to_owned())
    }

    pub async fn heartbeat(&self) -> Result<String> {
        let reply: Value = self.send(Method::PUT, "/v1/hosts/heartbeat", None).await?;
        Ok(reply["support_id"]
            .as_str()
            .context("missing Support ID")?
            .to_owned())
    }

    /// Stop advertising an interactive Host immediately and revoke all of
    /// its active requests. Best-effort caller shutdown cannot grant access.
    pub async fn offline(&self) -> Result<()> {
        let reply: Value = self.send(Method::PUT, "/v1/hosts/offline", None).await?;
        ensure!(
            reply["online"].as_bool() == Some(false),
            "Hub did not acknowledge Host offline"
        );
        Ok(())
    }

    pub async fn pending(&self) -> Result<Vec<Session>> {
        Ok(self.pending_with_names().await?.sessions)
    }
    pub async fn pending_with_names(&self) -> Result<PendingList> {
        self.send(Method::GET, "/v1/sessions/pending", None).await
    }

    pub async fn request(&self, support: &str, control: bool) -> Result<Session> {
        self.request_with_id(support, control, &fresh_id()).await
    }

    /// Reuse the exact 32-hex request ID when retrying after an uncertain
    /// network failure. Creating a fresh ID would bypass server deduplication.
    pub async fn request_with_id(
        &self,
        support: &str,
        control: bool,
        request_id: &str,
    ) -> Result<Session> {
        self.request_scoped(support, control, request_id, "").await
    }
    pub async fn request_scoped(
        &self,
        support: &str,
        control: bool,
        request_id: &str,
        access_id: &str,
    ) -> Result<Session> {
        self.request_routed(support, control, request_id, access_id, false)
            .await
    }
    pub async fn request_routed(
        &self,
        support: &str,
        control: bool,
        request_id: &str,
        access_id: &str,
        by_id: bool,
    ) -> Result<Session> {
        ensure!(
            access_id.is_empty() || crate::model::valid_pin(access_id),
            "invalid authorization ID"
        );
        ensure!(
            valid_support_id(support),
            "enter a 16-digit enrolled Support ID"
        );
        ensure!(
            valid_request_id(request_id),
            "retry requires a valid 32-hex request ID"
        );
        let request = NewSession {
            by_id,
            access_id,
            support_id: support,
            allow_control: control,
            request_id: request_id.to_owned(),
        };
        let session: Session = self
            .send(
                Method::POST,
                "/v1/sessions",
                Some(serde_json::to_value(request)?),
            )
            .await?;
        ensure!(
            valid_request_id(&session.id)
                && (!session.external || (by_id && !session.personal && access_id.is_empty()))
                && session.access_id == access_id
                && session.request_id == request_id
                && session.support_id == support
                && !session.web_client
                && session.requested_control == control,
            "session receipt does not match request"
        );
        Ok(session)
    }

    pub async fn session(&self, id: &str) -> Result<Session> {
        ensure!(valid_request_id(id), "invalid session ID");
        self.send(Method::GET, &format!("/v1/sessions/{id}"), None)
            .await
    }

    pub async fn decide(
        &self,
        id: &str,
        approve: bool,
        control: bool,
        host_key: &str,
    ) -> Result<Session> {
        ensure!(valid_request_id(id), "invalid session ID");
        let decision = Decision {
            approve,
            allow_control: control,
            host_identity_sec1: host_key,
        };
        let session: Session = self
            .send(
                Method::POST,
                &format!("/v1/sessions/{id}/decision"),
                Some(serde_json::to_value(decision)?),
            )
            .await?;
        ensure!(
            session.id == id && session.approved_control == (approve && control),
            "wrong session approval"
        );
        if approve {
            ensure!(
                session.phase == crate::model::SessionPhase::HostApprovedTransportOnly
                    && session.attended_public_key == host_key
                    && crate::model::attended_fingerprint(host_key)?
                        == session.attended_fingerprint,
                "wrong host approval key"
            );
        } else {
            ensure!(
                session.phase == crate::model::SessionPhase::Denied,
                "denial was not confirmed"
            );
        }
        Ok(session)
    }

    pub async fn revoke(&self, id: &str) -> Result<Session> {
        ensure!(valid_request_id(id), "invalid session ID");
        self.send(Method::DELETE, &format!("/v1/sessions/{id}"), None)
            .await
    }

    fn rustls_config(&self) -> Result<rustls::ClientConfig> {
        if let Some(a) = &self.account {
            return Ok(a.tls());
        }
        let certs: Vec<_> =
            rustls_pemfile::certs(&mut Cursor::new(private_read(&self.cfg.cert, 65_536)?))
                .collect::<std::result::Result<_, _>>()?;
        ensure!(!certs.is_empty(), "missing client certificate");
        let key_pem = load_client_key(&self.cfg.key)?;
        let key = rustls_pemfile::private_key(&mut Cursor::new(key_pem.as_slice()))?
            .context("missing client private key")?;
        let mut roots = RootCertStore::empty();
        let roots_pem = private_read(&self.cfg.ca, 65_536)?;
        for cert in rustls_pemfile::certs(&mut Cursor::new(roots_pem)) {
            roots.add(cert?)?;
        }
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider
            .kx_groups
            .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
        ensure!(
            provider.kx_groups.len() == 1,
            "hybrid TLS group unavailable"
        );
        let provider = Arc::new(provider);
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_client_auth_cert(certs, key)?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(cfg)
    }

    pub async fn relay(&self, id: &str, local: TcpStream) -> Result<()> {
        self.prepare_relay(id).await?.bridge(local).await
    }

    pub async fn prepare_relay(&self, id: &str) -> Result<PreparedRelay> {
        Ok(PreparedRelay {
            socket: self.open_relay_socket(id).await?,
        })
    }

    /// The Host MUST NOT connect to its one-shot foreground attended TCP
    /// listener until an approved remote viewer has actually transmitted an
    /// encrypted ClientHello. Premature local connect consumes the Host's
    /// single attempt and times out its handshake before the human can pair.
    pub async fn relay_preapproved(&self, id: &str, local: std::net::SocketAddr) -> Result<()> {
        ensure!(
            local.ip() == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) && local.port() != 0,
            "managed bridge requires IPv4 loopback"
        );
        let session = self.session(id).await?;
        ensure!(
            crate::model::valid_pin(&session.access_id)
                && session.phase == crate::model::SessionPhase::HostApprovedTransportOnly,
            "not a managed session"
        );
        let socket = self.open_relay_socket(id).await?;
        bridge_deferred_host(socket, local).await
    }
    pub async fn relay_host_deferred(&self, id: &str, local_endpoint: SocketAddr) -> Result<()> {
        ensure!(
            matches!(local_endpoint.ip(), IpAddr::V4(ip) if aegis_lan::is_lan_address(ip)),
            "Host relay only accepts a private IPv4 foreground sharing interface"
        );
        ensure!(
            aegis_lan::SESSION_PORTS.contains(&local_endpoint.port()),
            "Host relay only accepts attended ports 34920-34927"
        );
        let socket = self.open_relay_socket(id).await?;
        bridge_deferred_host(socket, local_endpoint).await
    }

    async fn open_relay_socket(&self, id: &str) -> Result<RelaySocket> {
        ensure!(valid_request_id(id), "invalid session ID");
        let url = Url::parse(&self.cfg.server_url)?;
        let port = url.port_or_known_default().context("missing HTTPS port")?;
        // URL host_str may use bracketed IPv6 notation. Resolve using
        // std::net::IpAddr, never a manually formatted DNS address.
        let host = match url.host().context("missing Hub hostname")? {
            url::Host::Domain(name) => name.to_owned(),
            url::Host::Ipv4(address) => address.to_string(),
            url::Host::Ipv6(address) => address.to_string(),
        };
        let stream = tokio::time::timeout(
            Duration::from_secs(8),
            TcpStream::connect((host.as_str(), port)),
        )
        .await??;
        stream.set_nodelay(true)?;
        let tls = TlsConnector::from(Arc::new(self.rustls_config()?));
        let server_name = match url.host().context("missing parsed Hub host")? {
            url::Host::Domain(name) => ServerName::try_from(name.to_owned())?,
            url::Host::Ipv4(address) => ServerName::IpAddress(address.into()),
            url::Host::Ipv6(address) => ServerName::IpAddress(address.into()),
        };
        let tls_stream =
            tokio::time::timeout(Duration::from_secs(8), tls.connect(server_name, stream))
                .await??;
        let mut ws_url = url.clone();
        ws_url
            .set_scheme("wss")
            .map_err(|()| anyhow::anyhow!("invalid WSS scheme"))?;
        ws_url.set_path(&format!("/v1/sessions/{id}/relay"));
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut upgrade = ws_url.as_str().into_client_request()?;
        if let Some(a) = &self.account {
            upgrade.headers_mut().extend(a.headers()?);
        }
        let (socket, response) = tokio::time::timeout(
            Duration::from_secs(10),
            tokio_tungstenite::client_async(upgrade, tls_stream),
        )
        .await??;
        ensure!(
            response.status() == StatusCode::SWITCHING_PROTOCOLS,
            "relay did not upgrade to authenticated WebSocket"
        );
        Ok(socket)
    }
}

/// Wait for the technician's first encrypted protocol frame before consuming
/// the Host's one-use local attended listener. Never interpret ciphertext.
pub(crate) async fn bridge_deferred_host<S>(
    socket: tokio_tungstenite::WebSocketStream<S>,
    endpoint: SocketAddr,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut sender, mut receiver) = socket.split();
    let first = tokio::time::timeout(Duration::from_secs(310), async {
        loop {
            match receiver.next().await {
                Some(Ok(Message::Binary(bytes)))
                    if !bytes.is_empty() && bytes.len() <= 256 * 1024 =>
                {
                    break Ok(bytes)
                }
                Some(Ok(Message::Ping(bytes))) => sender.send(Message::Pong(bytes)).await?,
                Some(Ok(Message::Pong(_))) => {}
                _ => bail!("viewer disconnected before encrypted ClientHello"),
            }
        }
    })
    .await??;
    // Inner Rust attended viewer has a short (6s) authenticated handshake timeout.
    // A private-LAN Host socket must connect quickly or fail closed; no long hold.
    let mut local =
        tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(endpoint)).await??;
    local.set_nodelay(true)?;
    local.write_all(&first).await?;
    let socket = sender
        .reunite(receiver)
        .map_err(|_| anyhow::anyhow!("cannot reunite authenticated relay halves"))?;
    bridge(socket, local).await
}

pub(crate) async fn bridge<S>(
    socket: tokio_tungstenite::WebSocketStream<S>,
    tcp: TcpStream,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut sender, mut receiver) = socket.split();
    tcp.set_nodelay(true)?;
    let (mut incoming_tcp, mut outgoing_tcp) = tcp.into_split();
    let mut data = vec![0_u8; 96 * 1024];
    let close_locally = loop {
        tokio::select! {
            amount = incoming_tcp.read(&mut data) => {
                let amount = amount?;
                if amount == 0 { break true; }
                tokio::time::timeout(Duration::from_secs(10),sender.send(Message::Binary(data[..amount].to_vec().into()))).await??;
            }
            message = receiver.next() => match message {
                Some(Ok(Message::Binary(bytes))) => {
                    ensure!(!bytes.is_empty() && bytes.len()<=256*1024,"invalid relay chunk");
                    tokio::time::timeout(Duration::from_secs(10),outgoing_tcp.write_all(&bytes)).await??;
                }
                Some(Ok(Message::Ping(bytes))) => sender.send(Message::Pong(bytes)).await?,
                Some(Ok(Message::Pong(_))) => {}
                _ => break false,
            },
        }
    };
    // Await the close handshake on orderly TCP EOF. Otherwise an immediate
    // REST revoke by the foreground worker can race the last encrypted reply.
    if close_locally {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            if sender.send(Message::Close(None)).await.is_ok() {
                while let Some(Ok(packet)) = receiver.next().await {
                    if matches!(packet, Message::Close(_)) {
                        break;
                    }
                }
            }
        })
        .await;
    } else {
        let _ = tokio::time::timeout(Duration::from_millis(200), sender.close()).await;
    }
    Ok(())
}

/// The technician attaches its own encrypted Rust viewer to the loopback
/// listener. A relay never starts a viewer or fabricates an identity/code.
pub async fn bridge_listener(client: &Client, session: &str, listen: &str) -> Result<()> {
    let address: std::net::SocketAddr = listen.parse()?;
    ensure!(
        address.ip().is_loopback(),
        "viewer listener MUST bind loopback"
    );
    let listener = TcpListener::bind(address).await?;
    eprintln!("AEGIS encrypted viewer bridge: {}", listener.local_addr()?);
    let prepared = client.prepare_relay(session).await?;
    let (local, _) = tokio::time::timeout(Duration::from_secs(45), listener.accept()).await??;
    prepared.bridge(local).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Host listener must not be consumed until the remote viewer really
    /// sends an inner encrypted protocol frame. No Hub credentials are needed
    /// for this isolated opaque-stream transport regression test.
    #[tokio::test]
    async fn host_local_socket_is_deferred_until_first_ciphertext_frame() {
        let local = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("local listener");
        let endpoint = local.local_addr().expect("host endpoint");
        let websocket = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test WS");
        let websocket_endpoint = websocket.local_addr().expect("WS endpoint");
        let host_task = tokio::spawn(async move {
            let (connection, _) = websocket.accept().await.expect("WS accept");
            let socket = tokio_tungstenite::accept_async(connection)
                .await
                .expect("WS handshake");
            bridge_deferred_host(socket, endpoint).await
        });
        let conn = TcpStream::connect(websocket_endpoint)
            .await
            .expect("WS dial");
        let (mut viewer, _) =
            tokio_tungstenite::client_async(format!("ws://{websocket_endpoint}/attended"), conn)
                .await
                .expect("WS client");
        // A ready WebSocket alone MUST NOT consume the Host's one-shot accept.
        assert!(
            tokio::time::timeout(Duration::from_millis(120), local.accept())
                .await
                .is_err()
        );
        let hello = b"encrypted-client-hello-opaque";
        viewer
            .send(Message::Binary(hello.to_vec().into()))
            .await
            .expect("ciphertext");
        let (mut accepted, _) = tokio::time::timeout(Duration::from_secs(3), local.accept())
            .await
            .expect("Host receives first viewer data")
            .expect("Host accepted");
        let mut result = vec![0_u8; hello.len()];
        tokio::time::timeout(Duration::from_secs(3), accepted.read_exact(&mut result))
            .await
            .expect("read timeout")
            .expect("read exact");
        assert_eq!(result, hello);
        let reverse = b"opaque-host-reply";
        accepted.write_all(reverse).await.expect("Host send");
        let incoming = tokio::time::timeout(Duration::from_secs(3), viewer.next())
            .await
            .expect("viewer receive timeout");
        assert!(matches!(incoming, Some(Ok(Message::Binary(bytes))) if &bytes[..] == reverse));
        drop(viewer);
        drop(accepted);
        let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
    }

    #[test]
    fn no_insecure_http_origin() {
        let config = ClientConfig {
            server_url: "http://127.0.0.1:8443".into(),
            cert: "/tmp/host.pem".into(),
            key: "/tmp/host.key".into(),
            ca: "/tmp/ca.pem".into(),
        };
        assert!(config.validate().is_err());
    }
}
