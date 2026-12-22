//! EXPERIMENTAL signed managed-ID WebSocket transport using the Hub TLS 1.3
//! listener. Only in Cargo builds with experimental-managed-relay enabled.
//! This bridge does not grant desktop access or replace the host-side
//! P-384/ML-KEM handshake, pinned host key, consent and input policy.
use crate::{
    client::bridge,
    ledger::{private_read, strict_json},
    managed_client::{load_key, verified_origin, ManagedClientConfig},
    model::valid_request_id,
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use p384::ecdsa::{signature::Signer, Signature};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    future::Future,
    io::{Cursor, Read},
    net::SocketAddr,
    path::Path,
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::{rustls, TlsConnector};
use tokio_tungstenite::{
    client_async,
    tungstenite::{
        client::IntoClientRequest,
        http::{HeaderValue, StatusCode},
        Message,
    },
};
use url::Url;

/// The signed HTTP Upgrade request is bound to the exact method/path and
/// device identity. Cookies, Origin, proxy defaults and redirected URLs are
/// not used. A recovered device key never leaves the current user context.
async fn connect(
    config_path: &Path,
    session: &str,
) -> Result<tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>> {
    ensure!(
        valid_request_id(session),
        "invalid managed session identifier"
    );
    let cfg: ManagedClientConfig = strict_json(&private_read(config_path, 8192)?)?;
    ensure!(
        matches!(cfg.edition.as_str(), "full" | "host")
            && crate::model::valid_support_id(&cfg.device_id),
        "Host/Full enrolled identity required"
    );
    let endpoint = verified_origin(&cfg.server_url)?;
    let identity = load_key(&cfg.key_file)?;
    let trusted = private_read(&cfg.ca_file, 65_536)?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut Cursor::new(trusted)) {
        roots.add(cert?)?;
    }
    ensure!(!roots.is_empty(), "enrolled CA bundle missing");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
    ensure!(
        provider.kx_groups.len() == 1,
        "AEGIS hybrid TLS group unavailable"
    );
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let url = Url::parse(&endpoint)?;
    let port = url.port_or_known_default().context("missing 443 port")?;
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
    let server = match url.host().context("missing Hub hostname")? {
        url::Host::Domain(name) => ServerName::try_from(name.to_owned())?,
        url::Host::Ipv4(ip) => ServerName::IpAddress(ip.into()),
        url::Host::Ipv6(ip) => ServerName::IpAddress(ip.into()),
    };
    let tls = tokio::time::timeout(
        Duration::from_secs(8),
        TlsConnector::from(Arc::new(tls)).connect(server, stream),
    )
    .await??;
    let route = format!("/api/v2/sessions/{session}/relay");
    let mut ws_url = url;
    ws_url
        .set_scheme("wss")
        .map_err(|()| anyhow::anyhow!("invalid WSS scheme"))?;
    ws_url.set_path(&route);
    let mut request = ws_url.as_str().into_client_request()?;
    let stamp = Utc::now().timestamp();
    let nonce = format!("{}{}", crate::model::fresh_id(), crate::model::fresh_id());
    let empty_digest = hex::encode(Sha256::digest(b""));
    let transcript = format!(
        "AEGIS-M40-DEVICE-V1\n{}\n{stamp}\n{nonce}\nGET\n{route}\n{empty_digest}\n",
        cfg.device_id
    );
    let signature: Signature = identity.sign(transcript.as_bytes());
    request
        .headers_mut()
        .insert("x-aegis-device-id", HeaderValue::from_str(&cfg.device_id)?);
    request.headers_mut().insert(
        "x-aegis-timestamp",
        HeaderValue::from_str(&stamp.to_string())?,
    );
    request
        .headers_mut()
        .insert("x-aegis-nonce", HeaderValue::from_str(&nonce)?);
    request.headers_mut().insert(
        "x-aegis-signature",
        HeaderValue::from_str(&URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()))?,
    );
    let (ws, response) =
        tokio::time::timeout(Duration::from_secs(10), client_async(request, tls)).await??;
    ensure!(
        response.status() == StatusCode::SWITCHING_PROTOCOLS,
        "managed attended relay upgrade refused"
    );
    Ok(ws)
}

/// Bind a single TLS-verified managed request (including its finite expiry)
/// to the independently authenticated inner E2EE ClientHello context. The
/// tag is not a secret credential: no authorization can be inferred from its
/// possession, and Host/key/one-time-code consent remains mandatory.
/// Length prefixes prevent field-boundary ambiguity or delimiter collisions.
pub fn managed_inner_binding(
    tenant: &str,
    session: &str,
    request: &str,
    requester: &str,
    target: &str,
    scope: &str,
    expires: &str,
) -> Result<String> {
    ensure!(
        crate::model::valid_request_id(session)
            && crate::model::valid_request_id(request)
            && crate::model::valid_support_id(requester)
            && crate::model::valid_support_id(target)
            && requester != target
            && matches!(scope, "view" | "pointer"),
        "invalid managed E2EE request or role/scope"
    );
    ensure!(
        !tenant.is_empty()
            && tenant.len() <= 128
            && tenant
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "invalid managed tenant for canonical identity and safe local handoff"
    );
    let expiration = chrono::DateTime::parse_from_rfc3339(expires)?;
    ensure!(
        expiration.with_timezone(&Utc) > Utc::now(),
        "cannot bind expired managed request"
    );
    // Always normalize to UTC so Full and Host can independently compute
    // identical bytes from differently formatted RFC3339 timestamps.
    let canonical_expiry = expiration.with_timezone(&Utc).to_rfc3339();
    let fields = [
        tenant,
        session,
        request,
        requester,
        target,
        scope,
        canonical_expiry.as_str(),
    ];
    let mut hash = Sha256::new();
    hash.update(b"AEGIS-M57-INNER-ATTENDED-MANAGED-V1\0");
    for field in fields {
        hash.update(u16::try_from(field.len())?.to_be_bytes());
        hash.update(field.as_bytes());
    }
    Ok(format!(
        "m57:{scope}:{requester}:{}",
        hex::encode(hash.finalize())
    ))
}

// M51: Foreground managed bridges MUST renew their own signed presence.
// Otherwise the server's per-device 90-second lease expires even while the
// encrypted desktop stream is healthy, cutting off long-running sessions.
const PRESENCE_PERIOD: Duration = Duration::from_secs(25);
const PRESENCE_FAILURE_BUDGET: Duration = Duration::from_secs(70);
// Human-entered pinned identity and one-time code are independent of Hub
// signaling. The join window is bounded; once the E2EE channel is established,
// the session has no arbitrary five-minute or other wall-clock cap.
const MANAGED_PAIRING_WINDOW: Duration = Duration::from_secs(105);

fn require_edition(config_path: &Path, controller: bool) -> Result<()> {
    let cfg: ManagedClientConfig = strict_json(&private_read(config_path, 8192)?)?;
    ensure!(
        crate::model::valid_support_id(&cfg.device_id),
        "managed endpoint requires an enrolled device identity"
    );
    ensure!(
        if controller {
            cfg.edition == "full"
        } else {
            matches!(cfg.edition.as_str(), "full" | "host")
        },
        "managed relay role does not match the enrolled edition"
    );
    Ok(())
}

async fn renew_presence(config_path: &Path) -> Result<()> {
    let mut interval = tokio::time::interval_at(
        tokio::time::Instant::now() + PRESENCE_PERIOD,
        PRESENCE_PERIOD,
    );
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_verified = tokio::time::Instant::now();
    loop {
        interval.tick().await;
        // Renew using the existing P-384 signed, nonce-protected heartbeat.
        // A transient WAN failure is tolerable; prolonged failure fails closed
        // before the server's 90-second presence lease expires.
        let renewed = tokio::time::timeout(
            Duration::from_secs(10),
            crate::managed_client::heartbeat(config_path),
        )
        .await;
        if matches!(renewed, Ok(Ok(_))) {
            last_verified = tokio::time::Instant::now();
        } else if last_verified.elapsed() >= PRESENCE_FAILURE_BUDGET {
            anyhow::bail!("managed presence renewal failed; stopping encrypted bridge");
        }
    }
}

/// Share a signed-presence watchdog with the request/consent phase as well as
/// the media phase. A foreground stdin prompt must never starve the lease.
/// The activity is cancelled if renewal fails beyond the bounded budget.
pub async fn with_verified_presence<T, F>(config_path: &Path, activity: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    // Presence is verified BEFORE either end attempts a signed WebSocket
    // upgrade. Never rely on a separate manual heartbeat shell command.
    tokio::time::timeout(
        Duration::from_secs(12),
        crate::managed_client::heartbeat(config_path),
    )
    .await??;
    tokio::select! {
        biased;
        result = renew_presence(config_path) => match result {
            Ok(()) => anyhow::bail!("managed presence supervisor stopped unexpectedly"),
            Err(error) => Err(error),
        },
        result = activity => result,
    }
}

/// The Hub sends WebSocket PINGs while a human enters the Host key and code.
/// The controller must answer them *before* the local viewer has connected;
/// otherwise an apparently healthy session is closed by the Hub's read
/// watchdog. The listener is local-only and never accepts an E2EE substitute.
async fn await_local_viewer<S>(
    socket: tokio_tungstenite::WebSocketStream<S>,
    listener: &TcpListener,
) -> Result<(tokio_tungstenite::WebSocketStream<S>, TcpStream)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut outbound, mut inbound) = socket.split();
    let deadline = tokio::time::Instant::now() + MANAGED_PAIRING_WINDOW;
    let local = loop {
        tokio::select! {
            accepted = listener.accept() => break accepted?.0,
            _ = tokio::time::sleep_until(deadline) => {
                anyhow::bail!("managed foreground viewer did not connect within bounded pairing window");
            },
            reply = inbound.next() => match reply {
                Some(Ok(Message::Ping(data))) => outbound.send(Message::Pong(data)).await?,
                Some(Ok(Message::Pong(_))) => {},
                Some(Ok(Message::Close(_))) | None => {
                    anyhow::bail!("managed relay closed before local viewer connected");
                },
                Some(Ok(_)) => anyhow::bail!("unexpected relay payload before local E2EE viewer"),
                Some(Err(error)) => return Err(error.into()),
            },
        }
    };
    let joined = outbound
        .reunite(inbound)
        .map_err(|_| anyhow::anyhow!("cannot rejoin managed relay WebSocket halves"))?;
    Ok((joined, local))
}

/// A localhost-only encrypted viewer connects to this bridge. The signed
/// controller identity must be Full and the current request explicitly granted
/// and locally approved. The inner attended engine still checks pairing.
pub async fn controller(config_path: &Path, session: &str, address: &str) -> Result<()> {
    with_verified_presence(config_path, async {
        controller_under_presence(config_path, session, address).await
    })
    .await
}

/// Only the foreground workflow, which already owns a verified presence
/// supervisor, may invoke this path. The HUB still checks the signed lease
/// and exact grant on every relay admission and while forwarding.
pub async fn controller_under_presence(
    config_path: &Path,
    session: &str,
    address: &str,
) -> Result<()> {
    require_edition(config_path, true)?;
    let bind: SocketAddr = address.parse()?;
    ensure!(
        bind.ip().is_loopback() && bind.port() != 0,
        "managed viewer bridge must bind loopback, never a public interface"
    );
    let listener = TcpListener::bind(bind).await?;
    let socket = connect(config_path, session).await?;
    let (socket, local) = await_local_viewer(socket, &listener).await?;
    bridge(socket, local).await
}

/// Explicit, locally pinned LAB executable. The Hub cannot choose a file or
/// parameters to execute on the controller. This is a local operator decision;
/// production binaries will additionally require independent code signing.
pub fn validate_attended_viewer(path: &Path, sha256_pin: &str) -> Result<()> {
    ensure!(path.is_absolute(), "attended viewer path must be absolute");
    let name = path
        .file_name()
        .and_then(|part| part.to_str())
        .unwrap_or("");
    ensure!(
        matches!(
            name,
            "aegis-attended-lab"
                | "aegis-attended-lab.exe"
                | "aegis-viewer-lab"
                | "aegis-viewer-lab.exe"
        ),
        "only locally pinned AEGIS attended LAB viewers are permitted"
    );
    let meta = std::fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.len() > 0
            && meta.len() <= 128 * 1024 * 1024,
        "unsafe, empty, or oversized attended LAB binary"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o111 != 0 && meta.permissions().mode() & 0o022 == 0,
            "local LAB viewer must be executable and not group/world-writable"
        );
    }
    ensure!(
        sha256_pin.len() == 64 && sha256_pin.bytes().all(|c| c.is_ascii_hexdigit()),
        "explicit 64-hex local viewer SHA-256 pin required"
    );
    let mut binary = File::open(path)?;
    let mut digest = Sha256::new();
    let mut block = [0_u8; 16 * 1024];
    loop {
        let len = binary.read(&mut block)?;
        if len == 0 {
            break;
        }
        digest.update(&block[..len]);
    }
    ensure!(
        hex::encode(digest.finalize()).eq_ignore_ascii_case(sha256_pin),
        "local LAB viewer SHA-256 differs from operator pin"
    );
    Ok(())
}

/// Optional M55 controller-to-viewer handoff. Only a locally chosen, SHA-256
/// pinned `aegis-attended-lab` binary is launched, with fixed argv and no
/// shell or remote-supplied executable path. The separate inner host-key and
/// one-time pairing code prompts still enforce attended E2EE authentication.
/// A disconnected or failing viewer can never be reported as success.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit pins and role constraints are part of this public contract"
)]
pub async fn controller_verified_viewer(
    config_path: &Path,
    session: &str,
    address: &str,
    viewer_path: &Path,
    viewer_sha256: &str,
    scope: &str,
    tenant: &str,
    target: &str,
    inner_tag: &str,
) -> Result<()> {
    with_verified_presence(config_path, async {
        controller_verified_viewer_under_presence(
            config_path,
            session,
            address,
            viewer_path,
            viewer_sha256,
            scope,
            tenant,
            target,
            inner_tag,
        )
        .await
    })
    .await
}

/// Foreground managed workflow path under its already-active supervisor.
/// No duplicate P-384 heartbeats are started while the GUI is active.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit pins and role constraints are part of this public contract"
)]
pub async fn controller_verified_viewer_under_presence(
    config_path: &Path,
    session: &str,
    address: &str,
    viewer_path: &Path,
    viewer_sha256: &str,
    scope: &str,
    tenant: &str,
    target: &str,
    inner_tag: &str,
) -> Result<()> {
    require_edition(config_path, true)?;
    let cfg: ManagedClientConfig = strict_json(&private_read(config_path, 8192)?)?;
    let parts: Vec<_> = inner_tag.split(':').collect();
    ensure!(parts.len() == 4 && parts[0] == "m57" && parts[1] == scope &&
        matches!(scope, "view" | "pointer") &&
        parts[2] == cfg.device_id.as_str() &&
        parts[3].len() == 64 && parts[3].bytes().all(|b|
            b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) &&
        cfg.tenant_id.as_str() == tenant && crate::model::valid_support_id(target) &&
        !tenant.is_empty() && tenant.len() <= 128 &&
        tenant.bytes().all(|b| b.is_ascii_alphanumeric() ||
            matches!(b, b'-' | b'_' | b'.')),
        "managed GUI handoff requires the enrolled Full identity and exact scoped inner E2EE binding");
    let bind: SocketAddr = address.parse()?;
    ensure!(
        bind.ip().is_loopback() && bind.port() != 0,
        "managed viewer bridge must bind loopback only"
    );
    validate_attended_viewer(viewer_path, viewer_sha256)?;
    let listener = TcpListener::bind(bind).await?;
    let socket = connect(config_path, session).await?;
    // Check immediately before spawn as well as before submitting the
    // signaling request. This does not replace Windows signing/ACLs.
    validate_attended_viewer(viewer_path, viewer_sha256)?;
    let mut process = tokio::process::Command::new(viewer_path);
    let viewer_name = viewer_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if matches!(viewer_name, "aegis-viewer-lab" | "aegis-viewer-lab.exe") {
        // Live Rust GUI: continuous authenticated frames and consent-
        // limited pointer input, but never a silent/automatic connection.
        process
            .arg("--managed-bridge")
            .arg(bind.to_string())
            .arg("--managed-scope")
            .arg(scope)
            .arg("--managed-tenant")
            .arg(tenant)
            .arg("--managed-target")
            .arg(target)
            .arg("--managed-tag")
            .arg(inner_tag);
    } else {
        // M57: the legacy one-frame CLI does not accept managed inner
        // request identity; it MUST NOT be launched as managed media.
        anyhow::bail!("managed request binding requires the native GUI viewer; CLI handoff denied");
    }
    process
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    let mut child = process.spawn()?;
    let (socket, local) = tokio::select! {
        result = await_local_viewer(socket, &listener) => result?,
        status = child.wait() => {
            anyhow::bail!("local attended viewer exited before connecting: {}", status?);
        }
    };
    let relay_outcome = bridge(socket, local).await;
    let child_status = tokio::time::timeout(Duration::from_secs(8), child.wait()).await;
    relay_outcome?;
    let status =
        child_status.context("local attended viewer did not terminate after relay close")??;
    ensure!(
        status.success(),
        "local attended viewer did not complete encrypted session"
    );
    Ok(())
}

/// Managed-only extension of the legacy deferred Host pattern. The original
/// `client::bridge_deferred_host` is deliberately unchanged (35 seconds).
/// The Host's one-shot local permit is consumed only after an actual encrypted
/// ClientHello arrives from the remote viewer, never merely on WS pairing.
async fn managed_deferred_host<S>(
    socket: tokio_tungstenite::WebSocketStream<S>,
    endpoint: SocketAddr,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut outbound, mut inbound) = socket.split();
    let first = tokio::time::timeout(MANAGED_PAIRING_WINDOW, async {
        loop {
            match inbound.next().await {
                Some(Ok(Message::Binary(data))) if !data.is_empty() && data.len() <= 256 * 1024 => {
                    break Ok(data)
                }
                Some(Ok(Message::Ping(data))) => outbound.send(Message::Pong(data)).await?,
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(Message::Close(_))) | None => {
                    anyhow::bail!("viewer disconnected before encrypted ClientHello")
                }
                Some(Ok(_)) => anyhow::bail!("unacceptable frame before attended ClientHello"),
                Some(Err(error)) => return Err(error.into()),
            }
        }
    })
    .await??;
    // Local attended code enforces its own short key-confirmation timeout.
    let mut local =
        tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(endpoint)).await??;
    local.set_nodelay(true)?;
    local.write_all(&first).await?;
    let joined = outbound
        .reunite(inbound)
        .map_err(|_| anyhow::anyhow!("cannot rejoin managed Host WebSocket halves"))?;
    bridge(joined, local).await
}

/// The host must have a separately approved foreground local attended
/// session. The inner attended listener MUST be on this host's loopback:
/// allowing a LAN target here would create an unauthorized lateral-movement
/// tunnel to a different host. The bridge waits until the viewer sends its
/// first inner protocol record before touching the one-shot local listener.
pub async fn host(config_path: &Path, session: &str, local: &str) -> Result<()> {
    with_verified_presence(config_path, async {
        host_under_presence(config_path, session, local).await
    })
    .await
}

/// Host branch of the supervised foreground workflow. The local attended
/// endpoint is still independently consented and loopback-only.
pub async fn host_under_presence(config_path: &Path, session: &str, local: &str) -> Result<()> {
    require_edition(config_path, false)?;
    let endpoint: SocketAddr = local.parse()?;
    ensure!(
        endpoint.ip().is_loopback() && aegis_lan::SESSION_PORTS.contains(&endpoint.port()),
        "managed host bridge requires local foreground attended endpoint"
    );
    let socket = connect(config_path, session).await?;
    managed_deferred_host(socket, endpoint).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_is_non_default_and_requires_explicit_feature() {
        const { assert!(cfg!(feature = "experimental-managed-relay")) };
    }

    #[test]
    fn viewer_is_explicit_sha256_pinned_and_not_a_symlink_or_arbitrary_program() {
        use sha2::{Digest, Sha256};
        use std::fs;
        let root = std::env::temp_dir().join(format!(
            "aegis-m55-viewer-{}-{}",
            std::process::id(),
            crate::model::fresh_id()
        ));
        fs::create_dir(&root).expect("temporary test directory");
        let path = root.join(if cfg!(windows) {
            "aegis-attended-lab.exe"
        } else {
            "aegis-attended-lab"
        });
        let content = b"AEGIS local test binary hash fixture only";
        fs::write(&path, content).expect("write test fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("secure executable permissions");
        }
        let pinned = hex::encode(Sha256::digest(content));
        assert!(validate_attended_viewer(&path, &pinned).is_ok());
        assert!(validate_attended_viewer(&path, &"0".repeat(64)).is_err());
        assert!(validate_attended_viewer(&path, "invalid").is_err());
        fs::write(&path, b"tampered").expect("modify test file");
        assert!(validate_attended_viewer(&path, &pinned).is_err());
        let gui = root.join(if cfg!(windows) {
            "aegis-viewer-lab.exe"
        } else {
            "aegis-viewer-lab"
        });
        fs::write(&gui, content).expect("write GUI fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&gui, fs::Permissions::from_mode(0o700))
                .expect("secure GUI executable permissions");
        }
        assert!(validate_attended_viewer(&gui, &pinned).is_ok());
        assert!(validate_attended_viewer(&gui, &"0".repeat(64)).is_err());
        let impostor = root.join("other-app");
        fs::write(&impostor, content).expect("write impostor");
        assert!(validate_attended_viewer(&impostor, &pinned).is_err());
        #[cfg(unix)]
        {
            let linked = root.join("aegis-attended-lab.exe");
            std::os::unix::fs::symlink(&impostor, &linked).expect("create symlink");
            assert!(validate_attended_viewer(&linked, &pinned).is_err());
            fs::remove_file(linked).unwrap();
        }
        fs::remove_dir_all(root).expect("clean up test fixture");
    }

    #[tokio::test]
    async fn controller_answers_ws_keepalive_while_user_prepares_gui() {
        use tokio_tungstenite::{accept_async, client_async};
        let hub = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test Hub listener");
        let hub_address = hub.local_addr().expect("test Hub address");
        let mock_hub = tokio::spawn(async move {
            let (socket, _) = hub.accept().await.expect("test Hub accept");
            let mut peer = accept_async(socket).await.expect("test WebSocket upgrade");
            peer.send(Message::Ping(vec![1_u8, 2, 3].into()))
                .await
                .expect("send PING");
            let reply = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    match peer.next().await {
                        Some(Ok(Message::Pong(data))) if data.as_ref() == [1_u8, 2, 3] => {
                            return true
                        }
                        Some(Ok(_)) => {}
                        _ => return false,
                    }
                }
            })
            .await
            .unwrap_or(false);
            // Remain connected until the foreground viewer attaches.
            tokio::time::sleep(Duration::from_millis(250)).await;
            reply
        });
        let local = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("viewer listener");
        let local_address = local.local_addr().expect("viewer address");
        let raw = TcpStream::connect(hub_address)
            .await
            .expect("dial WebSocket Hub");
        let (socket, _) = client_async(format!("ws://{hub_address}/relay"), raw)
            .await
            .expect("test WebSocket client");
        let viewer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            TcpStream::connect(local_address)
                .await
                .expect("late local GUI connect")
        });
        let (_relay, _local) =
            tokio::time::timeout(Duration::from_secs(5), await_local_viewer(socket, &local))
                .await
                .expect("join watchdog")
                .expect("signed relay remains open while human enters pairing details");
        assert!(
            mock_hub.await.expect("Hub task"),
            "Hub PING went unanswered"
        );
        let _ = viewer.await.expect("GUI connection task");
    }

    #[test]
    fn managed_join_window_is_bounded_and_not_active_session_duration() {
        assert!(MANAGED_PAIRING_WINDOW >= Duration::from_secs(90));
        assert!(MANAGED_PAIRING_WINDOW <= Duration::from_secs(120));
    }

    #[test]
    fn signed_presence_worker_renews_well_before_server_lease() {
        assert!(PRESENCE_PERIOD < Duration::from_secs(90));
        assert!(PRESENCE_FAILURE_BUDGET < Duration::from_secs(90));
        assert!(PRESENCE_FAILURE_BUDGET > PRESENCE_PERIOD);
    }
}

#[cfg(test)]
mod m57_managed_inner_binding_tests {
    use super::*;
    #[test]
    fn signed_intent_derivation_rejects_scope_session_tenant_and_expiry_substitution() {
        let expires = (Utc::now() + chrono::Duration::minutes(3)).to_rfc3339();
        let args = (
            "tenant-x",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "1234567890123456",
            "2345678901234567",
            "view",
            expires.as_str(),
        );
        let base =
            managed_inner_binding(args.0, args.1, args.2, args.3, args.4, args.5, args.6).unwrap();
        assert!(base.starts_with("m57:view:1234567890123456:"));
        assert_eq!(
            base,
            managed_inner_binding(args.0, args.1, args.2, args.3, args.4, args.5, args.6).unwrap()
        );
        assert_ne!(
            base,
            managed_inner_binding(args.0, args.1, args.2, args.3, args.4, "pointer", args.6)
                .unwrap()
        );
        assert_ne!(
            base,
            managed_inner_binding("tenant-y", args.1, args.2, args.3, args.4, args.5, args.6)
                .unwrap()
        );
        assert_ne!(
            base,
            managed_inner_binding(
                args.0,
                "cccccccccccccccccccccccccccccccc",
                args.2,
                args.3,
                args.4,
                args.5,
                args.6
            )
            .unwrap()
        );
        assert_ne!(
            base,
            managed_inner_binding(
                args.0,
                args.1,
                args.2,
                args.3,
                "3456789012345678",
                args.5,
                args.6
            )
            .unwrap()
        );
        assert!(managed_inner_binding(
            args.0,
            args.1,
            args.2,
            args.3,
            args.4,
            args.5,
            &(Utc::now() - chrono::Duration::minutes(1)).to_rfc3339()
        )
        .is_err());
    }
}
