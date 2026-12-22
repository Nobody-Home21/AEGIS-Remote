//! Real TLS 1.3/mTLS integration checks; execute with:
//! cargo test --locked -p aegis-hub --test rust_hub_mtls -- --nocapture
use aegis_hub::client::Client;
use aegis_hub::ledger::{decode_state, private_read};
use aegis_hub::model::SessionPhase;
use aegis_hub::pki::{bootstrap, disable, enroll, load_client, load_server, rotate_host};
use aegis_hub::server;
use std::path::PathBuf;
use std::time::Duration;

fn test_root() -> PathBuf {
    std::env::temp_dir().join(format!("aegis-rust-mtls-{}", uuid::Uuid::new_v4().simple()))
}

#[test]
fn rust_offline_enrollment_and_rotation_preserve_support_id() {
    let root = test_root();
    bootstrap(&root, "127.0.0.1", "demo").expect("bootstrap CA and Hub");
    let host = enroll(&root, "demo", "host", "node1").expect("enroll Host");
    assert_eq!(host.support_id.len(), 16);
    assert!(enroll(&root, "demo", "host", "node1").is_err());
    let technician = enroll(&root, "demo", "technician", "support1").expect("enroll technician");
    assert!(technician.support_id.is_empty());
    let rotated = rotate_host(&root, "demo", "node1").expect("rotate certificate");
    assert_eq!(rotated.support_id, host.support_id);
    assert_ne!(rotated.fingerprint, host.fingerprint);
    let cfg = load_server(&root.join("server/server.json")).expect("configuration");
    let state =
        decode_state(&private_read(&cfg.state_file, 32 * 1024 * 1024).expect("read ledger"))
            .expect("ledger valid");
    assert!(state.registry.get(&host.fingerprint).expect("old").disabled);
    assert!(
        !state
            .registry
            .get(&rotated.fingerprint)
            .expect("rotated")
            .disabled
    );
    let inactive = disable(&root, &rotated.fingerprint).expect("offline disable");
    assert!(inactive.disabled);
    assert!(
        disable(&root, &rotated.fingerprint).is_err(),
        "repeat disable must reject"
    );
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[tokio::test]
async fn real_mtls_support_id_enrollment_tenant_and_consent_denial() {
    let root = test_root();
    bootstrap(&root, "127.0.0.1", "demo").expect("bootstrap");
    let host = enroll(&root, "demo", "host", "node1").expect("Host");
    let _tech = enroll(&root, "demo", "technician", "tech1").expect("technician");
    let _other_tech = enroll(&root, "other", "technician", "tech2").expect("other tenant");
    // Offline issuer keys must never coexist with a running network Hub.
    std::fs::remove_file(root.join("pki/ca-key.pem")).expect("move CA signer offline");
    let mut config = load_server(&root.join("server/server.json")).expect("Hub config");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("free port")
        .local_addr()
        .expect("address")
        .port();
    config.listen = format!("127.0.0.1:{port}");
    let server = tokio::spawn(async move { server::serve(config).await });
    let mut host_cfg =
        load_client(&root.join("clients/demo-host-node1/client.json")).expect("host credentials");
    let mut tech_cfg = load_client(&root.join("clients/demo-technician-tech1/client.json"))
        .expect("technician credentials");
    let mut other_cfg = load_client(&root.join("clients/other-technician-tech2/client.json"))
        .expect("other credentials");
    for config in [&mut host_cfg, &mut tech_cfg, &mut other_cfg] {
        config.server_url = format!("https://127.0.0.1:{port}");
    }
    let host_client = Client::new(host_cfg).expect("host client");
    let tech_client = Client::new(tech_cfg).expect("tech client");
    let other_client = Client::new(other_cfg).expect("other client");
    // Wait only for socket startup; certificate validation remains mandatory.
    let mut healthy = false;
    for _ in 0..40 {
        if tech_client.identity().await.is_ok() {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(healthy, "mTLS Hub did not become ready");
    // A CA-trusting browser/client without an enrolled client certificate
    // must fail at TLS negotiation, before a Hub API can accept a request.
    let root_ca = std::fs::read(root.join("clients/demo-technician-tech1/ca.pem"))
        .expect("provisioned public CA");
    let no_identity = reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(reqwest::Certificate::from_pem(&root_ca).expect("CA PEM"))
        .build()
        .expect("unauthenticated TLS client");
    assert!(
        no_identity
            .get(format!("https://127.0.0.1:{port}/v1/self"))
            .send()
            .await
            .is_err(),
        "TLS Hub accepted a client without a certificate"
    );
    assert_eq!(
        host_client.heartbeat().await.expect("heartbeat"),
        host.support_id
    );
    let devices = tech_client.devices().await.expect("tenant devices");
    assert!(devices
        .iter()
        .any(|d| d.online && d.support_id == host.support_id));
    assert!(other_client
        .devices()
        .await
        .expect("other tenant devices")
        .is_empty());
    assert!(
        other_client.request(&host.support_id, false).await.is_err(),
        "cross-tenant Support ID must be hidden"
    );
    // Server-side idempotency must survive network retries without creating
    // additional consent opportunities or escalating from view to control.
    let request_id = aegis_hub::model::fresh_id();
    let session = tech_client
        .request_with_id(&host.support_id, false, &request_id)
        .await
        .expect("session request");
    let retry = tech_client
        .request_with_id(&host.support_id, false, &request_id)
        .await
        .expect("idempotent retry");
    assert_eq!(retry.id, session.id);
    assert!(
        tech_client
            .request_with_id(&host.support_id, true, &request_id)
            .await
            .is_err(),
        "same request ID cannot change consent scope"
    );
    assert_eq!(session.phase, SessionPhase::Pending);
    assert_eq!(host_client.pending().await.expect("pending").len(), 1);
    assert!(
        tech_client
            .decide(&session.id, true, false, "")
            .await
            .is_err(),
        "technician cannot approve"
    );
    let denial = host_client
        .decide(&session.id, false, false, "")
        .await
        .expect("host denial");
    assert_eq!(denial.phase, SessionPhase::Denied);
    assert_eq!(
        tech_client
            .session(&session.id)
            .await
            .expect("read denial")
            .phase,
        SessionPhase::Denied
    );
    assert!(
        other_client.session(&session.id).await.is_err(),
        "cross-tenant session access denied"
    );
    assert!(
        host_client
            .decide(&session.id, true, false, "")
            .await
            .is_err(),
        "denied request cannot be approved later"
    );
    let second = tech_client
        .request(&host.support_id, true)
        .await
        .expect("second session");
    let key = p384::ecdsa::SigningKey::from_bytes((&[7_u8; 48]).into())
        .expect("fixed test-only private key");
    let public_key = hex::encode(key.verifying_key().to_encoded_point(false).as_bytes());
    let approved = host_client
        .decide(&second.id, true, true, &public_key)
        .await
        .expect("Host approved scope");
    assert_eq!(approved.phase, SessionPhase::HostApprovedTransportOnly);
    assert_eq!(approved.attended_public_key, public_key);
    assert!(approved.approved_control);
    let revoked = tech_client
        .revoke(&second.id)
        .await
        .expect("technician revocation");
    assert_eq!(revoked.phase, SessionPhase::Revoked);
    assert!(!revoked.approved_control);
    assert_eq!(
        host_client
            .session(&second.id)
            .await
            .expect("Host sees revocation")
            .phase,
        SessionPhase::Revoked
    );
    server.abort();
    let _ = server.await;
}

#[test]
fn legacy_m26_go_envelope_and_audit_hash_compatible() {
    // Fixed legacy-format fixture (M26 RFC3339Nano audit transcript and raw
    // JSON envelope). No Go compiler/runtime is used by this Rust test.
    let fixture = include_bytes!("fixtures/m26_go_v1_ledger.json");
    let state = decode_state(fixture).expect("legacy envelope, replay markers and audit chain");
    assert_eq!(state.registry.len(), 2);
    assert_eq!(state.sessions.len(), 1);
    assert_eq!(state.requests.len(), 1);
    assert_eq!(state.audit.len(), 1);
    assert_eq!(
        state.audit[0].hash,
        aegis_hub::model::audit_hash(&state.audit[0])
    );
    let mut corrupt = fixture.to_vec();
    let at = corrupt
        .iter()
        .position(|b| *b == b'1')
        .expect("fixture includes a digit");
    corrupt[at] = b'9';
    assert!(
        decode_state(&corrupt).is_err(),
        "modified legacy envelope must fail closed"
    );
}

/// Exercise a real Rust Hub TLS/WebSocket tunnel (not just static API models).
/// Relay bytes are deliberately opaque; the Rust attended engine performs its
/// own authenticated encryption and pairing on these local TCP streams.
#[tokio::test]
async fn rust_mtls_relay_transports_opaque_bytes_and_revokes_both_peers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let root = test_root();
    bootstrap(&root, "127.0.0.1", "demo").expect("bootstrap");
    let host = enroll(&root, "demo", "host", "node1").expect("enroll Host");
    enroll(&root, "demo", "technician", "tech1").expect("enroll technician");
    std::fs::remove_file(root.join("pki/ca-key.pem")).expect("move CA signer offline");
    let mut hub_config = load_server(&root.join("server/server.json")).expect("config");
    let free = std::net::TcpListener::bind("127.0.0.1:0").expect("free ephemeral port");
    let port = free.local_addr().expect("free port address").port();
    drop(free);
    hub_config.listen = format!("127.0.0.1:{port}");
    let hub_task = tokio::spawn(async move { server::serve(hub_config).await });

    let mut host_config =
        load_client(&root.join("clients/demo-host-node1/client.json")).expect("Host client");
    let mut technician_config =
        load_client(&root.join("clients/demo-technician-tech1/client.json")).expect("tech client");
    for config in [&mut host_config, &mut technician_config] {
        config.server_url = format!("https://127.0.0.1:{port}");
    }
    let host_client = Client::new(host_config).expect("Host mTLS client");
    let technician_client = Client::new(technician_config).expect("tech mTLS client");
    let mut ready = false;
    for _ in 0..40 {
        if technician_client.identity().await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "Hub is unavailable to valid enrolled mTLS peers");
    host_client.heartbeat().await.expect("Host online");
    let session = technician_client
        .request(&host.support_id, false)
        .await
        .expect("request");
    let host_key =
        p384::ecdsa::SigningKey::from_bytes((&[9_u8; 48]).into()).expect("test-only key");
    let sec1 = hex::encode(host_key.verifying_key().to_encoded_point(false).as_bytes());
    host_client
        .decide(&session.id, true, false, &sec1)
        .await
        .expect("approve transport");

    let a_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("local client A");
    let b_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("local client B");
    let a_user = TcpStream::connect(a_listener.local_addr().expect("A address"))
        .await
        .expect("A foreground socket");
    let b_user = TcpStream::connect(b_listener.local_addr().expect("B address"))
        .await
        .expect("B foreground socket");
    let (a_bridge, _) = a_listener.accept().await.expect("A paired socket");
    let (b_bridge, _) = b_listener.accept().await.expect("B paired socket");
    let session_a = session.id.clone();
    let session_b = session.id.clone();
    let a_task = tokio::spawn(async move { host_client.relay(&session_a, a_bridge).await });
    let b_task = tokio::spawn(async move { technician_client.relay(&session_b, b_bridge).await });

    let mut from_tech = b_user;
    let mut from_host = a_user;
    // The pairing handshake can take several scheduling cycles. The socket
    // buffers preserve writes before the relay bridge begins forwarding.
    let ciphertext = b"opaque AEAD test frame; Hub never decrypts it";
    from_tech
        .write_all(ciphertext)
        .await
        .expect("send opaque bytes");
    let mut observed = vec![0_u8; ciphertext.len()];
    tokio::time::timeout(Duration::from_secs(8), from_host.read_exact(&mut observed))
        .await
        .expect("forward deadline")
        .expect("forward bytes");
    assert_eq!(&observed, ciphertext);
    let reverse = b"different opaque response";
    from_host
        .write_all(reverse)
        .await
        .expect("return opaque bytes");
    let mut returned = vec![0_u8; reverse.len()];
    tokio::time::timeout(Duration::from_secs(8), from_tech.read_exact(&mut returned))
        .await
        .expect("reverse deadline")
        .expect("reverse bytes");
    assert_eq!(&returned, reverse);

    // More than one maximum-sized encrypted frame. Pause the reader to
    // force real flow control, then verify every byte arrived in order.
    let burst: Vec<u8> = (0..9 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let mut got = vec![0; burst.len()];
    tokio::time::timeout(Duration::from_secs(20), async {
        let send = from_host.write_all(&burst);
        let read = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            from_tech.read_exact(&mut got).await
        };
        tokio::try_join!(send, read)
    })
    .await
    .expect("burst deadline")
    .expect("uninterrupted delivery");
    assert!(got == burst);
    // Use a separate authenticated control client to revoke both relay ends.
    let mut revoke_config = load_client(&root.join("clients/demo-technician-tech1/client.json"))
        .expect("revoke config");
    revoke_config.server_url = format!("https://127.0.0.1:{port}");
    let tech_status = Client::new(revoke_config).expect("revoke client");
    let revoked = tech_status
        .revoke(&session.id)
        .await
        .expect("durable revoke");
    assert_eq!(revoked.phase, SessionPhase::Revoked);
    tokio::time::timeout(Duration::from_secs(8), a_task)
        .await
        .expect("Host bridge closed")
        .expect("Host bridge task")
        .expect("Host relay finalized");
    tokio::time::timeout(Duration::from_secs(8), b_task)
        .await
        .expect("technician bridge closed")
        .expect("tech bridge task")
        .expect("technician relay finalized");
    hub_task.abort();
    let _ = hub_task.await;
}
