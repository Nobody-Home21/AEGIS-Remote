//! Exercise the two independent encrypted layers with a synthetic desktop.
//! No native screen capture, OS event injection, or off-machine connections.
use aegis_attended::{
    pairing_verifier, serve_one_with_stop, AttendedClient, ClientOptions, LocalHostPermit, NoInput,
    RefreshFrame, StopSignal,
};
use aegis_crypto::Context;
use aegis_host_engine::{CaptureBackend, DesktopGuard, HostError};
use aegis_hub::{client::Client, pki, server};
use aegis_session::Consent;
use p384::ecdsa::SigningKey;
use rand_core::OsRng;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
const IMAGE: &[u8] = include_bytes!("../assets/aegis.png");
struct Fixture;
impl CaptureBackend for Fixture {
    fn capture_png(&mut self) -> Result<(u32, u32, Vec<u8>), HostError> {
        Ok((128, 128, IMAGE.to_vec()))
    }
}
impl DesktopGuard for Fixture {
    fn normal_interactive_desktop(&self) -> bool {
        true
    }
}
struct Workspace(std::path::PathBuf);
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn attended_png_round_trip_through_enrolled_mutual_tls_hub() {
    let path = Workspace(
        std::env::temp_dir().join(format!("aegis-attended-{}", aegis_hub::model::fresh_id())),
    );
    let root = &path.0;
    pki::bootstrap(root, "127.0.0.1", "demo").unwrap();
    let device = pki::enroll(root, "demo", "host", "desk").unwrap();
    pki::enroll(root, "demo", "technician", "helper").unwrap();
    std::fs::remove_file(root.join("pki/ca-key.pem")).unwrap();
    let mut cfg = pki::load_server(&root.join("server/server.json")).unwrap();
    cfg.listen = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let client = |entry: &str| {
        let mut settings =
            pki::load_client(&root.join(format!("clients/demo-{entry}/client.json"))).unwrap();
        settings.server_url = format!("https://{}", cfg.listen);
        Client::new(settings).unwrap()
    };
    let host = client("host-desk");
    let helper = client("technician-helper");
    let hub = tokio::spawn(server::serve(cfg));
    for _ in 0..40 {
        if helper.identity().await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(host.heartbeat().await.unwrap(), device.support_id);
    let session = helper.request(&device.support_id, false).await.unwrap();
    let identity = SigningKey::random(&mut OsRng);
    let pin = identity.verifying_key().to_encoded_point(false);
    let receipt = host
        .decide(&session.id, true, false, &hex::encode(pin.as_bytes()))
        .await
        .unwrap();
    let approved = helper.session(&session.id).await.unwrap();
    assert!(session.accepts_refresh(&approved));
    assert_eq!(receipt.attended_fingerprint, approved.attended_fingerprint);
    let secret = aegis_lan::pairing_secret(&aegis_lan::new_one_time_code()).unwrap();
    let permit = LocalHostPermit {
        tenant: "lab".into(),
        device: "attended-host".into(),
        technician: "technician".into(),
        pairing_secret: secret.clone(),
        consent: Consent::ViewOnly,
        expires: Instant::now() + Duration::from_secs(15),
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let options = ClientOptions {
        address: local.local_addr().unwrap(),
        context: Context {
            tenant: "lab".into(),
            endpoint: "attended-host".into(),
            technician: "technician".into(),
            grant_id: pairing_verifier(&secret),
        },
        host_identity_sec1: hex::decode(approved.attended_public_key).unwrap(),
        pairing_secret: secret,
    };
    let host_relay = host.prepare_relay(&session.id).await.unwrap();
    let tech_relay = helper.prepare_relay(&session.id).await.unwrap();
    let pump_a = tokio::spawn(host_relay.bridge(TcpStream::connect(endpoint).await.unwrap()));
    let pump_b =
        tokio::spawn(async move { tech_relay.bridge(local.accept().await.unwrap().0).await });
    let feedback = StopSignal::default();
    let host_controls = feedback.clone();
    let serving = tokio::task::spawn_blocking(move || {
        serve_one_with_stop(
            &listener,
            &identity,
            permit,
            Fixture,
            NoInput,
            Fixture,
            host_controls,
        )
    });
    let viewing = tokio::task::spawn_blocking(move || {
        let mut client = AttendedClient::connect(options).unwrap();
        assert_eq!(client.mode(), Consent::ViewOnly);
        for _ in 0..3 {
            let (w, h, bytes) = client.view().unwrap();
            assert_eq!((w, h), (128, 128));
            assert_eq!(bytes, IMAGE);
            assert_eq!(image::load_from_memory(&bytes).unwrap().width(), w);
        }
        assert!(!client.click_at(1, 1, false).unwrap());
        assert!(client.negotiate_updates().unwrap());
        client.conversation().send("Test over TLS").unwrap();
        assert!(matches!(
            client.refresh().unwrap().frame,
            RefreshFrame::Png { index: 4, .. }
        ));
        assert_eq!(
            feedback.conversation().take().unwrap().as_str(),
            "Test over TLS"
        );
        feedback.pause_sharing();
        feedback.conversation().send("Paused").unwrap();
        assert!(matches!(
            client.refresh().unwrap().frame,
            RefreshFrame::Paused
        ));
        assert_eq!(client.conversation().take().unwrap().as_str(), "Paused");
        let sender = client.conversation();
        let receiver = feedback.conversation();
        assert!(sender.supports_tools());
        let data = zeroize::Zeroizing::new(vec![b'A'; 40000]);
        sender
            .files()
            .offer(
                sender.files().generation().unwrap(),
                "Support.txt".into(),
                data.clone(),
            )
            .unwrap();
        let _ = client.refresh().unwrap();
        let id = receiver.files().status().progress.unwrap().id;
        assert!(receiver.files().verified(id).is_none());
        receiver.files().accept(id);
        for _ in 0..4 {
            assert!(matches!(
                client.refresh().unwrap().frame,
                RefreshFrame::Paused
            ));
        }
        assert_eq!(receiver.files().verified(id).unwrap(), data);
        feedback.resume_view_only();
        assert!(receiver.files().verified(id).is_none());
        assert!(matches!(
            client.refresh().unwrap().frame,
            RefreshFrame::Png {
                base: 0,
                index: 5,
                ..
            }
        ));
        client.disconnect().unwrap();
    });
    let (v, s) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(viewing, serving)
    })
    .await
    .unwrap();
    v.unwrap();
    let totals = s.unwrap().unwrap();
    assert_eq!((totals.frames, totals.input_commands), (5, 0));
    for pump in [pump_a, pump_b] {
        let _ = tokio::time::timeout(Duration::from_secs(4), pump)
            .await
            .expect("relay must stop")
            .expect("relay must not panic");
    }
    hub.abort();
    let _ = hub.await;
}
