use super::*;
use aegis_host_engine::RawDesktop;
use std::sync::atomic::AtomicUsize;

struct Desk(Arc<AtomicUsize>);
impl CaptureBackend for Desk {
    fn capture_native(&mut self) -> Option<Result<RawDesktop, HostError>> {
        let n = self.0.fetch_add(1, Ordering::SeqCst);
        let mut rgba = vec![0; 160 * 90 * 4];
        if n >= 2 {
            rgba[(58 * 160 + 23) * 4] = 127;
        }
        Some(Ok(RawDesktop {
            width: 160,
            height: 90,
            rgba,
        }))
    }
    fn capture_png(&mut self) -> Result<(u32, u32, Vec<u8>), HostError> {
        SyntheticCapture.capture_png()
    }
}
struct Input(Arc<AtomicUsize>);
impl InputBackend for Input {
    fn apply(&mut self, _: &Command) -> Result<(), HostError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
#[test]
fn direct_encrypted_patch_chat_pause_and_irreversible_downgrade() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let identity = SigningKey::random(&mut OsRng);
    let secret = new_pairing_secret();
    let options = ClientOptions {
        address: listener.local_addr().unwrap(),
        host_identity_sec1: identity
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        context: Context {
            tenant: "unit".into(),
            endpoint: "host".into(),
            technician: "tech".into(),
            grant_id: pairing_verifier(&secret),
        },
        pairing_secret: secret.clone(),
    };
    let permit = LocalHostPermit {
        tenant: "unit".into(),
        device: "host".into(),
        technician: "tech".into(),
        pairing_secret: secret,
        consent: Consent::ViewAndControl,
        expires: Instant::now() + Duration::from_secs(15),
    };
    let signal = StopSignal::default();
    let worker = signal.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let inputs = Arc::new(AtomicUsize::new(0));
    let desk = Desk(calls.clone());
    let input = Input(inputs.clone());
    let handle = thread::spawn(move || {
        serve_one_with_stop(
            &listener,
            &identity,
            permit,
            desk,
            input,
            SyntheticDesktop,
            worker,
        )
    });
    let mut viewer = AttendedClient::connect(options).unwrap();
    assert!(viewer.negotiate_updates().unwrap());
    let client = viewer.conversation();
    let host = signal.conversation();
    client.send("Can you see the dialog?").unwrap();
    assert!(matches!(
        viewer.refresh().unwrap().frame,
        RefreshFrame::Png {
            base: 0,
            index: 1,
            rect: [0, 0, 160, 90],
            ..
        }
    ));
    assert_eq!(host.take().unwrap().as_str(), "Can you see the dialog?");
    host.send("Sí").unwrap();
    assert!(matches!(
        viewer.refresh().unwrap().frame,
        RefreshFrame::Unchanged { base: 1, index: 2 }
    ));
    assert_eq!(client.take().unwrap().as_str(), "Sí");
    assert!(matches!(
        viewer.refresh().unwrap().frame,
        RefreshFrame::Png {
            base: 2,
            index: 3,
            rect: [23, 58, 1, 1],
            ..
        }
    ));
    assert!(viewer.click_at(1, 1, false).unwrap());
    assert_eq!(inputs.load(Ordering::Acquire), 2);
    assert!(client.supports_tools() && host.supports_tools());
    assert!(!client.peer_browser());
    host.set_browser(true);
    viewer.refresh().unwrap();
    assert!(client.peer_browser());
    client.set_browser(true);
    viewer.refresh().unwrap();
    assert!(host.peer_browser());
    signal.pause_sharing();
    // The GUI has not received the pause yet. The host gate still denies the click.
    assert!(!viewer.click_at(1, 1, false).unwrap());
    host.send("Screen paused").unwrap();
    client.send("OK").unwrap();
    for _ in 0..4 {
        let reply = viewer.refresh().unwrap();
        assert!(matches!(reply.frame, RefreshFrame::Paused));
        assert!(!reply.pointer);
    }
    assert_eq!(client.take().unwrap().as_str(), "Screen paused");
    assert_eq!(host.take().unwrap().as_str(), "OK");
    assert_eq!(calls.load(Ordering::Acquire), 5);
    assert!(!client.peer_browser() && !host.peer_browser());
    for (sender, receiver) in [(&client, &host), (&host, &client)] {
        let data = zeroize::Zeroizing::new(vec![b'Z'; 81921]);
        let gen = sender.files().generation().unwrap();
        sender
            .files()
            .offer(gen, "Help log.txt".into(), data.clone())
            .unwrap();
        for _ in 0..2 {
            let _ = viewer.refresh().unwrap();
        }
        let item = receiver.files().status().progress.unwrap();
        assert_eq!(item.phase, transfer::Phase::Offered);
        assert!(receiver.files().verified(item.id).is_none());
        receiver.files().accept(item.id);
        for _ in 0..6 {
            assert!(matches!(
                viewer.refresh().unwrap().frame,
                RefreshFrame::Paused
            ));
        }
        assert_eq!(receiver.files().verified(item.id).unwrap(), data);
        receiver.files().saved(item.id);
        assert!(sender.files().status().progress.is_none());
    }
    assert_eq!(calls.load(Ordering::Acquire), 5);
    signal.resume_view_only();
    assert!(matches!(
        viewer.refresh().unwrap().frame,
        RefreshFrame::Png {
            base: 0,
            index: 6,
            ..
        }
    ));
    assert!(!viewer.click_at(3, 3, true).unwrap());
    assert_eq!(inputs.load(Ordering::Acquire), 2);
    signal.pause_sharing();
    signal.resume_view_only();
    assert!(matches!(
        viewer.refresh().unwrap().frame,
        RefreshFrame::Png {
            base: 0,
            index: 7,
            ..
        }
    ));
    assert_eq!(signal.remaining(),None);
    assert!(signal.elapsed()>Duration::ZERO);
    viewer.disconnect().unwrap();
    assert_eq!(handle.join().unwrap().unwrap().frames, 7);
    assert!(!host.enabled());
    assert!(signal.is_cancelled());
}
