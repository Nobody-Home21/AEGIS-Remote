//! Offline integration fixture. Only disposable keys, localhost and synthetic pixels.
//! There is no real screen capture, pointer injection, file access or external peer.
#[path = "../src/preapproval.rs"]
mod preapproval;
use aegis_attended::{serve_one_with_stop, LocalHostPermit, StopSignal, SyntheticDesktop};
use aegis_host_engine::{CaptureBackend, HostError, InputBackend, RawDesktop};
use aegis_hub::{client::Client, model::fresh_id, pki};
use aegis_session::Consent;
use p384::ecdsa::SigningKey;
use rand_core::OsRng;
use std::{
    net::TcpListener,
    time::{Duration, Instant},
};
struct Fixture(u32);
impl CaptureBackend for Fixture {
    fn capture_png(&mut self) -> Result<(u32, u32, Vec<u8>), HostError> {
        Err(HostError::CaptureFailure)
    }
    fn capture_native(&mut self) -> Option<Result<RawDesktop, HostError>> {
        let mut rgba = vec![255u8; 960 * 540 * 4];
        let colors = [
            [233, 237, 241],
            [252, 209, 96],
            [91, 201, 184],
            [116, 202, 106],
            [199, 99, 221],
            [227, 88, 98],
            [86, 128, 230],
            [21, 34, 68],
        ];
        for (i, p) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let (x, y) = (i % 960, i / 960);
            let val = if !(48..492).contains(&y) {
                [16, 39, 64]
            } else if (36..924).contains(&x) && (88..380).contains(&y) {
                colors[(x - 36) / 111]
            } else if (36..924).contains(&x) && (420..465).contains(&y) {
                [((x - 36) * 255 / 887) as u8; 3]
            } else {
                [36, 61, 88]
            };
            p[..3].copy_from_slice(&val);
        }
        if self.0 >= 1 {
            for (x, y) in [(12, 12), (916, 504)] {
                for j in y..y + 24 {
                    for k in x..x + 32 {
                        let idx = (j * 960 + k) * 4;
                        rgba[idx..idx + 3].copy_from_slice(if self.0 == 2 {
                            &[63, 230, 188]
                        } else {
                            &[255, 184, 90]
                        });
                    }
                }
            }
        }
        self.0 = self.0.saturating_add(1);
        Some(Ok(RawDesktop {
            width: 960,
            height: 540,
            rgba,
        }))
    }
}
struct FakePointer;
impl InputBackend for FakePointer {
    fn apply(&mut self, _: &aegis_wire::Command) -> Result<(), HostError> {
        println!("TEST_INPUT");
        Ok(())
    }
}
#[tokio::main(worker_threads = 2)]
async fn main() {
    let root = std::env::temp_dir().join(format!("aegis-synthetic-{}", fresh_id()));
    pki::bootstrap(&root, "127.0.0.1", "Demo").unwrap();
    for name in [
        "Design-Studio",
        "Finance-04",
        "HR-Training",
        "Reception-01",
        "Server-Room",
        "Studio-East",
        "Weston-Admin",
        "Workstation-08",
    ] {
        pki::enroll(&root, "Demo", "host", name).unwrap();
    }
    for name in ["Alex.Rivera", "Other"] {
        pki::enroll(&root, "Demo", "technician", name).unwrap();
    }
    std::fs::remove_file(root.join("pki/ca-key.pem")).unwrap();
    let file = root.join("server/server.json");
    let mut cfg = pki::load_server(&file).unwrap();
    cfg.listen = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    cfg.public_url = format!("https://{}", cfg.listen);
    std::fs::write(&file, serde_json::to_vec(&cfg).unwrap()).unwrap();
    println!("FIXTURE {} {}", root.display(), cfg.public_url);
    let client = |name: &str| {
        let mut c =
            pki::load_client(&root.join(format!("clients/Demo-host-{name}/client.json"))).unwrap();
        c.server_url = cfg.public_url.clone();
        Client::new(c).unwrap()
    };
    let host = client("Design-Studio");
    let other = client("Reception-01");
    let legacy = client("Weston-Admin");
    let deadline = Instant::now() + Duration::from_secs(480);
    while host.web_capable_heartbeat().await.is_err() {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let managed = std::env::args().any(|v| v == "--managed");
    let owner = host.identity().await.unwrap();
    let mut cfg_tech =
        pki::load_client(&root.join("clients/Demo-technician-Alex.Rivera/client.json")).unwrap();
    cfg_tech.server_url = cfg.public_url.clone();
    let operator = Client::new(cfg_tech).unwrap();
    let tech = operator.identity().await.unwrap();
    let grant = preapproval::Preapproval::issue(
        &owner,
        &tech.fingerprint,
        !std::env::args().any(|v| v == "--view"),
    )
    .unwrap();
    let native = std::env::args().any(|v| v == "--native");
    if native {
        assert!(managed);
    }
    let mut attempts = 0;
    let mut driver = None;
    if managed && !native {
        std::fs::write(root.join("synthetic.key"), grant.provision()).unwrap();
    }
    let mut tick = 0u32;
    while Instant::now() < deadline {
        if tick.is_multiple_of(32) {
            let status = if managed {
                host.managed_heartbeat(&grant.rule).await
            } else {
                host.web_capable_heartbeat().await
            };
            if status.is_err()
                || other.web_capable_heartbeat().await.is_err()
                || legacy.heartbeat().await.is_err()
            {
                break;
            }
            if tick == 0 {
                println!("READY")
            }
        }
        if native && driver.is_none() {
            let op = operator.clone();
            let key = zeroize::Zeroizing::new(grant.provision().to_owned());
            let click = attempts == 1;
            driver = Some(tokio::spawn(async move {
                native_viewer(op, key, click).await;
            }));
        }
        tick += 1;
        let Ok(denied) = other.pending().await else {
            break;
        };
        for s in denied {
            other.decide(&s.id, false, false, "").await.unwrap();
        }
        let Ok(pending) = host.pending().await else {
            break;
        };
        if let Some(req) = pending.into_iter().find(|s| s.web_client || managed) {
            let stop = StopSignal::default();
            let identity = if managed {
                assert!(stop.bind_preapproved(&req.id, &req.technician_key));
                grant.identity.clone()
            } else {
                assert!(stop.bind_web_session(&req.id, &req.technician_key));
                SigningKey::random(&mut OsRng)
            };
            let pin = identity.verifying_key().to_encoded_point(false);
            let code = aegis_lan::new_one_time_code();
            let permit = LocalHostPermit {
                tenant: "lab".into(),
                device: "attended-host".into(),
                technician: "technician".into(),
                consent: if req.requested_control {
                    Consent::ViewAndControl
                } else {
                    Consent::ViewOnly
                },
                pairing_secret: if managed {
                    grant.authorize(&owner, &req).unwrap()
                } else {
                    aegis_lan::pairing_secret(&code).unwrap()
                },
                expires: Instant::now() + Duration::from_secs(40),
            };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let approved = host
                .decide(
                    &req.id,
                    true,
                    req.requested_control,
                    &hex::encode(pin.as_bytes()),
                )
                .await
                .unwrap();
            assert!(req.accepts_refresh(&approved));
            if managed {
                println!("PAIR PREAUTHORIZED NA");
            } else {
                println!("PAIR {} {}", aegis_lan::fingerprint(pin.as_bytes()), code);
            }
            let relay_host = host.clone();
            let request_id = req.id.clone();
            let control = stop.clone();
            let handle = tokio::task::spawn_blocking(move || {
                serve_one_with_stop(
                    &listener,
                    &identity,
                    permit,
                    Fixture(0),
                    FakePointer,
                    SyntheticDesktop,
                    control,
                )
            });
            let worker = tokio::spawn(async move {
                if managed {
                    relay_host.relay_preapproved(&request_id, addr).await
                } else {
                    relay_host
                        .prepare_relay(&request_id)
                        .await
                        .unwrap()
                        .bridge(tokio::net::TcpStream::connect(addr).await.unwrap())
                        .await
                }
            });
            let chat = stop.conversation();
            while !handle.is_finished() && !worker.is_finished() && Instant::now() < deadline {
                if let Some(msg) = chat.take() {
                    match msg.as_str() {
                        "test-pause" => stop.pause_sharing(),
                        "test-resume" => stop.resume_view_only(),
                        "test-stop" => stop.cancel(),
                        "test-revoke" => stop.remove_pointer(),
                        _ => chat.send("Received your message").unwrap(),
                    }
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            stop.cancel();
            worker.abort();
            let _ = handle.await;
            let _ = host.revoke(&req.id).await;
            tick = 32;
            println!("CLOSED");
            if let Some(driver_task) = driver.take() {
                driver_task.await.unwrap();
                attempts += 1;
                if attempts == 2 {
                    host.offline().await.unwrap();
                    let directory = operator.devices().await.unwrap();
                    assert!(directory.iter().any(|d| d.alias == "Design-Studio"
                        && d.access_id.is_empty()
                        && !d.online));
                    assert!(operator
                        .request_scoped(
                            &owner.support_id,
                            false,
                            &fresh_id(),
                            &grant.rule.access_id
                        )
                        .await
                        .is_err());
                    println!("PASS managed native view, second connection with pointer, disarm and stale key refusal");
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(125)).await;
    }
}

async fn native_viewer(op: Client, key: zeroize::Zeroizing<String>, click: bool) {
    use aegis_attended::{AttendedClient, RefreshFrame};
    let entry = op
        .devices()
        .await
        .unwrap()
        .into_iter()
        .find(|d| d.alias == "Design-Studio")
        .unwrap();
    assert!(entry.online && entry.unattended_pointer && !entry.access_id.is_empty());
    let pending = op
        .request_scoped(&entry.support_id, click, &fresh_id(), &entry.access_id)
        .await
        .unwrap();
    assert!(!pending.web_client);
    let approved = loop {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let next = op.session(&pending.id).await.unwrap();
        assert!(pending.accepts_refresh(&next));
        if next.phase == aegis_hub::model::SessionPhase::HostApprovedTransportOnly {
            break next;
        }
    };
    let pin = hex::decode(&approved.attended_public_key).unwrap();
    let local = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = local.local_addr().unwrap().port();
    let mut substituted = approved.clone();
    substituted.access_id = "a".repeat(64);
    assert!(preapproval::viewer_options(port, pin.clone(), &key, &substituted).is_err());
    let options = preapproval::viewer_options(port, pin, &key, &approved).unwrap();
    let relay = op.prepare_relay(&approved.id).await.unwrap();
    let bridge = tokio::spawn(async move { relay.bridge(local.accept().await.unwrap().0).await });
    tokio::task::spawn_blocking(move || {
        let mut viewer = AttendedClient::connect(options).unwrap();
        assert_eq!(viewer.mode() == Consent::ViewAndControl, click);
        assert!(viewer.negotiate_updates().unwrap());
        let update = viewer.refresh().unwrap();
        assert_eq!(update.pointer, click);
        assert_eq!(update.seconds_left, u16::MAX);
        assert!(matches!(
            update.frame,
            RefreshFrame::Png {
                width: 960,
                height: 540,
                ..
            }
        ));
        viewer.disconnect().unwrap();
    })
    .await
    .unwrap();
    bridge.abort();
}
