// Loopback fixture. Only synthetic data and unique disposable files in a test directory.
use aegis_attended::{
    serve_one_with_stop, transfer::Phase, LocalHostPermit, StopSignal, SyntheticCapture,
    SyntheticDesktop,
};
use aegis_host_engine::{HostError, InputBackend};
use aegis_session::Consent;
use aegis_wire::Command;
use p384::ecdsa::SigningKey;
use rand_core::OsRng;
use std::{
    io::Write,
    net::TcpListener,
    time::{Duration, Instant},
};
struct Sink;
impl InputBackend for Sink {
    fn apply(&mut self, cmd: &Command) -> Result<(), HostError> {
        if let Command::DesktopInput { gesture, .. } = cmd {
            println!("INPUT {gesture:?}");
        }
        Ok(())
    }
}
fn main() {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let identity = SigningKey::random(&mut OsRng);
    println!(
        "FIXTURE {} {}",
        socket.local_addr().unwrap(),
        hex::encode(identity.verifying_key().to_encoded_point(false).as_bytes())
    );
    std::io::stdout().flush().unwrap();
    let mut s = String::new();
    std::io::stdin().read_line(&mut s).unwrap();
    let mut parts = s.split_whitespace();
    let stop = StopSignal::default();
    let personal = std::env::var_os("AEGIS_TEST_PERSONAL").is_some();
    let id = parts.next().unwrap();
    let tech = parts.next().unwrap();
    if personal {
        assert!(stop.bind_personal());
        assert!(stop.bind_personal_session(id, tech, true, true));
    } else {
        assert!(stop.bind_web_control(id, tech));
    }
    let permit = LocalHostPermit {
        tenant: if personal {
            aegis_attended::PERSONAL_TENANT
        } else {
            "lab"
        }
        .into(),
        device: if personal {
            aegis_attended::PERSONAL_DEVICE
        } else {
            "attended-host"
        }
        .into(),
        technician: if personal {
            aegis_attended::PERSONAL_HELPER
        } else {
            "helper"
        }
        .into(),
        pairing_secret: parts.next().unwrap().to_owned(),
        consent: Consent::ViewAndControl,
        expires: Instant::now()
            + Duration::from_secs(if std::env::var_os("AEGIS_TEST_MAX_DIR").is_some() {
                2500
            } else {
                210
            }),
    };
    let chat = stop.conversation();
    let long = std::env::var_os("AEGIS_TEST_LARGE").is_some();
    let handle = std::thread::spawn(move || {
        if personal {
            let dest = std::path::PathBuf::from(std::env::var_os("AEGIS_TEST_PROFILE").unwrap())
                .join("Downloads")
                .join("AEGIS Inbox");
            if std::env::var_os("AEGIS_TEST_MAX_DIR").is_some() {
                let start = Instant::now();
                let file = dest.join("capacity.v2.bin");
                while start.elapsed() < Duration::from_secs(2400) {
                    std::thread::sleep(Duration::from_millis(40));
                    if file.exists() {
                        assert_eq!(std::fs::metadata(&file).unwrap().len(), 5_000_000_000);
                        println!("CAPACITY_OK");
                        return;
                    }
                }
                panic!("automatic capacity test timed out");
            }
            let name = if long { "large.txt" } else { "résumé.v2.zip" };
            let path = dest.join(name);
            let start = Instant::now();
            let mut returned = false;
            while start.elapsed() < Duration::from_secs(175) {
                std::thread::sleep(Duration::from_millis(20));
                let files = chat.files();
                if !path.exists() || files.in_flight() {
                    continue;
                }
                if returned {
                    println!("AUTO_OK");
                    return;
                }
                if long {
                    assert_eq!(std::fs::read(&path).unwrap(), vec![b'Q'; 17_000_123]);
                    files
                        .offer_file(
                            files.generation().unwrap(),
                            "return.log".into(),
                            std::fs::File::open(&path).unwrap(),
                        )
                        .unwrap();
                } else {
                    assert_eq!(std::fs::read(&path).unwrap(), vec![255; 131075]);
                    files
                        .offer(
                            files.generation().unwrap(),
                            "return.log".into(),
                            zeroize::Zeroizing::new(vec![b'B'; 99999]),
                        )
                        .unwrap();
                }
                returned = true;
            }
            panic!("personal exchange timed out");
        }
        if let Some(dir) = std::env::var_os("AEGIS_TEST_REVERSE_DIR") {
            let source = std::path::PathBuf::from(dir).join("capacity.pdf");
            let start = Instant::now();
            let files = chat.files();
            while files.generation().is_none() {
                assert!(start.elapsed() < Duration::from_secs(120));
                std::thread::sleep(Duration::from_millis(25));
            }
            let f = std::fs::File::open(source).unwrap();
            assert_eq!(f.metadata().unwrap().len(), 5_000_000_000);
            files
                .offer_file(files.generation().unwrap(), "capacity.pdf".into(), f)
                .unwrap();
            loop {
                std::thread::sleep(Duration::from_millis(100));
                let state = files.status();
                if state.progress.is_none() {
                    println!("REVERSE_FINISHED");
                    return;
                }
                assert!(start.elapsed() < Duration::from_secs(2400));
            }
        }
        if let Some(dir) = std::env::var_os("AEGIS_TEST_MAX_DIR") {
            let path = std::path::PathBuf::from(dir).join("received.pdf");
            let mut accepted = false;
            let now = Instant::now();
            while now.elapsed() < Duration::from_secs(2400) {
                std::thread::sleep(Duration::from_millis(30));
                let files = chat.files();
                if let Some(v) = files.status().progress {
                    if v.phase == Phase::Offered && !accepted {
                        assert_eq!(v.length as u64, 5_000_000_000);
                        assert_eq!(v.name, "capacity.pdf");
                        files.accept_to(v.id, &path).unwrap();
                        accepted = true;
                    }
                } else if accepted {
                    assert_eq!(std::fs::metadata(&path).unwrap().len(), 5_000_000_000);
                    println!("CAPACITY_OK");
                    return;
                }
            }
            panic!("capacity handoff timed out");
        }
        if long {
            let root = std::env::temp_dir().join(format!("aegis-fixture-{}", std::process::id()));
            std::fs::create_dir(&root).unwrap();
            let path = root.join("received.txt");
            let mut got_file = false;
            let mut got_text = false;
            let mut returned = false;
            let now = Instant::now();
            while now.elapsed() < Duration::from_secs(180) {
                std::thread::sleep(Duration::from_millis(20));
                let files = chat.files();
                if let Some(v) = files.status().progress {
                    if v.phase == Phase::Offered && v.name == "large.txt" && v.length == 17_000_123
                    {
                        files.accept_to(v.id, &path).unwrap();
                    }
                    continue;
                }
                if files.in_flight() {
                    continue;
                }
                if !got_file && path.exists() {
                    let data = std::fs::read(&path).unwrap();
                    assert_eq!(data.len(), 17_000_123);
                    assert!(data.iter().all(|v| *v == b'Q'));
                    got_file = true;
                }
                if let Some(text) = chat.take_clip() {
                    assert_eq!(text.len(), 20_000_000);
                    assert!(text.bytes().all(|b| b == b'A'));
                    chat.send_clip(&"B".repeat(20_000_000)).unwrap();
                    got_text = true;
                    continue;
                }
                if got_file && got_text && !returned {
                    files
                        .offer_file(
                            files.generation().unwrap(),
                            "return.log".into(),
                            std::fs::File::open(&path).unwrap(),
                        )
                        .unwrap();
                    returned = true;
                } else if returned {
                    std::fs::remove_file(path).unwrap();
                    std::fs::remove_dir(root).unwrap();
                    println!("LARGE_OK");
                    return;
                }
            }
            panic!("stream timed out");
        }
        let mut delivered = false;
        let mut clipboard = false;
        let until = Instant::now() + Duration::from_secs(195);
        while Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
            if let Some(t) = chat.take_clip() {
                assert_eq!(t.as_str(), "from browser\nπ");
                chat.send_clip("from fixture\nπ").unwrap();
                clipboard = true;
            }
            let files = chat.files();
            if let Some(item) = files.status().progress {
                if item.phase == Phase::Offered && item.name == "decline.bin" {
                    assert_eq!(item.done, 0);
                    files.discard(item.id);
                    println!("DECLINED_EMPTY");
                    continue;
                }
                if item.phase == Phase::Offered
                    && item.name == "résumé.v2.zip"
                    && item.length == 131075
                {
                    files.accept(item.id);
                }
                if item.phase == Phase::Ready {
                    assert_eq!(
                        files.verified(item.id).unwrap().as_slice(),
                        &vec![255; 131075]
                    );
                    files.saved(item.id);
                    delivered = true;
                }
            } else if delivered && clipboard && !files.in_flight() {
                files
                    .offer(
                        files.generation().unwrap(),
                        "return.log".into(),
                        zeroize::Zeroizing::new(vec![b'B'; 99999]),
                    )
                    .unwrap();
                println!("BOTH_OK");
                return;
            }
        }
        panic!("synthetic exchange timed out")
    });
    let result = serve_one_with_stop(
        &socket,
        &identity,
        permit,
        SyntheticCapture,
        Sink,
        SyntheticDesktop,
        stop,
    );
    if let Err(e) = result {
        eprintln!("Fixture closed {e}");
    }
    handle.join().unwrap();
}
