//! M17 executable INTEGRATION test: coordinator->signed grant->pinned
//! attended host->encrypted frame. Uses loopback synthetic 1x1 PNG only;
//! does not assert that real Windows capture, mouse or network ingress works.
use aegis_attended::{
    new_pairing_secret, pairing_verifier, request_grant_loopback, serve_one_authorized,
    AttendedClient, ClientOptions, CoordinatorGrantPolicy, HostBackends, LocalHostPermit, NoInput,
    StopSignal, SyntheticCapture, SyntheticDesktop,
};
use aegis_authorization::{GrantIssuer, ProcessLocalGrantLedger};
use aegis_coordinator::{
    AppState, Config, EnrolledDevice, HostingMode, Principal, Provider, SessionPhase,
    SupportSession,
};
use aegis_crypto::{ClientPending, Context};
use aegis_session::Consent;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use p384::ecdsa::{signature::Signer, Signature, SigningKey};
use rand_core::OsRng;
use sha2::{Digest, Sha384};
use std::{
    collections::HashMap,
    fs, io,
    net::TcpListener,
    path::PathBuf,
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const TECH_ISSUER: &str = "https://idp.test.invalid/";
const TENANT: &str = "m17-lab";
const DEVICE: &str = "registered-host";
const TECH: &str = "jwt-subject-42";
const KID: &str = "lab-grant-2026-12";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn private_temp() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("aegis-m17-{}", Uuid::new_v4()));
    fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}
fn es384_provider(key: &SigningKey) -> Provider {
    let p = key.verifying_key().to_encoded_point(false);
    let bytes = p.as_bytes();
    let jwk = serde_json::json!({
        "kty":"EC", "crv":"P-384", "alg":"ES384", "use":"sig",
        "kid":"idp-jwk-1", "x":URL_SAFE_NO_PAD.encode(&bytes[1..49]),
        "y":URL_SAFE_NO_PAD.encode(&bytes[49..97])
    });
    let mut keys = HashMap::new();
    keys.insert("idp-jwk-1".to_string(), jwk);
    Provider {
        name: "fixture IdP".into(),
        issuer: TECH_ISSUER.into(),
        audience: "aegis-lab".into(),
        algorithm: "ES384".into(),
        keys,
        required_group: "RemoteTechnicians".into(),
    }
}
struct Fixture {
    state: Arc<AppState>,
    principal: Principal,
    host_key: SigningKey,
    issuer_pub: Vec<u8>,
    idp_key: SigningKey,
    session_id: Uuid,
    directory: PathBuf,
}
impl Fixture {
    fn new(control: bool) -> Self {
        let directory = private_temp();
        let host_key = SigningKey::random(&mut OsRng);
        let pubkey = host_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let idp_key = SigningKey::random(&mut OsRng);
        let c = Config {
            tenant_id: TENANT.into(),
            mode: HostingMode::SelfHosted,
            bind: "127.0.0.1:0".parse().unwrap(),
            providers: vec![es384_provider(&idp_key)],
            allowed_relay_hosts: vec![],
            enrolled_devices: vec![EnrolledDevice {
                id: DEVICE.into(),
                identity_public_sec1_hex: hex::encode(&pubkey),
                enabled: true,
            }],
            session_store_path: Some(directory.join("sessions.json")),
        };
        let issuer_key = SigningKey::random(&mut OsRng);
        let issuer = GrantIssuer::new(KID.into(), issuer_key).unwrap();
        let issuer_pub = issuer.public_sec1();
        let state = Arc::new(
            AppState::new(c)
                .unwrap()
                .with_lab_grant_issuer(issuer)
                .unwrap(),
        );
        let principal = Principal {
            tenant: TENANT.into(),
            subject: TECH.into(),
            issuer: TECH_ISSUER.into(),
        };
        let session_id = Uuid::new_v4();
        let started = now();
        state.sessions.write().unwrap().insert(
            session_id,
            SupportSession {
                id: session_id,
                tenant: TENANT.into(),
                technician: TECH.into(),
                device: DEVICE.into(),
                device_identity_sha384: hex::encode(Sha384::digest(pubkey)),
                technician_issuer: TECH_ISSUER.into(),
                requested_control: control,
                phase: SessionPhase::PendingConsent,
                created_unix: started,
                expires_unix: started + 240,
            },
        );
        Self {
            state,
            principal,
            host_key,
            issuer_pub,
            idp_key,
            session_id,
            directory,
        }
    }
    /// ES384 fixture JWT: the coordinator validates this against its provisioned JWK.
    fn jwt(&self) -> String {
        let hdr = serde_json::json!({"typ":"JWT","alg":"ES384","kid":"idp-jwk-1"});
        let claims = serde_json::json!({"sub":TECH,"iss":TECH_ISSUER,"aud":"aegis-lab",
            "exp":now()+240,"groups":["RemoteTechnicians"]});
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).unwrap());
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{header}.{body}");
        let signature: Signature = self.idp_key.sign(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }
    fn remove(self) {
        let directory = self.directory.clone();
        drop(self);
        fs::remove_dir_all(directory).unwrap();
    }
    fn policy(&self) -> CoordinatorGrantPolicy {
        CoordinatorGrantPolicy {
            coordinator_public_sec1: self.issuer_pub.clone(),
            coordinator_key_id: KID.into(),
            technician_issuer: TECH_ISSUER.into(),
            replay_ledger: Arc::new(ProcessLocalGrantLedger::new(200).unwrap()),
        }
    }
}

#[test]
fn coordinator_issued_one_use_grant_allows_host_consented_encrypted_view() {
    let fixture = Fixture::new(false);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let host_pin = fixture
        .host_key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let code = new_pairing_secret();
    let permit = LocalHostPermit {
        tenant: TENANT.into(),
        device: DEVICE.into(),
        technician: TECH.into(),
        pairing_secret: code.clone(),
        consent: Consent::ViewOnly,
        expires: Instant::now() + Duration::from_secs(20),
    };
    let host_key = fixture.host_key.clone();
    let policy = fixture.policy();
    let worker = thread::spawn(move || {
        serve_one_authorized(
            &listener,
            &host_key,
            permit,
            HostBackends::new(SyntheticCapture, NoInput, SyntheticDesktop),
            StopSignal::default(),
            policy,
        )
    });
    let request_state = fixture.state.clone();
    let principal = fixture.principal.clone();
    let session_id = fixture.session_id;
    let context = Context {
        tenant: TENANT.into(),
        endpoint: DEVICE.into(),
        technician: TECH.into(),
        grant_id: pairing_verifier(&code),
    };
    let opts = ClientOptions {
        address: addr,
        context,
        host_identity_sec1: host_pin,
        pairing_secret: code,
    };
    let mut client = AttendedClient::connect_authorized(opts, move |hello| {
        request_state
            .issue_lab_grant(&principal, session_id, hello)
            .map_err(|status| io::Error::other(format!("coordinator denied: {status}")))
    })
    .unwrap();
    assert_eq!(client.mode(), Consent::ViewOnly);
    let (width, height, png) = client.view().unwrap();
    assert_eq!((width, height), (1, 1));
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(!client.click_at(0, 0, false).unwrap());
    client.disconnect().unwrap();
    let served = worker.join().unwrap().unwrap();
    assert_eq!(served.frames, 1);
    assert_eq!(served.input_commands, 0);
    let state = fixture.state.sessions.read().unwrap();
    assert_eq!(state[&fixture.session_id].phase, SessionPhase::GrantIssued);
    drop(state);
    fixture.remove();
}

#[test]
fn wrong_technician_cannot_get_grant_and_repeat_issuance_is_denied() {
    let fixture = Fixture::new(false);
    let code = new_pairing_secret();
    let pending = ClientPending::new(Context {
        tenant: TENANT.into(),
        endpoint: DEVICE.into(),
        technician: TECH.into(),
        grant_id: pairing_verifier(&code),
    })
    .unwrap();
    let mut wrong = fixture.principal.clone();
    wrong.subject = "attacker".into();
    assert!(fixture
        .state
        .issue_lab_grant(&wrong, fixture.session_id, pending.hello())
        .is_err());
    let signed = fixture
        .state
        .issue_lab_grant(&fixture.principal, fixture.session_id, pending.hello())
        .unwrap();
    assert!(!signed.signature_hex.is_empty());
    assert!(fixture
        .state
        .issue_lab_grant(&fixture.principal, fixture.session_id, pending.hello())
        .is_err());
    let persisted = fs::read_to_string(fixture.directory.join("sessions.json")).unwrap();
    assert!(persisted.contains("grant_issued"));
    fixture.remove();
}

#[test]
fn control_requested_without_coordinator_permission_is_rejected_by_host() {
    let fixture = Fixture::new(false);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let host_pin = fixture
        .host_key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let code = new_pairing_secret();
    let permit = LocalHostPermit {
        tenant: TENANT.into(),
        device: DEVICE.into(),
        technician: TECH.into(),
        pairing_secret: code.clone(),
        consent: Consent::ViewAndControl,
        expires: Instant::now() + Duration::from_secs(20),
    };
    let host_key = fixture.host_key.clone();
    let policy = fixture.policy();
    let worker = thread::spawn(move || {
        serve_one_authorized(
            &listener,
            &host_key,
            permit,
            HostBackends::new(SyntheticCapture, NoInput, SyntheticDesktop),
            StopSignal::default(),
            policy,
        )
    });
    let state = fixture.state.clone();
    let principal = fixture.principal.clone();
    let session_id = fixture.session_id;
    let opts = ClientOptions {
        address: addr,
        context: Context {
            tenant: TENANT.into(),
            endpoint: DEVICE.into(),
            technician: TECH.into(),
            grant_id: pairing_verifier(&code),
        },
        host_identity_sec1: host_pin,
        pairing_secret: code,
    };
    let client = AttendedClient::connect_authorized(opts, move |hello| {
        state
            .issue_lab_grant(&principal, session_id, hello)
            .map_err(|status| io::Error::other(format!("coordinator denied: {status}")))
    });
    assert!(client.is_err());
    assert!(worker.join().unwrap().is_err());
    fixture.remove();
}

/// Actual authenticated HTTP route + coordinator signing + AEAD host admission
/// on localhost. The frame fixture is synthetic: NOT a two-PC Windows test.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jwt_authenticated_http_issuance_admits_encrypted_host_view() {
    let fixture = Fixture::new(false);
    let web_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_addr = web_listener.local_addr().unwrap();
    let web_state = (*fixture.state).clone();
    let web = tokio::spawn(async move {
        axum::serve(web_listener, aegis_coordinator::router(web_state))
            .await
            .unwrap();
    });
    let host_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let host_addr = host_listener.local_addr().unwrap();
    let pin = fixture
        .host_key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let secret = new_pairing_secret();
    let permit = LocalHostPermit {
        tenant: TENANT.into(),
        device: DEVICE.into(),
        technician: TECH.into(),
        pairing_secret: secret.clone(),
        consent: Consent::ViewOnly,
        expires: Instant::now() + Duration::from_secs(20),
    };
    let host_key = fixture.host_key.clone();
    let host_policy = fixture.policy();
    let host = thread::spawn(move || {
        serve_one_authorized(
            &host_listener,
            &host_key,
            permit,
            HostBackends::new(SyntheticCapture, NoInput, SyntheticDesktop),
            StopSignal::default(),
            host_policy,
        )
    });
    let session = fixture.session_id.to_string();
    let jwt = fixture.jwt();
    let options = ClientOptions {
        address: host_addr,
        context: Context {
            tenant: TENANT.into(),
            endpoint: DEVICE.into(),
            technician: TECH.into(),
            grant_id: pairing_verifier(&secret),
        },
        host_identity_sec1: pin,
        pairing_secret: secret,
    };
    let (w, h, frame_count) =
        tokio::task::spawn_blocking(move || -> io::Result<(u32, u32, usize)> {
            let mut client = AttendedClient::connect_authorized(options, move |hello| {
                request_grant_loopback(web_addr, &session, &jwt, hello)
            })?;
            assert_eq!(client.mode(), Consent::ViewOnly);
            let (w, h, png) = client.view()?;
            assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
            assert!(!client.click_at(0, 0, false)?);
            client.disconnect()?;
            Ok((w, h, 1))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!((w, h, frame_count), (1, 1, 1));
    assert_eq!(host.join().unwrap().unwrap().frames, 1);
    web.abort();
    let _ = web.await;
    fixture.remove();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_route_denies_invalid_jwt_before_grant_issuance() {
    let fixture = Fixture::new(false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let coord_addr = listener.local_addr().unwrap();
    let state = (*fixture.state).clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, aegis_coordinator::router(state))
            .await
            .unwrap();
    });
    let pending = ClientPending::new(Context {
        tenant: TENANT.into(),
        endpoint: DEVICE.into(),
        technician: TECH.into(),
        grant_id: pairing_verifier(&new_pairing_secret()),
    })
    .unwrap();
    let mut fake = fixture.jwt();
    fake.push('A'); // tamper with the signature; invalid JWT must not consume pending session
    let session = fixture.session_id.to_string();
    let hello = pending.hello().clone();
    let denied = tokio::task::spawn_blocking(move || {
        request_grant_loopback(coord_addr, &session, &fake, &hello)
    })
    .await
    .unwrap();
    // PermissionDenied requires the HTTP server to have responded with a
    // non-201 code; connection refused/timeouts cannot satisfy this check.
    assert_eq!(denied.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        fixture.state.sessions.read().unwrap()[&fixture.session_id].phase,
        SessionPhase::PendingConsent
    );
    server.abort();
    let _ = server.await;
    fixture.remove();
}
