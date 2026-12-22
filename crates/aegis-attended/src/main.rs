//! Explicit foreground-only M17 lab runner. Never install as a Windows service.
//! Default is loopback. Exact-peer RFC1918 requires separate opt-in, for isolated
//! disposable Windows VMs only; never UAC, Winlogon or unattended access.
use aegis_attended::{
    new_pairing_secret, pairing_verifier, request_grant_loopback, serve_one_authorized,
    serve_one_private_lab, serve_one_private_lab_authorized, serve_one_with_stop,
    valid_managed_inner_tag, AttendedClient, ClientOptions, CoordinatorGrantPolicy, HostBackends,
    LocalHostPermit, NoInput, StopSignal, SyntheticCapture, SyntheticDesktop,
};
use aegis_authorization::ProcessLocalGrantLedger;
use aegis_crypto::Context;
use aegis_session::Consent;
use p384::ecdsa::SigningKey;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

fn ask(label: &str) -> io::Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut s = String::new();
    let bytes = io::stdin().read_line(&mut s)?;
    if bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "interactive host console closed; refusing unattended consent",
        ));
    }
    Ok(s.trim().to_string())
}
/// Host-owned cancellation: typing STOP is never sent as an untrusted wire
/// command. The worker also terminates on EOF, preventing a headless approval.
fn start_stop_console(stop: StopSignal) {
    thread::spawn(move || loop {
        match ask("Type STOP then Enter to end sharing: ") {
            Ok(line) if line.eq_ignore_ascii_case("stop") => {
                stop.cancel();
                break;
            }
            Ok(_) => continue,
            Err(_) => {
                stop.cancel();
                break;
            }
        }
    });
}
/// The Host must enter identity/intent copied from its independently
/// authenticated, foreground managed polling and approval workflow.
struct ManagedHostBinding {
    tenant: String,
    target: String,
    tag: String,
}

fn valid_managed_host_binding(scope: Consent, binding: &ManagedHostBinding) -> bool {
    let scope = if scope == Consent::ViewOnly {
        "view"
    } else {
        "pointer"
    };
    valid_managed_inner_tag(&binding.tag, scope)
        && binding.target.len() == 16
        && binding.target.bytes().all(|b| b.is_ascii_digit())
        && !binding.tenant.is_empty()
        && binding.tenant.len() <= 128
        && binding
            .tenant
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn run_host(
    bind: SocketAddr,
    private_peer: Option<IpAddr>,
    live_windows: bool,
    authorized: bool,
    managed_scope: Option<Consent>,
    managed_binding: Option<ManagedHostBinding>,
) -> io::Result<()> {
    // Refuse to start any managed Host without the exact local inner
    // request identity. The legacy lab entrypoints remain unchanged.
    if managed_scope.is_some() != managed_binding.is_some()
        || managed_scope
            .zip(managed_binding.as_ref())
            .is_some_and(|(scope, binding)| !valid_managed_host_binding(scope, binding))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed attended Host requires matching tenant, target, scope and request tag",
        ));
    }
    // Validate *before* opening a socket. The library checks independently.
    if private_peer.is_none() && !bind.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "loopback required by default",
        ));
    }
    if let Some(peer) = private_peer {
        let allowed = |ip: IpAddr| {
            matches!(ip, IpAddr::V4(v4) if
            v4.is_private() && !v4.is_loopback() && !v4.is_link_local() &&
            !v4.is_unspecified() && !v4.is_multicast())
        };
        if !allowed(bind.ip()) || !allowed(peer) || bind.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "lab requires exact RFC1918 host/peer and nonzero port",
            ));
        }
    }
    let listener = TcpListener::bind(bind)?;
    let identity = SigningKey::random(&mut OsRng);
    let pubkey = identity.verifying_key().to_encoded_point(false);
    let code = new_pairing_secret();
    println!("AEGIS M17 ATTENDED DEVELOPMENT LAB ONLY - NOT production or unattended support");
    if let Some(peer) = private_peer {
        println!("PRIVATE LAB EXPERIMENT - approved controller IP: {peer}");
        println!("Isolate the two VMs on a test VLAN, restrict ingress with Windows Firewall.");
    }
    println!("Address: {}", listener.local_addr()?);
    println!(
        "Host identity pin (SEC1 hex): {}",
        hex::encode(pubkey.as_bytes())
    );
    println!("One-time pairing secret: {code}");
    println!(
        "Backend: {}",
        if live_windows {
            "Windows interactive desktop"
        } else {
            "SYNTHETIC TEST FRAME"
        }
    );
    if let Some(scope) = managed_scope {
        println!("M56 managed LAB local consent ceiling: {scope:?}. Compare with the separately signed request in the Host poller.");
        println!("The local scope flag is NOT a signed HUB authorization; mismatched tenant or session context still blocks production release.");
    }
    println!("Type APPROVE VIEW or APPROVE CONTROL only after the local user has agreed.");
    let approval = ask("Local approval: ")?;
    let consent = match approval.as_str() {
        "APPROVE VIEW" => Consent::ViewOnly,
        "APPROVE CONTROL" => Consent::ViewAndControl,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local consent not granted",
            ));
        }
    };
    // A signed signaling grant of VIEW must never be enlarged into pointer
    // access by a local attended choice. This CLI scope is a lab ceiling;
    // the production Host must also verify the signed managed intent itself.
    if managed_scope == Some(Consent::ViewOnly) && consent == Consent::ViewAndControl {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed view-only session cannot approve remote pointer input",
        ));
    }
    if !live_windows && consent == Consent::ViewAndControl {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "synthetic fixture is view-only and has no input backend",
        ));
    }
    let (tenant, device, technician, policy) = if authorized {
        println!("COORDINATOR GRANT MODE: use a pre-provisioned enrolled host pin and a JWT-issued pending session.");
        let tenant = ask("Enrolled tenant id: ")?;
        let device = ask("Enrolled device id: ")?;
        let technician = ask("JWT technician subject (sub): ")?;
        let public = hex::decode(ask("Pinned coordinator P-384 SEC1 public key (hex): ")?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad coordinator pin"))?;
        let key_id = ask("Trusted coordinator key ID: ")?;
        let tech_issuer = ask("Trusted technician JWT issuer URL: ")?;
        let ledger = Arc::new(
            ProcessLocalGrantLedger::new(10000)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad grant ledger"))?,
        );
        (
            tenant,
            device,
            technician,
            Some(CoordinatorGrantPolicy {
                coordinator_public_sec1: public,
                coordinator_key_id: key_id,
                technician_issuer: tech_issuer,
                replay_ledger: ledger,
            }),
        )
    } else if let Some(binding) = managed_binding {
        // The existing encrypted ClientHello and signed HostHello already
        // authenticate tenant, endpoint, technician, and pairing verifier.
        // In M57 technician is the exact domain-separated request tag.
        (binding.tenant, binding.target, binding.tag, None)
    } else {
        (
            "lab".into(),
            "attended-host".into(),
            "technician".into(),
            None,
        )
    };
    let permit = LocalHostPermit {
        tenant,
        device,
        technician,
        pairing_secret: code,
        consent,
        // The managed GUI receives a bounded human-pairing interval only.
        // Once authenticated and locally approved, live sessions are uncapped.
        expires: Instant::now()
            + Duration::from_secs(if managed_scope.is_some() { 180 } else { 120 }),
    };
    println!("Local approval recorded. One peer accepted; use STOP + Enter (or Ctrl+C) to revoke.");
    let stop = StopSignal::default();
    start_stop_console(stop.clone());
    if live_windows {
        #[cfg(windows)]
        {
            use aegis_host_engine::windows::{ConsoleGuard, ConsoleInput, ConsoleScreen};
            // The Windows capture backend refuses service/secure desktop and elevation.
            // Control has a separate local approval and uses a user-session input backend.
            if consent == Consent::ViewAndControl {
                let input = ConsoleInput::new().map_err(|e| io::Error::other(format!("{e:?}")))?;
                let result = match (private_peer, policy) {
                    (Some(ip), Some(p)) => serve_one_private_lab_authorized(
                        &listener,
                        &identity,
                        permit,
                        HostBackends::new(ConsoleScreen, input, ConsoleGuard),
                        stop,
                        ip,
                        p,
                    ),
                    (None, Some(p)) => serve_one_authorized(
                        &listener,
                        &identity,
                        permit,
                        HostBackends::new(ConsoleScreen, input, ConsoleGuard),
                        stop,
                        p,
                    ),
                    (Some(ip), None) => serve_one_private_lab(
                        &listener,
                        &identity,
                        permit,
                        HostBackends::new(ConsoleScreen, input, ConsoleGuard),
                        stop,
                        ip,
                    ),
                    (None, None) => serve_one_with_stop(
                        &listener,
                        &identity,
                        permit,
                        ConsoleScreen,
                        input,
                        ConsoleGuard,
                        stop,
                    ),
                }?;
                println!("Ended attended session: {result:?}");
            } else {
                let result = match (private_peer, policy) {
                    (Some(ip), Some(p)) => serve_one_private_lab_authorized(
                        &listener,
                        &identity,
                        permit,
                        HostBackends::new(ConsoleScreen, NoInput, ConsoleGuard),
                        stop,
                        ip,
                        p,
                    ),
                    (None, Some(p)) => serve_one_authorized(
                        &listener,
                        &identity,
                        permit,
                        HostBackends::new(ConsoleScreen, NoInput, ConsoleGuard),
                        stop,
                        p,
                    ),
                    (Some(ip), None) => serve_one_private_lab(
                        &listener,
                        &identity,
                        permit,
                        HostBackends::new(ConsoleScreen, NoInput, ConsoleGuard),
                        stop,
                        ip,
                    ),
                    (None, None) => serve_one_with_stop(
                        &listener,
                        &identity,
                        permit,
                        ConsoleScreen,
                        NoInput,
                        ConsoleGuard,
                        stop,
                    ),
                }?;
                println!("Ended view-only session: {result:?}");
            }
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows capture only runs on Windows",
            ));
        }
    }
    let result = match (private_peer, policy) {
        (Some(ip), Some(p)) => serve_one_private_lab_authorized(
            &listener,
            &identity,
            permit,
            HostBackends::new(SyntheticCapture, NoInput, SyntheticDesktop),
            stop,
            ip,
            p,
        ),
        (None, Some(p)) => serve_one_authorized(
            &listener,
            &identity,
            permit,
            HostBackends::new(SyntheticCapture, NoInput, SyntheticDesktop),
            stop,
            p,
        ),
        (Some(ip), None) => serve_one_private_lab(
            &listener,
            &identity,
            permit,
            HostBackends::new(SyntheticCapture, NoInput, SyntheticDesktop),
            stop,
            ip,
        ),
        (None, None) => serve_one_with_stop(
            &listener,
            &identity,
            permit,
            SyntheticCapture,
            NoInput,
            SyntheticDesktop,
            stop,
        ),
    }?;
    println!("Ended synthetic attended session: {result:?}");
    Ok(())
}
/// Read a manually issued development JWT from a local file; never put it on
/// the process command line or print it in the console transcript.
fn read_lab_jwt() -> io::Result<Zeroizing<String>> {
    let path = ask("Path to private technician JWT text file: ")?;
    let metadata = std::fs::symlink_metadata(&path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid JWT file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "JWT file must be owner-only 0600",
            ));
        }
    }
    Ok(Zeroizing::new(
        std::fs::read_to_string(path)?.trim().to_string(),
    ))
}
// Human-entered 16-character LAN invitation code is not the 64-hex
// session proof secret. Convert locally, matching aegis-lan::pairing_secret.
// Legacy 64-hex lab secrets remain accepted; do not send the human code to Hub.
fn pairing_input_secret(value: &str) -> io::Result<String> {
    let clean: String = value
        .trim()
        .chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.len() == 16
        && clean
            .bytes()
            .all(|c| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(&c))
    {
        let mut hash = Sha256::new();
        hash.update(b"AEGIS-ATTENDED-LAN-CODE-V1\0");
        hash.update(clean.as_bytes());
        return Ok(hex::encode(hash.finalize()));
    }
    if value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Ok(value.to_ascii_lowercase());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected 16-character AEGIS LAN code or 64-hex legacy lab secret",
    ))
}

fn run_client(
    addr: SocketAddr,
    private_lab: bool,
    coordinator: Option<(SocketAddr, String)>,
) -> io::Result<()> {
    if !private_lab && !addr.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "default lab requires localhost",
        ));
    }
    let pin = ask("Host public identity SEC1 hex: ")?;
    let code = pairing_input_secret(&ask("One-time pairing code (or 64-hex lab secret): ")?)?;
    let (tenant, device, technician, jwt) = if coordinator.is_some() {
        (
            ask("Enrolled tenant id: ")?,
            ask("Enrolled device id: ")?,
            ask("JWT technician subject (sub): ")?,
            Some(read_lab_jwt()?),
        )
    } else {
        (
            "lab".into(),
            "attended-host".into(),
            "technician".into(),
            None,
        )
    };
    let options = ClientOptions {
        address: addr,
        host_identity_sec1: hex::decode(pin)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid host pin hex"))?,
        context: Context {
            tenant,
            endpoint: device,
            technician,
            grant_id: pairing_verifier(&code),
        },
        pairing_secret: code,
    };
    let mut client = match (private_lab, coordinator, jwt) {
        (true, Some((coord, session)), Some(token)) => {
            AttendedClient::connect_private_lab_authorized(options, move |hello| {
                request_grant_loopback(coord, &session, &token, hello)
            })?
        }
        (false, Some((coord, session)), Some(token)) => {
            AttendedClient::connect_authorized(options, move |hello| {
                request_grant_loopback(coord, &session, &token, hello)
            })?
        }
        (true, None, None) => AttendedClient::connect_private_lab(options)?,
        (false, None, None) => AttendedClient::connect(options)?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid grant parameters",
            ))
        }
    };
    println!(
        "Authenticated and locally approved session: {:?}",
        client.mode()
    );
    let (w, h, bytes) = client.view()?;
    println!(
        "Received encrypted PNG frame: {w}x{h}, {} bytes",
        bytes.len()
    );
    if private_lab {
        let outfile = ask("Evidence PNG output path (empty to skip): ")?;
        if !outfile.is_empty() {
            std::fs::write(&outfile, &bytes)?;
            println!("Saved authenticated frame evidence to: {outfile}");
        }
    }
    println!("No remote input sent by this CLI client. Disconnecting.");
    client.disconnect()
}
/// M55: a real, explicit localhost port is needed for the managed Host
/// bridge. The legacy --host-windows-live random-port mode cannot be used
/// with an independently signed -forward address. Never open a LAN listener.
fn attended_managed_scope(value: &str) -> io::Result<Consent> {
    match value {
        "view" => Ok(Consent::ViewOnly),
        "pointer" => Ok(Consent::ViewAndControl),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "managed attended scope must be view or pointer",
        )),
    }
}

fn attended_managed_port(value: &str) -> io::Result<u16> {
    let port = value
        .parse::<u16>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid attended port"))?;
    if !(34920..=34927).contains(&port) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed attended Host must bind one of the approved local ports 34920-34927",
        ));
    }
    Ok(port)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let localhost = |port: u16| SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
    let parse_addr = |value: &str| {
        value
            .parse::<SocketAddr>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "expected IP:PORT"))
    };
    let run = match args.as_slice() {
        [_, mode] if mode == "--host" => run_host(localhost(0), None, false, false, None, None),
        [_, mode, port] if mode == "--host-port" => port
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))
            .and_then(|p| run_host(localhost(p), None, false, false, None, None)),
        [_, mode] if mode == "--host-windows-live" => {
            run_host(localhost(0), None, true, false, None, None)
        }
        [_, mode, port] if mode == "--host-windows-live-port" => attended_managed_port(port)
            .and_then(|p| run_host(localhost(p), None, true, false, None, None)),
        [_, mode, port, scope, tenant, target, tag] if mode == "--host-windows-managed-port" => {
            attended_managed_port(port).and_then(|p| {
                attended_managed_scope(scope).and_then(|ceiling| {
                    run_host(
                        localhost(p),
                        None,
                        true,
                        false,
                        Some(ceiling),
                        Some(ManagedHostBinding {
                            tenant: tenant.clone(),
                            target: target.clone(),
                            tag: tag.clone(),
                        }),
                    )
                })
            })
        }
        [_, mode, addr, ip] if mode == "--host-windows-private-lab" => {
            parse_addr(addr).and_then(|a| {
                ip.parse::<IpAddr>()
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "expected controller IP")
                    })
                    .and_then(|p| run_host(a, Some(p), true, false, None, None))
            })
        }
        [_, mode, addr, ip] if mode == "--host-synthetic-private-lab" => {
            parse_addr(addr).and_then(|a| {
                ip.parse::<IpAddr>()
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "expected controller IP")
                    })
                    .and_then(|p| run_host(a, Some(p), false, false, None, None))
            })
        }
        [_, mode, addr, ip] if mode == "--host-windows-private-lab-authorized" => parse_addr(addr)
            .and_then(|a| {
                ip.parse::<IpAddr>()
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "expected controller IP")
                    })
                    .and_then(|p| run_host(a, Some(p), true, true, None, None))
            }),
        [_, mode, addr, ip] if mode == "--host-synthetic-private-lab-authorized" => {
            parse_addr(addr).and_then(|a| {
                ip.parse::<IpAddr>()
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "expected controller IP")
                    })
                    .and_then(|p| run_host(a, Some(p), false, true, None, None))
            })
        }
        [_, mode, addr, coordinator, session] if mode == "--client-private-lab-authorized" => {
            parse_addr(addr).and_then(|a| {
                parse_addr(coordinator)
                    .and_then(|c| run_client(a, true, Some((c, session.clone()))))
            })
        }
        [_, mode, addr] if mode == "--client" => {
            parse_addr(addr).and_then(|a| run_client(a, false, None))
        }
        [_, mode, addr] if mode == "--client-private-lab" => {
            parse_addr(addr).and_then(|a| run_client(a, true, None))
        }
        _ => {
            eprintln!("Usage:\n  aegis-attended-lab --host\n  aegis-attended-lab --host-port 34920\n  aegis-attended-lab --host-windows-live\n  aegis-attended-lab --host-windows-live-port 34920\n  aegis-attended-lab --host-windows-managed-port 34920 view|pointer TENANT TARGET REQUEST_TAG\n  aegis-attended-lab --client 127.0.0.1:PORT\n  aegis-attended-lab --host-windows-private-lab RFC1918_HOST_IP:PORT RFC1918_CONTROLLER_IP\n  aegis-attended-lab --host-synthetic-private-lab RFC1918_HOST_IP:PORT RFC1918_CONTROLLER_IP\n  aegis-attended-lab --client-private-lab RFC1918_HOST_IP:PORT\n  aegis-attended-lab --host-windows-private-lab-authorized RFC1918_HOST_IP:PORT RFC1918_CONTROLLER_IP\n  aegis-attended-lab --host-synthetic-private-lab-authorized RFC1918_HOST_IP:PORT RFC1918_CONTROLLER_IP\n  aegis-attended-lab --client-private-lab-authorized RFC1918_HOST_IP:PORT LOOPBACK_COORDINATOR_IP:PORT PENDING_SESSION_UUID");
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid arguments",
            ))
        }
    };
    if let Err(e) = run {
        eprintln!("M17 lab blocked: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod m26_pairing_tests {
    use super::pairing_input_secret;

    #[test]
    fn human_host_code_matches_lan_pairing_proof() {
        let secret = pairing_input_secret("ABCD-EFGH-JKLM-NPQR").expect("valid M25 invitation");
        assert_eq!(
            secret,
            "eb007f25f3ad38d9bd23f21291556de194b79123cb0f69a16881f63edb2b9b44".to_string()
        );
        assert_eq!(
            pairing_input_secret(&secret).expect("legacy compatibility"),
            secret
        );
    }

    #[test]
    fn invalid_code_cannot_become_a_pairing_secret() {
        assert!(pairing_input_secret("FFFF-0000-????-XXXX").is_err());
        assert!(pairing_input_secret("0000-0000-0000-0000").is_err());
        assert!(pairing_input_secret("short").is_err());
    }
}

#[cfg(test)]
mod m55_local_managed_attended_port_tests {
    use super::{attended_managed_port, attended_managed_scope};
    use aegis_session::Consent;

    #[test]
    fn m56_managed_host_scope_is_an_exact_view_or_pointer_ceiling() {
        assert_eq!(attended_managed_scope("view").unwrap(), Consent::ViewOnly);
        assert_eq!(
            attended_managed_scope("pointer").unwrap(),
            Consent::ViewAndControl
        );
        for invalid in ["control", "VIEW", "quick_password", "unattended", ""] {
            assert!(attended_managed_scope(invalid).is_err());
        }
    }

    #[test]
    fn managed_windows_live_host_accepts_only_local_attended_ports() {
        for port in 34920..=34927 {
            assert_eq!(attended_managed_port(&port.to_string()).unwrap(), port);
        }
        for bad in [
            "0", "22", "80", "443", "34919", "34928", "65536", "-1", "any",
        ] {
            assert!(attended_managed_port(bad).is_err(), "invalid port {bad}");
        }
    }
}

#[cfg(test)]
mod m57_managed_host_context_tests {
    use super::*;
    #[test]
    fn wrong_scope_and_unbound_context_are_rejected() {
        let binding = ManagedHostBinding {
            tenant: "tenant".into(),
            target: "1234567890123456".into(),
            tag: format!("m57:view:2345678901234567:{}", "a".repeat(64)),
        };
        assert!(valid_managed_host_binding(Consent::ViewOnly, &binding));
        assert!(!valid_managed_host_binding(
            Consent::ViewAndControl,
            &binding
        ));
        let altered = ManagedHostBinding {
            target: "different".into(),
            ..binding
        };
        assert!(!valid_managed_host_binding(Consent::ViewOnly, &altered));
    }
}
