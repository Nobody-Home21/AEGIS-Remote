//! AEGIS Remote background *supervisor*, not a complete remote-host engine.
//! Runs in Session 0 under SCM. Never creates a UI or attempts credentialed control.
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

#[cfg(windows)]
mod managed_host;

#[derive(Clone, serde::Serialize)]
struct ManagedPublicStatus {
    enrolled: bool,
    online: bool,
    support_id: String,
    edition: String,
    status: String,
}

impl Default for ManagedPublicStatus {
    fn default() -> Self {
        Self {
            enrolled: false,
            online: false,
            support_id: String::new(),
            edition: "host".into(),
            status: "Managed enrollment not configured".into(),
        }
    }
}

type SharedManagedStatus = Arc<Mutex<ManagedPublicStatus>>;

/// Read the complete HTTP request headers, even when TCP splits the request.
/// Strict size bound and timeout stop clients from occupying the service indefinitely.
fn read_request(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut result = Vec::with_capacity(256);
    let mut chunk = [0_u8; 256];
    let deadline = std::time::Instant::now() + Duration::from_millis(450);
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Health request timeout",
            ));
        }
        let count = match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "Incomplete request",
                ))
            }
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if result.len() + count > 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Headers too large",
            ));
        }
        result.extend_from_slice(&chunk[..count]);
        if result.windows(4).any(|part| part == b"\r\n\r\n") {
            return Ok(result);
        }
    }
}

fn is_status_request(request: &[u8], route: &str) -> bool {
    let Some(headers_end) = request.windows(4).position(|part| part == b"\r\n\r\n") else {
        return false;
    };
    // Reject request smuggling, pipelining and bodies on this status-only endpoint.
    if request.len() != headers_end + 4 {
        return false;
    }
    let Ok(text) = std::str::from_utf8(&request[..headers_end]) else {
        return false;
    };
    let mut lines = text.split("\r\n");
    if lines.next() != Some(format!("GET {route} HTTP/1.1").as_str()) {
        return false;
    }
    let mut host_seen = false;
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') || line.contains('\0') {
            return false;
        }
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        if name.eq_ignore_ascii_case("Host") {
            if host_seen {
                return false;
            } // Multiple Host fields are ambiguous.
            let value = value.trim();
            // Real HTTP/1.1 clients include the bound port in Host. Accept only
            // the precise local status origin; reject other ports and hostnames.
            let host_ok = matches!(
                value,
                "localhost" | "127.0.0.1" | "localhost:34918" | "127.0.0.1:34918"
            );
            if !host_ok {
                return false;
            }
            host_seen = true;
        }
        if name.eq_ignore_ascii_case("Content-Length")
            || name.eq_ignore_ascii_case("Transfer-Encoding")
        {
            return false; // Health requests have no body.
        }
    }
    host_seen
}

fn is_health_request(request: &[u8]) -> bool {
    is_status_request(request, "/healthz")
}
fn is_managed_status_request(request: &[u8]) -> bool {
    is_status_request(request, "/managed/status")
}

fn handle_connection(mut stream: TcpStream, managed: &SharedManagedStatus) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
    let request = read_request(&mut stream).unwrap_or_default();
    let (status, body) = if is_health_request(&request) {
        let json = serde_json::to_string(&aegis_common::HealthResponse::safe_local_only())
            .unwrap_or_else(|_| String::from("{}"));
        ("200 OK", json)
    } else if is_managed_status_request(&request) {
        let status = managed.lock().map(|s| s.clone()).unwrap_or_default();
        let body = serde_json::to_string(&status).unwrap_or_else(|_| String::from("{}"));
        ("200 OK", body)
    } else {
        ("404 Not Found", String::from("{\"error\":\"unsupported\"}"))
    };
    let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len());
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

// A slow local process must not block every tray/UI readiness probe.
// Concurrency is deliberately limited: this endpoint never accepts commands.
const MAX_INFLIGHT_HEALTH: usize = 8;
// Compile-time safety bound, not a runtime assertion on a constant.
// A future change above 16 fails the Rust build instead of permitting
// an unbounded number of concurrent local HTTP probe workers.
const _: () = assert!(MAX_INFLIGHT_HEALTH <= 16);

struct InflightHealth(Arc<AtomicUsize>);
impl Drop for InflightHealth {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn dispatch_connection(
    stream: TcpStream,
    in_flight: &Arc<AtomicUsize>,
    managed: &SharedManagedStatus,
) {
    let previous = in_flight.fetch_add(1, Ordering::AcqRel);
    if previous >= MAX_INFLIGHT_HEALTH {
        in_flight.fetch_sub(1, Ordering::AcqRel);
        return; // Over limit: close immediately, never queue unbounded clients.
    }
    let worker_counter = Arc::clone(in_flight);
    let managed = Arc::clone(managed);
    if let Err(error) = thread::Builder::new()
        .name("aegis-health".into())
        .spawn(move || {
            let _slot = InflightHealth(worker_counter);
            handle_connection(stream, &managed);
        })
    {
        in_flight.fetch_sub(1, Ordering::AcqRel);
        eprintln!("Failed to spawn health handler: {error}");
    }
}

fn run_listener(stop: Arc<AtomicBool>, managed: SharedManagedStatus) -> std::io::Result<()> {
    let addr = (std::net::Ipv4Addr::LOCALHOST, aegis_common::HEALTH_PORT);
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let in_flight = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, addr)) if addr.ip().is_loopback() => {
                dispatch_connection(stream, &in_flight, &managed)
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100))
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(windows)]
mod windows_runtime {
    use super::*;
    use std::ffi::OsString;
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    define_windows_service!(ffi_aegis_service_main, aegis_service_main);

    fn status(state: ServiceState, accept_stop: bool, code: u32, checkpoint: u32) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if accept_stop {
                ServiceControlAccept::STOP
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint,
            wait_hint: if state == ServiceState::StartPending || state == ServiceState::StopPending
            {
                Duration::from_secs(5)
            } else {
                Duration::ZERO
            },
            process_id: None,
        }
    }

    fn aegis_service_main(_arguments: Vec<OsString>) {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let handler = move |event| match event {
            ServiceControl::Stop => {
                flag.store(true, Ordering::Release);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let handle = match service_control_handler::register(aegis_common::SERVICE_NAME, handler) {
            Ok(handle) => handle,
            Err(_) => return,
        };
        if handle
            .set_service_status(status(ServiceState::StartPending, false, 0, 1))
            .is_err()
        {
            return;
        }
        // Crucial: do NOT signal RUNNING until the local health listener is actually bound.
        let listener =
            match TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, aegis_common::HEALTH_PORT)) {
                Ok(listener) => listener,
                Err(_) => {
                    let _ = handle.set_service_status(status(ServiceState::Stopped, false, 1, 0));
                    return;
                }
            };
        if listener.set_nonblocking(true).is_err() {
            let _ = handle.set_service_status(status(ServiceState::Stopped, false, 1, 0));
            return;
        }
        if handle
            .set_service_status(status(ServiceState::Running, true, 0, 0))
            .is_err()
        {
            return;
        }
        let managed = Arc::new(Mutex::new(ManagedPublicStatus::default()));
        // Managed Host enrollment is opt-in via protected ProgramData config.
        // The enrollment/heartbeat worker never enables capture or input control.
        managed_host::start(Arc::clone(&stop), Arc::clone(&managed));
        let mut failed = false;
        let in_flight = Arc::new(AtomicUsize::new(0));
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((client, peer)) if peer.ip().is_loopback() => {
                    dispatch_connection(client, &in_flight, &managed)
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(100))
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            // Unexpected listener failure must be a process failure so SCM failure actions trigger.
            // Reporting STOPPED with a nonzero code may not count as a crash on all SCM configurations.
            std::process::exit(1);
        }
        let _ = handle.set_service_status(status(ServiceState::StopPending, false, 0, 1));
        drop(listener);
        let _ = handle.set_service_status(status(ServiceState::Stopped, false, 0, 0));
    }
    pub fn start() -> windows_service::Result<()> {
        service_dispatcher::start(aegis_common::SERVICE_NAME, ffi_aegis_service_main)
    }
}

fn ready_before(timeout: Duration, mut check: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if check() {
            return true;
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return false;
        }
        thread::sleep(left.min(Duration::from_millis(180)));
    }
}
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--verify-ready") {
        if !ready_before(Duration::from_secs(12), || {
            aegis_common::probe_service().is_ok()
        }) {
            eprintln!(
                "Service readiness timed out. Check the Windows service and loopback port 34918."
            );
            std::process::exit(4);
        }
        println!("AEGIS local diagnostics ready");
        return;
    }
    #[cfg(windows)]
    {
        if std::env::args().any(|arg| arg == "--console") {
            // Development-only local health supervisor. Does not start an interactive host.
            let stop = Arc::new(AtomicBool::new(false));
            if let Err(e) = run_listener(stop, Arc::new(Mutex::new(ManagedPublicStatus::default())))
            {
                eprintln!("Health listener failed: {e}");
                std::process::exit(1);
            }
            return;
        }
        if let Err(e) = windows_runtime::start() {
            eprintln!("Service dispatch failure: {e}");
            std::process::exit(1);
        }
    }
    #[cfg(not(windows))]
    {
        if std::env::args().any(|arg| arg == "--console") {
            let stop = Arc::new(AtomicBool::new(false));
            if let Err(e) = run_listener(stop, Arc::new(Mutex::new(ManagedPublicStatus::default())))
            {
                eprintln!("Health listener failed: {e}");
                std::process::exit(1);
            }
        } else {
            eprintln!("AEGIS Windows service must run on Windows (use --console for a local-only development probe).");
            std::process::exit(3);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{is_health_request, is_managed_status_request, MAX_INFLIGHT_HEALTH};
    #[test]
    fn fragmented_header_classifier_is_strict() {
        assert!(is_health_request(
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        ));
        assert!(is_health_request(
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:34918\r\nConnection: close\r\n\r\n"
        ));
        assert!(is_health_request(
            b"GET /healthz HTTP/1.1\r\nHost: localhost:34918\r\nConnection: close\r\n\r\n"
        ));
        assert!(!is_health_request(
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"
        ));
        assert!(!is_health_request(
            b"GET /healthz HTTP/1.1\r\nHost: localhost.evil:34918\r\n\r\n"
        ));
        assert!(!is_health_request(
            b"GET /healthz HTTP/1.1\r\nHost: hostile.example\r\n\r\n"
        ));
        assert!(!is_health_request(
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n"
        ));
        assert!(!is_health_request(
            b"POST /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"
        ));
    }
    #[test]
    fn health_rejects_ambiguous_host_and_request_smuggling() {
        let cases: &[&[u8]] = &[
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nHost: malicious.example\r\n\r\n",
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\nGET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Test: v\x00x\r\n\r\n",
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\tX-Fold: 1\r\n\r\n",
        ];
        for request in cases {
            assert!(!is_health_request(request));
        }
        assert!(is_health_request(
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        ));
    }
    #[test]
    fn managed_status_is_exactly_local_and_read_only() {
        assert!(is_managed_status_request(
            b"GET /managed/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        ));
        assert!(!is_managed_status_request(
            b"POST /managed/status HTTP/1.1\r\nHost: localhost\r\n\r\n"
        ));
        assert!(!is_managed_status_request(
            b"GET /managed/status HTTP/1.1\r\nHost: evil.test\r\n\r\n"
        ));
    }
    #[test]
    fn health_concurrency_limit_is_small_and_fixed() {
        assert_eq!(MAX_INFLIGHT_HEALTH, 8);
    }
    #[test]
    fn release_gate_declares_not_remote_ready() {
        let h = aegis_common::HealthResponse::safe_local_only();
        assert!(h.service_running);
        assert!(!h.remote_ready);
        assert_eq!(h.active_sessions, 0);
    }

    #[test]
    fn poll_through_start_pending_and_stop_on_timeout() {
        use super::{ready_before, Duration};
        let mut attempts = 0;
        assert!(ready_before(Duration::from_secs(1), || {
            attempts += 1;
            attempts == 2
        }));
        assert_eq!(attempts, 2);
        assert!(!ready_before(Duration::ZERO, || false));
    }
}
