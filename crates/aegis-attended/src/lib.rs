//! M17 attended protocol experiment: loopback by default, isolated LAN lab opt-in.
//!
//! Real TCP integration of source-level hybrid crypto, wire protocol and host policy.
//! It does NOT implement centrally enrolled remote hosts, public listeners,
//! production LAN ingress, WebRTC, browser networking or a privileged broker.
//! The only Windows capture path requires an explicitly approved *interactive*
//! foreground user process; it will fail on lock, disconnect, UAC, or elevation.
//! Never invoke `serve_one` from the Windows service or accept an approval
//! supplied by a remote peer. This code is NOT security reviewed.

mod coordinator_api;
mod live;
mod probe;
pub mod transfer;
use aegis_wire::ScreenUpdate;
pub use coordinator_api::request_grant_loopback;
pub use live::{Conversation, RefreshFrame, Update};
pub use probe::check_local_transport;

use aegis_authorization::{GrantExpectation, ProcessLocalGrantLedger, SignedGrant};
use aegis_crypto::{accept, ClientHello, ClientPending, Context, ServerHello, SessionKeys};
use aegis_host_engine::{CaptureBackend, DesktopGuard, HostEngine, HostError, InputBackend};
pub use aegis_pairing::{pairing_verifier, personal_route};
pub const PERSONAL_HELPER: &str = "personal:v1";
pub const PERSONAL_DEVICE: &str = "personal-host-v1";
pub const PERSONAL_TENANT: &str = "local";
use aegis_pairing::{handshake_binding, pairing_proof};
use aegis_session::{Binding, Consent};
use aegis_wire::{Command, Frame, Kind, CLIENT_KEY_CONFIRM, SERVER_KEY_CONFIRM};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use p384::ecdsa::{SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use std::{
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Cryptographically random, single-use 256-bit attended support code.
/// Do not replace this with a timestamp, PID or public verifier.
pub fn new_pairing_secret() -> String {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let result = hex::encode(secret);
    secret.zeroize();
    result
}

const IO_TIMEOUT: Duration = Duration::from_secs(6);
const POLL_INTERVAL: Duration = Duration::from_millis(150);
const COMMAND_IDLE: Duration = Duration::from_secs(60);
const MAX_COMMANDS: usize = 1024;
const MAX_VIEWS: usize = 2400; // Per minute. Never count a lifetime total against the rate limit.
const MAX_PNG_BYTES: usize = 4 * 1024 * 1024;
const MAX_FRAME_BASE64: usize = MAX_PNG_BYTES.div_ceil(3) * 4;
const MAX_HANDSHAKE_BYTES: usize = 8192;
const MAX_ENCRYPTED_BYTES: usize = 7 * 1024 * 1024 + 16;

/// A strictly opt-in, controlled private-network test fixture. This is not a
/// production security boundary: RFC1918 does not imply trusted transport.
/// It exists to enable two disposable Windows hosts on an isolated lab VLAN.
/// The public pairing verifier does NOT authorize a session in M14.
/// Private lab traffic remains unaudited and MUST NOT be Internet-exposed.
fn is_private_lab_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                && !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_link_local()
                && v4 != Ipv4Addr::BROADCAST
        }
        IpAddr::V6(_) => false,
    }
}
fn check_host_network(
    bind: IpAddr,
    peer: IpAddr,
    expected_controller: Option<IpAddr>,
) -> io::Result<()> {
    match expected_controller {
        None if bind.is_loopback() && peer.is_loopback() => Ok(()),
        Some(expected)
            if is_private_lab_ip(bind) && is_private_lab_ip(expected) && peer == expected =>
        {
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private lab scope or exact controller IP mismatch",
        )),
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
fn wrap(e: impl std::fmt::Debug) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}"))
}
fn send_handshake<T: serde::Serialize>(
    socket: &mut TcpStream,
    kind: Kind,
    data: &T,
) -> io::Result<()> {
    let payload = serde_json::to_vec(data).map_err(wrap)?;
    if payload.len() > 8192 {
        return Err(invalid("handshake too large"));
    }
    Frame {
        kind,
        sequence: 0,
        payload,
    }
    .write_to(socket)
}
fn recv_handshake<T: serde::de::DeserializeOwned>(
    socket: &mut impl Read,
    kind: Kind,
) -> io::Result<T> {
    let frame = Frame::read_with_limit(socket, MAX_HANDSHAKE_BYTES)?;
    if frame.kind != kind || frame.sequence != 0 {
        return Err(invalid("unexpected handshake frame"));
    }
    serde_json::from_slice(&frame.payload).map_err(wrap)
}
fn receive_command(socket: &mut impl Read, keys: &mut SessionKeys) -> io::Result<Command> {
    receive_command_limited(socket, keys, MAX_ENCRYPTED_BYTES)
}
fn receive_command_limited(
    socket: &mut impl Read,
    keys: &mut SessionKeys,
    bound: usize,
) -> io::Result<Command> {
    let encrypted = Frame::read_with_limit(socket, bound)?;
    let clear = keys.open(&encrypted).map_err(wrap)?;
    Command::from_json(&clear)
}
fn send_command(
    socket: &mut impl std::io::Write,
    keys: &mut SessionKeys,
    command: &Command,
) -> io::Result<()> {
    let encoded = command.to_json()?;
    keys.seal(&encoded).map_err(wrap)?.write_to(socket)
}
fn confirm_host(
    socket: &mut TcpStream,
    keys: &mut SessionKeys,
    stop: &StopSignal,
    deadline: Instant,
) -> io::Result<()> {
    let confirm = checked_frame(socket, deadline, 128, || stop.check())?;
    let clear = keys.open(&confirm).map_err(wrap)?;
    if clear != CLIENT_KEY_CONFIRM {
        return Err(invalid("client key confirmation failed"));
    }
    stop.check()?;
    keys.seal(SERVER_KEY_CONFIRM)
        .map_err(wrap)?
        .write_to(socket)
}
fn confirm_client(socket: &mut TcpStream, keys: &mut SessionKeys) -> io::Result<()> {
    keys.seal(CLIENT_KEY_CONFIRM)
        .map_err(wrap)?
        .write_to(socket)?;
    let confirm = Frame::read_with_limit(socket, 128)?;
    let clear = keys.open(&confirm).map_err(wrap)?;
    if clear != SERVER_KEY_CONFIRM {
        return Err(invalid("server key confirmation failed"));
    }
    Ok(())
}
/// Locally controlled revocation. The controller cannot obtain or serialize
/// this value. The host UI owns it and may terminate the session at any time.
#[derive(Clone, Default)]
pub struct StopSignal {
    revoked: Arc<AtomicBool>,
    claimed: Arc<AtomicBool>,
    authenticated: Arc<AtomicBool>,
    ever_authenticated: Arc<AtomicBool>,
    ended_cleanly: Arc<AtomicBool>,
    live: Arc<live::LiveSession>,
    interactive_binding: Arc<std::sync::OnceLock<String>>,
    web_scope: Arc<std::sync::OnceLock<String>>,
    personal_session: Arc<std::sync::OnceLock<String>>,
}

struct SessionLifetime(StopSignal);

impl Drop for SessionLifetime {
    fn drop(&mut self) {
        self.0.authenticated.store(false, Ordering::Release);
        self.0.cancel();
    }
}
/// The wire accepts a countdown of 0..=300 or the untimed marker. For
/// longer personal authorizations advertise at most the next five minutes.
/// The full local deadline also guards capture, idle reads and transmission.
fn report_seconds(deadline: Option<Instant>, now: Instant) -> u16 {
    deadline.map_or(u16::MAX, |d| {
        d.saturating_duration_since(now)
            .min(Duration::from_secs(300))
            .as_secs_f64()
            .ceil() as u16
    })
}

impl StopSignal {
    pub fn bind_web_session(&self, id: &str, technician_key: &str) -> bool {
        self.bind_session("web", id, technician_key)
    }
    /// Set only after a local affirmative mouse and keyboard decision.
    pub fn bind_web_control(&self, id: &str, tech: &str) -> bool {
        if !self.bind_web_session(id, tech) {
            return false;
        }
        self.interactive_binding
            .set(format!("web:{id}:{tech}"))
            .is_ok()
    }
    pub fn web_control(&self) -> bool {
        self.personal_session
            .get()
            .is_some_and(|s| s.starts_with("personal:web:pointer:"))
            || self
                .web_scope
                .get()
                .is_some_and(|s| self.interactive_binding.get() == Some(s))
    }
    pub fn bind_preapproved(&self, id: &str, tech: &str) -> bool {
        self.bind_session("managed", id, tech)
    }
    pub fn bind_personal(&self) -> bool {
        if self.is_cancelled()
            || self.is_claimed()
            || self.web_scope.set(PERSONAL_HELPER.into()).is_err()
        {
            return false;
        }
        if self.is_claimed() {
            self.cancel();
            return false;
        }
        true
    }
    pub fn bind_personal_session(
        &self,
        id: &str,
        technician: &str,
        web: bool,
        pointer: bool,
    ) -> bool {
        let Ok(scope) = aegis_pairing::personal_scope(id, technician, web, pointer) else {
            return false;
        };
        if !self.is_personal()
            || self.is_claimed()
            || self.is_cancelled()
            || self.personal_session.set(scope).is_err()
        {
            return false;
        }
        if self.is_claimed() {
            self.cancel();
            return false;
        }
        true
    }
    pub fn has_personal_session(&self) -> bool {
        self.personal_session.get().is_some()
    }
    pub fn is_personal(&self) -> bool {
        self.web_scope.get().is_some_and(|s| s == PERSONAL_HELPER)
    }
    /// A paused or interrupted authenticated session requires local re-enable.
    pub fn personal_reconnect_allowed(&self) -> bool {
        self.is_personal()
            && self.is_claimed()
            && (!self.was_authenticated()
                || (self.ended_cleanly.load(Ordering::Acquire)
                    && !self.is_paused()
                    && !self.pointer_removed()))
    }
    pub fn was_authenticated(&self) -> bool {
        self.ever_authenticated.load(Ordering::Acquire)
    }
    pub fn is_preapproved(&self) -> bool {
        self.web_scope
            .get()
            .is_some_and(|x| x.starts_with("managed:"))
    }
    fn bind_session(&self, prefix: &str, id: &str, technician_key: &str) -> bool {
        let hex = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        };
        if id.len() != 32
            || technician_key.len() != 64
            || !hex(id)
            || !hex(technician_key)
            || self.is_cancelled()
            || self.is_claimed()
        {
            return false;
        }
        if self
            .web_scope
            .set(format!("{prefix}:{id}:{technician_key}"))
            .is_err()
        {
            return false;
        }
        if self.is_claimed() {
            self.cancel();
            return false;
        }
        true
    }
    pub fn is_web_session(&self) -> bool {
        self.web_scope.get().is_some()
    }

    pub fn cancel(&self) {
        self.revoked.store(true, Ordering::Release);
        self.live.chat.close();
    }
    pub fn is_cancelled(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }
    /// True from the first TCP accept, even when the peer fails authentication.
    pub fn is_claimed(&self) -> bool {
        self.claimed.load(Ordering::Acquire)
    }
    pub fn is_authenticated(&self) -> bool {
        self.authenticated.load(Ordering::Acquire) && !self.is_cancelled()
    }
    fn check(&self) -> io::Result<()> {
        if self.is_cancelled() {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local host stopped sharing",
            ))
        } else {
            Ok(())
        }
    }
}

// Abort an in-flight encrypted image if consent changes. A partial record
// cannot be used as a new image. The connection closes instead of retrying.
struct ScreenWriter<'a, W, F> {
    stream: &'a mut W,
    check: F,
}
impl<W: std::io::Write, F: FnMut() -> io::Result<()>> std::io::Write for ScreenWriter<'_, W, F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (self.check)()?;
        self.stream.write(&buf[..buf.len().min(64 * 1024)])
    }
    fn flush(&mut self) -> io::Result<()> {
        (self.check)()?;
        self.stream.flush()
    }
}

/// Keep partial frame reads intact when sockets time out. Do not retry
/// Frame::read_from after a mid-frame timeout: that would desynchronize
/// the AEAD stream and could misinterpret ciphertext as a new header.
struct GuardedReader<'a, F> {
    socket: &'a mut TcpStream,
    deadline: Instant,
    check: F,
}
impl<F: FnMut() -> io::Result<()>> Read for GuardedReader<'_, F> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            (self.check)()?;
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "session read deadline reached",
                ));
            }
            match self.socket.read(out) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                result => return result,
            }
        }
    }
}
fn checked_frame<F: FnMut() -> io::Result<()>>(
    socket: &mut TcpStream,
    deadline: Instant,
    limit: usize,
    check: F,
) -> io::Result<Frame> {
    Frame::read_with_limit(
        &mut GuardedReader {
            socket,
            deadline,
            check,
        },
        limit,
    )
}

/// Client proof is carried ONLY inside an authenticated AEAD record.
fn send_pairing_proof(
    socket: &mut TcpStream,
    keys: &mut SessionKeys,
    secret: &str,
    transcript: &[u8; 48],
) -> io::Result<()> {
    let mut proof = pairing_proof(secret, transcript).map_err(wrap)?;
    let result = (|| {
        let frame = keys.seal(&proof).map_err(wrap)?;
        frame.write_to(socket)
    })();
    proof.zeroize();
    result
}

/// Host must verify the one-time secret before it constructs or approves a
/// HostEngine. The verifier in ClientHello is a routing filter, NOT auth.
fn verify_pairing_proof(
    socket: &mut TcpStream,
    keys: &mut SessionKeys,
    permit: &LocalHostPermit,
    transcript: &[u8; 48],
    stop: &StopSignal,
) -> io::Result<()> {
    let deadline = (Instant::now() + IO_TIMEOUT).min(permit.expires);
    let encrypted = checked_frame(socket, deadline, 80, || stop.check())?;
    let mut observed = keys.open(&encrypted).map_err(wrap)?;
    let mut expected = pairing_proof(&permit.pairing_secret, transcript).map_err(wrap)?;
    let matched = observed.len() == expected.len()
        && bool::from(observed.as_slice().ct_eq(expected.as_slice()));
    expected.zeroize();
    observed.zeroize();
    if !matched {
        return Err(invalid("pairing proof rejected"));
    }
    stop.check()?;
    permit.validate(Instant::now())
}
/// Locally approved, one-use attended lab permit. Host-code possession is
/// verified with an encrypted transcript-bound proof before the engine starts.
/// Production still requires independently enrolled device and user identities.
/// This struct is deliberately not deserializable from a network message.
pub struct LocalHostPermit {
    pub tenant: String,
    pub device: String,
    pub technician: String,
    pub pairing_secret: String,
    pub consent: Consent,
    pub expires: Instant,
}
impl Drop for LocalHostPermit {
    fn drop(&mut self) {
        self.pairing_secret.zeroize();
    }
}
impl LocalHostPermit {
    pub fn validate(&self, now: Instant) -> io::Result<()> {
        if now >= self.expires
            || self.pairing_secret.len() != 64
            || !self
                .pairing_secret
                .as_bytes()
                .iter()
                .all(|b| b.is_ascii_hexdigit())
            || [
                self.tenant.as_str(),
                self.device.as_str(),
                self.technician.as_str(),
            ]
            .iter()
            .any(|s| s.is_empty() || s.len() > 128 || s.chars().any(char::is_control))
        {
            return Err(invalid("invalid or expired local permit"));
        }
        Ok(())
    }
}

/// Trusted, pinned coordinator signing authority for an attended host.
/// This can only be supplied by the local host process, never by controller
/// wire data. A verified grant additionally requires a one-use ledger and
/// cannot override local consent or OS desktop restrictions.
#[derive(Clone)]
pub struct CoordinatorGrantPolicy {
    pub coordinator_public_sec1: Vec<u8>,
    pub coordinator_key_id: String,
    pub technician_issuer: String,
    pub replay_ledger: Arc<ProcessLocalGrantLedger>,
}
impl CoordinatorGrantPolicy {
    pub fn validate(&self) -> io::Result<()> {
        VerifyingKey::from_sec1_bytes(&self.coordinator_public_sec1).map_err(wrap)?;
        if self.coordinator_key_id.is_empty()
            || self.coordinator_key_id.len() > 128
            || self.technician_issuer.is_empty()
            || self.technician_issuer.len() > 256
            || self.coordinator_key_id.chars().any(char::is_control)
            || self.technician_issuer.chars().any(char::is_control)
        {
            return Err(invalid("invalid pinned coordinator grant policy"));
        }
        Ok(())
    }
}
fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct RateWindow {
    start: Instant,
    views: usize,
    commands: usize,
}
impl RateWindow {
    fn new(start: Instant) -> Self {
        Self {
            start,
            views: 0,
            commands: 0,
        }
    }
    fn accept(&mut self, now: Instant, view: bool) -> io::Result<()> {
        if now.saturating_duration_since(self.start) >= Duration::from_secs(60) {
            *self = Self::new(now);
        }
        let (n, cap) = if view {
            (&mut self.views, MAX_VIEWS)
        } else {
            (&mut self.commands, MAX_COMMANDS)
        };
        if *n >= cap {
            return Err(invalid("command rate exceeded"));
        }
        *n += 1;
        Ok(())
    }
}
#[cfg(test)]
#[test]
fn budgets_replenish_for_long_calls() {
    let start = Instant::now();
    let mut window = RateWindow::new(start);
    for minute in 0..61 {
        let t = start + Duration::from_secs(minute * 60);
        for _ in 0..MAX_VIEWS {
            window.accept(t, true).unwrap();
        }
        for _ in 0..MAX_COMMANDS {
            window.accept(t, false).unwrap();
        }
        assert!(window.accept(t, true).is_err());
        assert!(window.accept(t, false).is_err());
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ServedSession {
    pub requests: usize,
    pub frames: usize,
    pub input_commands: usize,
}

/// Owns the capture, input, and desktop-lock guard as a single host-controlled
/// resource set. Grouping backends avoids error-prone multi-argument calls
/// without weakening consent, network scope or coordinator grant enforcement.
pub struct HostBackends<C: CaptureBackend, I: InputBackend, G: DesktopGuard> {
    capture: C,
    input: I,
    guard: G,
}

impl<C: CaptureBackend, I: InputBackend, G: DesktopGuard> HostBackends<C, I, G> {
    pub fn new(capture: C, input: I, guard: G) -> Self {
        Self {
            capture,
            input,
            guard,
        }
    }
}

/// Accepts exactly one local TCP peer. A failed/aborted attempt consumes the
/// one-time permit: the host must generate a new pairing secret and approval.
/// The default wrapper is retained for synthetic tests; interactive hosts must
/// use serve_one_with_stop to supply a visible local cancellation mechanism.
pub fn serve_one<C: CaptureBackend, I: InputBackend, G: DesktopGuard>(
    listener: &TcpListener,
    identity: &SigningKey,
    permit: LocalHostPermit,
    capture: C,
    input: I,
    guard: G,
) -> io::Result<ServedSession> {
    serve_one_with_stop(
        listener,
        identity,
        permit,
        capture,
        input,
        guard,
        StopSignal::default(),
    )
}

/// One peer per local authorization. The STOP control is held only by a
/// trusted, locally interactive host process, never by an unauthenticated
/// peer or a Session-0 service.
pub fn serve_one_with_stop<C: CaptureBackend, I: InputBackend, G: DesktopGuard>(
    listener: &TcpListener,
    identity: &SigningKey,
    permit: LocalHostPermit,
    capture: C,
    input: I,
    guard: G,
    stop: StopSignal,
) -> io::Result<ServedSession> {
    serve_one_with_network_scope(
        listener,
        identity,
        permit,
        HostBackends::new(capture, input, guard),
        stop,
        None,
        None,
    )
}

/// LAB ONLY: accept one exact RFC1918 controller on a bound RFC1918 interface.
/// Rejection is still mandatory if the caller supplies a public/wildcard IP.
/// This entry point must never be called from the installed Windows service.
pub fn serve_one_private_lab<C: CaptureBackend, I: InputBackend, G: DesktopGuard>(
    listener: &TcpListener,
    identity: &SigningKey,
    permit: LocalHostPermit,
    backends: HostBackends<C, I, G>,
    stop: StopSignal,
    expected_controller: IpAddr,
) -> io::Result<ServedSession> {
    serve_one_with_network_scope(
        listener,
        identity,
        permit,
        backends,
        stop,
        Some(expected_controller),
        None,
    )
}

/// A pinned coordinator-signed grant is REQUIRED in addition to local consent.
/// The no-authorization lab path remains separate and must not be mistaken for
/// deployment-grade enrollment or durable revocation.
pub fn serve_one_authorized<C: CaptureBackend, I: InputBackend, G: DesktopGuard>(
    listener: &TcpListener,
    identity: &SigningKey,
    permit: LocalHostPermit,
    backends: HostBackends<C, I, G>,
    stop: StopSignal,
    grant_policy: CoordinatorGrantPolicy,
) -> io::Result<ServedSession> {
    serve_one_with_network_scope(
        listener,
        identity,
        permit,
        backends,
        stop,
        None,
        Some(grant_policy),
    )
}

/// Explicit isolated-LAN authorized laboratory path; never use on public networks.
pub fn serve_one_private_lab_authorized<C: CaptureBackend, I: InputBackend, G: DesktopGuard>(
    listener: &TcpListener,
    identity: &SigningKey,
    permit: LocalHostPermit,
    backends: HostBackends<C, I, G>,
    stop: StopSignal,
    expected_controller: IpAddr,
    grant_policy: CoordinatorGrantPolicy,
) -> io::Result<ServedSession> {
    serve_one_with_network_scope(
        listener,
        identity,
        permit,
        backends,
        stop,
        Some(expected_controller),
        Some(grant_policy),
    )
}

/// M25 engineering attended LAN: one RFC1918 peer, one locally approved
/// pairing attempt, explicit user-session STOP. Never installed as Session-0
/// unattended listener and never accepts non-private/wildcard bind addresses.
/// A production client must additionally require centrally issued identity-
/// bound grants and persistent revocation; this is foreground-only testing.
pub fn serve_one_attended_private_lan<C: CaptureBackend, I: InputBackend, G: DesktopGuard>(
    listener: &TcpListener,
    identity: &SigningKey,
    permit: LocalHostPermit,
    backends: HostBackends<C, I, G>,
    stop: StopSignal,
) -> io::Result<ServedSession> {
    serve_one_with_private_scope(
        listener,
        identity,
        permit,
        backends,
        stop,
        (None, true),
        None,
    )
}

fn serve_one_with_network_scope<C: CaptureBackend, I: InputBackend, G: DesktopGuard>(
    listener: &TcpListener,
    identity: &SigningKey,
    permit: LocalHostPermit,
    backends: HostBackends<C, I, G>,
    stop: StopSignal,
    expected_controller: Option<IpAddr>,
    grant_policy: Option<CoordinatorGrantPolicy>,
) -> io::Result<ServedSession> {
    serve_one_with_private_scope(
        listener,
        identity,
        permit,
        backends,
        stop,
        (expected_controller, false),
        grant_policy,
    )
}

/// Internal policy flag is deliberately outside the existing approved lab
/// wrapper signature: default loopback/exact-peer behavior is unchanged.
fn serve_one_with_private_scope<C: CaptureBackend, I: InputBackend, G: DesktopGuard>(
    listener: &TcpListener,
    identity: &SigningKey,
    permit: LocalHostPermit,
    backends: HostBackends<C, I, G>,
    stop: StopSignal,
    network_scope: (Option<IpAddr>, bool),
    grant_policy: Option<CoordinatorGrantPolicy>,
) -> io::Result<ServedSession> {
    let _lifetime = SessionLifetime(stop.clone());
    let (expected_controller, private_any) = network_scope;
    permit.validate(Instant::now())?;
    if let Some(policy) = &grant_policy {
        policy.validate()?;
    }
    let bind = listener.local_addr()?.ip();
    if private_any {
        if !is_private_lab_ip(bind) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "attended LAN requires an explicit RFC1918 bind interface",
            ));
        }
    } else {
        check_host_network(
            bind,
            expected_controller.unwrap_or(bind),
            expected_controller,
        )?;
    }
    // Bound the *pending* waiting period too; a stopped host must not remain
    // blocked in accept() forever, and stale codes must never resurrect later.
    let pending = listener.try_clone()?;
    pending.set_nonblocking(true)?;
    let (mut socket, peer) = loop {
        stop.check()?;
        permit.validate(Instant::now())?;
        if !backends.guard.normal_interactive_desktop() {
            return Err(invalid(
                "desktop locked or unavailable while waiting for approval",
            ));
        }
        match pending.accept() {
            Ok(value) => break value,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL_INTERVAL),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    };
    stop.claimed.store(true, Ordering::Release);
    if private_any {
        if !is_private_lab_ip(peer.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "attended LAN rejected non-private controller",
            ));
        }
    } else {
        check_host_network(bind, peer.ip(), expected_controller)?;
    }
    socket.set_nonblocking(false)?;
    socket.set_nodelay(true)?;
    socket.set_read_timeout(Some(POLL_INTERVAL))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    let handshake_deadline = Instant::now() + IO_TIMEOUT;
    let client: ClientHello = {
        let mut guarded = GuardedReader {
            socket: &mut socket,
            deadline: handshake_deadline.min(permit.expires),
            check: || stop.check(),
        };
        recv_handshake(&mut guarded, Kind::ClientHello)?
    };
    let c = &client.context;
    let expected_verifier = if stop.is_personal() {
        if !(private_any || cfg!(test) && bind.is_loopback())
            || permit.tenant != PERSONAL_TENANT
            || permit.device != PERSONAL_DEVICE
            || permit.technician != PERSONAL_HELPER
            || grant_policy.is_some()
        {
            return Err(invalid("invalid personal access scope"));
        }
        personal_route(identity.verifying_key().to_encoded_point(false).as_bytes())
    } else {
        pairing_verifier(&permit.pairing_secret)
    };
    let web = stop.personal_session.get().or_else(|| stop.web_scope.get());
    if (web.is_some() && grant_policy.is_some())
        || c.tenant != permit.tenant
        || c.endpoint != permit.device
        || c.technician != *web.unwrap_or(&permit.technician)
        || c.grant_id.len() != 96
        || !bool::from(c.grant_id.as_bytes().ct_eq(expected_verifier.as_bytes()))
    {
        return Err(invalid("pairing or scope mismatch"));
    }
    permit.validate(Instant::now())?;
    let (server, mut keys) = accept(&client, identity).map_err(wrap)?;
    send_handshake(&mut socket, Kind::ServerHello, &server)?;
    confirm_host(
        &mut socket,
        &mut keys,
        &stop,
        (Instant::now() + IO_TIMEOUT).min(permit.expires),
    )?;
    // A visible public grant_id is NOT sufficient. Only a controller that
    // knows the original code can produce this fresh, transcript-bound proof.
    let transcript = handshake_binding(&client, &server).map_err(wrap)?;
    verify_pairing_proof(&mut socket, &mut keys, &permit, &transcript, &stop)?;

    // Signed authorizations arrive exclusively inside the encrypted session,
    // AFTER fresh host-pin handshake and proof of possession, BEFORE local
    // approval, capture or input. A missing grant is a hard denial.
    let grant_deadline = if let Some(policy) = &grant_policy {
        let deadline = (Instant::now() + IO_TIMEOUT).min(permit.expires);
        let command = {
            let mut guarded = GuardedReader {
                socket: &mut socket,
                deadline,
                check: || stop.check(),
            };
            receive_command_limited(&mut guarded, &mut keys, 12 * 1024)?
        };
        let json = match command {
            Command::AuthorizationGrant { signed_grant_json } => signed_grant_json,
            _ => return Err(invalid("coordinator grant required before host approval")),
        };
        let signed: SignedGrant = serde_json::from_str(&json).map_err(wrap)?;
        let hello_bytes = serde_json::to_vec(&client).map_err(wrap)?;
        let host_public = identity.verifying_key().to_encoded_point(false);
        let now = unix_seconds();
        let expected = GrantExpectation {
            coordinator_public_sec1: &policy.coordinator_public_sec1,
            coordinator_key_id: &policy.coordinator_key_id,
            tenant: &c.tenant,
            device: &c.endpoint,
            device_public_sec1: host_public.as_bytes(),
            technician_issuer: &policy.technician_issuer,
            technician_subject: &c.technician,
            client_hello_bytes: &hello_bytes,
            pairing_verifier: &c.grant_id,
            requires_control: permit.consent == Consent::ViewAndControl,
            now_unix: now,
        };
        let verified = policy
            .replay_ledger
            .verify_and_consume(&signed, &expected)
            .map_err(wrap)?;
        Some(Instant::now() + Duration::from_secs(verified.expires_unix() - now))
    } else if stop.is_personal() {
        Some(permit.expires)
    } else {
        None
    };

    permit.validate(Instant::now())?;
    let binding = Binding {
        tenant: c.tenant.clone(),
        device: c.endpoint.clone(),
        technician: c.technician.clone(),
        handshake: hex::encode(transcript),
    };
    stop.check()?;
    let now = Instant::now();
    let HostBackends {
        capture,
        input,
        guard,
    } = backends;
    let mut host =
        HostEngine::with_expiry(binding, capture, input, guard, grant_deadline).map_err(wrap)?;
    // A genuine locally originated choice, never a wire command.
    let interactive = stop.web_control()
        && web.is_some()
        && grant_policy.is_none()
        && (!stop.is_personal() || permit.consent == Consent::ViewAndControl);
    let effective = if interactive {
        Consent::ViewAndControl
    } else {
        permit.consent
    };
    host.approve_from_local_ui(now, effective).map_err(wrap)?;
    let ready = match effective {
        Consent::ViewOnly => "approved:view_only",
        Consent::ViewAndControl => "approved:view_and_control",
    };
    stop.check()?;
    send_command(
        &mut socket,
        &mut keys,
        &Command::Status {
            state: ready.into(),
        },
    )?;

    stop.ever_authenticated.store(true, Ordering::Release);
    stop.authenticated.store(true, Ordering::Release);
    // Pairing expiry prevents NEW admission, not continuation of a session
    // whose key-confirmation and explicit host consent already succeeded.
    // An externally signed grant keeps its own hard expiry. Foreground
    // one-time sessions have no wall clock limit. Personal sessions expire. The I/O watchdog restarts per command.
    if let Some(d) = grant_deadline {
        let _ = stop.live.deadline.set(d);
    }
    let _ = stop.live.started.set(now);
    let mut result = ServedSession::default();
    let mut budget = RateWindow::new(now);
    // Preserve the original response to a single M30 ping. M31 clients send
    // a second authenticated ping and echo the advertised option on Refresh.
    let mut pings = 0_u8;
    let mut allow_chunk = false;
    let mut revision = stop.revision();
    while grant_deadline.is_none_or(|d| Instant::now() < d) {
        let idle = Instant::now() + COMMAND_IDLE;
        let deadline = grant_deadline.map_or(idle, |d| d.min(idle));
        let command = {
            // A local STOP or console lock revokes the session even while the
            // remote controller is inactive. The 150 ms socket polling does
            // not discard a partially received frame.
            let mut monitored = GuardedReader {
                socket: &mut socket,
                deadline,
                check: || {
                    stop.check()?;
                    host.check_active(Instant::now()).map_err(wrap)
                },
            };
            // Larger requests are possible only after a negotiated pause reply.
            // Use the previous reply to handle an in-flight chunk during resume.
            if allow_chunk {
                receive_command_limited(
                    &mut monitored,
                    &mut keys,
                    if stop.live.chat.exchange() && stop.live.chat.files().fast() {
                        aegis_wire::stream::FAST_BLOCK_BYTES.div_ceil(3) * 4 + 4096
                    } else if stop.live.chat.exchange() {
                        192 * 1024
                    } else {
                        48 * 1024
                    },
                )
            } else {
                receive_command_limited(&mut monitored, &mut keys, 4096)
            }
        };
        let command = match command {
            Ok(cmd) => cmd,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ) =>
            {
                break
            }
            Err(e) => {
                host.revoke();
                return Err(e);
            }
        };
        stop.check()?;
        host.check_active(Instant::now()).map_err(wrap)?;
        budget.accept(
            Instant::now(),
            matches!(command, Command::Refresh { .. } | Command::ViewFrame),
        )?;
        result.requests = result.requests.saturating_add(1);
        let can_exchange = (stop.is_personal()
            || web.is_some_and(|scope| scope.starts_with("web:")))
            && pings >= 3
            && grant_policy.is_none();
        if web.is_some() && matches!(&command, Command::Text { .. } | Command::ViewFrame) {
            return Err(invalid("operation unavailable in web sessions"));
        }
        if let Command::Refresh { tools: Some(t), .. } = &command {
            if (t.exchange && !can_exchange)
                || (web.is_some()
                    && (t.parcel.is_some() || t.clipboard.is_some())
                    && !(can_exchange && t.exchange && stop.live.chat.exchange()))
            {
                return Err(invalid("exchange not negotiated"));
            }
            if can_exchange && t.exchange {
                stop.live.chat.enable_exchange();
            }
        }
        match command {
            Command::Ping => {
                pings = pings.saturating_add(1);
                let state = if pings >= 4 && interactive {
                    "alive:attended_lab:screen_v1:tools_v1:regions_v1:input_v2"
                } else if pings >= 3 {
                    aegis_wire::REGIONS_CAPABILITY
                } else if pings >= 2 {
                    aegis_wire::TOOLS_CAPABILITY
                } else {
                    aegis_wire::UPDATES_CAPABILITY
                };
                send_command(
                    &mut socket,
                    &mut keys,
                    &Command::Status {
                        state: state.into(),
                    },
                )?;
            }
            Command::Refresh { after, note, tools } => {
                if pings >= 2 && tools.is_some() {
                    stop.live.chat.enable_tools();
                }
                // Require an authenticated explicit echo. Earlier clients only
                // ask for a single rectangle and keep the original wire format.
                if pings >= 3 && tools.as_ref().is_some_and(|t| t.regions) {
                    stop.live.chat.enable_regions();
                }
                stop.live.chat.accept(note);
                let at_start = stop.revision();
                stop.live
                    .chat
                    .receive_tools(tools, at_start % 2 == 1, Some(at_start))?;
                // Only the locally bound, proof-verified session controls auto-receipt.
                // Never infer permission from a remote parcel, a cached password or an account login.
                if can_exchange
                    && stop.is_personal()
                    && stop.is_authenticated()
                    && stop.live.chat.exchange()
                    && at_start == stop.revision()
                    && at_start.is_multiple_of(2)
                {
                    stop.live.chat.files().accept_personal_offer();
                }
                if at_start != revision {
                    host.clear_baseline();
                    revision = at_start;
                }
                let mut delivered = None;
                let mut screen = ScreenUpdate::Paused;
                if !stop.is_paused() {
                    let (index, damage) = host
                        .capture_regions(Instant::now(), after, stop.live.chat.supports_regions())
                        .map_err(wrap)?;
                    let (width, height) = (damage.width, damage.height);
                    let mut parts = damage.regions;
                    screen = match parts.len() {
                        0 => ScreenUpdate::Unchanged { base: after, index },
                        1 => {
                            let part = parts.pop().ok_or_else(|| invalid("missing region"))?;
                            ScreenUpdate::Image {
                                base: if part.rect == [0, 0, width, height] {
                                    0
                                } else {
                                    after
                                },
                                index,
                                width,
                                height,
                                rect: part.rect,
                                data_base64: B64.encode(part.bytes),
                            }
                        }
                        _ => ScreenUpdate::Regions {
                            base: after,
                            index,
                            width,
                            height,
                            parts: parts
                                .into_iter()
                                .map(|p| aegis_wire::Region {
                                    rect: p.rect,
                                    data_base64: B64.encode(p.bytes),
                                })
                                .collect(),
                        },
                    };
                    delivered = Some(index);
                }
                stop.check()?;
                host.check_active(Instant::now()).map_err(wrap)?;
                if stop.revision() != at_start || stop.is_paused() {
                    host.clear_baseline();
                    screen = ScreenUpdate::Paused;
                    delivered = None;
                }
                let pointer = delivered.is_some()
                    && !stop.pointer_removed()
                    && effective == Consent::ViewAndControl;
                let seconds_left = report_seconds(grant_deadline, Instant::now());
                let send_revision = stop.revision();
                let transmitting = delivered.is_some();
                allow_chunk =
                    (!transmitting && stop.live.chat.supports_tools()) || stop.live.chat.exchange();
                let mut guarded = ScreenWriter {
                    stream: &mut socket,
                    check: || {
                        stop.check()?;
                        if transmitting
                            && (stop.is_paused()
                                || stop.revision() != send_revision
                                || send_revision != at_start)
                        {
                            return Err(invalid("sharing paused during transmission"));
                        }
                        if Instant::now() >= deadline {
                            return Err(invalid("session expired during transmission"));
                        }
                        Ok(())
                    },
                };
                send_command(
                    &mut guarded,
                    &mut keys,
                    &Command::Report {
                        screen,
                        note: stop.live.chat.next(),
                        tools: stop.live.chat.next_tools(!transmitting).map(|mut t| {
                            t.exchange = can_exchange;
                            t
                        }),
                        pointer,
                        seconds_left,
                    },
                )?;
                stop.check()?;
                if let Some(index) = delivered {
                    host.confirm_encrypted_delivery(Instant::now(), index)
                        .map_err(wrap)?;
                    result.frames = result.frames.saturating_add(1);
                }
            }
            Command::ViewFrame => {
                // Legacy viewers cannot display a privacy screen. Close on a pause.
                let start = stop.revision();
                if start != 0 {
                    return Err(invalid("sharing paused by host"));
                }
                let frame = match host.capture_view(Instant::now()) {
                    Ok(f) => f,
                    Err(_) => {
                        host.revoke();
                        return Err(invalid("view no longer authorized"));
                    }
                };
                let encoded = B64.encode(&frame.png);
                if encoded.len() > MAX_FRAME_BASE64 {
                    host.revoke();
                    return Err(invalid("frame too large"));
                }
                stop.check()?;
                host.check_active(Instant::now()).map_err(wrap)?;
                if stop.revision() != start {
                    return Err(invalid("sharing paused by host"));
                }
                send_command(
                    &mut socket,
                    &mut keys,
                    &Command::Frame {
                        width: frame.width,
                        height: frame.height,
                        frame_index: frame.index,
                        format: "png".into(),
                        data_base64: encoded,
                    },
                )?;
                stop.check()?;
                host.confirm_encrypted_delivery(Instant::now(), frame.index)
                    .map_err(wrap)?;
                result.frames = result.frames.saturating_add(1);
            }
            cmd @ (Command::Pointer { .. }
            | Command::DesktopInput { .. }
            | Command::Click { .. }
            | Command::Text { .. }) => {
                stop.check()?;
                // Keep legacy grants pointer-only. New input needs local consent and negotiation.
                if stop.pointer_removed()
                    || stop.is_paused()
                    || (matches!(cmd, Command::DesktopInput { .. }) && (!interactive || pings < 4))
                    || (private_any && matches!(cmd, Command::Text { .. }))
                {
                    send_command(
                        &mut socket,
                        &mut keys,
                        &Command::Error {
                            code: "not_authorized".into(),
                        },
                    )?;
                    continue;
                }
                match host.apply_input(Instant::now(), &cmd) {
                    Ok(()) => {
                        result.input_commands = result.input_commands.saturating_add(1);
                        send_command(
                            &mut socket,
                            &mut keys,
                            &Command::Status {
                                state: "input_applied".into(),
                            },
                        )?;
                    }
                    Err(_) => {
                        send_command(
                            &mut socket,
                            &mut keys,
                            &Command::Error {
                                code: "not_authorized".into(),
                            },
                        )?;
                    }
                }
            }
            Command::Stop => {
                host.revoke();
                send_command(
                    &mut socket,
                    &mut keys,
                    &Command::Status {
                        state: "ended".into(),
                    },
                )?;
                break;
            }
            _ => {
                host.revoke();
                return Err(invalid("controller sent forbidden command"));
            }
        }
    }
    host.revoke();
    stop.ended_cleanly.store(true, Ordering::Release);
    Ok(result)
}

/// M57 experimental inner-channel request tag. The Host obtains this tag
/// independently from its TLS-authenticated managed-request approval. The
/// ClientHello carries the exact tag inside the existing Host-signed E2EE
/// Context and HKDF transcript; a mismatched tag aborts before capture/input.
/// This is NOT itself a signed HUB capability or an unattended grant.
pub fn valid_managed_inner_tag(tag: &str, scope: &str) -> bool {
    let pieces: Vec<_> = tag.split(':').collect();
    pieces.len() == 4
        && pieces[0] == "m57"
        && pieces[1] == scope
        && matches!(scope, "view" | "pointer")
        && pieces[2].len() == 16
        && pieces[2].bytes().all(|b| b.is_ascii_digit())
        && pieces[3].len() == 64
        && pieces[3]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub struct ClientOptions {
    pub address: SocketAddr,
    pub context: Context,
    pub host_identity_sec1: Vec<u8>,
    /// Raw one-use secret: it never appears in the plaintext ClientHello.
    pub pairing_secret: String,
}
impl Drop for ClientOptions {
    fn drop(&mut self) {
        self.pairing_secret.zeroize();
    }
}
impl ClientOptions {
    fn validate(&self, private_lab: bool) -> io::Result<()> {
        if private_lab {
            if !is_private_lab_ip(self.address.ip()) {
                return Err(invalid("private lab requires explicit RFC1918 endpoint"));
            }
        } else if !self.address.ip().is_loopback() {
            return Err(invalid("nonloopback client forbidden"));
        }
        self.context.validate().map_err(wrap)?;
        let route = if self.context.technician.starts_with("personal:full:") {
            if private_lab
                || self.context.tenant != PERSONAL_TENANT
                || self.context.endpoint != PERSONAL_DEVICE
            {
                return Err(invalid("invalid personal relay scope"));
            }
            personal_route(&self.host_identity_sec1)
        } else if self.context.technician == PERSONAL_HELPER {
            if !(private_lab || cfg!(test) && self.address.ip().is_loopback())
                || self.context.tenant != PERSONAL_TENANT
                || self.context.endpoint != PERSONAL_DEVICE
            {
                return Err(invalid("invalid personal access scope"));
            }
            personal_route(&self.host_identity_sec1)
        } else {
            pairing_verifier(&self.pairing_secret)
        };
        if self.context.grant_id.len() != 96
            || self.host_identity_sec1.len() != 97
            || self.host_identity_sec1.first() != Some(&4)
            || self.pairing_secret.len() != 64
            || !self.pairing_secret.bytes().all(|b| b.is_ascii_hexdigit())
            || !bool::from(self.context.grant_id.as_bytes().ct_eq(route.as_bytes()))
        {
            return Err(invalid("invalid host pin or one-time pairing code"));
        }
        Ok(())
    }
}
/// Reusable client; caller can send only typed, encrypted commands.
/// A real desktop viewer must own the resulting authenticated session and
/// never issue control commands without host-approved mode and recent frame.
pub struct AttendedClient {
    stream: TcpStream,
    keys: SessionKeys,
    mode: Consent,
    last_frame: u64,
    next_input: u64,
    live: Conversation,
    personal: bool,
    need_full: bool,
}
impl AttendedClient {
    pub fn connect(options: ClientOptions) -> io::Result<Self> {
        Self::connect_scoped(options, false)
    }
    /// Explicit experimental connection for a controlled isolated RFC1918
    /// lab. Production MUST replace this experimental pairing proof with
    /// identity-bound, persistent coordinator authorization.
    pub fn connect_private_lab(options: ClientOptions) -> io::Result<Self> {
        Self::connect_scoped(options, true)
    }
    /// Coordinator-granted connection; a caller may retrieve the signed grant
    /// using an authenticated coordinator HTTP client. The request callback
    /// receives the *exact* fresh hello that is sent to the host.
    pub fn connect_authorized<F>(options: ClientOptions, request_grant: F) -> io::Result<Self>
    where
        F: FnOnce(&ClientHello) -> io::Result<SignedGrant>,
    {
        Self::connect_scoped_authorized(options, false, Some(request_grant))
    }
    pub fn connect_private_lab_authorized<F>(
        options: ClientOptions,
        request_grant: F,
    ) -> io::Result<Self>
    where
        F: FnOnce(&ClientHello) -> io::Result<SignedGrant>,
    {
        Self::connect_scoped_authorized(options, true, Some(request_grant))
    }
    fn connect_scoped(options: ClientOptions, private_lab: bool) -> io::Result<Self> {
        Self::connect_scoped_authorized::<fn(&ClientHello) -> io::Result<SignedGrant>>(
            options,
            private_lab,
            None,
        )
    }
    fn connect_scoped_authorized<F>(
        mut options: ClientOptions,
        private_lab: bool,
        request_grant: Option<F>,
    ) -> io::Result<Self>
    where
        F: FnOnce(&ClientHello) -> io::Result<SignedGrant>,
    {
        options.validate(private_lab)?;
        let pending = ClientPending::new(options.context.clone()).map_err(wrap)?;
        let hello = pending.hello().clone();
        // Issuance request uses a full fresh client hello, NEVER a name-only
        // session or a reused verifier. No grant is emitted until host-verified
        // handshake and local code possession checks succeed.
        let signed = request_grant.map(|request| request(&hello)).transpose()?;
        let mut stream = TcpStream::connect_timeout(&options.address, IO_TIMEOUT)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        send_handshake(&mut stream, Kind::ClientHello, &hello)?;
        let server: ServerHello = recv_handshake(&mut stream, Kind::ServerHello)?;
        let mut keys = pending
            .finish(&server, &options.host_identity_sec1)
            .map_err(wrap)?;
        confirm_client(&mut stream, &mut keys)?;
        let transcript = handshake_binding(&hello, &server).map_err(wrap)?;
        send_pairing_proof(&mut stream, &mut keys, &options.pairing_secret, &transcript)?;
        options.pairing_secret.zeroize();
        // Derived from our validated, pinned options. A peer cannot request
        // automatic delivery by setting a capability bit in a reply.
        let personal = signed.is_none()
            && (options.context.technician == PERSONAL_HELPER
                || options.context.technician.starts_with("personal:full:"));
        if let Some(grant) = signed {
            let signed_grant_json = serde_json::to_string(&grant).map_err(wrap)?;
            send_command(
                &mut stream,
                &mut keys,
                &Command::AuthorizationGrant { signed_grant_json },
            )?;
        }
        let ready = receive_command(&mut stream, &mut keys)?;
        let mode = match ready {
            Command::Status { ref state } if state == "approved:view_only" => Consent::ViewOnly,
            Command::Status { ref state } if state == "approved:view_and_control" => {
                Consent::ViewAndControl
            }
            _ => return Err(invalid("host did not approve the session")),
        };
        Ok(Self {
            stream,
            keys,
            mode,
            last_frame: 0,
            next_input: 1,
            live: Conversation::default(),
            personal,
            need_full: true,
        })
    }
    pub fn mode(&self) -> Consent {
        self.mode
    }
    /// Last authenticated frame received by this controller connection.
    pub fn last_frame_index(&self) -> u64 {
        self.last_frame
    }
    pub fn request(&mut self, command: Command) -> io::Result<Command> {
        // Only request operations this client is authorized to invoke.
        if matches!(
            command,
            Command::Frame { .. }
                | Command::Report { .. }
                | Command::Error { .. }
                | Command::Status { .. }
                | Command::AuthorizationGrant { .. }
        ) {
            return Err(invalid("server-only command"));
        }
        if matches!(
            command,
            Command::DesktopInput { .. }
                | Command::Pointer { .. }
                | Command::Click { .. }
                | Command::Text { .. }
        ) && self.mode != Consent::ViewAndControl
        {
            return Err(invalid("client not approved for input"));
        }
        send_command(&mut self.stream, &mut self.keys, &command)?;
        let reply = receive_command(&mut self.stream, &mut self.keys)?;
        if let Command::Frame { frame_index, .. } = &reply {
            if *frame_index <= self.last_frame {
                return Err(invalid("stale or repeated remote image index"));
            }
            self.last_frame = *frame_index;
        }
        Ok(reply)
    }
    pub fn view(&mut self) -> io::Result<(u32, u32, Vec<u8>)> {
        match self.request(Command::ViewFrame)? {
            Command::Frame {
                width,
                height,
                data_base64,
                ..
            } => {
                let bytes = B64.decode(data_base64).map_err(wrap)?;
                if bytes.len() > MAX_PNG_BYTES || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                    return Err(invalid("invalid PNG frame"));
                }
                Ok((width, height, bytes))
            }
            _ => Err(invalid("host did not send a frame")),
        }
    }
    /// Send a screen-positioned click only while a host-approved control
    /// session has an authenticated recent frame. View-only never issues input.
    pub fn click_at(&mut self, x: i32, y: i32, right: bool) -> io::Result<bool> {
        self.click_at_frame(x, y, right, self.last_frame)
    }
    /// Controller clicks must reference the precise *displayed* frame, not
    /// a newer authenticated frame that has not reached the GUI renderer.
    /// The host independently enforces the short frame age and consent.
    pub fn click_at_frame(
        &mut self,
        x: i32,
        y: i32,
        right: bool,
        displayed_frame: u64,
    ) -> io::Result<bool> {
        if self.mode != Consent::ViewAndControl
            || displayed_frame == 0
            || displayed_frame > self.last_frame
        {
            return Ok(false);
        }
        let frame = displayed_frame;
        let pointer = Command::Pointer {
            x,
            y,
            frame_index: frame,
            input_index: self.next_input,
            generation: 1,
        };
        self.next_input = self
            .next_input
            .checked_add(1)
            .ok_or_else(|| invalid("input counter exhausted"))?;
        if !matches!(self.request(pointer)?, Command::Status {state} if state=="input_applied") {
            return Ok(false);
        }
        let click = Command::Click {
            button: if right { "right" } else { "left" }.into(),
            frame_index: frame,
            input_index: self.next_input,
            generation: 1,
        };
        self.next_input = self
            .next_input
            .checked_add(1)
            .ok_or_else(|| invalid("input counter exhausted"))?;
        Ok(matches!(self.request(click)?, Command::Status {state} if state=="input_applied"))
    }
    pub fn click_for_test(&mut self) -> io::Result<bool> {
        if self.mode != Consent::ViewAndControl || self.last_frame == 0 {
            return Ok(false);
        }
        // This test command is never issued automatically by the UI.
        let cmd = Command::Click {
            button: "left".into(),
            frame_index: self.last_frame,
            input_index: self.next_input,
            generation: 1,
        };
        self.next_input += 1;
        Ok(matches!(self.request(cmd)?,Command::Status{state} if state=="input_applied"))
    }
    pub fn disconnect(&mut self) -> io::Result<()> {
        let _ = self.request(Command::Stop)?;
        Ok(())
    }
}

/// A 1x1 test PNG, never a captured screen. Used for Linux and CI fixtures.
pub const SYNTHETIC_PNG_BASE64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGMQScoCAAFuAOETaGQ9AAAAAElFTkSuQmCC";
pub struct SyntheticCapture;
impl CaptureBackend for SyntheticCapture {
    fn capture_png(&mut self) -> Result<(u32, u32, Vec<u8>), HostError> {
        Ok((
            1,
            1,
            B64.decode(SYNTHETIC_PNG_BASE64)
                .map_err(|_| HostError::CaptureFailure)?,
        ))
    }
}
pub struct NoInput;
impl InputBackend for NoInput {
    fn apply(&mut self, _: &Command) -> Result<(), HostError> {
        Err(HostError::InputFailure)
    }
}
pub struct SyntheticDesktop;
impl DesktopGuard for SyntheticDesktop {
    fn normal_interactive_desktop(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write; // Required only by segmented-TCP tests.
    use std::{
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        thread,
    };
    #[test]
    fn interactive_consent_is_exclusive_and_scoped() {
        let key = "a".repeat(64);
        let id = "1".repeat(32);
        let view = StopSignal::default();
        assert!(view.bind_web_session(&id, &key));
        assert!(!view.bind_web_control(&id, &key) && !view.web_control());
        let allowed = StopSignal::default();
        assert!(allowed.bind_web_control(&id, &key));
        assert!(allowed.web_control() && !allowed.bind_preapproved(&id, &key));
        let managed = StopSignal::default();
        assert!(managed.bind_preapproved(&id, &key));
        assert!(!managed.web_control() && !managed.bind_web_control(&id, &key));
        for web in [true, false] {
            for pointer in [true, false] {
                let p = StopSignal::default();
                assert!(p.bind_personal());
                assert!(p.bind_personal_session(&id, &key, web, pointer));
                assert_eq!(p.web_control(), web && pointer);
            }
        }
    }
    #[test]
    fn web_scope_one_shot() {
        let t = StopSignal::default();
        let id = "5".repeat(32);
        let key = "a".repeat(64);
        assert!(!t.bind_web_session("", &key));
        assert!(t.bind_web_session(&id, &key));
        assert!(!t.bind_web_session(&id, &"b".repeat(64)));
        assert!(t.is_web_session());
        let s = StopSignal::default();
        s.cancel();
        assert!(!s.bind_web_session(&id, &key));
    }
    /// Real Base64 encoding verifies the ceiling calculation at every small
    /// 3-byte boundary. In production the bounded 4 MiB PNG cap is unchanged.
    #[test]
    fn transfer_rechecks_consent_between_chunks() {
        let mut bytes = Vec::new();
        let mut calls = 0;
        let mut writer = ScreenWriter {
            stream: &mut bytes,
            check: || {
                calls += 1;
                if calls == 1 {
                    Ok(())
                } else {
                    Err(invalid("paused"))
                }
            },
        };
        assert!(writer.write_all(&vec![7; 128 * 1024]).is_err());
        assert_eq!(bytes.len(), 64 * 1024);
    }
    #[test]
    fn padded_base64_capacity_matches_encoded_lengths() {
        for size in 0usize..=64 {
            let bytes = vec![0u8; size];
            let encoded = base64::Engine::encode(&B64, bytes);
            assert_eq!(encoded.len(), size.div_ceil(3) * 4);
        }
    }

    struct CountInput(Arc<AtomicUsize>);
    impl InputBackend for CountInput {
        fn apply(&mut self, _: &Command) -> Result<(), HostError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }
    fn run_case(
        mode: Consent,
        wrong: bool,
        click: bool,
    ) -> (io::Result<ServedSession>, io::Result<bool>, usize) {
        run_protocol(mode, wrong, click, false)
    }
    fn run_protocol(
        mode: Consent,
        use_wrong_code: bool,
        attempt_click: bool,
        personal: bool,
    ) -> (io::Result<ServedSession>, io::Result<bool>, usize) {
        scoped_protocol(mode, use_wrong_code, attempt_click, personal, false)
    }
    fn scoped_protocol(
        mode: Consent,
        use_wrong_code: bool,
        attempt_click: bool,
        personal: bool,
        hub: bool,
    ) -> (io::Result<ServedSession>, io::Result<bool>, usize) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let identity = SigningKey::random(&mut OsRng);
        let pin = identity
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let secret = new_pairing_secret();
        let permit = LocalHostPermit {
            tenant: if personal { PERSONAL_TENANT } else { "unit" }.into(),
            device: if personal { PERSONAL_DEVICE } else { "host" }.into(),
            technician: if personal { PERSONAL_HELPER } else { "tech" }.into(),
            pairing_secret: secret.clone(),
            consent: mode,
            expires: Instant::now() + Duration::from_secs(if personal { 3600 } else { 30 }),
        };
        let input = Arc::new(AtomicUsize::new(0));
        let count = input.clone();
        let observed = StopSignal::default();
        if personal {
            assert!(observed.bind_personal());
            if hub {
                assert!(observed.bind_personal_session(
                    &"a".repeat(32),
                    &"b".repeat(64),
                    false,
                    false
                ));
                assert!(!observed.bind_personal_session(
                    &"a".repeat(32),
                    &"b".repeat(64),
                    false,
                    false
                ));
            }
        }
        let signal = observed.clone();
        let thread = thread::spawn(move || {
            serve_one_with_stop(
                &listener,
                &identity,
                permit,
                SyntheticCapture,
                CountInput(input),
                SyntheticDesktop,
                signal,
            )
        });
        let candidate = if use_wrong_code {
            "00".repeat(32)
        } else {
            secret
        };
        let context = Context {
            tenant: if personal { PERSONAL_TENANT } else { "unit" }.into(),
            endpoint: if personal { PERSONAL_DEVICE } else { "host" }.into(),
            technician: if hub {
                aegis_pairing::personal_scope(&"a".repeat(32), &"b".repeat(64), false, false)
                    .unwrap()
            } else if personal {
                PERSONAL_HELPER.into()
            } else {
                "tech".into()
            },
            grant_id: if personal {
                personal_route(&pin)
            } else {
                pairing_verifier(&candidate)
            },
        };
        let client = AttendedClient::connect(ClientOptions {
            address,
            context,
            host_identity_sec1: pin,
            pairing_secret: candidate,
        });
        let client_result = match client {
            Ok(mut client) => {
                assert!(matches!(
                    client.request(Command::Ping),
                    Ok(Command::Status { .. })
                ));
                assert!(observed.is_claimed());
                assert!(observed.is_authenticated());
                if personal {
                    assert!(client.negotiate_updates().unwrap());
                    let update = client.refresh().unwrap();
                    assert_eq!(update.seconds_left, 300);
                    assert!(observed.remaining().unwrap() > Duration::from_secs(3300));
                    assert_eq!(update.pointer, mode == Consent::ViewAndControl);
                    assert!(matches!(
                        update.frame,
                        RefreshFrame::Png {
                            width: 1,
                            height: 1,
                            ..
                        }
                    ));
                } else {
                    let (w, h, png) = client.view().unwrap();
                    assert_eq!((w, h), (1, 1));
                    assert!(png.starts_with(b"\x89PNG"));
                }
                let clicked = if attempt_click {
                    client.click_for_test()
                } else {
                    Ok(false)
                };
                client.disconnect().unwrap();
                clicked
            }
            Err(e) => Err(e),
        };
        let served = thread.join().unwrap();
        assert!(observed.is_cancelled());
        assert!(!observed.is_authenticated());
        if personal {
            assert_eq!(observed.was_authenticated(), !use_wrong_code);
            assert!(observed.personal_reconnect_allowed());
            if !use_wrong_code {
                observed.remove_pointer();
                assert!(!observed.personal_reconnect_allowed());
            }
        }
        let uses = count.load(Ordering::SeqCst);
        (served, client_result, uses)
    }
    #[test]
    #[ignore = "run in a temporary profile with AEGIS_TEST_PROFILE and HOME set to that directory"]
    fn native_personal_exchange() {
        let root = std::path::PathBuf::from(std::env::var_os("AEGIS_TEST_PROFILE").unwrap());
        assert!(root.is_absolute() && root.is_dir() && !root.join("Downloads").exists());
        assert_eq!(
            std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap(),
            root.as_os_str()
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let identity = SigningKey::random(&mut OsRng);
        let pin = identity
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let secret = new_pairing_secret();
        let stop = StopSignal::default();
        assert!(stop.bind_personal());
        let desktop = stop.conversation();
        let permit = LocalHostPermit {
            tenant: PERSONAL_TENANT.into(),
            device: PERSONAL_DEVICE.into(),
            technician: PERSONAL_HELPER.into(),
            pairing_secret: secret.clone(),
            consent: Consent::ViewAndControl,
            expires: Instant::now() + Duration::from_secs(120),
        };
        let host = thread::spawn(move || {
            serve_one_with_stop(
                &listener,
                &identity,
                permit,
                SyntheticCapture,
                NoInput,
                SyntheticDesktop,
                stop,
            )
        });
        let context = Context {
            tenant: PERSONAL_TENANT.into(),
            endpoint: PERSONAL_DEVICE.into(),
            technician: PERSONAL_HELPER.into(),
            grant_id: personal_route(&pin),
        };
        let mut client = AttendedClient::connect(ClientOptions {
            address,
            context,
            host_identity_sec1: pin,
            pairing_secret: secret,
        })
        .unwrap();
        assert!(client.negotiate_updates().unwrap());
        let helper = client.conversation();
        for _ in 0..3 {
            client.refresh().unwrap();
        }
        let inbox = root.join("Downloads").join("AEGIS Inbox");
        for (peer, name) in [(&desktop, "native.zip"), (&helper, "README")] {
            assert!(peer.exchange());
            let files = peer.files();
            let bytes = vec![0xfe; 128_333];
            files
                .offer(
                    files.generation().unwrap(),
                    name.into(),
                    zeroize::Zeroizing::new(bytes.clone()),
                )
                .unwrap();
            for _ in 0..10 {
                client.refresh().unwrap();
                if files.status().progress.is_none() && !files.in_flight() {
                    break;
                }
            }
            assert_eq!(std::fs::read(inbox.join(name)).unwrap(), bytes);
            assert!(!files.in_flight());
        }
        client.disconnect().unwrap();
        host.join().unwrap().unwrap();
    }
    #[test]
    fn long_personal_authorizations_always_fit_the_wire_countdown() {
        let now = Instant::now();
        for remaining in [86400u64, 65535, 65534, 1200, 301, 300, 299, 60, 1, 0] {
            let answer = report_seconds(Some(now + Duration::from_secs(remaining)), now);
            assert_eq!(u64::from(answer), remaining.min(300));
        }
        assert_eq!(report_seconds(None, now), u16::MAX);
    }
    #[test]
    fn personal_relay_scope_needs_correct_password_before_synthetic_frames() {
        let (host, client, uses) = scoped_protocol(Consent::ViewOnly, false, false, true, true);
        host.unwrap();
        client.unwrap();
        assert_eq!(uses, 0);
        let (host, client, uses) = scoped_protocol(Consent::ViewOnly, true, false, true, true);
        assert!(host.is_err() && client.is_err());
        assert_eq!(uses, 0);
    }
    #[test]
    fn personal_mode_requires_a_fresh_proof_before_admission() {
        let (host, client, uses) = run_protocol(Consent::ViewOnly, false, false, true);
        host.unwrap();
        client.unwrap();
        assert_eq!(uses, 0);
        let (host, client, uses) = run_protocol(Consent::ViewAndControl, false, true, true);
        assert_eq!(host.unwrap().input_commands, 1);
        assert!(client.unwrap());
        assert_eq!(uses, 1);
        let (host, client, uses) = run_protocol(Consent::ViewOnly, true, false, true);
        assert!(host.is_err() && client.is_err());
        assert_eq!(uses, 0);
    }
    #[test]
    fn loopback_signed_hybrid_confirmed_view_only() {
        let (host, client, uses) = run_case(Consent::ViewOnly, false, false);
        let result = host.unwrap();
        assert_eq!(result.frames, 1);
        assert!(!client.unwrap());
        assert_eq!(uses, 0);
    }
    #[test]
    fn input_only_when_locally_approved() {
        let (host, client, uses) = run_case(Consent::ViewAndControl, false, true);
        assert_eq!(host.unwrap().input_commands, 1);
        assert!(client.unwrap());
        assert_eq!(uses, 1);
    }
    #[test]
    fn wrong_one_time_secret_is_rejected() {
        let (host, client, uses) = run_case(Consent::ViewOnly, true, false);
        assert!(host.is_err());
        assert!(client.is_err());
        assert_eq!(uses, 0);
    }
    #[test]
    fn wrong_host_identity_pin_cannot_start_session() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let identity = SigningKey::random(&mut OsRng);
        let code = new_pairing_secret();
        let permit = LocalHostPermit {
            tenant: "unit".into(),
            device: "host".into(),
            technician: "tech".into(),
            pairing_secret: code.clone(),
            consent: Consent::ViewOnly,
            expires: Instant::now() + Duration::from_secs(20),
        };
        let worker = thread::spawn(move || {
            serve_one(
                &listener,
                &identity,
                permit,
                SyntheticCapture,
                NoInput,
                SyntheticDesktop,
            )
        });
        let context = Context {
            tenant: "unit".into(),
            endpoint: "host".into(),
            technician: "tech".into(),
            grant_id: pairing_verifier(&code),
        };
        let bogus_pin = vec![1; 97];
        assert!(AttendedClient::connect(ClientOptions {
            address: addr,
            context,
            host_identity_sec1: bogus_pin,
            pairing_secret: code
        })
        .is_err());
        assert!(worker.join().unwrap().is_err());
    }
    #[test]
    fn one_time_secret_is_not_sent_verbatim_in_client_hello() {
        let code = new_pairing_secret();
        let verifier = pairing_verifier(&code);
        assert_eq!(verifier.len(), 96);
        assert_ne!(verifier, code);
        let pending = ClientPending::new(Context {
            tenant: "t".into(),
            endpoint: "d".into(),
            technician: "u".into(),
            grant_id: verifier,
        })
        .unwrap();
        let raw = serde_json::to_vec(pending.hello()).unwrap();
        assert!(!raw.windows(code.len()).any(|w| w == code.as_bytes()));
    }
    #[test]
    fn view_only_client_refuses_input_before_network_send() {
        let (host, client, uses) = run_case(Consent::ViewOnly, false, true);
        let served = host.unwrap();
        assert_eq!(served.input_commands, 0);
        assert!(!client.unwrap());
        assert_eq!(uses, 0);
    }
    #[test]
    fn permit_cannot_be_expired_or_weak() {
        let p = LocalHostPermit {
            tenant: "t".into(),
            device: "d".into(),
            technician: "u".into(),
            pairing_secret: "1234".into(),
            consent: Consent::ViewOnly,
            expires: Instant::now() + Duration::from_secs(20),
        };
        assert!(p.validate(Instant::now()).is_err());
    }
    #[test]
    fn client_refuses_nonloopback() {
        let c = ClientOptions {
            address: "192.0.2.2:443".parse().unwrap(),
            context: Context {
                tenant: "t".into(),
                endpoint: "d".into(),
                technician: "u".into(),
                grant_id: pairing_verifier(&"ab".repeat(32)),
            },
            host_identity_sec1: vec![0; 97],
            pairing_secret: "ab".repeat(32),
        };
        assert!(c.validate(false).is_err());
    }
    #[test]
    fn grant_is_random_and_full_width() {
        let a = new_pairing_secret();
        let b = new_pairing_secret();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }
    #[test]
    fn local_stop_interrupts_pending_accept_without_remote_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let identity = SigningKey::random(&mut OsRng);
        let permit = LocalHostPermit {
            tenant: "unit".into(),
            device: "host".into(),
            technician: "tech".into(),
            pairing_secret: new_pairing_secret(),
            consent: Consent::ViewOnly,
            expires: Instant::now() + Duration::from_secs(20),
        };
        let stop = StopSignal::default();
        let worker_stop = stop.clone();
        let worker = thread::spawn(move || {
            serve_one_with_stop(
                &listener,
                &identity,
                permit,
                SyntheticCapture,
                NoInput,
                SyntheticDesktop,
                worker_stop,
            )
        });
        thread::sleep(Duration::from_millis(50));
        let began = Instant::now();
        stop.cancel();
        assert!(worker.join().unwrap().is_err());
        assert!(began.elapsed() < Duration::from_secs(2));
    }
    #[test]
    fn local_stop_interrupts_partial_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let identity = SigningKey::random(&mut OsRng);
        let permit = LocalHostPermit {
            tenant: "unit".into(),
            device: "host".into(),
            technician: "tech".into(),
            pairing_secret: new_pairing_secret(),
            consent: Consent::ViewOnly,
            expires: Instant::now() + Duration::from_secs(20),
        };
        let stop = StopSignal::default();
        let worker_stop = stop.clone();
        let worker = thread::spawn(move || {
            serve_one_with_stop(
                &listener,
                &identity,
                permit,
                SyntheticCapture,
                NoInput,
                SyntheticDesktop,
                worker_stop,
            )
        });
        let mut peer = TcpStream::connect(addr).unwrap();
        peer.write_all(b"AGRX").unwrap(); // deliberately incomplete header
        thread::sleep(Duration::from_millis(350));
        stop.cancel();
        assert!(worker.join().unwrap().is_err());
    }
    #[test]
    fn checked_reader_preserves_fragmented_frame_across_timeouts() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expected = Frame {
            kind: Kind::ClientHello,
            sequence: 0,
            payload: b"fragmented".to_vec(),
        };
        let mut encoded = Vec::new();
        expected.write_to(&mut encoded).unwrap();
        let sender = thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream.write_all(&encoded[..6]).unwrap();
            thread::sleep(Duration::from_millis(400));
            stream.write_all(&encoded[6..]).unwrap();
        });
        let (mut receiver, _) = listener.accept().unwrap();
        receiver.set_read_timeout(Some(POLL_INTERVAL)).unwrap();
        let observed = checked_frame(
            &mut receiver,
            Instant::now() + Duration::from_secs(3),
            128,
            || Ok(()),
        )
        .unwrap();
        assert_eq!(observed, expected);
        sender.join().unwrap();
    }
    #[test]
    fn locked_desktop_refuses_an_unclaimed_invitation() {
        struct Locked;
        impl DesktopGuard for Locked {
            fn normal_interactive_desktop(&self) -> bool {
                false
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let signal = StopSignal::default();
        let permit = LocalHostPermit {
            tenant: "unit".into(),
            device: "host".into(),
            technician: "tech".into(),
            pairing_secret: new_pairing_secret(),
            consent: Consent::ViewOnly,
            expires: Instant::now() + Duration::from_secs(2),
        };
        let start = Instant::now();
        assert!(serve_one_with_stop(
            &listener,
            &SigningKey::random(&mut OsRng),
            permit,
            SyntheticCapture,
            NoInput,
            Locked,
            signal.clone()
        )
        .is_err());
        assert!(signal.is_cancelled());
        assert!(!signal.is_claimed());
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn screen_lock_terminates_authenticated_idle_session() {
        struct ToggleDesktop(Arc<std::sync::atomic::AtomicBool>);
        impl DesktopGuard for ToggleDesktop {
            fn normal_interactive_desktop(&self) -> bool {
                self.0.load(Ordering::Acquire)
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let identity = SigningKey::random(&mut OsRng);
        let pin = identity
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let secret = new_pairing_secret();
        let permit = LocalHostPermit {
            tenant: "unit".into(),
            device: "host".into(),
            technician: "tech".into(),
            pairing_secret: secret.clone(),
            consent: Consent::ViewOnly,
            expires: Instant::now() + Duration::from_secs(20),
        };
        let unlocked = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let worker_guard = ToggleDesktop(unlocked.clone());
        let worker = thread::spawn(move || {
            serve_one_with_stop(
                &listener,
                &identity,
                permit,
                SyntheticCapture,
                NoInput,
                worker_guard,
                StopSignal::default(),
            )
        });
        let context = Context {
            tenant: "unit".into(),
            endpoint: "host".into(),
            technician: "tech".into(),
            grant_id: pairing_verifier(&secret),
        };
        let client = AttendedClient::connect(ClientOptions {
            address: addr,
            context,
            host_identity_sec1: pin,
            pairing_secret: secret,
        })
        .unwrap();
        unlocked.store(false, Ordering::Release);
        let began = Instant::now();
        assert!(worker.join().unwrap().is_err());
        assert!(began.elapsed() < Duration::from_secs(2));
        drop(client);
    }
    #[test]
    fn permit_expiry_closes_unclaimed_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let identity = SigningKey::random(&mut OsRng);
        let permit = LocalHostPermit {
            tenant: "unit".into(),
            device: "host".into(),
            technician: "tech".into(),
            pairing_secret: new_pairing_secret(),
            consent: Consent::ViewOnly,
            expires: Instant::now() + Duration::from_millis(120),
        };
        assert!(serve_one(
            &listener,
            &identity,
            permit,
            SyntheticCapture,
            NoInput,
            SyntheticDesktop
        )
        .is_err());
    }
    #[test]
    fn m13_controller_click_requires_live_frame_and_control_grant() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let identity = SigningKey::random(&mut OsRng);
        let pin = identity
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let code = new_pairing_secret();
        let permit = LocalHostPermit {
            tenant: "unit".into(),
            device: "host".into(),
            technician: "tech".into(),
            pairing_secret: code.clone(),
            consent: Consent::ViewAndControl,
            expires: Instant::now() + Duration::from_secs(30),
        };
        let input = Arc::new(AtomicUsize::new(0));
        let counted = input.clone();
        let worker = thread::spawn(move || {
            serve_one(
                &listener,
                &identity,
                permit,
                SyntheticCapture,
                CountInput(counted),
                SyntheticDesktop,
            )
        });
        let context = Context {
            tenant: "unit".into(),
            endpoint: "host".into(),
            technician: "tech".into(),
            grant_id: pairing_verifier(&code),
        };
        let mut client = AttendedClient::connect(ClientOptions {
            address,
            context,
            host_identity_sec1: pin,
            pairing_secret: code,
        })
        .unwrap();
        assert!(!client.click_at(1, 1, false).unwrap());
        client.view().unwrap();
        assert!(!client
            .click_at_frame(0, 0, false, client.last_frame_index() + 1)
            .unwrap());
        assert!(client
            .click_at_frame(0, 0, false, client.last_frame_index())
            .unwrap());
        client.disconnect().unwrap();
        let served = worker.join().unwrap().unwrap();
        assert_eq!(served.input_commands, 2);
        assert_eq!(input.load(Ordering::Acquire), 2);
    }
    #[test]
    fn m13_private_lab_policy_rejects_public_and_wrong_peer() {
        let local: IpAddr = "192.168.40.11".parse().unwrap();
        let controller: IpAddr = "192.168.40.22".parse().unwrap();
        assert!(check_host_network(local, controller, Some(controller)).is_ok());
        assert!(
            check_host_network(local, "192.168.40.23".parse().unwrap(), Some(controller)).is_err()
        );
        assert!(
            check_host_network("0.0.0.0".parse().unwrap(), controller, Some(controller)).is_err()
        );
        assert!(
            check_host_network("8.8.8.8".parse().unwrap(), controller, Some(controller)).is_err()
        );
        assert!(check_host_network(local, "8.8.8.8".parse().unwrap(), Some(controller)).is_err());
        assert!(check_host_network(local, controller, None).is_err());
        assert!(check_host_network(
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            None
        )
        .is_ok());
    }
    #[test]
    fn m14_public_verifier_alone_cannot_authorize_attended_control() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let identity = SigningKey::random(&mut OsRng);
        let pin = identity
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let code = new_pairing_secret();
        let permit = LocalHostPermit {
            tenant: "unit".into(),
            device: "host".into(),
            technician: "tech".into(),
            pairing_secret: code.clone(),
            consent: Consent::ViewAndControl,
            expires: Instant::now() + Duration::from_secs(20),
        };
        let input = Arc::new(AtomicUsize::new(0));
        let input_seen = input.clone();
        let worker = thread::spawn(move || {
            serve_one(
                &listener,
                &identity,
                permit,
                SyntheticCapture,
                CountInput(input_seen),
                SyntheticDesktop,
            )
        });
        let context = Context {
            tenant: "unit".into(),
            endpoint: "host".into(),
            technician: "tech".into(),
            grant_id: pairing_verifier(&code),
        };
        // An attacker knows the public verifier and can complete the host-
        // authenticated key exchange, but cannot know the original code.
        let pending = ClientPending::new(context).unwrap();
        let hello = pending.hello().clone();
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        send_handshake(&mut stream, Kind::ClientHello, &hello).unwrap();
        let server: ServerHello = recv_handshake(&mut stream, Kind::ServerHello).unwrap();
        let mut keys = pending.finish(&server, &pin).unwrap();
        confirm_client(&mut stream, &mut keys).unwrap();
        let transcript = handshake_binding(&hello, &server).unwrap();
        let forged_code = if code == "ee".repeat(32) {
            "dd".repeat(32)
        } else {
            "ee".repeat(32)
        };
        send_pairing_proof(&mut stream, &mut keys, &forged_code, &transcript).unwrap();
        assert!(receive_command(&mut stream, &mut keys).is_err());
        assert!(worker.join().unwrap().is_err());
        assert_eq!(input.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn m14_client_options_deny_mismatched_secret_and_public_verifier() {
        let secret = new_pairing_secret();
        let context = Context {
            tenant: "unit".into(),
            endpoint: "host".into(),
            technician: "tech".into(),
            grant_id: pairing_verifier(&secret),
        };
        let wrong = ClientOptions {
            address: "127.0.0.1:9999".parse().unwrap(),
            context,
            host_identity_sec1: vec![4; 97],
            pairing_secret: "de".repeat(32),
        };
        assert!(wrong.validate(false).is_err());
    }
    #[test]
    fn m13_client_private_lab_requires_explicit_opt_in() {
        let code = "ab".repeat(32);
        let options = ClientOptions {
            address: "10.42.5.20:34920".parse().unwrap(),
            context: Context {
                tenant: "lab".into(),
                endpoint: "attended-host".into(),
                technician: "technician".into(),
                grant_id: pairing_verifier(&code),
            },
            host_identity_sec1: vec![4; 97],
            pairing_secret: code,
        };
        assert!(options.validate(false).is_err());
        assert!(options.validate(true).is_ok());
        let public = ClientOptions {
            address: "203.0.113.1:34920".parse().unwrap(),
            context: options.context.clone(),
            host_identity_sec1: options.host_identity_sec1.clone(),
            pairing_secret: options.pairing_secret.clone(),
        };
        assert!(public.validate(true).is_err());
    }

    mod live_tests {
        include!("live_tests.rs");
    }
}

#[cfg(test)]
mod m57_managed_inner_tag_tests {
    use super::valid_managed_inner_tag;
    #[test]
    fn managed_session_tag_is_exact_and_scope_bound() {
        let good = format!("m57:view:1234567890123456:{}", "a".repeat(64));
        assert!(valid_managed_inner_tag(&good, "view"));
        assert!(!valid_managed_inner_tag(&good, "pointer"));
        assert!(!valid_managed_inner_tag(&good.to_ascii_uppercase(), "view"));
        assert!(!valid_managed_inner_tag(
            "m57:view:1234567890123456:bad",
            "view"
        ));
    }
}

// Reuse the loopback-only exchange fixture with the test build's existing
// loopback personal scope. No additional bind permissions enter an application.
#[cfg(test)]
mod personal_browser_fixture {
    use crate as aegis_attended;
    include!("../examples/exchange_fixture.rs");
    #[test]
    #[ignore = "started by tools/tests/m67_exchange.py in an isolated temporary profile"]
    fn paired_transfer() {
        assert!(std::env::var_os("AEGIS_TEST_PERSONAL").is_some());
        main();
    }
}
