//! Foreground Host/Full integration with the enrolled Rust Hub.
//!
//! Account and certificate identities belong to the interactive Windows profile.
//! The WebSocket relay carries only the separately authenticated, encrypted
//! attended Rust protocol. The one-time pairing code never reaches Hub JSON.
use crate::lan_ui::{ShareStatus, Sharing, Viewer};
use crate::preapproval::Preapproval;
use aegis_host_engine::{
    display::Display,
    windows::{displays, PinnedScreen},
};
use aegis_hub::model::AccessRule;
use aegis_hub::{
    client::{Client, DeviceView},
    model::{attended_fingerprint, valid_support_id, Enrollment, Session, SessionPhase},
};
use aegis_session::Consent;
use eframe::egui;
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc,
    },
    thread,
    time::Duration,
};
use tokio::{net::TcpListener, runtime::Builder, task::JoinHandle};
use zeroize::Zeroize;

#[derive(Debug)]
enum Command {
    Sharing(bool, Option<AccessRule>, bool, (bool, bool)),
    Request {
        by_id: bool,
        support: String,
        access_id: String,
        control: bool,
    },
    Decide {
        request: Box<Session>,
        approved: bool,
        control: bool,
        key: String,
        local: SocketAddr,
    },
    BeginRelay(String),
    Revoke,
}

#[derive(Debug)]
enum Event {
    Identity(Enrollment),
    Devices(Vec<DeviceView>),
    DirectoryFailed,
    Pending(Vec<Session>, std::collections::HashMap<String, String>),
    Requested(Session),
    Approved(Session),
    HostApproved(Session),
    ViewerListener { id: String, port: u16 },
    Finished(String),
    Status(String),
}

/// The cryptographic attended Host permission must match Hub consent.
/// Transport approval never upgrades a view-only invitation or implicitly
/// downgrades a view+control invitation into a weaker inner permission.
fn same_scope(share: Consent, approved_control: bool) -> bool {
    (share == Consent::ViewAndControl) == approved_control
}

struct Worker {
    commands: Sender<Command>,
    events: Receiver<Event>,
    stopping: Arc<AtomicBool>,
}
impl Worker {
    fn start(path: PathBuf, receiver: bool) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel();
        let (events_tx, events_rx) = mpsc::channel();
        let stopping = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stopping);
        thread::Builder::new()
            .name("aegis-enrolled-hub".into())
            .spawn(move || {
                let runtime = match Builder::new_current_thread().enable_all().build() {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = events_tx
                            .send(Event::Status(format!("Hub runtime unavailable: {error}")));
                        return;
                    }
                };
                runtime.block_on(run_worker(path, rx, events_tx, flag, receiver));
            })
            .map_err(|e| format!("Cannot start Hub worker: {e}"))?;
        Ok(Self {
            commands: tx,
            events: events_rx,
            stopping,
        })
    }
    fn send(&self, command: Command) {
        let _ = self.commands.send(command);
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        let _ = self.commands.send(Command::Revoke);
    }
}

// WTS readiness supplements the per-frame desktop guard. The Hub worker
// keeps checking while the UI is hidden or Windows stops sending repaints.
fn console_ready() -> bool {
    use aegis_host_engine::{windows::ConsoleGuard, DesktopGuard};
    use windows_sys::Win32::System::RemoteDesktop::*;
    if !ConsoleGuard.normal_interactive_desktop() {
        return false;
    }
    let mut buffer = std::ptr::null_mut();
    let mut len = 0;
    // SAFETY: use the local current session, verify the returned size and
    // discriminator, then release the WTS-owned buffer on every success.
    unsafe {
        if WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buffer,
            &mut len,
        ) == 0
            || buffer.is_null()
        {
            return false;
        }
        let ok = if (len as usize) >= std::mem::size_of::<WTSINFOEXW>() {
            let info = buffer.cast::<WTSINFOEXW>().read_unaligned();
            info.Level == 1
                && info.Data.WTSInfoExLevel1.SessionState == WTSActive
                && info.Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_UNLOCK as i32
        } else {
            false
        };
        WTSFreeMemory(buffer.cast());
        ok
    }
}

async fn run_worker(
    path: PathBuf,
    commands: Receiver<Command>,
    output: Sender<Event>,
    stopping: Arc<AtomicBool>,
    receiver: bool,
) {
    let result = if receiver {
        Client::from_team(&path, true)
    } else {
        Client::from_config(&path)
    };
    let client = match result {
        Ok(c) => c,
        Err(error) => {
            let _ = output.send(Event::Status(format!(
                "Hub enrollment credentials unavailable: {error}"
            )));
            return;
        }
    };
    let identity = match client.identity().await {
        Ok(identity) => identity,
        Err(error) => {
            let _ = output.send(Event::Status(format!(
                "Hub identity verification failed: {error}"
            )));
            return;
        }
    };
    let role = identity.role.clone();
    let actor = identity.fingerprint.clone();
    let tenant = identity.tenant.clone();
    if output.send(Event::Identity(identity)).is_err() {
        return;
    }
    let (task_tx, mut task_rx) = tokio::sync::mpsc::unbounded_channel::<(String, String)>();
    let mut active: Option<(String, JoinHandle<()>)> = None;
    let mut current: Option<Session> = None;
    let mut sharing = false;
    let mut personal = false;
    let mut interactive = false;
    let mut password_input = false;
    let mut rule: Option<AccessRule> = None;
    let mut announced = false;
    let mut withdrawn = false;
    let mut poll_at = tokio::time::Instant::now();
    let mut pulse = tokio::time::Instant::now();
    loop {
        if stopping.load(Ordering::Acquire) {
            break;
        }
        while let Ok((id, message)) = task_rx.try_recv() {
            if active.as_ref().is_some_and(|(session, _)| session == &id) {
                active = None;
                current = None;
                let _ = output.send(Event::Finished(message));
            }
        }
        while let Ok(command) = commands.try_recv() {
            match command {
                Command::Sharing(enabled, access, pw, enhanced) => {
                    (interactive, password_input) = enhanced;
                    if role == "host" {
                        sharing = enabled;
                        personal = pw;
                        rule = access;
                        announced = false;
                        if enabled {
                            poll_at = tokio::time::Instant::now() - Duration::from_secs(4);
                        }
                        if !enabled {
                            if let Some((id, task)) = active.take() {
                                task.abort();
                                let _ = client.revoke(&id).await;
                            }
                            current = None;
                            let result = match client.offline().await {
                                Ok(_) => "Foreground sharing stopped".into(),
                                Err(error) => format!("Sharing stopped locally. Hub offline notification failed: {error}"),
                            };
                            let _ = output.send(Event::Finished(result));
                        }
                    }
                }
                Command::Request {
                    by_id,
                    support,
                    control,
                    access_id,
                } => {
                    if role != "technician" || active.is_some() || current.is_some() {
                        let _ = output.send(Event::Status(
                            "Only one enrolled technician session can be requested at a time"
                                .into(),
                        ));
                        continue;
                    }
                    if !valid_support_id(&support) {
                        let _ = output.send(Event::Status(
                            "Enter a permanent 16-digit Hub Support ID".into(),
                        ));
                        continue;
                    }
                    match client
                        .request_routed(
                            &support,
                            control,
                            &aegis_hub::model::fresh_id(),
                            &access_id,
                            by_id,
                        )
                        .await
                    {
                        Ok(session)
                            if session.phase == SessionPhase::Pending
                                && session.access_id == access_id
                                && session.technician_key == actor
                                && session.tenant == tenant =>
                        {
                            let _ = output.send(Event::Requested(session.clone()));
                            current = Some(session);
                        }
                        Ok(_) => {
                            let _ = output.send(Event::Finished(
                                "Hub session receipt did not match the technician".into(),
                            ));
                        }
                        Err(error) => {
                            let _ = output
                                .send(Event::Finished(format!("Hub request rejected: {error}")));
                        }
                    }
                }
                Command::Decide {
                    request,
                    approved,
                    control,
                    key,
                    local,
                } => {
                    if role != "host" || (approved && (!sharing || active.is_some())) {
                        continue;
                    }
                    let managed = !request.access_id.is_empty();
                    if approved
                        && (request.personal != personal
                            || request.host_key != actor
                            || if request.external {
                                !interactive || request.tenant == tenant || personal || managed
                            } else {
                                request.tenant != tenant
                            }
                            || match &rule {
                                Some(policy) => {
                                    !managed
                                        || !policy.permits(
                                            &request.technician_key,
                                            &request.access_id,
                                            control,
                                        )
                                        || control != request.requested_control
                                        || local.ip() != Ipv4Addr::LOCALHOST
                                }
                                None => managed,
                            })
                    {
                        continue;
                    }
                    let id = request.id.clone();
                    if approved && !console_ready() {
                        let _ = client.decide(&id, false, false, "").await;
                        let _ = client.offline().await;
                        let _ = output.send(Event::Finished(
                            "PC locked or desktop unavailable. Unlock Windows before reconnecting."
                                .into(),
                        ));
                        continue;
                    }
                    let result = client.decide(&id, approved, control, &key).await;
                    if let Ok(ref reply) = result {
                        if !request.accepts_refresh(reply)
                            || reply.host_key != actor
                            || (!reply.external && reply.tenant != tenant)
                        {
                            let _ = client.revoke(&id).await;
                            let _ = output.send(Event::Finished(
                                "Approval receipt changed. Stop sharing and start again.".into(),
                            ));
                            continue;
                        }
                    }
                    match result {
                        Ok(session)
                            if approved
                                && session.host_key == actor
                                && (session.external || session.tenant == tenant) =>
                        {
                            let session_id = session.id.clone();
                            let relay_client = client.clone();
                            let finish = task_tx.clone();
                            let task = tokio::spawn(async move {
                                // Wait for remote encrypted ClientHello before
                                // consuming the single-use Host listener.
                                let result = if managed {
                                    relay_client.relay_preapproved(&session_id, local).await
                                } else {
                                    relay_client.relay_host_deferred(&session_id, local).await
                                };
                                let _ = relay_client.revoke(&session_id).await;
                                let _ = finish.send((
                                    session_id,
                                    match result {
                                        Ok(()) => "Encrypted relay closed".into(),
                                        Err(err) => format!("Encrypted relay ended: {err}"),
                                    },
                                ));
                            });
                            active = Some((session.id.clone(), task));
                            current = Some(session.clone());
                            let _ = output.send(Event::HostApproved(session));
                            let _ = output.send(Event::Status(
                                "Transport approved. Waiting for an encrypted viewer.".into(),
                            ));
                        }
                        Ok(_) => {
                            let _ = output.send(Event::Status("Request denied by Host".into()));
                        }
                        Err(error) => {
                            let _ = output
                                .send(Event::Status(format!("Host decision rejected: {error}")));
                        }
                    }
                }
                Command::BeginRelay(id) => {
                    if role != "technician"
                        || active.is_some()
                        || !current.as_ref().is_some_and(|session| {
                            session.id == id
                                && session.phase == SessionPhase::HostApprovedTransportOnly
                                && !session.attended_public_key.is_empty()
                        })
                    {
                        let _ = output.send(Event::Status(
                            "No approved, identity-bound Hub session is available".into(),
                        ));
                        continue;
                    }
                    // Prepare the Hub TLS/WSS relay BEFORE the synchronous
                    // viewer connects, preserving its six-second inner
                    // cryptographic handshake deadline on ordinary WAN links.
                    let prepared = match client.prepare_relay(&id).await {
                        Ok(prepared) => prepared,
                        Err(error) => {
                            let _ = client.revoke(&id).await;
                            current = None;
                            let _ = output.send(Event::Finished(format!(
                                "Hub relay handshake failed: {error}"
                            )));
                            continue;
                        }
                    };
                    match TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await {
                        Ok(listener) => {
                            let port = match listener.local_addr() {
                                Ok(addr) => addr.port(),
                                Err(error) => {
                                    let _ = client.revoke(&id).await;
                                    current = None;
                                    let _ = output.send(Event::Finished(format!(
                                        "Cannot read viewer bridge port: {error}"
                                    )));
                                    continue;
                                }
                            };
                            let session_id = id.clone();
                            let relay_client = client.clone();
                            let finish = task_tx.clone();
                            let task = tokio::spawn(async move {
                                let result = async {
                                    let (local, _) = tokio::time::timeout(
                                        Duration::from_secs(18),
                                        listener.accept(),
                                    )
                                    .await??;
                                    prepared.bridge(local).await
                                }
                                .await;
                                let _ = relay_client.revoke(&session_id).await;
                                let _ = finish.send((
                                    session_id,
                                    match result {
                                        Ok(()) => {
                                            "Encrypted remote desktop relay disconnected".into()
                                        }
                                        Err(error) => {
                                            format!("Remote desktop relay closed: {error}")
                                        }
                                    },
                                ));
                            });
                            active = Some((id.clone(), task));
                            let _ = output.send(Event::ViewerListener { id, port });
                        }
                        Err(error) => {
                            let _ = client.revoke(&id).await;
                            current = None;
                            let _ = output.send(Event::Finished(format!(
                                "Cannot bind secure loopback viewer: {error}"
                            )));
                        }
                    }
                }
                Command::Revoke => {
                    if let Some((id, task)) = active.take() {
                        task.abort();
                        let _ = client.revoke(&id).await;
                    } else if let Some(session) = current.as_ref() {
                        let _ = client.revoke(&session.id).await;
                    }
                    current = None;
                    let _ = output.send(Event::Finished("Session stopped on this device".into()));
                }
            }
        }
        if poll_at.elapsed() >= Duration::from_secs(3) {
            poll_at = tokio::time::Instant::now();
            if !receiver && pulse.elapsed() >= Duration::from_secs(18) {
                pulse = tokio::time::Instant::now();
                if let Err(error) = client.team_pulse().await {
                    let _ = output.send(Event::Status(format!(
                        "Hub unavailable. Reconnect or sign in again. {error}"
                    )));
                }
            }
            if role == "host" {
                if sharing {
                    if !console_ready() {
                        if let Some((_, task)) = active.take() {
                            task.abort();
                        }
                        current = None;
                        announced = false;
                        if !withdrawn {
                            withdrawn = client.offline().await.is_ok();
                            let _=output.send(Event::Finished("Waiting for an unlocked Windows console. New connections are paused.".into()));
                        }
                        continue;
                    }
                    withdrawn = false;
                    let heartbeat = match rule.as_ref() {
                        Some(policy) => client.managed_heartbeat(policy).await,
                        None if interactive || password_input => {
                            client
                                .interactive_heartbeat(personal, interactive, password_input)
                                .await
                        }
                        None if personal => client.personal_heartbeat().await,
                        None => client.web_capable_heartbeat().await,
                    };
                    if let Err(error) = heartbeat {
                        announced = false;
                        let _ =
                            output.send(Event::Status(format!("Hub heartbeat failed: {error}")));
                        continue;
                    } else if !announced && rule.is_some() {
                        announced = true;
                        let _ = output.send(Event::Status(
                            "Host online · Preauthorization registered with Hub".into(),
                        ));
                    }
                    match client.pending_with_names().await {
                        Ok(pending) => {
                            if output
                                .send(Event::Pending(pending.sessions, pending.requesters))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(error) => {
                            let _ = output.send(Event::Status(format!(
                                "Incoming requests unavailable: {error}"
                            )));
                        }
                    }
                } else {
                    let _ = output.send(Event::Pending(Vec::new(), Default::default()));
                }
            } else if role == "technician" {
                if current.is_none() {
                    let devices = match client.devices().await {
                        Ok(list) => list,
                        Err(error) => {
                            let _ = output.send(Event::Status(format!(
                                "Cannot refresh enrolled computers: {error}"
                            )));
                            let _ = output.send(Event::DirectoryFailed);
                            tokio::time::sleep(Duration::from_millis(150)).await;
                            continue;
                        }
                    };
                    if output.send(Event::Devices(devices)).is_err() {
                        break;
                    }
                }
                if active.is_none() {
                    if let Some(session) = current.as_ref() {
                        match client.session(&session.id).await {
                            Ok(next) if !session.accepts_refresh(&next) => {
                                let _ = client.revoke(&session.id).await;
                                current = None;
                                let _ = output.send(Event::Finished("Session identity, permission or expiry changed. Start a new request.".into()));
                            }
                            Ok(next) => match &next.phase {
                                SessionPhase::HostApprovedTransportOnly => {
                                    if next.attended_public_key.len() == 194
                                        && attended_fingerprint(&next.attended_public_key)
                                            .ok()
                                            .as_deref()
                                            == Some(next.attended_fingerprint.as_str())
                                    {
                                        current = Some(next.clone());
                                        let _ = output.send(Event::Approved(next));
                                    } else {
                                        let _ = client.revoke(&next.id).await;
                                        current = None;
                                        let _ = output.send(Event::Finished("Hub returned an invalid Host identity; connection refused".into()));
                                    }
                                }
                                SessionPhase::Pending => {}
                                other => {
                                    current = None;
                                    let _ = output
                                        .send(Event::Finished(format!("Session ended: {other:?}")));
                                }
                            },
                            Err(error) => {
                                let _ = client.revoke(&session.id).await;
                                current = None;
                                let _ = output.send(Event::Finished(format!(
                                    "Session refresh failed. Request closed locally. {error}"
                                )));
                            }
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    if let Some((id, task)) = active.take() {
        task.abort();
        let _ = client.revoke(&id).await;
    } else if let Some(session) = current.as_ref() {
        let _ = client.revoke(&session.id).await;
    }
    if role == "host" {
        let _ = client.offline().await;
    }
}

fn configured_path() -> PathBuf {
    std::env::var_os("AEGIS_HUB_CLIENT_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_default()
                .join("AEGISRemote")
                .join("HubIdentity")
                .join("client.json")
        })
}

#[derive(Default)]
struct Managed {
    technician: String,
    pointer: bool,
    confirmed: bool,
    draft: Option<Preapproval>,
    active: Option<(Preapproval, Display)>,
    desktop_valid: Option<Arc<AtomicBool>>,
}
pub struct Console {
    host: bool,
    secondary: bool,
    receiver: Option<Box<Console>>,
    account: crate::account_ui::Account,
    join: crate::join_ui::Join,
    managed: Managed,
    worker: Option<Worker>,
    identity: Option<Enrollment>,
    devices: Vec<DeviceView>,
    directory_dirty: bool,
    directory_error: bool,
    pending: Vec<Session>,
    requesters: std::collections::HashMap<String, String>,
    session: Option<Session>,
    status: String,
    sharing: bool,
    personal_mode: bool,
    enhanced: (bool, bool),
    otp_for: String,
    personal_request: Option<String>,
    fingerprint_verified: bool,
    requested_control: bool,
    viewer_started: bool,
    ready_port: Option<u16>,
    requesting: bool,
    preparing: bool,
    reset_code: bool,
    cancelling: bool,
}
impl Console {
    pub fn new(host: bool, secondary: bool) -> Self {
        let mut console = Self {
            host,
            secondary,
            receiver: None,
            account: crate::account_ui::Account::new(host),
            join: Default::default(),
            managed: Managed::default(),
            worker: None,
            identity: None,
            devices: Vec::new(),
            directory_dirty: true,
            directory_error: false,
            pending: Vec::new(),
            requesters: Default::default(),
            session: None,
            status: String::new(),
            sharing: false,
            personal_mode: false,
            enhanced: (false, false),
            otp_for: String::new(),
            personal_request: None,
            fingerprint_verified: false,
            requested_control: false,
            viewer_started: false,
            ready_port: None,
            requesting: false,
            preparing: false,
            reset_code: false,
            cancelling: false,
        };
        console.reload();
        console
    }
    fn reload(&mut self) {
        self.receiver = None;
        let path = crate::account_ui::path(self.host)
            .filter(|p| p.is_file() && std::env::var_os("AEGIS_HUB_CLIENT_CONFIG").is_none())
            .unwrap_or_else(configured_path);
        self.account.load(&path);
        if self.account.linked
            && !self.host
            && !self.secondary
            && !std::env::args_os().any(|a| a == "--support-window")
        {
            self.receiver = Some(Box::new(Self::new(false, true)));
        }
        self.managed = Managed::default();
        self.worker = None;
        self.cancelling = false;
        self.devices.clear();
        self.directory_dirty = true;
        self.sharing = false;
        self.personal_mode = false;
        self.enhanced = (false, false);
        self.otp_for.clear();
        self.personal_request = None;
        self.requesting = false;
        self.preparing = false;
        self.requested_control = false;
        self.reset_code = true;
        self.identity = None;
        self.pending.clear();
        self.session = None;
        self.ready_port = None;
        self.viewer_started = false;
        self.fingerprint_verified = false;
        if path.is_absolute() && path.is_file() {
            match Worker::start(path, self.secondary) {
                Ok(worker) => {
                    self.worker = Some(worker);
                    self.status = "Verifying enrolled Hub identity over TLS 1.3...".into();
                }
                Err(error) => self.status = error,
            }
        } else {
            self.status = "No Hub identity on this PC.".into();
        }
    }
    fn send(&self, cmd: Command) {
        if let Some(worker) = &self.worker {
            worker.send(cmd);
        }
    }
    pub fn update_sharing(&mut self, active: bool) {
        self.advertise(active, false, (false, false));
    }
    pub fn enrolled(&self) -> bool {
        self.is_host() || self.receiver.as_ref().is_some_and(|r| r.is_host())
    }
    pub fn advertise(&mut self, active: bool, personal: bool, enhanced: (bool, bool)) {
        if let Some(receiver) = &mut self.receiver {
            receiver.advertise(active, personal, enhanced);
            return;
        }
        let active =
            (self.is_host() && active && (!personal || self.account.linked)) || self.armed();
        let personal = personal && self.account.linked && !self.armed();
        let enhanced = if active && self.account.linked && !self.armed() {
            enhanced
        } else {
            (false, false)
        };
        if active != self.sharing || self.personal_mode != personal || self.enhanced != enhanced {
            self.enhanced = enhanced;
            self.personal_mode = personal;
            if !personal {
                self.personal_request = None;
            }
            self.sharing = active;
            self.send(Command::Sharing(
                active,
                self.managed
                    .active
                    .as_ref()
                    .map(|(grant, _)| grant.rule.clone()),
                personal,
                enhanced,
            ));
            if !active {
                self.pending.clear();
            }
        }
    }
    pub fn take_reset_code(&mut self) -> bool {
        std::mem::take(&mut self.reset_code)
    }
    pub fn busy(&self) -> bool {
        self.account.running()
            || self.receiver.as_ref().is_some_and(|v| v.busy())
            || self.join.installing()
            || self.armed()
            || self.managed.draft.is_some()
            || self.requesting
            || self.preparing
            || self.session.is_some()
            || self.viewer_started
            || self.cancelling
    }
    pub fn enrollment_label(&self) -> &str {
        self.identity
            .as_ref()
            .map_or("Not verified", |i| i.alias.as_str())
    }
    pub fn cancel(&mut self) {
        if let Some(receiver) = &mut self.receiver {
            receiver.cancel();
        }
        if self.busy() && !self.cancelling {
            self.cancelling = true;
            self.send(Command::Revoke);
        }
        self.ready_port = None;
        self.viewer_started = false;
        self.fingerprint_verified = false;
        self.requesting = false;
        self.preparing = false;
        self.session = None;
        self.reset_code = true;
    }
    pub fn stop_viewer(&mut self) {
        if self.viewer_started {
            self.send(Command::Revoke);
            self.viewer_started = false;
            self.fingerprint_verified = false;
        }
    }
    pub fn poll(&mut self) {
        if let Some(r) = &mut self.receiver {
            r.poll();
        }
        if self.account.poll() || self.join.poll() {
            self.reload();
        }
        let Some(worker) = self.worker.as_ref() else {
            return;
        };
        loop {
            let event = match worker.events.try_recv() {
                Ok(event) => event,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    if self.identity.is_some() {
                        self.status =
                            "The Hub connection stopped. Reload your identity to reconnect.".into();
                    }
                    self.managed = Managed::default();
                    self.identity = None;
                    self.worker = None;
                    self.session = None;
                    self.devices.clear();
                    self.directory_dirty = true;
                    self.pending.clear();
                    self.ready_port = None;
                    self.requesting = false;
                    self.viewer_started = false;
                    self.cancelling = false;
                    self.preparing = false;
                    self.fingerprint_verified = false;
                    self.requested_control = false;
                    self.reset_code = true;
                    break;
                }
            };
            match event {
                Event::Identity(identity) => {
                    self.status = format!("Hub enrolled: {} / {}", identity.tenant, identity.alias);
                    self.identity = Some(identity);
                    self.directory_dirty = true;
                }
                Event::DirectoryFailed => {
                    self.devices.clear();
                    self.directory_dirty = true;
                    self.directory_error = true;
                }
                Event::Devices(devices) => {
                    self.devices = devices;
                    self.directory_dirty = true;
                    self.directory_error = false;
                }
                Event::Pending(pending, names) => {
                    self.requesters = names;
                    if self.sharing {
                        self.pending = pending;
                    }
                }
                Event::Requested(session) => {
                    if !self.requesting {
                        continue;
                    }
                    self.requesting = false;
                    self.status = if session.personal {
                        "Contacting computer for personal access"
                    } else if session.access_id.is_empty() {
                        "Waiting for this Host to approve your request"
                    } else {
                        "Checking host authorization"
                    }
                    .into();
                    self.session = Some(session);
                    self.fingerprint_verified = false;
                    self.ready_port = None;
                }
                Event::Approved(session) => {
                    if self
                        .session
                        .as_ref()
                        .is_some_and(|item| item.id == session.id)
                    {
                        if !self.viewer_started {
                            self.status = if session.access_id.is_empty() {
                                "Host approved. Check the fingerprint before connecting."
                            } else {
                                "Host authorized. Use the private access key."
                            }
                            .into();
                        }
                        self.session = Some(session);
                    }
                }
                Event::HostApproved(session) if self.sharing && !self.cancelling => {
                    self.session = Some(session)
                }
                Event::HostApproved(_) => {}
                Event::ViewerListener { id, port } => {
                    if self
                        .session
                        .as_ref()
                        .is_some_and(|session| session.id == id)
                    {
                        self.ready_port = Some(port);
                    }
                }
                Event::Finished(message) => {
                    self.personal_request = None;
                    self.cancelling = false;
                    self.reset_code = true;
                    self.requesting = false;
                    self.preparing = false;
                    self.requested_control = false;
                    self.status = message;
                    self.session = None;
                    self.ready_port = None;
                    self.viewer_started = false;
                    self.fingerprint_verified = false;
                }
                Event::Status(message) => self.status = message,
            }
        }
    }
    pub(super) fn update_directory(&mut self, d: &mut crate::directory::Directory) {
        if !self.directory_dirty {
            return;
        }
        self.directory_dirty = false;
        d.rows.clear();
        d.issue.clear();
        let Some(identity) = self.identity.as_ref().filter(|i| i.role == "technician") else {
            d.user.clear();
            d.own.clear();
            d.tenant.clear();
            d.selected.clear();
            return;
        };
        if d.user != identity.alias || d.tenant != identity.tenant {
            if d.partner.is_empty()
                && self.account.linked
                && !std::env::args_os().any(|a| a == "--support-window")
            {
                d.hub = true;
            }
            d.query.clear();
            d.selected.clear();
            d.availability = 0;
        }
        d.user.clone_from(&identity.alias);
        d.tenant.clone_from(&identity.tenant);
        d.own.clone_from(&self.account.support);
        if self.directory_error {
            d.issue = "Unable to refresh. Checking the Hub connection…".into();
            return;
        }
        for pc in &self.devices {
            d.rows.push(crate::directory::Computer {
                name: pc.alias.clone(),
                id: pc.support_id.clone(),
                personal: pc.personal,
                otp: pc.one_time,
                online: pc.account_online.unwrap_or(false),
                ready: pc.online,
                busy: pc.busy,
                edition: match pc.edition.as_deref() {
                    Some("full") => "Full",
                    Some("host") => "Host",
                    _ => "Remote",
                }
                .into(),
            });
        }
        d.rows.sort_by_cached_key(|v| {
            (
                v.id == d.own,
                !v.ready,
                v.busy,
                !v.online,
                v.name.to_lowercase(),
            )
        });
    }
    pub fn can_join(&self) -> bool {
        self.identity.is_none()
            && !self.account.linked
            && std::env::var_os("AEGIS_HUB_CLIENT_CONFIG").is_none()
            && configured_path().parent().is_some_and(|p| !p.exists())
    }
    pub fn enrollment_panel(&mut self, ui: &mut egui::Ui, role: &str) {
        let locked =
            self.busy() || self.sharing || self.receiver.as_ref().is_some_and(|r| r.sharing);
        if self.account.linked {
            if !self.secondary {
                self.account.show(ui, locked);
            }
        } else if let Some(enrolled) = &self.identity {
            ui.label(format!(
                "Joined {} as {} ({})",
                enrolled.tenant, enrolled.alias, enrolled.role
            ));
            if std::env::var_os("AEGIS_HUB_CLIENT_CONFIG").is_none() {
                ui.collapsing("Use an organization account", |ui| {
                    ui.small(
                        "Your certificate profile will stay on this PC. Signing out restores it.",
                    );
                    self.account.show(ui, locked);
                });
            }
        } else if self.join.installing() || self.can_join() {
            if !self.join.installing() {
                self.account.show(ui, locked);
            }
            if !self.account.running() {
                egui::CollapsingHeader::new("Use an invitation file instead")
                    .default_open(self.join.installing())
                    .show(ui, |ui| self.join.show(ui, role));
            }
        } else {
            if std::env::var_os("AEGIS_HUB_CLIENT_CONFIG").is_none() {
                self.account.show(ui, locked);
            } else {
                ui.small("Your administrator configured a Hub identity for this PC.");
            }
        }
    }
    fn identity_status(&mut self, ui: &mut egui::Ui, expected: &str) -> bool {
        if !self.status.starts_with("Hub enrolled:") {
            ui.label(&self.status);
        }
        let Some(identity) = self.identity.as_ref() else {
            self.enrollment_panel(ui, expected);
            if !self.join.installing()
                && !self.account.running()
                && ui.small_button("Reload enrolled Hub identity").clicked()
            {
                self.reload();
            }
            return false;
        };
        if identity.role != expected {
            ui.colored_label(
                egui::Color32::from_rgb(190, 105, 30),
                format!(
                    "This application requires a {expected} identity. Current role is {}",
                    identity.role
                ),
            );
            return false;
        }
        ui.small(format!(
            "Tenant   {}   ·   Signed in as   {}",
            identity.tenant, identity.alias
        ));
        if !self.secondary && std::env::var_os("AEGIS_HUB_CLIENT_CONFIG").is_none() {
            ui.collapsing("Account and computer", |ui| {
                self.enrollment_panel(ui, expected)
            });
        }
        if !self.sharing && !self.busy() && ui.small_button("Reconnect Hub").clicked() {
            self.reload();
            return false;
        }
        true
    }
    pub fn armed(&self) -> bool {
        self.managed.active.is_some()
    }
    pub fn disarm(&mut self) {
        self.managed = Managed::default();
        if self.sharing {
            self.session = None;
        }
        self.pending.clear();
        self.update_sharing(false);
    }
    /// Personal access is owner-enabled and restricted to this account Hub.
    /// Only transport is reserved here. The endpoint still verifies the
    /// password proof, exact session, technician, permission and host pin.
    pub fn poll_password(&mut self, share: &Sharing) {
        if let Some(receiver) = &mut self.receiver {
            receiver.poll_password(share);
            return;
        }
        if !self.personal_mode
            || !self.account.linked
            || !share.stop.is_personal()
            || self.cancelling
        {
            return;
        }
        if share.stop.has_personal_session() {
            if self.personal_request.is_none() && !share.stop.is_claimed() {
                share.stop.cancel();
            }
            return;
        }
        if self.personal_request.is_some()
            || self.session.is_some()
            || !self.sharing
            || !matches!(share.status(), ShareStatus::Waiting)
            || std::time::Instant::now() >= share.expires
        {
            return;
        }
        let Some(owner) = self
            .identity
            .as_ref()
            .filter(|o| o.role == "host" && !o.disabled)
        else {
            return;
        };
        let Some(request) = self
            .pending
            .iter()
            .find(|r| {
                r.personal
                    && r.access_id.is_empty()
                    && r.phase == SessionPhase::Pending
                    && r.tenant == owner.tenant
                    && r.host_key == owner.fingerprint
                    && r.support_id == owner.support_id
                    && !r.relay_started
            })
            .cloned()
        else {
            return;
        };
        let allowed = same_scope(share.consent, request.requested_control)
            && PinnedScreen(share.display).check().is_ok();
        if allowed {
            if !share.stop.bind_personal_session(
                &request.id,
                &request.technician_key,
                request.web_client,
                request.requested_control,
            ) {
                return;
            }
            self.personal_request = Some(request.id.clone());
        }
        self.pending.clear();
        self.send(Command::Decide {
            approved: allowed,
            control: allowed && request.requested_control,
            key: if allowed {
                share.public_key_sec1.clone()
            } else {
                String::new()
            },
            local: SocketAddr::from((share.ip, share.port)),
            request: Box::new(request),
        });
    }
    pub fn poll_managed(&mut self, share: &mut Option<Sharing>) {
        let Some((grant, display)) = self.managed.active.as_ref() else {
            if let Some(live) = share.as_ref().filter(|s| s.stop.is_preapproved()) {
                live.stop.cancel();
            }
            return;
        };
        if !self
            .identity
            .as_ref()
            .is_some_and(|owner| grant.same_owner(owner))
            || !self
                .managed
                .desktop_valid
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            if let Some(live) = share.as_ref() {
                live.stop.cancel();
            }
            self.disarm();
            self.status = "Access disabled because the desktop or enrollment changed.".into();
            return;
        }
        if share.is_some() || self.session.is_some() || self.cancelling {
            return;
        }
        let Some(owner) = self.identity.as_ref() else {
            return;
        };
        let Some(request) = self
            .pending
            .iter()
            .find(|r| grant.rule.accepts(owner, r))
            .cloned()
        else {
            return;
        };
        match Sharing::managed(owner, &request, grant, *display) {
            Ok(live) => {
                let local = SocketAddr::from((live.ip, live.port));
                let control = request.requested_control;
                self.send(Command::Decide {
                    request: Box::new(request),
                    approved: true,
                    control,
                    key: live.public_key_sec1.clone(),
                    local,
                });
                self.pending.clear();
                *share = Some(live);
            }
            Err(message) => {
                self.disarm();
                self.status = message;
            }
        }
    }
    fn setup_access(&mut self, ui: &mut egui::Ui) {
        let Some(owner) = self.identity.as_ref() else {
            return;
        };
        if self.managed.draft.is_none() {
            ui.strong("Preauthorize one enrolled technician");
            ui.label("Enter the technician’s verified certificate key ID. Anyone with that certificate and your access key can return without a prompt while Host is open and unlocked.");
            ui.add(
                egui::TextEdit::singleline(&mut self.managed.technician)
                    .desired_width(f32::INFINITY)
                    .char_limit(64)
                    .hint_text("64 hexadecimal characters"),
            );
            ui.checkbox(
                &mut self.managed.pointer,
                "Allow pointer clicks on the entire primary display",
            );
            if ui.button("Create private access key").clicked() {
                let technician = self.managed.technician.trim().to_ascii_lowercase();
                match Preapproval::issue(owner, &technician, self.managed.pointer) {
                    Ok(grant) => self.managed.draft = Some(grant),
                    Err(message) => self.status = message.into(),
                }
            }
            return;
        }
        let Some(grant) = self.managed.draft.as_ref() else {
            return;
        };
        ui.label(format!("Technician key ID  {}", grant.rule.technician_key));
        ui.label(if grant.rule.pointer {
            "Primary display · View and click"
        } else {
            "Primary display · View only"
        });
        ui.label("Use a protected channel. Avoid shared clipboard history and cloud sync. Clear the clipboard after transfer. This key is never saved by Host.");
        if ui.button("Copy private access key").clicked() {
            ui.ctx().copy_text(grant.provision().to_owned());
        }
        ui.checkbox(&mut self.managed.confirmed,"I verified the technician, delivered the key securely and authorize repeat access without a prompt.");
        if ui
            .add_enabled(
                self.managed.confirmed,
                egui::Button::new("Enable unattended access"),
            )
            .clicked()
        {
            let primary = displays()
                .ok()
                .and_then(|list| list.into_iter().find(|d| d.primary))
                .filter(|d| {
                    PinnedScreen(*d).check().is_ok() && d.scope(None, grant.rule.pointer).is_ok()
                });
            if let Some(display) = primary {
                // The UI may stop painting when minimized. Latch loss of
                // the interactive desktop even if it returns before repaint.
                let flag = Arc::new(AtomicBool::new(true));
                let handle = Arc::downgrade(&flag);
                if thread::Builder::new()
                    .name("aegis-desktop-guard".into())
                    .spawn(move || {
                        while let Some(valid) = handle.upgrade() {
                            if PinnedScreen(display).check().is_err() {
                                valid.store(false, Ordering::Release);
                                break;
                            }
                            drop(valid);
                            thread::sleep(Duration::from_millis(500));
                        }
                    })
                    .is_err()
                {
                    self.status =
                        "Desktop safety monitor unavailable. Access remains disabled.".into();
                    return;
                }
                self.managed.desktop_valid = Some(flag);
                self.managed.active = self.managed.draft.take().map(|g| (g, display));
                self.update_sharing(true);
                self.status = "Unattended access enabled locally. Waiting for the Hub.".into();
                return;
            }
            self.status = "Primary display unavailable. Check the desktop and permissions.".into();
        }
        if ui.button("Discard key").clicked() {
            self.managed = Managed::default();
        }
    }
    pub fn certificate_profile(&self) -> bool {
        self.identity.is_some() && !self.account.linked
    }
    pub fn invitation_prompt(&mut self, ui: &mut egui::Ui, share: &Sharing) -> bool {
        if let Some(receiver) = &mut self.receiver {
            return receiver.invitation_prompt(ui, share);
        }
        let Some(request) = self
            .pending
            .iter()
            .find(|p| !p.personal && p.access_id.is_empty() && p.phase == SessionPhase::Pending)
            .cloned()
        else {
            return false;
        };
        let who = self
            .requesters
            .get(&request.id)
            .map_or("Unknown", String::as_str);
        ui.separator();
        if request.external {
            ui.colored_label(ui.visuals().warn_fg_color, "Outside your company");
        }
        ui.strong(format!(
            "One-time request from {} / {}",
            request.tenant, who
        ));
        ui.label("Prepare a fresh invitation, then check the caller and approve. Personal access returns after this invitation.");
        if ui.button("Decline one-time request").clicked() {
            self.send(Command::Decide {
                request: Box::new(request),
                approved: false,
                control: false,
                key: String::new(),
                local: SocketAddr::from((share.ip, share.port)),
            });
            self.pending.clear();
            return false;
        }
        true
    }
    pub fn needs_approval(&self) -> bool {
        self.pending
            .iter()
            .any(|p| !p.personal && p.access_id.is_empty())
            || self.receiver.as_ref().is_some_and(|r| r.needs_approval())
    }
    pub fn full_receiver(&self) -> bool {
        self.receiver.is_some()
    }
    pub fn is_host(&self) -> bool {
        self.identity
            .as_ref()
            .is_some_and(|owner| owner.role == "host")
    }
    pub fn host_panel(&mut self, ui: &mut egui::Ui, share: Option<&Sharing>) {
        self.incoming(ui, share, true);
    }
    pub fn attended_panel(&mut self, ui: &mut egui::Ui, share: Option<&Sharing>) {
        if let Some(r) = &mut self.receiver {
            r.incoming(ui, share, false);
        } else {
            self.incoming(ui, share, false);
        }
    }
    fn incoming(&mut self, ui: &mut egui::Ui, share: Option<&Sharing>, host_edition: bool) {
        ui.strong("Managed Hub");
        if !self.identity_status(ui, "host") {
            return;
        }
        let Some(identity) = self.identity.as_ref() else {
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.monospace(format!(
                "Permanent ID   {}",
                aegis_lan::display_id(&identity.support_id)
            ));
            if ui.small_button("Copy permanent ID").clicked() {
                ui.ctx()
                    .copy_text(aegis_lan::display_id(&identity.support_id));
            }
        });
        if let Some((grant, display)) = self.managed.active.as_ref() {
            ui.strong(if grant.rule.pointer {
                "Unattended · View and click"
            } else {
                "Unattended · View only"
            });
            ui.label(display.title());
            ui.label(format!("Technician key ID  {}", grant.rule.technician_key));
            ui.label("Exiting AEGIS or locking this desktop revokes this key. A remote disconnect leaves access enabled.");
            if ui.button("Disable unattended access").clicked() {
                if let Some(live) = share {
                    live.stop.cancel();
                }
                self.disarm();
                self.status = "Unattended access revoked locally".into();
            }
            return;
        }
        if host_edition
            && !self.account.linked
            && !self.sharing
            && share.is_none()
            && self.session.is_none()
            && !self.cancelling
        {
            egui::CollapsingHeader::new("Set up unattended access")
                .default_open(self.managed.draft.is_some())
                .show(ui, |ui| self.setup_access(ui));
            if self.managed.draft.is_some() {
                return;
            }
        }
        if share.is_some_and(|s| s.stop.is_personal()) {
            ui.label("Personal access is on. Use the permanent ID for Hub requests and the personal ID for local connections.");
            return;
        }
        if !self.sharing {
            ui.label("Start sharing to accept requests from enrolled technicians.");
            return;
        }
        let Some(share) = share else {
            return;
        };

        ui.label("Only you can approve an incoming technician; STOP revokes the session and closes the relay.");
        if let Some(session) = self.session.as_ref() {
            if session.web_client {
                ui.strong("Web client • browser session");
            }
            ui.label(format!("Approved session   {}", session.id));
            if matches!(share.status(), ShareStatus::Waiting) {
                ui.label("Compare the fingerprint with your helper now. Read the code only after it matches.");
            }
            if ui.button("Revoke Hub session").clicked() {
                if session.web_client {
                    share.stop.cancel();
                }
                self.send(Command::Revoke);
            }
            return;
        }
        if share.stop.is_web_session() {
            ui.label("This invitation is bound to the Web request. Stop and start again after a failed pairing.");
            return;
        }
        if self.pending.is_empty() {
            ui.weak("No incoming enrolled technician requests.");
        }
        let pending_list: Vec<Session> = self.pending.iter().take(8).cloned().collect();
        for pending in pending_list {
            if pending.personal || !pending.access_id.is_empty() {
                continue;
            }
            if share.stop.is_web_session() {
                break;
            }
            if pending.external {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    "Outside your company · Verify the caller before sharing any code.",
                );
            }
            ui.strong(if pending.web_client {
                "Web client • browser session"
            } else {
                "Full desktop client"
            });
            ui.separator();
            if let Some(user) = self.requesters.get(&pending.id) {
                ui.strong(format!("Signed in as   {} / {}", pending.tenant, user));
                ui.collapsing("Technician identity", |ui| {
                    ui.monospace(&pending.technician_key)
                });
            } else {
                ui.label(format!("Technician identity   {}", pending.technician_key));
            }
            ui.small(format!(
                "Request: {}  |  Requested control: {}",
                pending.id, pending.requested_control
            ));
            let interactive = pending.web_client
                && pending.requested_control
                && !share.stop.is_personal()
                && share.display.allows_pointer()
                && share.area.is_none();
            if interactive {
                ui.strong(
                    "This request allows typing and pointer actions on your primary display.",
                );
            }
            if !interactive && !same_scope(share.consent, pending.requested_control) {
                ui.colored_label(ui.visuals().warn_fg_color,"The requested permission differs from this invitation. Deny it and agree on a permission before trying again.");
            }
            ui.horizontal_wrapped(|ui| {
                let allowed = matches!(share.status(), ShareStatus::Waiting)
                    && std::time::Instant::now() < share.expires;
                let endpoint = SocketAddr::from((share.ip, share.port));
                if ui
                    .add_enabled(
                        allowed && !pending.requested_control && same_scope(share.consent, false),
                        egui::Button::new(if pending.web_client {
                            "Approve Web view"
                        } else {
                            "Approve view-only"
                        }),
                    )
                    .clicked()
                {
                    if pending.web_client
                        && !share
                            .stop
                            .bind_web_session(&pending.id, &pending.technician_key)
                    {
                        share.stop.cancel();
                        return;
                    }
                    self.send(Command::Decide {
                        request: Box::new(pending.clone()),
                        approved: true,
                        control: false,
                        key: share.public_key_sec1.clone(),
                        local: endpoint,
                    });
                    self.pending.clear();
                }
                if ui
                    .add_enabled(
                        allowed
                            && pending.requested_control
                            && (interactive
                                || (!pending.web_client && same_scope(share.consent, true))),
                        egui::Button::new(if pending.web_client {
                            "Allow mouse and keyboard"
                        } else {
                            "Approve view + pointer"
                        }),
                    )
                    .clicked()
                {
                    if pending.web_client
                        && !share
                            .stop
                            .bind_web_control(&pending.id, &pending.technician_key)
                    {
                        share.stop.cancel();
                        return;
                    }
                    self.send(Command::Decide {
                        request: Box::new(pending.clone()),
                        approved: true,
                        control: true,
                        key: share.public_key_sec1.clone(),
                        local: endpoint,
                    });
                    self.pending.clear();
                }
                if ui.button("Deny").clicked() {
                    self.send(Command::Decide {
                        request: Box::new(pending.clone()),
                        approved: false,
                        control: false,
                        key: String::new(),
                        local: endpoint,
                    });
                    self.pending.clear();
                }
            });
        }
    }
    pub fn technician_panel(
        &mut self,
        ui: &mut egui::Ui,
        target: &mut String,
        code: &mut String,
        viewer: &mut Option<Viewer>,
        allowed: bool,
    ) {
        if !self.identity_status(ui, "technician") || (!allowed && !self.account.linked) {
            return;
        }
        if self.cancelling {
            ui.label("Stopping the previous Hub request…");
            ui.spinner();
            return;
        }
        if self.requesting {
            ui.spinner();
            if ui.button("Cancel request").clicked() {
                self.cancel();
            }
            return;
        }
        let Some(session) = self.session.as_ref() else {
            if let Some(identity) = self.identity.as_ref().filter(|_| {
                !self.account.linked && ui.small_button("Copy technician key ID").clicked()
            }) {
                ui.ctx().copy_text(identity.fingerprint.clone());
            }
            ui.add_space(10.);
            ui.label("Partner ID");
            if ui
                .add_sized(
                    [ui.available_width(), 38.],
                    egui::TextEdit::singleline(target)
                        .id_salt("hub_target")
                        .hint_text("Enter a 16-digit support ID")
                        .char_limit(80),
                )
                .changed()
            {
                code.zeroize();
                self.requested_control = false;
                self.fingerprint_verified = false;
            }
            ui.add_space(6.);
            if !allowed {
                ui.small("Enable attended access to request a session.");
                return;
            }
            let support = match aegis_lan::parse_target(target) {
                Ok(aegis_lan::Target::SupportId(value)) => value,
                _ => String::new(),
            };
            let selected = self.devices.iter().find(|d| d.support_id == support);
            if let Some(device) = selected {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(&device.alias);
                    ui.label(if device.busy {
                        "In a session"
                    } else if device.online {
                        "Ready to connect"
                    } else {
                        "Unavailable"
                    });
                });
                ui.separator();
            }
            let access_id = selected.map(|d| d.access_id.clone()).unwrap_or_default();
            let unattended = !access_id.is_empty();
            let dual = selected.is_some_and(|d| d.personal && d.one_time);
            let mut otp = dual && self.otp_for == support;
            if dual
                && ui
                    .checkbox(&mut otp, "Ask for a one-time code instead")
                    .changed()
            {
                self.otp_for = if otp { support.clone() } else { String::new() };
                code.zeroize();
                self.fingerprint_verified = false;
                self.requested_control = false;
            }
            let personal = !otp && selected.is_some_and(|d| d.personal);
            let can_click = if personal {
                selected.is_some_and(|d| d.personal_control)
            } else {
                !unattended || selected.is_some_and(|d| d.unattended_pointer)
            };
            if personal {
                self.requested_control = can_click;
            }
            if !can_click {
                self.requested_control = false;
            }
            ui.add_enabled(
                can_click && !personal,
                egui::Checkbox::new(&mut self.requested_control, "Request pointer control"),
            );
            ui.small(if personal {
                "Compare the saved fingerprint and enter this PC’s personal password."
            } else if unattended {
                "Unattended access · Use your private access key."
            } else {
                "After the host approves, compare fingerprints by phone before entering the code."
            });
            let can_request = valid_support_id(&support)
                && viewer.is_none()
                && (!self.account.linked
                    || (selected.is_none_or(|d| d.online) && support != self.account.support));
            if ui
                .add_enabled(
                    can_request,
                    egui::Button::new(if personal {
                        "Use personal password"
                    } else if unattended {
                        "Request unattended session"
                    } else {
                        "Request attended Hub session"
                    }),
                )
                .clicked()
            {
                self.requesting = true;
                self.send(Command::Request {
                    by_id: otp || (selected.is_none() && self.account.linked),
                    access_id,
                    support,
                    control: self.requested_control,
                });
                self.status = if personal {
                    "Contacting computer…"
                } else {
                    "Requesting approval from the host…"
                }
                .into();
            }
            return;
        };
        let id = session.id.clone();
        ui.strong(format!(
            "Host   {}",
            aegis_lan::display_id(&session.support_id)
        ));
        if self.preparing && self.ready_port.is_none() {
            ui.spinner();
            if ui.button("Cancel connection").clicked() {
                self.cancel();
            }
            return;
        }
        match &session.phase {
            SessionPhase::Pending => {
                ui.label(if session.personal {
                    "Waiting for confirmation that personal access is enabled."
                } else if session.access_id.is_empty() {
                    "Awaiting explicit Host approval. No desktop access yet."
                } else {
                    "Checking authorization with Host…"
                });
            }
            SessionPhase::HostApprovedTransportOnly => {
                if self.viewer_started {
                    ui.label("Use the viewer to disconnect.");
                    return;
                }
                if session.access_id.is_empty() {
                    ui.monospace(format!(
                        "Fingerprint   {}",
                        super::connect::fingerprint(&session.attended_fingerprint)
                    ));
                    ui.colored_label(egui::Color32::from_rgb(180, 95, 25),
                    "Check the host fingerprint. Finish pairing within five minutes and before the invitation expires.");
                    ui.checkbox(
                        &mut self.fingerprint_verified,
                        "Verified Host fingerprint out of band",
                    );
                    if self.fingerprint_verified {
                        ui.label(if session.personal {
                            "Personal password for this PC"
                        } else {
                            "One-time code from your host"
                        });
                        let sensitive_field = ui.add(
                            egui::TextEdit::singleline(code)
                                .password(true)
                                .char_limit(if session.personal { 129 } else { 32 })
                                .id_salt(("hub_code", &session.id))
                                .hint_text(if session.personal {
                                    "Personal password"
                                } else {
                                    "XXXX-XXXX-XXXX-XXXX"
                                })
                                .desired_width(f32::INFINITY),
                        );
                        crate::forget_secret_history(&sensitive_field);
                        if !session.personal {
                            super::connect::code_progress(
                                ui,
                                super::palette(ui.visuals().dark_mode),
                                code,
                            );
                        }
                    } else {
                        code.zeroize();
                    }
                } else {
                    ui.strong("Unattended access");
                    ui.label("Enter the access key issued by this Host");
                    let sensitive_field = ui.add(
                        egui::TextEdit::singleline(code)
                            .password(true)
                            .char_limit(180)
                            .id_salt(("access_key", &session.id))
                            .hint_text("A36.…")
                            .desired_width(f32::INFINITY),
                    );
                    crate::forget_secret_history(&sensitive_field);
                    self.fingerprint_verified = hex::decode(&session.attended_public_key)
                        .ok()
                        .is_some_and(|point| {
                            aegis_pairing::preapproved_secret(
                                code,
                                &session.support_id,
                                &point,
                                &session.technician_key,
                                &session.id,
                                false,
                                session.approved_control,
                            )
                            .map(zeroize::Zeroizing::new)
                            .is_ok()
                        });
                }
                if let Some(port) = self.ready_port.take() {
                    self.preparing = false;
                    let fingerprint = attended_fingerprint(&session.attended_public_key);
                    let public = hex::decode(&session.attended_public_key);
                    if !self.fingerprint_verified
                        || fingerprint.ok().as_deref()
                            != Some(session.attended_fingerprint.as_str())
                    {
                        self.status = "Host fingerprint was not confirmed; refusing relay".into();
                        self.send(Command::Revoke);
                    } else if let Ok(public_key) = public {
                        let one_time_code = std::mem::take(code);
                        let opening = if session.personal {
                            Viewer::start_password_relay(port, public_key, &one_time_code, session)
                        } else if session.access_id.is_empty() {
                            Viewer::start_relay(
                                port,
                                public_key,
                                &one_time_code,
                                session.approved_control,
                            )
                        } else {
                            Viewer::start_managed(port, public_key, &one_time_code, session)
                        };
                        match opening {
                            Ok(active_viewer) => {
                                *viewer = Some(active_viewer);
                                self.viewer_started = true;
                                self.status = "Starting encrypted viewer through Hub".into();
                            }
                            Err(error) => {
                                self.status = error;
                                self.send(Command::Revoke);
                            }
                        }
                        let mut secret = one_time_code;
                        secret.zeroize();
                    } else {
                        self.send(Command::Revoke);
                    }
                }
                if viewer.is_none()
                    && self.ready_port.is_none()
                    && !self.viewer_started
                    && ui
                        .add_enabled(
                            self.fingerprint_verified
                                && (!session.access_id.is_empty()
                                    || if session.personal {
                                        crate::personal::valid(code)
                                    } else {
                                        aegis_lan::pairing_secret(code).is_ok()
                                    }),
                            egui::Button::new("Connect encrypted desktop"),
                        )
                        .clicked()
                {
                    self.preparing = true;
                    self.send(Command::BeginRelay(id));
                }
            }
            _ => {
                ui.label("Session is no longer active.");
            }
        }
        if ui.button("STOP / Revoke Hub session").clicked() {
            self.cancel();
            if let Some(active_viewer) = viewer.as_mut() {
                active_viewer.stop();
            }
            self.viewer_started = false;
        }
    }
}

#[cfg(test)]
mod integration_contract_tests {
    use super::*;

    #[test]
    fn approved_transport_scope_must_match_foreground_attended_permission() {
        assert!(same_scope(Consent::ViewOnly, false));
        assert!(same_scope(Consent::ViewAndControl, true));
        assert!(!same_scope(Consent::ViewOnly, true));
        assert!(!same_scope(Consent::ViewAndControl, false));
    }

    #[test]
    fn display_session_is_not_remote_access_authority() {
        assert!(valid_support_id("1234567890123456"));
        assert!(!valid_support_id("192.168.1.10"));
        assert!(attended_fingerprint("invalid-key").is_err());
    }
}
