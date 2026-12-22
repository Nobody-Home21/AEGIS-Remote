//! AEGIS M17 native Rust lab viewer. It is a separate, foreground-only test
//! application, NOT a remotely enabled production UI or unattended agent.
//! The installed Windows service and regular AEGIS desktop do not launch it.
use aegis_attended::{pairing_verifier, request_grant_loopback, AttendedClient, ClientOptions};
use aegis_crypto::Context;
use aegis_session::Consent;
use eframe::egui;
use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError},
        Arc,
    },
    thread,
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};

const MAX_RENDER_PIXELS: u64 = 3840 * 2160;
const MAX_PNG_SIZE: usize = 4 * 1024 * 1024;

// M56: a viewer launched by a locally authenticated, SHA-256-pinned Full
// workflow is still a foreground LAB application. It never takes credentials
// or authorization flags from the Hub; the human supplies the Host key/code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ManagedLabScope {
    View,
    Pointer,
}

#[derive(Clone, Debug)]
struct ManagedLabLaunch {
    endpoint: SocketAddr,
    scope: ManagedLabScope,
    tenant: String,
    target: String,
    tag: String,
}

fn parse_managed_launch(args: &[String]) -> Result<Option<ManagedLabLaunch>, String> {
    if args.len() == 1 {
        return Ok(None);
    }
    if args.len() != 11
        || args[1] != "--managed-bridge"
        || args[3] != "--managed-scope"
        || args[5] != "--managed-tenant"
        || args[7] != "--managed-target"
        || args[9] != "--managed-tag"
    {
        return Err("expected --managed-bridge LOOPBACK --managed-scope view|pointer --managed-tenant TENANT --managed-target SUPPORT_ID --managed-tag REQUEST_TAG".into());
    }
    let endpoint = args[2]
        .parse::<SocketAddr>()
        .map_err(|_| "invalid managed viewer loopback endpoint".to_owned())?;
    if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
        return Err("managed viewer cannot connect outside loopback".into());
    }
    let scope = match args[4].as_str() {
        "view" => ManagedLabScope::View,
        "pointer" => ManagedLabScope::Pointer,
        _ => return Err("managed viewer requires an exact view or pointer scope".into()),
    };
    let tenant = args[6].clone();
    let target = args[8].clone();
    let tag = args[10].clone();
    if tenant.is_empty()
        || tenant.len() > 128
        || !tenant
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || target.len() != 16
        || !target.bytes().all(|b| b.is_ascii_digit())
        || !aegis_attended::valid_managed_inner_tag(&tag, &args[4])
    {
        return Err("managed E2EE request identity, tenant, target, or scope rejected".into());
    }
    Ok(Some(ManagedLabLaunch {
        endpoint,
        scope,
        tenant,
        target,
        tag,
    }))
}

fn managed_pointer_permitted(scope: Option<ManagedLabScope>, consent: Consent) -> bool {
    scope != Some(ManagedLabScope::View) && consent == Consent::ViewAndControl
}

/// Explicit laboratory coordinator-issued grant configuration.
/// The JWT file is opened only on the worker and is never displayed in UI.
struct GrantConnection {
    coordinator: SocketAddr,
    session_id: String,
    tenant: String,
    device: String,
    technician: String,
    jwt_file: String,
}
fn read_jwt(path: &str) -> Result<Zeroizing<String>, String> {
    let p = Path::new(path);
    let meta = std::fs::symlink_metadata(p).map_err(|_| "Cannot read local JWT file")?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 16384 {
        return Err("Invalid JWT file; symlinks or oversize credentials denied".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("JWT file must have mode 0600".into());
        }
    }
    let token = std::fs::read_to_string(p).map_err(|_| "JWT file inaccessible")?;
    Ok(Zeroizing::new(token.trim().to_owned()))
}

enum WorkerCmd {
    Stop,
    Click {
        x: i32,
        y: i32,
        right: bool,
        frame_index: u64,
    },
}
enum WorkerEvent {
    Connected(Consent),
    Frame {
        width: u32,
        height: u32,
        frame_index: u64,
        rgba: Vec<u8>,
    },
    ControlRejected,
    Finished(String),
}

/// A decompression-safe boundary for untrusted image payloads. The host
/// envelope and embedded PNG IHDR must match before the image decoder runs.
fn decode_png(width: u32, height: u32, png: &[u8]) -> Result<Vec<u8>, String> {
    if width == 0
        || height == 0
        || u64::from(width) * u64::from(height) > MAX_RENDER_PIXELS
        || png.len() > MAX_PNG_SIZE
        || png.len() < 33
        || &png[..8] != b"\x89PNG\r\n\x1a\n"
        || &png[12..16] != b"IHDR"
        || u32::from_be_bytes(png[16..20].try_into().map_err(|_| "PNG header")?) != width
        || u32::from_be_bytes(png[20..24].try_into().map_err(|_| "PNG header")?) != height
    {
        return Err("frame metadata or PNG dimensions rejected".into());
    }
    let image = image::load_from_memory_with_format(png, image::ImageFormat::Png)
        .map_err(|_| "PNG decode rejected")?;
    if image.width() != width || image.height() != height {
        return Err("image dimensions changed during decoding".into());
    }
    Ok(image.to_rgba8().into_raw())
}

/// Preserve the old short-circuit behavior: a successful click MUST NOT
/// enqueue a rejection, while a rejected click must be reported exactly once.
/// If the notification queue is full/disconnected, close the session rather
/// than leave the viewer's control state ambiguous.
fn unable_to_report_rejected_control(was_applied: bool, events: &SyncSender<WorkerEvent>) -> bool {
    !was_applied && events.try_send(WorkerEvent::ControlRejected).is_err()
}

/// Preserve the original image-fitting interval and its NaN fallback.
/// Clippy requires clamp rather than manually stacking min/max. The ratio
/// can be NaN if the UI provides unexpected dimensions; never return NaN to
/// egui's layout or use a non-finite image size for pointer mapping.
fn bounded_image_scale(available: egui::Vec2, native: egui::Vec2) -> f32 {
    let ratio = (available.x / native.x).min(available.y / native.y);
    if ratio.is_nan() {
        0.05
    } else {
        ratio.clamp(0.05, 1.0)
    }
}

/// Worker-owned connection values are moved together so the GUI thread
/// cannot accidentally retain the one-time pairing secret after launch.
struct WorkerConnection {
    addr: SocketAddr,
    pin: Vec<u8>,
    secret: String,
    private_lab: bool,
    grant: Option<GrantConnection>,
    managed_scope: Option<ManagedLabScope>,
    managed_context: Option<(String, String, String)>,
}

fn run_worker(
    connection: WorkerConnection,
    rx: Receiver<WorkerCmd>,
    tx: SyncSender<WorkerEvent>,
    stop: Arc<AtomicBool>,
) {
    let WorkerConnection {
        addr,
        pin,
        mut secret,
        private_lab,
        grant,
        managed_scope,
        managed_context,
    } = connection;
    if grant.is_some() && managed_context.is_some() {
        let _ = tx.try_send(WorkerEvent::Finished(
            "managed request cannot use an unrelated coordinator grant".into(),
        ));
        return;
    }
    let context = if let Some((tenant, target, tag)) = managed_context {
        Context {
            tenant,
            endpoint: target,
            technician: tag,
            grant_id: pairing_verifier(&secret),
        }
    } else {
        match &grant {
            Some(g) => Context {
                tenant: g.tenant.clone(),
                endpoint: g.device.clone(),
                technician: g.technician.clone(),
                grant_id: pairing_verifier(&secret),
            },
            None => Context {
                tenant: "lab".into(),
                endpoint: "attended-host".into(),
                technician: "technician".into(),
                grant_id: pairing_verifier(&secret),
            },
        }
    };
    let pairing_secret = secret.clone();
    secret.zeroize();
    let options = ClientOptions {
        address: addr,
        context,
        host_identity_sec1: pin,
        pairing_secret,
    };
    let result = if let Some(g) = grant {
        match read_jwt(&g.jwt_file) {
            Ok(token) => {
                if private_lab {
                    AttendedClient::connect_private_lab_authorized(options, move |hello| {
                        request_grant_loopback(g.coordinator, &g.session_id, &token, hello)
                    })
                } else {
                    AttendedClient::connect_authorized(options, move |hello| {
                        request_grant_loopback(g.coordinator, &g.session_id, &token, hello)
                    })
                }
            }
            Err(message) => {
                let _ = tx.try_send(WorkerEvent::Finished(message));
                return;
            }
        }
    } else if private_lab {
        AttendedClient::connect_private_lab(options)
    } else {
        AttendedClient::connect(options)
    };
    let mut client = match result {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(WorkerEvent::Finished(format!("Connection rejected: {e}")));
            return;
        }
    };
    if tx.send(WorkerEvent::Connected(client.mode())).is_err() {
        return;
    }
    let mut finished = "Session ended".to_string();
    'session: loop {
        if stop.load(Ordering::Acquire) {
            let _ = client.disconnect();
            break 'session;
        }
        // Network calls may block up to the bounded socket timeout. Never
        // read or mutate egui state from this background worker.
        loop {
            if stop.load(Ordering::Acquire) {
                let _ = client.disconnect();
                break 'session;
            }
            match rx.try_recv() {
                Ok(WorkerCmd::Stop) | Err(TryRecvError::Disconnected) => {
                    let _ = client.disconnect();
                    break 'session;
                }
                Ok(WorkerCmd::Click {
                    x,
                    y,
                    right,
                    frame_index,
                }) => {
                    // Enforce the local managed view-only ceiling in the
                    // worker too. A GUI event must not bypass its scope.
                    let permitted = managed_pointer_permitted(managed_scope, client.mode())
                        && client
                            .click_at_frame(x, y, right, frame_index)
                            .unwrap_or(false);
                    if unable_to_report_rejected_control(permitted, &tx) {
                        finished = "Viewer stopped processing input status; session closed".into();
                        break 'session;
                    }
                }
                Err(TryRecvError::Empty) => break,
            }
        }
        match client.view() {
            Ok((width, height, png)) => match decode_png(width, height, &png) {
                Ok(rgba) => {
                    if tx
                        .try_send(WorkerEvent::Frame {
                            width,
                            height,
                            frame_index: client.last_frame_index(),
                            rgba,
                        })
                        .is_err()
                    {
                        finished="Viewer lagged or disconnected; session ended to prevent stale-frame control".into();
                        break;
                    }
                }
                Err(err) => {
                    finished = err;
                    break;
                }
            },
            Err(err) => {
                finished = format!("Session closed or expired: {err}");
                break;
            }
        }
        // Do not auto-retry
        // with the same one-use grant or auto-reconnect after revocation.
        thread::sleep(Duration::from_millis(250));
    }
    // Close the authenticated socket before potentially blocking on a GUI
    // status event. A frozen UI must not keep a remote session alive.
    drop(client);
    let _ = tx.send(WorkerEvent::Finished(finished));
}

#[derive(Default)]
struct LabViewer {
    endpoint: String,
    pin: String,
    secret: String,
    private_lab: bool,
    require_grant: bool,
    coordinator_address: String,
    coordinator_session_id: String,
    tenant: String,
    device: String,
    technician: String,
    jwt_file: String,
    events: Option<Receiver<WorkerEvent>>,
    control: Option<SyncSender<WorkerCmd>>,
    stop_signal: Option<Arc<AtomicBool>>,
    displayed_frame: Option<u64>,
    consent: Option<Consent>,
    texture: Option<egui::TextureHandle>,
    dimensions: Option<(u32, u32)>,
    status: String,
    stop_requested: bool,
    managed_bridge: bool,
    // A launched GUI may connect ONLY to the exact loopback listener selected
    // by the verified local Full workflow, not an arbitrary localhost port.
    managed_assigned_endpoint: Option<SocketAddr>,
    managed_scope: Option<ManagedLabScope>,
    managed_context: Option<(String, String, String)>,
    managed_had_frame: bool,
    managed_outcome: Option<Arc<AtomicU8>>,
}
impl LabViewer {
    fn connect(&mut self) {
        let addr = match self.endpoint.trim().parse::<SocketAddr>() {
            Ok(addr) => addr,
            Err(_) => {
                self.status = "Enter a numeric IP:PORT".into();
                return;
            }
        };
        if self.managed_bridge
            && (!addr.ip().is_loopback()
                || addr.port() == 0
                || self.managed_assigned_endpoint != Some(addr))
        {
            self.status = "Managed viewer accepts only the exact assigned loopback bridge".into();
            return;
        }
        if self.managed_bridge
            && (self.require_grant || self.private_lab || self.managed_context.is_none())
        {
            self.status =
                "Managed E2EE identity missing or incompatible alternate grant mode".into();
            return;
        }
        let pin = match hex::decode(self.pin.trim()) {
            Ok(v) if v.len() == 97 && v.first() == Some(&4) => v,
            _ => {
                self.status = "Host pin must be 97-byte uncompressed P-384 SEC1 hex".into();
                return;
            }
        };
        if self.secret.len() != 64 || !self.secret.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.status = "Pairing secret must be exactly 64 hexadecimal digits".into();
            return;
        }
        let grant = if self.require_grant {
            let coordinator = match self.coordinator_address.trim().parse::<SocketAddr>() {
                Ok(a) if a.ip().is_loopback() && a.port() != 0 => a,
                _ => {
                    self.status = "Grant API must be on an explicit local loopback IP:PORT".into();
                    return;
                }
            };
            if self.coordinator_session_id.len() != 36
                || self.jwt_file.trim().is_empty()
                || [&self.tenant, &self.device, &self.technician]
                    .iter()
                    .any(|v| {
                        v.trim().is_empty() || v.len() > 128 || v.chars().any(char::is_control)
                    })
            {
                self.status="Grant session ID, private JWT file and exact tenant/device/technician required".into();
                return;
            }
            Some(GrantConnection {
                coordinator,
                session_id: self.coordinator_session_id.clone(),
                tenant: self.tenant.clone(),
                device: self.device.clone(),
                technician: self.technician.clone(),
                jwt_file: self.jwt_file.clone(),
            })
        } else {
            None
        };
        let (control_tx, control_rx) = mpsc::sync_channel(16);
        let (event_tx, event_rx) = mpsc::sync_channel(3);
        let stop_signal = Arc::new(AtomicBool::new(false));
        let secret = std::mem::take(&mut self.secret);
        let private_lab = self.private_lab;
        let managed_scope = self.managed_scope;
        let managed_context = self.managed_context.clone();
        self.events = Some(event_rx);
        self.control = Some(control_tx);
        self.stop_signal = Some(stop_signal.clone());
        self.displayed_frame = None;
        self.stop_requested = false;
        self.managed_had_frame = false;
        self.consent = None;
        self.texture = None;
        self.dimensions = None;
        self.status = "Connecting using pinned host identity; awaiting local approval".into();
        thread::spawn(move || {
            run_worker(
                WorkerConnection {
                    addr,
                    pin,
                    secret,
                    private_lab,
                    grant,
                    managed_scope,
                    managed_context,
                },
                control_rx,
                event_tx,
                stop_signal,
            )
        });
    }
    fn poll(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.events else {
            return;
        };
        while let Ok(event) = rx.try_recv() {
            match event {
                WorkerEvent::Connected(mode) => {
                    self.consent = Some(mode);
                    self.status = format!("Authenticated attended lab session: {mode:?}");
                }
                WorkerEvent::Frame {
                    width,
                    height,
                    frame_index,
                    rgba,
                } => {
                    self.managed_had_frame = true;
                    let pixels = egui::ColorImage::from_rgba_unmultiplied(
                        [width as usize, height as usize],
                        &rgba,
                    );
                    if let Some(tex) = self.texture.as_mut() {
                        tex.set(pixels, egui::TextureOptions::LINEAR);
                    } else {
                        self.texture = Some(ctx.load_texture(
                            "m17-attended-remote-frame",
                            pixels,
                            egui::TextureOptions::LINEAR,
                        ));
                    }
                    self.dimensions = Some((width, height));
                    self.displayed_frame = Some(frame_index);
                }
                WorkerEvent::ControlRejected => {
                    self.status = "Input rejected by host policy".into();
                }
                WorkerEvent::Finished(reason) => {
                    // The orchestration parent must not report a successful
                    // viewer handoff after a failed handshake or empty session.
                    if self.managed_bridge {
                        let success = self.managed_had_frame && reason == "Session ended";
                        if let Some(result) = &self.managed_outcome {
                            result.store(if success { 1 } else { 2 }, Ordering::Release);
                        }
                        eprintln!("AEGIS managed attended viewer: {reason}");
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    self.status = reason;
                    self.consent = None;
                    self.control = None;
                    self.stop_signal = None;
                    self.displayed_frame = None;
                    self.stop_requested = false;
                    self.texture = None;
                    self.dimensions = None;
                }
            }
        }
    }
}
impl eframe::App for LabViewer {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll(ui.ctx());
        ui.ctx().request_repaint_after(Duration::from_millis(100));
        egui::CentralPanel::default().show(ui,|ui|{
            ui.heading(if self.managed_bridge {
                "AEGIS Remote | M57 request-bound attended viewer (LAB ONLY)"
            } else { "AEGIS Remote | M17 attended viewer (LAB ONLY)" });
            ui.label("Foreground encrypted attended lab; no unattended support or production authorization.");
            if let Some(scope) = self.managed_scope {
                ui.label(format!("Managed maximum scope: {scope:?}; local Host consent is separately required"));
            }
            ui.horizontal(|ui|{
                ui.label("Host IP:port");
                ui.add_enabled(self.control.is_none() && !self.managed_bridge,
                    egui::TextEdit::singleline(&mut self.endpoint).desired_width(205.0));
                ui.add_enabled_ui(self.control.is_none() && !self.managed_bridge,|ui|{
                    ui.checkbox(&mut self.private_lab,"Isolated private lab");
                });
            });
            ui.horizontal(|ui|{
                ui.label("Host identity (SEC1 hex)");
                ui.add_enabled(self.control.is_none(),
                    egui::TextEdit::singleline(&mut self.pin).desired_width(390.0));
            });
            ui.horizontal(|ui|{
                ui.label("One-time pairing code");
                ui.add_enabled(self.control.is_none(),
                    egui::TextEdit::singleline(&mut self.secret).password(true).desired_width(260.0));
            });
            ui.add_enabled_ui(self.control.is_none() && !self.managed_bridge,|ui|{
                ui.checkbox(&mut self.require_grant,"Require centrally issued signed grant (M17 lab)");
                if self.require_grant {
                    ui.horizontal(|ui| {
                        ui.label("Coordinator loopback IP:port");
                        ui.add(egui::TextEdit::singleline(&mut self.coordinator_address).desired_width(185.0));
                        ui.label("Pending session UUID");
                        ui.add(egui::TextEdit::singleline(&mut self.coordinator_session_id).desired_width(250.0));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Tenant");ui.add(egui::TextEdit::singleline(&mut self.tenant).desired_width(130.0));
                        ui.label("Device");ui.add(egui::TextEdit::singleline(&mut self.device).desired_width(150.0));
                        ui.label("Technician sub");ui.add(egui::TextEdit::singleline(&mut self.technician).desired_width(160.0));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Private JWT file path");
                        ui.add(egui::TextEdit::singleline(&mut self.jwt_file).desired_width(420.0));
                    });
                }
            });
            ui.horizontal(|ui|{
                if ui.add_enabled(self.control.is_none(),egui::Button::new("Connect once")).clicked(){self.connect();}
                if ui.add_enabled(self.control.is_some() && !self.stop_requested,
                    egui::Button::new("Disconnect")).clicked(){
                    if let Some(flag)=self.stop_signal.as_ref(){flag.store(true,Ordering::Release);}
                    if let Some(tx)=self.control.as_ref(){let _=tx.try_send(WorkerCmd::Stop);}
                    self.stop_requested=true;
                    self.displayed_frame=None;
                    self.consent=None;
                    self.texture=None;
                    self.dimensions=None;
                    self.status="Disconnect requested; waiting for bounded network close".into();
                }
            });
            ui.separator();
            ui.label(&self.status);
            if let Some(texture)=self.texture.as_ref() {
                let available=ui.available_size();
                let native=texture.size_vec2();
                let scale = bounded_image_scale(available, native);
                let response=ui.add(egui::Image::new((texture.id(),native*scale))
                    .sense(egui::Sense::click()));
                if response.clicked() && !self.stop_requested &&
                    self.consent==Some(Consent::ViewAndControl) &&
                    managed_pointer_permitted(self.managed_scope, Consent::ViewAndControl) {
                    if let (Some(pointer),Some((w,h)),Some(tx),Some(frame_index))=(response.interact_pointer_pos(),
                        self.dimensions,self.control.as_ref(),self.displayed_frame) {
                        let rel=pointer-response.rect.min;
                        let x=((rel.x/response.rect.width())*w as f32).floor()
                            .clamp(0.0,(w-1) as f32) as i32;
                        let y=((rel.y/response.rect.height())*h as f32).floor()
                            .clamp(0.0,(h-1) as f32) as i32;
                        let _=tx.try_send(WorkerCmd::Click{x,y,right:false,frame_index});
                    }
                }
            } else {ui.weak("An authenticated first frame will appear here. No example screenshots are substituted.");}
            ui.separator();
            ui.weak("Remote input requires explicit Host APPROVE CONTROL and the local managed pointer ceiling. The inner encrypted transcript binds an exact local managed request tag, but the tag is not a HUB-signed media grant. Never use this experimental lab viewer for production access.");
        });
    }
}
// Closing the window must never leave an attended worker intentionally running.
impl Drop for LabViewer {
    fn drop(&mut self) {
        if let Some(flag) = self.stop_signal.as_ref() {
            flag.store(true, Ordering::Release);
        }
    }
}
// Construct the Drop-bearing viewer in place. Rust forbids moving its
// non-Copy fields out of a temporary Default with struct-update syntax.
// Keep Drop: closing this foreground window must signal the worker to stop.
fn default_lab_viewer() -> LabViewer {
    let mut viewer = LabViewer::default();
    viewer.endpoint = "127.0.0.1:34920".into();
    viewer.status = "Not connected (lab only)".into();
    viewer.coordinator_address = "127.0.0.1:8787".into();
    viewer
}

fn main() -> eframe::Result {
    let args: Vec<_> = std::env::args().collect();
    let managed = parse_managed_launch(&args).unwrap_or_else(|error| {
        eprintln!("AEGIS managed viewer launch refused: {error}");
        std::process::exit(2);
    });
    let managed_launch = managed.is_some();
    let result = Arc::new(AtomicU8::new(0));
    let result_for_gui = result.clone();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1050.0, 760.0])
            .with_min_inner_size([520.0, 430.0]),
        ..Default::default()
    };
    let outcome = eframe::run_native(
        "AEGIS Attended Lab Viewer",
        options,
        Box::new(move |_cc| {
            let mut viewer = default_lab_viewer();
            if let Some(intent) = managed {
                viewer.endpoint = intent.endpoint.to_string();
                viewer.managed_bridge = true;
                viewer.managed_assigned_endpoint = Some(intent.endpoint);
                viewer.managed_scope = Some(intent.scope);
                viewer.managed_context = Some((intent.tenant, intent.target, intent.tag));
                viewer.managed_outcome = Some(result_for_gui.clone());
                viewer.status = "Managed bridge ready; enter the Host pin and one-time secret, then Connect once".into();
            }
            Ok(Box::new(viewer))
        }),
    );
    if managed_launch && result.load(Ordering::Acquire) != 1 {
        eprintln!("AEGIS managed viewer ended without a completed authenticated frame session");
        std::process::exit(3);
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejected_control_is_reported_but_accepted_control_is_not() {
        let (tx, rx) = mpsc::sync_channel(1);
        assert!(!unable_to_report_rejected_control(true, &tx));
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(!unable_to_report_rejected_control(false, &tx));
        assert!(matches!(rx.try_recv(), Ok(WorkerEvent::ControlRejected)));
        // A blocked notification channel must terminate the session.
        let (blocked_tx, _blocked_rx) = mpsc::sync_channel(0);
        assert!(unable_to_report_rejected_control(false, &blocked_tx));
        assert!(!unable_to_report_rejected_control(true, &blocked_tx));
    }

    #[test]
    fn image_fit_uses_clamped_scale_and_nan_fallback() {
        let image = egui::vec2(200.0, 100.0);
        assert_eq!(bounded_image_scale(egui::vec2(200.0, 100.0), image), 1.0);
        assert_eq!(bounded_image_scale(egui::vec2(100.0, 50.0), image), 0.5);
        assert_eq!(bounded_image_scale(egui::vec2(1.0, 1.0), image), 0.05);
        assert_eq!(bounded_image_scale(egui::vec2(1000.0, 1000.0), image), 1.0);
        assert_eq!(
            bounded_image_scale(egui::vec2(f32::NAN, f32::NAN), image),
            0.05
        );
    }

    #[test]
    fn m57_managed_bridge_rejects_unscoped_or_retargeted_inner_session() {
        let make = |endpoint: &str, scope: &str, tag: &str| {
            vec![
                "viewer".to_owned(),
                "--managed-bridge".to_owned(),
                endpoint.to_owned(),
                "--managed-scope".to_owned(),
                scope.to_owned(),
                "--managed-tenant".to_owned(),
                "tenant-x".to_owned(),
                "--managed-target".to_owned(),
                "1234567890123456".to_owned(),
                "--managed-tag".to_owned(),
                tag.to_owned(),
            ]
        };
        let tag = format!("m57:view:2345678901234567:{}", "a".repeat(64));
        assert!(parse_managed_launch(&["viewer".to_owned()])
            .unwrap()
            .is_none());
        assert_eq!(
            parse_managed_launch(&make("127.0.0.1:34930", "view", &tag))
                .unwrap()
                .unwrap()
                .scope,
            ManagedLabScope::View
        );
        for endpoint in ["0.0.0.0:34930", "192.168.0.30:34930", "127.0.0.1:0"] {
            assert!(parse_managed_launch(&make(endpoint, "view", &tag)).is_err());
        }
        for scope in ["pointer", "unattended", "quick_password", "VIEW"] {
            assert!(parse_managed_launch(&make("127.0.0.1:34930", scope, &tag)).is_err());
        }
        assert!(parse_managed_launch(&make("127.0.0.1:34930", "view", "bad")).is_err());
        assert!(!managed_pointer_permitted(
            Some(ManagedLabScope::View),
            Consent::ViewAndControl
        ));
        let mut viewer = default_lab_viewer();
        viewer.managed_bridge = true;
        viewer.managed_scope = Some(ManagedLabScope::View);
        viewer.managed_context = Some(("tenant-x".into(), "1234567890123456".into(), tag));
        viewer.managed_assigned_endpoint = Some("127.0.0.1:34930".parse().unwrap());
        viewer.endpoint = "127.0.0.1:34931".into();
        viewer.connect();
        assert!(viewer.control.is_none());
        assert!(viewer.status.contains("exact assigned loopback bridge"));
        assert!(managed_pointer_permitted(
            Some(ManagedLabScope::Pointer),
            Consent::ViewAndControl
        ));
        assert!(!managed_pointer_permitted(
            Some(ManagedLabScope::Pointer),
            Consent::ViewOnly
        ));
    }
    #[test]
    fn viewer_starts_disconnected_and_preserves_drop_shutdown() {
        let viewer = default_lab_viewer();
        assert_eq!(viewer.endpoint, "127.0.0.1:34920");
        assert_eq!(viewer.coordinator_address, "127.0.0.1:8787");
        assert_eq!(viewer.status, "Not connected (lab only)");
        assert!(viewer.events.is_none());
        assert!(viewer.control.is_none());
        assert!(viewer.stop_signal.is_none());
        assert!(viewer.texture.is_none());
        drop(viewer); // Run the real Drop path without a session worker.
    }
    #[test]
    fn refuses_oversized_image_and_mismatched_png() {
        assert!(decode_png(7680, 4320, &[]).is_err());
        assert!(decode_png(0, 1080, &[]).is_err());
        assert!(decode_png(1, 1, b"not png").is_err());
    }
}
