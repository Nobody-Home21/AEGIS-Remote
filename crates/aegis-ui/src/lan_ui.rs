//! Foreground-only attended LAN engineering mode. This is not a Session-0
//! service or a centrally enrolled, grant-authorized commercial session.
//! It is built only on Windows and requires a local user click to start.
#[path = "insights.rs"]
mod insights;
use super::session_ui::{fresh_frame, Latencies, Latest, Pacing};
use super::{
    conversation::{clock, Chat},
    visual, Palette,
};
use aegis_attended::{
    pairing_verifier, AttendedClient, ClientOptions, Conversation, RefreshFrame, Update,
};
use aegis_crypto::Context;
use aegis_host_engine::EncodedRegion;
#[cfg(windows)]
use aegis_lan::LocatedHost;
use aegis_session::Consent;
use eframe::egui;
pub(crate) use insights::Summary;
use insights::{Activity, Counts};
#[cfg(windows)]
pub use sharing::{ShareStatus, Sharing};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
#[cfg(windows)]
mod sharing {
    use super::*;
    use aegis_attended::{
        serve_one_attended_private_lan, HostBackends, LocalHostPermit, NoInput, StopSignal,
    };
    use aegis_host_engine::{
        display::Display,
        region::{AreaCapture, Selection},
        windows::{ConsoleInput, PinnedScreen},
    };
    use p384::ecdsa::SigningKey;
    use rand_core::OsRng;
    use std::{net::IpAddr, sync::Mutex};
    use zeroize::Zeroize;
    #[derive(Clone, Debug)]
    pub enum ShareStatus {
        Waiting,
        Authenticating,
        Connected,
        Finished(String),
    }

    pub struct Sharing {
        pub ip: std::net::Ipv4Addr,
        pub port: u16,
        pub id: String,
        pub fingerprint: String,
        code: String,
        pub reveal: crate::session_ui::Reveal,
        pub public_key_sec1: String,
        pub consent: Consent,
        pub display: Display,
        pub area: Option<Selection>,
        pub expires: Instant,
        pub stop: StopSignal,
        pub chat: Chat,
        state: Arc<Mutex<ShareStatus>>,
    }
    impl Sharing {
        pub fn start(
            consent: Consent,
            interface: &str,
            display: Display,
            area: Option<Selection>,
        ) -> Result<Self, String> {
            Self::launch(consent, interface, display, area, None)
        }
        pub fn personal(
            consent: Consent,
            interface: &str,
            display: Display,
            profile: &crate::personal::Profile,
            until: Instant,
            delay: Duration,
        ) -> Result<Self, String> {
            if !display.primary {
                return Err("Personal access requires the primary display.".into());
            }
            Self::launch(
                consent,
                interface,
                display,
                None,
                Some((profile, until, delay)),
            )
        }
        fn launch(
            consent: Consent,
            interface: &str,
            display: Display,
            area: Option<Selection>,
            profile: Option<(&crate::personal::Profile, Instant, Duration)>,
        ) -> Result<Self, String> {
            display.scope(area, consent==Consent::ViewAndControl).map_err(|_|"Choose a supported display. Pointer permission requires the entire primary display.".to_owned())?;
            let screen = PinnedScreen(display);
            screen.check().map_err(|_|"Display unavailable or changed. Unlock the local desktop, refresh the displays and choose again.".to_owned())?;
            let ip = if interface.trim().is_empty() {
                aegis_lan::choose_private_interface().map_err(|e| {
                    format!("LAN interface unavailable: {e}. Enter your private LAN IPv4 manually.")
                })?
            } else {
                let addr: std::net::Ipv4Addr = interface
                    .trim()
                    .parse()
                    .map_err(|_| "Host interface must be a private IPv4 address (no port)")?;
                if !addr.is_private() || !aegis_lan::is_lan_address(addr) {
                    return Err("Host interface must be a private RFC1918 IPv4 address".into());
                }
                addr
            };
            let (listener, discovery, port) = aegis_lan::bind_attended(ip)
                .map_err(|e| format!("LAN listener unavailable: {e}"))?;
            let personal = profile.is_some();
            let identity = profile.map_or_else(
                || SigningKey::random(&mut OsRng),
                |(p, _, _)| p.identity.clone(),
            );
            let public = identity.verifying_key().to_encoded_point(false);
            let id = aegis_lan::support_id(public.as_bytes());
            let fingerprint = aegis_lan::fingerprint(public.as_bytes());
            let public_key_sec1 = hex::encode(public.as_bytes());
            let stop = StopSignal::default();
            let (code, secret, expires, delay) = if let Some((p, until, delay)) = profile {
                if !stop.bind_personal() {
                    return Err("Could not restrict personal session.".into());
                }
                (
                    String::new(),
                    hex::encode(p.verifier.as_slice()),
                    until,
                    delay,
                )
            } else {
                let code = aegis_lan::new_one_time_code();
                let secret = aegis_lan::pairing_secret(&code).map_err(str::to_owned)?;
                let expires = Instant::now() + Duration::from_secs(600);
                (code, secret, expires, Duration::ZERO)
            };
            let status = Arc::new(Mutex::new(ShareStatus::Waiting));
            let stop_worker = stop.clone();
            let state_worker = Arc::clone(&status);
            use aegis_attended::{PERSONAL_DEVICE, PERSONAL_HELPER, PERSONAL_TENANT};
            let permit = LocalHostPermit {
                tenant: if personal { PERSONAL_TENANT } else { "lab" }.into(),
                device: if personal {
                    PERSONAL_DEVICE
                } else {
                    "attended-host"
                }
                .into(),
                technician: if personal {
                    PERSONAL_HELPER
                } else {
                    "technician"
                }
                .into(),
                pairing_secret: secret,
                consent,
                expires,
            };
            let worker = move || {
                let ready = Instant::now() + delay;
                while Instant::now() < ready {
                    if stop_worker.is_cancelled()
                        || screen.check().is_err()
                        || Instant::now() >= expires
                    {
                        stop_worker.cancel();
                        return;
                    }
                    thread::sleep(Duration::from_millis(75));
                }
                let ad_key = identity.clone();
                let ad_stop = stop_worker.clone();
                let ad_thread = thread::spawn(move || {
                    let mut packet = [0_u8; 512];
                    let mut served = 0u32;
                    let mut window = Instant::now();
                    let respond = if personal {
                        aegis_lan::answer_personal
                    } else {
                        aegis_lan::answer
                    };
                    while !ad_stop.is_cancelled()
                        && !ad_stop.is_claimed()
                        && Instant::now() < expires
                        && (personal || served < 256)
                    {
                        if personal && window.elapsed() >= Duration::from_secs(60) {
                            window = Instant::now();
                            served = 0;
                        }
                        if served >= 256 {
                            thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                        match discovery.recv_from(&mut packet) {
                            Ok((length, address)) if matches!(address.ip(), IpAddr::V4(ip) if aegis_lan::is_lan_address(ip)) => {
                                if let Some(reply) = respond(&packet[..length], &ad_key, port) {
                                    let _ = discovery.send_to(&reply, address);
                                    served += 1;
                                }
                            }
                            Ok(_) => {}
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::TimedOut
                                        | std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::Interrupted
                                ) => {}
                            Err(_) => break,
                        }
                    }
                });
                let result = if let Some(selection) = area {
                    serve_one_attended_private_lan(
                        &listener,
                        &identity,
                        permit,
                        HostBackends::new(AreaCapture(selection, screen), NoInput, screen),
                        stop_worker.clone(),
                    )
                    .map_err(|e| {
                        format!(
                            "Area sharing ended. Check the display and start a new invitation. {e}"
                        )
                    })
                } else if consent == Consent::ViewAndControl
                    || (!personal && display.allows_pointer())
                {
                    ConsoleInput::web_capable()
                        .map_err(|e| format!("Input backend unavailable: {e:?}"))
                        .and_then(|input| {
                            serve_one_attended_private_lan(
                                &listener,
                                &identity,
                                permit,
                                HostBackends::new(screen, input, screen),
                                stop_worker.clone(),
                            )
                            .map_err(|e| format!("Screen sharing ended: {e}"))
                        })
                } else {
                    serve_one_attended_private_lan(
                        &listener,
                        &identity,
                        permit,
                        HostBackends::new(screen, NoInput, screen),
                        stop_worker.clone(),
                    )
                    .map_err(|e| format!("Screen sharing ended: {e}"))
                };
                stop_worker.cancel();
                let summary = match result {
                    Ok(info) => format!(
                        "Session ended: {} encrypted frames, {} input commands",
                        info.frames, info.input_commands
                    ),
                    Err(msg) => msg,
                };
                if let Ok(mut state) = state_worker.lock() {
                    *state = ShareStatus::Finished(summary);
                }
                let _ = ad_thread.join();
            };
            thread::Builder::new()
                .name("aegis-attended-lan".into())
                .spawn(worker)
                .map_err(|e| format!("Cannot start LAN session worker: {e}"))?;
            Ok(Self {
                ip,
                port,
                id,
                fingerprint,
                code,
                reveal: Default::default(),
                public_key_sec1,
                consent,
                display,
                area,
                expires,
                stop,
                chat: Chat::default(),
                state: status,
            })
        }
        /// A new single-use loopback receiver for the authenticated Hub relay.
        /// Never advertise a LAN invitation or a fallback pairing code here.
        pub fn managed(
            owner: &aegis_hub::Enrollment,
            r: &aegis_hub::Session,
            grant: &crate::preapproval::Preapproval,
            display: Display,
        ) -> Result<Self, String> {
            let secret = grant.authorize(owner, r).map_err(str::to_owned)?;
            if !display.primary {
                return Err("Only the primary display may be preauthorized".into());
            }
            display
                .scope(None, r.requested_control)
                .map_err(|_| "Display scope changed".to_owned())?;
            let screen = PinnedScreen(display);
            screen.check().map_err(|_| {
                "Unlock this desktop and choose the primary display again".to_owned()
            })?;
            let consent = if r.requested_control {
                Consent::ViewAndControl
            } else {
                Consent::ViewOnly
            };
            let ip = std::net::Ipv4Addr::LOCALHOST;
            let listener = std::net::TcpListener::bind((ip, 0)).map_err(|e| e.to_string())?;
            let port = listener.local_addr().map_err(|e| e.to_string())?.port();
            let identity = grant.identity.clone();
            let public = identity.verifying_key().to_encoded_point(false);
            let fingerprint = aegis_lan::fingerprint(public.as_bytes());
            let public_key_sec1 = hex::encode(public.as_bytes());
            let stop = StopSignal::default();
            if !stop.bind_preapproved(&r.id, &r.technician_key) {
                return Err("Invalid preauthorization".into());
            }
            let state = Arc::new(Mutex::new(ShareStatus::Waiting));
            let state_worker = state.clone();
            let worker = stop.clone();
            let expires = Instant::now() + Duration::from_secs(60);
            let permit = LocalHostPermit {
                tenant: "lab".into(),
                device: "attended-host".into(),
                technician: "technician".into(),
                consent,
                pairing_secret: secret,
                expires,
            };
            thread::Builder::new()
                .name("aegis-managed".into())
                .spawn(move || {
                    use aegis_attended::serve_one_with_stop;
                    let result = if consent == Consent::ViewAndControl {
                        ConsoleInput::pointer_only()
                            .map_err(|e| format!("Input backend unavailable: {e:?}"))
                            .and_then(|input| {
                                serve_one_with_stop(
                                    &listener,
                                    &identity,
                                    permit,
                                    screen,
                                    input,
                                    screen,
                                    worker.clone(),
                                )
                                .map_err(|e| e.to_string())
                            })
                    } else {
                        serve_one_with_stop(
                            &listener,
                            &identity,
                            permit,
                            screen,
                            NoInput,
                            screen,
                            worker.clone(),
                        )
                        .map_err(|e| e.to_string())
                    };
                    worker.cancel();
                    if let Ok(mut status) = state_worker.lock() {
                        *status = ShareStatus::Finished(match result {
                            Ok(info) => format!(
                                "Unattended session ended after {} encrypted frames",
                                info.frames
                            ),
                            Err(error) => format!("Preauthorized connection closed. {error}"),
                        });
                    }
                })
                .map_err(|e| e.to_string())?;
            Ok(Self {
                ip,
                port,
                id: owner.support_id.clone(),
                fingerprint,
                code: String::new(),
                reveal: Default::default(),
                public_key_sec1,
                consent,
                display,
                area: None,
                expires,
                stop,
                chat: Chat::default(),
                state,
            })
        }
        pub fn status(&self) -> ShareStatus {
            let state = self.state.lock().map_or_else(
                |_| ShareStatus::Finished("Worker status unavailable".into()),
                |s| s.clone(),
            );
            if !matches!(state, ShareStatus::Waiting) {
                return state;
            }
            if self.stop.is_cancelled() {
                return ShareStatus::Finished("Sharing ended".into());
            }
            if self.stop.is_authenticated() {
                return ShareStatus::Connected;
            }
            if self.stop.is_claimed() {
                return ShareStatus::Authenticating;
            }
            state
        }
        pub fn is_live(&self) -> bool {
            match self.status() {
                ShareStatus::Waiting | ShareStatus::Authenticating => Instant::now() < self.expires,
                ShareStatus::Connected => true,
                ShareStatus::Finished(_) => false,
            }
        }
        pub fn visible_code(&mut self, focused: bool) -> Option<(&str, u64)> {
            self.retire_code();
            if self.code.is_empty() {
                return None;
            }
            let seconds = self.reveal.remaining(Instant::now(), focused)?;
            Some((&self.code, seconds))
        }
        pub fn copy_code(&mut self, ctx: &egui::Context) -> bool {
            self.retire_code();
            if !ctx.input(|i| i.focused) || self.code.is_empty() {
                return false;
            }
            ctx.copy_text(self.code.clone());
            true
        }
        pub fn retire_code(&mut self) {
            if self.stop.is_claimed() || self.stop.is_cancelled() || Instant::now() >= self.expires
            {
                self.reveal.hide();
                self.code.zeroize();
            }
        }
        pub fn stop(&mut self) {
            self.stop.cancel();
            self.code.zeroize();
        }
    }
    impl Drop for Sharing {
        fn drop(&mut self) {
            self.stop();
        }
    }
}
#[derive(Debug)]
pub(super) enum Control {
    Refresh(u32),
    Stop,
    Click {
        queued: Instant,
        x: i32,
        y: i32,
        frame_index: u64,
        right: bool,
        browser: bool,
    },
}

enum Event {
    Connected(Consent, Conversation),

    Error(String),
    Finished(String),
}

/// Compose in the worker before publishing. Skipping a display tick must never
/// lose an incremental update or leave the next click aimed at an old image.
#[derive(Default)]
struct Canvas {
    image: Option<Arc<egui::ColorImage>>,
    index: u64,
}
#[derive(Debug)]
enum Paint {
    Hide,
    Full,
    Patches(Vec<([usize; 2], egui::ColorImage)>),
    Same,
}
struct DesktopFrame {
    image: Option<Arc<egui::ColorImage>>,
    base: u64,
    index: u64,
    paint: Paint,
    interval: Duration,
    received: Instant,
    deadline: Instant,
    pointer: bool,
    totals: Counts,
    refreshed: u32,
}
impl Canvas {
    fn compose(&mut self, frame: RefreshFrame) -> Result<(Paint, usize), String> {
        match frame {
            RefreshFrame::Paused => {
                *self = Self::default();
                Ok((Paint::Hide, 0))
            }
            RefreshFrame::Unchanged { base, index } => {
                if self.image.is_none() || base != self.index || base.checked_add(1) != Some(index)
                {
                    return Err("Missing screen baseline".into());
                }
                self.index = index;
                Ok((Paint::Same, 0))
            }
            RefreshFrame::Png {
                base,
                index,
                width,
                height,
                rect,
                bytes,
            } => self.apply(
                base,
                index,
                [width, height],
                vec![EncodedRegion { rect, bytes }],
            ),
            RefreshFrame::Regions {
                base,
                index,
                width,
                height,
                parts,
            } => {
                if base == 0 || parts.len() < 2 {
                    return Err("Missing multi-region baseline".into());
                }
                self.apply(base, index, [width, height], parts)
            }
        }
    }

    fn apply(
        &mut self,
        base: u64,
        index: u64,
        [width, height]: [u32; 2],
        parts: Vec<EncodedRegion>,
    ) -> Result<(Paint, usize), String> {
        let size = [width as usize, height as usize];
        if index <= self.index
            || width > 7680
            || height > 4320
            || width == 0
            || height == 0
            || u64::from(width) * u64::from(height) > 3840 * 2160
            || parts.is_empty()
            || parts.len() > aegis_host_engine::REGION_LIMIT
            || (base == 0 && (parts.len() != 1 || parts[0].rect != [0, 0, width, height]))
            || (base != 0
                && (base != self.index
                    || base.checked_add(1) != Some(index)
                    || self.image.as_ref().is_none_or(|img| img.size != size)))
        {
            return Err("Screen region does not match the displayed image".into());
        }
        let mut decoded = Vec::with_capacity(parts.len());
        let mut bytes = 0usize;
        let mut area = 0u64;
        // Validate the complete set and decode each image into temporary memory.
        // A damaged final part must never modify the previous image or its index.
        for (i, part) in parts.iter().enumerate() {
            let [x, y, w, h] = part.rect;
            if w == 0
                || h == 0
                || x.checked_add(w).is_none_or(|v| v > width)
                || y.checked_add(h).is_none_or(|v| v > height)
                || part.bytes.len() > 4 * 1024 * 1024 - bytes
            {
                return Err("Invalid image region".into());
            }
            area += u64::from(w) * u64::from(h);
            if parts.len() > 1 && area > u64::from(width) * u64::from(height) / 2 {
                return Err("Excessive update size".into());
            }
            for prev in &parts[..i] {
                let [a, b, c, d] = prev.rect;
                if x < a + c && a < x + w && y < b + d && b < y + h {
                    return Err("Overlapping image regions".into());
                }
            }
            let rgba = decode_png(w, h, &part.bytes)?;
            bytes += part.bytes.len();
            decoded.push((
                [x as usize, y as usize],
                egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba),
            ));
        }
        let paint = if base == 0 {
            let (_, img) = decoded.pop().ok_or("Missing full image")?;
            self.image = Some(Arc::new(img));
            Paint::Full
        } else {
            let canvas = Arc::make_mut(self.image.as_mut().ok_or("No current desktop")?);
            for ([x, y], patch) in &decoded {
                for (i, src) in patch.pixels.chunks_exact(patch.size[0]).enumerate() {
                    let pos = (y + i) * size[0] + x;
                    canvas.pixels[pos..pos + src.len()].copy_from_slice(src);
                }
            }
            Paint::Patches(decoded)
        };
        self.index = index;
        Ok((paint, bytes))
    }
}
/// A queued event cannot survive a privacy transition, even after the user
/// restores the image. A slow network must never cause a delayed click.
#[derive(Clone)]
struct LocalView(Arc<std::sync::Mutex<Option<Instant>>>);
impl Default for LocalView {
    fn default() -> Self {
        Self(Arc::new(std::sync::Mutex::new(Some(Instant::now()))))
    }
}
impl LocalView {
    fn visible(&self) -> bool {
        self.0.lock().is_ok_and(|v| v.is_some())
    }
    fn admits(&self, at: Instant) -> bool {
        self.0
            .lock()
            .is_ok_and(|v| v.is_some_and(|start| at >= start))
    }
    fn click(&self, queued: Instant) -> bool {
        Instant::now()
            .checked_duration_since(queued)
            .is_some_and(|d| d <= Duration::from_millis(450))
            && self.admits(queued)
    }
    fn set(&self, show: bool) {
        if let Ok(mut current) = self.0.lock() {
            *current = show.then(Instant::now);
        }
    }
}
pub struct Viewer {
    latest: Latest<DesktopFrame>,
    last_update: Option<Instant>,
    shown: std::collections::VecDeque<Instant>,
    latency: Duration,
    timings: Latencies,
    interval: Duration,
    camera: super::viewport::Camera,
    local_view: LocalView,
    paused: bool,
    saver: Arc<AtomicBool>,
    show_chat: bool,
    chat: Chat,
    wire: Conversation,
    deadline: Option<Instant>,
    activity: Activity,
    via_hub: bool,
    restricted: bool,
    pub personal: bool,
    tab: Option<Arc<super::browser::Tab>>,
    feed: Arc<std::sync::Mutex<std::sync::Weak<super::browser::Tab>>>,
    tab_error: Option<&'static str>,
    events: Receiver<Event>,
    commands: SyncSender<Control>,
    stopped: Arc<AtomicBool>,
    texture: Option<egui::TextureHandle>,
    frame_index: Option<u64>,
    dimensions: Option<(u32, u32)>,
    mode: Option<Consent>,
    pub status: String,
    pub active: bool,
}

fn decode_png(width: u32, height: u32, png: &[u8]) -> Result<Vec<u8>, String> {
    if width == 0
        || height == 0
        || u64::from(width) * u64::from(height) > 3840 * 2160
        || png.len() < 33
        || png.len() > 4 * 1024 * 1024
        || &png[..8] != b"\x89PNG\r\n\x1a\n"
        || &png[12..16] != b"IHDR"
        || u32::from_be_bytes(png[16..20].try_into().map_err(|_| "PNG width header")?) != width
        || u32::from_be_bytes(png[20..24].try_into().map_err(|_| "PNG height header")?) != height
    {
        return Err("Invalid or oversized remote PNG frame".into());
    }
    let img = image::load_from_memory_with_format(png, image::ImageFormat::Png)
        .map_err(|_| "Remote PNG decoding failed")?;
    if img.width() != width || img.height() != height {
        return Err("Remote PNG changed dimensions".into());
    }
    Ok(img.into_rgba8().into_raw())
}

/// Exercise capture, incremental encoding and viewer composition locally.
/// No server, authentication material, disk output or remote input.
fn exercise_capture(
    mut source: impl aegis_host_engine::CaptureBackend,
    expected: [u32; 2],
) -> Result<String, String> {
    let start = Instant::now();
    let mut previous = None;
    let mut canvas = Canvas::default();
    let mut bytes: usize = 0;
    for index in 1..=3 {
        let frame = source
            .capture_native()
            .ok_or("No native capture backend.")?
            .map_err(|_| "Display unavailable. Refresh displays and check the local console.")?;
        if [frame.width, frame.height] != expected {
            return Err("The display size changed. Refresh the displays.".into());
        }
        let diff = frame
            .updates(previous.as_ref(), true)
            .map_err(|_| "Could not encode the selected picture.")?;
        let base = index - 1;
        let (width, height) = (frame.width, frame.height);
        let mut parts = diff.regions;
        let update = match parts.len() {
            0 => RefreshFrame::Unchanged { index, base },
            1 => {
                let part = parts.pop().ok_or("Missing image")?;
                RefreshFrame::Png {
                    width,
                    height,
                    index,
                    base: if part.rect == [0, 0, width, height] {
                        0
                    } else {
                        base
                    },
                    rect: part.rect,
                    bytes: part.bytes,
                }
            }
            _ => RefreshFrame::Regions {
                base,
                index,
                width,
                height,
                parts,
            },
        };
        bytes += canvas.compose(update)?.1;
        previous = Some(frame);
    }
    if canvas.image.as_ref().map(|img| img.size) != Some(expected.map(|n| n as usize)) {
        return Err("The final picture size did not match the selection.".into());
    }
    Ok(format!(
        "{} × {} verified · 3 updates · {} KiB PNG · {} ms total",
        expected[0],
        expected[1],
        bytes.div_ceil(1024),
        start.elapsed().as_millis()
    ))
}
#[cfg(windows)]
pub fn test_selection(
    display: aegis_host_engine::display::Display,
    area: Option<aegis_host_engine::region::Selection>,
) -> String {
    use aegis_host_engine::{region::AreaCapture, windows::PinnedScreen};
    let Ok([_, _, w, h]) = display.scope(area, false) else {
        return "Selection invalid. Choose a display and area again.".into();
    };
    let source = PinnedScreen(display);
    let result = if let Some(rect) = area {
        exercise_capture(AreaCapture(rect, source), [w, h])
    } else {
        exercise_capture(source, [w, h])
    };
    match result {
        Ok(note) => format!(
            "Display {} · {note}. No pixels were saved or transmitted.",
            display.layout.monitor
        ),
        Err(error) => format!("Local check failed. {error}"),
    }
}

impl Viewer {
    #[cfg(windows)]
    pub fn start(host: LocatedHost, one_time_code: &str) -> Result<Self, String> {
        if host.personal {
            if !crate::personal::valid(one_time_code) {
                return Err("Enter the 15–128 character personal password.".into());
            }
            let derived = aegis_hub::join::derive_key(one_time_code, &host.identity_sec1);
            let options = ClientOptions {
                address: host.address,
                context: Context {
                    tenant: aegis_attended::PERSONAL_TENANT.into(),
                    endpoint: aegis_attended::PERSONAL_DEVICE.into(),
                    technician: aegis_attended::PERSONAL_HELPER.into(),
                    grant_id: aegis_attended::personal_route(&host.identity_sec1),
                },
                host_identity_sec1: host.identity_sec1,
                pairing_secret: hex::encode(derived.as_slice()),
            };
            return Self::start_with_options(options, true, None);
        }
        let secret = aegis_lan::pairing_secret(one_time_code).map_err(str::to_owned)?;
        let options = ClientOptions {
            address: host.address,
            host_identity_sec1: host.identity_sec1,
            context: Context {
                tenant: "lab".into(),
                endpoint: "attended-host".into(),
                technician: "technician".into(),
                grant_id: pairing_verifier(&secret),
            },
            pairing_secret: secret,
        };
        Self::start_with_options(options, true, None)
    }
    /// The Hub relay is a locally bound stream; this identity is attested
    /// by the enrolled Host and checked against the attended handshake.
    pub fn start_relay(
        port: u16,
        host_identity_sec1: Vec<u8>,
        one_time_code: &str,
        approved_control: bool,
    ) -> Result<Self, String> {
        if port == 0 || host_identity_sec1.len() != 97 || host_identity_sec1.first() != Some(&4) {
            return Err("Invalid Host identity or relay listener".into());
        }
        let secret = aegis_lan::pairing_secret(one_time_code).map_err(str::to_owned)?;
        let options = ClientOptions {
            address: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
            host_identity_sec1,
            context: Context {
                tenant: "lab".into(),
                endpoint: "attended-host".into(),
                technician: "technician".into(),
                grant_id: pairing_verifier(&secret),
            },
            pairing_secret: secret,
        };
        Self::start_with_options(options, false, Some(approved_control))
    }
    #[cfg(windows)]
    pub fn start_password_relay(
        port: u16,
        public: Vec<u8>,
        password: &str,
        r: &aegis_hub::Session,
    ) -> Result<Self, String> {
        if !r.personal
            || r.web_client
            || !r.access_id.is_empty()
            || !crate::personal::valid(password)
            || r.phase != aegis_hub::model::SessionPhase::HostApprovedTransportOnly
            || r.requested_control != r.approved_control
            || port == 0
            || public.len() != 97
            || public.first() != Some(&4)
        {
            return Err("Check the personal password and approved session.".into());
        }
        let scope =
            aegis_pairing::personal_scope(&r.id, &r.technician_key, false, r.approved_control)
                .map_err(|_| "Invalid request")?;
        let derived = aegis_hub::join::derive_key(password, &public);
        let options = ClientOptions {
            address: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
            context: Context {
                tenant: aegis_attended::PERSONAL_TENANT.into(),
                endpoint: aegis_attended::PERSONAL_DEVICE.into(),
                technician: scope,
                grant_id: aegis_attended::personal_route(&public),
            },
            host_identity_sec1: public,
            pairing_secret: hex::encode(derived.as_slice()),
        };
        Self::start_with_options(options, false, Some(r.approved_control))
    }
    #[cfg(windows)]
    pub fn start_managed(
        port: u16,
        host_identity_sec1: Vec<u8>,
        credential: &str,
        r: &aegis_hub::Session,
    ) -> Result<Self, String> {
        let options = crate::preapproval::viewer_options(port, host_identity_sec1, credential, r)?;
        Self::start_with_options(options, false, Some(r.approved_control))
    }
    fn start_with_options(
        options: ClientOptions,
        private_lan: bool,
        approved_control: Option<bool>,
    ) -> Result<Self, String> {
        let personal = options.context.technician.starts_with("personal:");
        let restricted = options.context.technician.starts_with("managed:") || personal;
        let (tx, events) = mpsc::channel();
        let latest = Latest::new();
        let producer = latest.clone();
        let feed = Arc::new(std::sync::Mutex::new(
            std::sync::Weak::<super::browser::Tab>::new(),
        ));
        let browser_feed = feed.clone();
        let (commands, rx) = mpsc::sync_channel(8);
        let stopped = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stopped);
        let local_view = LocalView::default();
        let visible = local_view.clone();
        let data_saver = Arc::new(AtomicBool::new(false));
        let saver = Arc::clone(&data_saver);
        thread::Builder::new()
            .name("aegis-attended-viewer".into())
            .spawn(move || {
                let connection = if private_lan {
                    AttendedClient::connect_private_lab(options)
                } else {
                    AttendedClient::connect(options)
                };
                let mut client = match connection {
                    Ok(c) => c,
                    Err(e) => {
                        let notice = if personal {
                            "Unable to connect. Verify the personal password and confirm access is still on. Repeated failures turn access off.".into()
                        }else{format!("Host rejected connection: {e}")};
                        let _ = tx.send(Event::Finished(notice));
                        return;
                    }
                };
                if let Some(approved_control) = approved_control {
                    let actual_control = client.mode() == Consent::ViewAndControl;
                    if approved_control != actual_control {
                        let _ = client.disconnect();
                        let _ = tx.send(Event::Finished(
                            "Inner Host permission differs from Hub approval; refusing session"
                                .into(),
                        ));
                        return;
                    }
                }
                let incremental=match client.negotiate_updates(){
                    Ok(active)=>active,
                    Err(_)=>{let _=tx.send(Event::Finished("Could not negotiate screen sharing. Please start a new invitation.".into()));return;}
                };
                let mut canvas=Canvas::default();

                let mut totals=Counts::default();
                let (mut refresh,mut refreshed)=(0u32,0u32);
                if tx.send(Event::Connected(client.mode(),client.conversation())).is_err() {
                    return;
                }
                let mut exit = "Session ended".to_string();
                let mut pacing=Pacing::default();
                let mut next_view = Instant::now();
                while !worker_stop.load(Ordering::Acquire) {
                    let wait = next_view.saturating_duration_since(Instant::now());
                    match rx.recv_timeout(wait) {
                        Ok(Control::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Ok(Control::Refresh(id))=>{
                            if incremental {
                                client.request_full_image();
                                refresh=id;
                            }
                        }
                        Ok(Control::Click {
                            queued,
                            x,
                            y,
                            frame_index,
                            right,
                            browser,
                        }) => {
                            if !visible.click(queued){continue}
                            if browser && (!client.conversation().peer_browser() || !client.conversation().local_browser()) {continue}
                            if worker_stop.load(Ordering::Acquire) {
                                break;
                            }
                            match client.click_at_frame(x, y, right, frame_index) {
                                Ok(true) => {}
                                Ok(false) => {
                                    if tx
                                        .send(Event::Error(
                                            "Click declined"
                                                .into(),
                                        ))
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    exit = format!("Input failed: {e}");
                                    break;
                                }
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                    if worker_stop.load(Ordering::Acquire) {
                        break;
                    }
                    if Instant::now() < next_view {
                        continue;
                    }
                    let requested = Instant::now();
                    let response=if incremental{
                        client.refresh()
                    }else{
                        client.view().map(|(width,height,bytes)|Update{
                            pointer:client.mode()==Consent::ViewAndControl,
                            seconds_left:u16::MAX,
                            frame:RefreshFrame::Png{base:0,index:client.last_frame_index(),width,height,rect:[0,0,width,height],bytes}
                        })
                    };
                    let update=match response{
                        Ok(u)=>u,
                        Err(e)=>{
                            exit=format!("Session ended. The host stopped sharing or the connection closed. {e}");
                            break;
                        }
                    };
                    if worker_stop.load(Ordering::Acquire){break}
                    let base=canvas.index;
                    let (paint,bytes)=match canvas.compose(update.frame){
                        Ok(x)=>x,
                        Err(error)=>{exit=error;break}
                    };
                    totals.add(&paint,bytes);
                    if matches!(paint,Paint::Full){refreshed=refresh;}
                    let paused=matches!(paint,Paint::Hide);
                    let interval=pacing.next(matches!(paint,Paint::Same),update.pointer,saver.load(Ordering::Acquire),paused,paused&&client.conversation().files().in_flight());
                    next_view=requested+interval;
                    // This is a per-picture freshness deadline, never the connection lifetime.
                    let deadline=requested+Duration::from_secs(u64::from(update.seconds_left.min(12)));
                    // Publish directly from the authenticated worker. An obscured
                    // native window can stop repainting without interrupting a tab.
                    if let Some(tab)=browser_feed.lock().ok().and_then(|slot|slot.upgrade()){
                        if let Some(pixels)=&canvas.image{
                            let areas=match &paint{
                                Paint::Patches(parts)=>parts.iter().map(|([x,y],p)|[*x,*y,p.size[0],p.size[1]]).collect(),
                                _=>Vec::new()
                            };
                            tab.publish_regions(pixels,canvas.index,requested,deadline,update.pointer,areas);
                        }
                    }
                    if let Err(error)=producer.publish(DesktopFrame{
                        base,index:canvas.index,paint,image:canvas.image.clone(),
                        interval,received:requested,deadline,
                        pointer:update.pointer,totals,refreshed,
                    }){exit=error.into();break}
                }
                let _ = client.disconnect();
                drop(client);
                let _ = tx.send(Event::Finished(exit));
            })
            .map_err(|e| format!("Cannot start viewer: {e}"))?;
        Ok(Self {
            events,
            commands,
            stopped,
            texture: None,
            frame_index: None,
            latest,
            last_update: None,
            shown: std::collections::VecDeque::with_capacity(10),
            latency: Duration::ZERO,
            timings: Latencies::default(),
            interval: Duration::ZERO,
            camera: super::viewport::Camera::default(),
            local_view,
            paused: false,
            saver: data_saver,
            chat: Chat::default(),
            show_chat: false,
            wire: Conversation::default(),
            deadline: None,
            activity: Activity::default(),
            via_hub: !private_lan,
            restricted,
            personal,
            tab: None,
            feed,
            tab_error: None,
            dimensions: None,
            mode: None,
            status: "Verifying host identity…".into(),
            active: true,
        })
    }

    pub fn is_authenticated(&self) -> bool {
        self.active && self.mode.is_some()
    }
    fn attach_tab(&mut self, tab: super::browser::Tab) {
        let tab = Arc::new(tab);
        if let Ok(mut feed) = self.feed.lock() {
            *feed = Arc::downgrade(&tab);
        }
        self.tab = Some(tab);
    }
    fn end_tab(&mut self) {
        self.wire.set_browser(false);
        self.tab = None;
    }
    fn clear_picture(&mut self) {
        self.texture = None;
        self.frame_index = None;
        self.dimensions = None;
        self.last_update = None;
        self.shown.clear();
        self.camera.reset();
    }
    fn set_visible(&mut self, show: bool) {
        self.local_view.set(show);
        self.end_tab();
        self.show_chat = false;
        self.activity.open = false;
        self.clear_picture();
        self.latest.take();
    }
    pub fn stop(&mut self) {
        self.local_view.set(false);
        self.clear_picture();
        self.end_tab();
        self.stopped.store(true, Ordering::Release);
        self.wire.close();
        let _ = self.commands.try_send(Control::Stop);
    }
    fn finish(&mut self, message: String) {
        self.end_tab();
        self.chat = Chat::default();
        self.status = message;
        self.active = false;
        self.mode = None;
        self.local_view.set(false);
        self.clear_picture();
        self.latest.take();
    }

    pub fn poll(&mut self, ctx: &egui::Context) {
        while self.active {
            match self.events.try_recv() {
                Ok(Event::Connected(mode, wire)) => {
                    self.activity.started = Some(Instant::now());
                    self.activity.capable = wire.enabled();
                    self.activity.regions = wire.supports_regions();
                    self.wire = wire;
                    self.mode = Some(mode);
                    self.status = match mode {
                        Consent::ViewOnly => "View only",
                        Consent::ViewAndControl => "Pointer approved",
                    }
                    .into();
                }
                Ok(Event::Error(message)) => self.status = message,
                Ok(Event::Finished(message)) => self.finish(message),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.finish("Viewer closed unexpectedly".into())
                }
            }
        }
        if !self.active {
            return;
        }
        if self.tab.as_ref().is_some_and(|t| !t.live()) {
            self.end_tab();
        }
        self.chat.poll(&self.wire);
        if self.local_view.visible() && self.chat.files.incoming(&self.wire) {
            self.show_chat = true;
            self.activity.open = false;
        }
        if let Some(frame) = self.latest.take() {
            self.deadline = Some(frame.deadline);
            // A click belongs to the picture under the initial press. Compare
            // cumulative counts so a skipped UI tick also invalidates the press.
            if self.activity.totals.full != frame.totals.full
                || self.activity.totals.partial != frame.totals.partial
            {
                self.camera.image_changed();
            }
            self.activity
                .record(Instant::now(), frame.totals, frame.refreshed);
            if !frame.pointer {
                self.mode = Some(Consent::ViewOnly);
            }
            self.paused = frame.image.is_none();
            let Some(image) = frame.image else {
                self.clear_picture();
                self.status = "Paused by host".into();
                return;
            };
            if !self.local_view.admits(frame.received) || Instant::now() >= frame.deadline {
                self.clear_picture();
                return;
            }
            let size = image.size;
            if self
                .dimensions
                .is_some_and(|(w, h)| [w as usize, h as usize] != size)
            {
                self.clear_picture();
            }
            if let Some(texture) = self.texture.as_mut() {
                // A lagging renderer skips obsolete frames. Recover from the entire
                // composed snapshot when the on-GPU base differs from this patch.
                match frame.paint {
                    Paint::Same if self.frame_index == Some(frame.base) => {}
                    Paint::Patches(parts) if self.frame_index == Some(frame.base) => {
                        for (at, patch) in parts {
                            texture.set_partial(at, patch, egui::TextureOptions::LINEAR);
                        }
                    }
                    _ => texture.set(egui::ImageData::Color(image), egui::TextureOptions::LINEAR),
                }
            } else {
                self.texture = Some(ctx.load_texture(
                    "aegis-attended-frame",
                    egui::ImageData::Color(image),
                    egui::TextureOptions::LINEAR,
                ));
            }
            self.frame_index = Some(frame.index);
            self.dimensions = Some((size[0] as u32, size[1] as u32));
            self.last_update = Some(frame.received);
            let presented = Instant::now();
            self.latency = presented.saturating_duration_since(frame.received);
            self.timings.push(self.latency);
            self.interval = frame.interval;
            self.shown.push_back(presented);
            if self.shown.len() > 10 {
                self.shown.pop_front();
            }
            self.status = if frame.pointer {
                "Pointer approved"
            } else {
                "View only"
            }
            .to_owned();
        }
    }

    pub fn show(&mut self, root: &mut egui::Ui, p: Palette) -> bool {
        let ctx = root.ctx().clone();
        self.poll(&ctx);
        if !self.active {
            return false;
        }
        ctx.request_repaint_after(Duration::from_millis(40));
        let mut end = false;
        let root_wide = root.available_width() >= 640.;
        let show_clock = root.available_width() >= 460.;
        let wide = root.available_width() >= 880.;
        let full = ctx.input(|i| i.viewport().fullscreen.unwrap_or(false));
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if full {
                ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(false));
            } else if self.activity.open {
                self.activity.open = false;
            } else if self.show_chat {
                self.show_chat = false;
            } else if self.is_authenticated() && self.local_view.visible() {
                self.set_visible(false);
            }
        }
        egui::Panel::top("viewer_bar")
            .frame(egui::Frame::new().fill(p.surface).inner_margin(12))
            .show(root, |ui| {
                ui.horizontal(|ui| {
                    visual::emblem(ui);
                    if root_wide{ui.strong(if self.personal{
                        "Personal access"
                    }else if self.via_hub {
                        "Managed Hub"
                    } else {
                        "Direct LAN"
                    });}
                    if self.is_authenticated() {
                        visual::status(
                            ui,
                            if self.paused { p.caution } else { p.positive },
                            if self.local_view.visible(){&self.status}else{"Hidden locally"},
                        );
                    } else {
                        ui.spinner();
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        end = visual::stop(ui, "Disconnect");
                        if let Some(start) = self.activity.started.filter(|_|show_clock) {
                            ui.label(egui::RichText::new(format!("{} elapsed", clock(start.elapsed()))).monospace().color(p.muted));
                        }
                    });
                });
                ui.horizontal_wrapped(|ui| {
                    if !self.is_authenticated(){return}
                    if !self.local_view.visible(){
                        ui.label("This connection is still active.");
                        return;
                    }
                    if !self.paused {
                        self.camera.toolbar(ui,self.mode==Some(Consent::ViewAndControl));
                    }
                    if ui
                        .button(if full {
                            "Exit full screen"
                        } else {
                            "Full screen"
                        })
                        .clicked()
                    {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(!full));
                    }
                    if ui.button("Hide picture").on_hover_text("Clear this viewer and close its browser tab. Sharing continues.").clicked(){
                        self.set_visible(false);return;
                    }
                    let mut reduced = self.saver.load(Ordering::Acquire);
                    if ui
                        .checkbox(&mut reduced, "Save data")
                        .on_hover_text("Use a 350 ms interval. Normally, unchanged view-only screens slow down automatically.")
                        .changed()
                    {
                        self.saver.store(reduced, Ordering::Release);
                    }
                    if self.wire.supports_tools() && !self.restricted && !self.paused {
                        if self.tab.is_some() {
                            if ui.button("End browser tab").clicked() {
                                self.end_tab()
                            }
                        } else if ui
                            .add_enabled(
                                self.wire.peer_browser(),
                                egui::Button::new("Browser view"),
                            )
                            .on_disabled_hover_text(
                                "Ask the person sharing to allow browser view first.",
                            )
                            .on_hover_text(
                                "Open a one-time tab on this PC with the same permissions.",
                            )
                            .clicked()
                        {
                            match super::browser::Tab::launch(
                                self.wire.clone(),
                                self.commands.clone(),
                            ) {
                                Ok((tab, url)) => {
                                    self.attach_tab(tab);
                                    self.tab_error = None;
                                    ctx.open_url(egui::OpenUrl::new_tab(url));
                                }
                                Err(error) => self.tab_error = Some(error),
                            }
                        }
                        if let Some(err) = self.tab_error {
                            ui.colored_label(p.caution, err);
                        }
                    }
                    if ui.selectable_label(self.activity.open,"Session details").on_hover_text("Timing, image data, and refresh options").clicked(){
                        self.activity.open = !self.activity.open;self.show_chat=false;
                    }
                    if self.wire.enabled() {
                        let label = if self.chat.unread > 0 {
                            format!("Chat  ({})", self.chat.unread)
                        } else if self.show_chat {
                            "Close panel".into()
                        } else {
                            if self.wire.supports_tools() && !self.restricted {
                                "Chat & files".into()
                            } else {
                                "Chat".into()
                            }
                        };
                        if ui.selectable_label(self.show_chat, label).clicked() {
                            self.show_chat = !self.show_chat;self.activity.open=false;
                        }
                    }
                });
            });
        egui::Panel::bottom("viewer_stats").frame(egui::Frame::new().fill(p.surface).inner_margin(9)).show(root,|ui|{
            ui.horizontal_wrapped(|ui|{
                if !show_clock {
                    if let Some(start)=self.activity.started{ui.strong(format!("{} elapsed",clock(start.elapsed())));}
                }
                if !self.local_view.visible(){ui.small("The helper picture and chat are hidden locally.");}
                else if let Some((w,h))=self.dimensions{
                    let shown=self.shown.iter().filter(|t|t.elapsed()<Duration::from_secs(1)).count();
                    ui.small(format!("{w} × {h}   ·   {shown} updates/s   ·   {} ms",self.latency.as_millis())).on_hover_text("Time from the latest request to presentation, including transport and decoding. Unchanged screens count as updates.");
                    ui.separator();
                    let count=self.activity.totals;
                    if root_wide{ui.small(format!("{:.2} MiB PNG   ·   {} regions   ·   {} unchanged",count.bytes as f64/1048576.,count.patches,count.unchanged));}
                    if wide {
                        self.timings.draw(ui,p);
                        if let Some((med,p95))=self.timings.stats(){
                            ui.small(format!("Median {med} ms   ·   P95 {p95} ms")).on_hover_text(format!("95% of the most recent 48 samples were at or below {p95} ms. Target request interval {} ms.",self.interval.as_millis()));
                        }
                    }
                }else if self.paused{ui.small("No new screen images. Chat is still available.");}
                else{ui.small("Waiting for an authenticated desktop…");}
            });
        });
        if end {
            self.stop();
            return false;
        }
        if self.activity.open && wide {
            egui::Panel::right("viewer_insights")
                .exact_size(310.)
                .frame(egui::Frame::new().fill(p.surface).inner_margin(16))
                .show(root, |ui| self.insights(ui, p));
        } else if self.show_chat && wide {
            egui::Panel::right("viewer_messages")
                .exact_size(300.)
                .frame(egui::Frame::new().fill(p.surface).inner_margin(14))
                .show(root, |ui| {
                    self.chat.show(ui, p, &self.wire, "Host", !self.restricted)
                });
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.background).inner_margin(12)).show(root,|ui|{
            if !self.local_view.visible(){
                ui.vertical_centered(|ui|{
                    ui.add_space((ui.available_height()*0.27).max(4.));
                    ui.heading("Picture hidden");
                    ui.label("The session is still connected. Any browser view has ended.");
                    ui.add_space(8.);
                    if ui.add_sized([165.,38.],egui::Button::new("Show picture")).clicked(){self.set_visible(true)}
                });
                return;
            }
            if self.activity.open && !wide{
                self.insights(ui,p);return;
            }
            if self.show_chat && !wide {
                self.chat.show(ui,p,&self.wire,"Host",!self.restricted);
                return;
            }
            if self.paused{
                ui.vertical_centered(|ui|{
                    ui.add_space((ui.available_height()*0.4).max(12.));
                    ui.heading("Screen sharing paused");
                    ui.label("The host can resume in view-only mode.");
                    if self.wire.supports_tools() && !self.restricted && !self.show_chat && ui.button("Open file handoff").clicked(){
                        self.show_chat=true;self.activity.open=false;self.chat.files.selected=true;
                    }
                });
                return;
            }
            if let (Some(texture),Some(_))=(self.texture.as_ref(),self.dimensions){
                let fresh=fresh_frame(Instant::now(),self.last_update);
                if !fresh{
                    ui.colored_label(p.caution,"Waiting for a current image. Pointer input is paused.");
                    if self.last_update.is_none_or(|t|t.elapsed()>Duration::from_secs(3)){
                        ui.spinner();
                        return;
                    }
                }
                let interactive=self.mode==Some(Consent::ViewAndControl) && fresh && self.deadline.is_some_and(|x|Instant::now()<x);
                if let (Some((x,y,right)),Some(frame))=(self.camera.draw(ui,texture,interactive),self.frame_index){
                    if self.commands.try_send(Control::Click{queued:Instant::now(),x,y,frame_index:frame,browser:false,right}).is_err(){
                        self.status="Click not sent".into();
                    }
                }
            }else{
                ui.vertical_centered(|ui|{
                    ui.add_space((ui.available_height()*0.36).max(12.));
                    ui.spinner();
                    ui.heading("Connecting to the host");
                    ui.label("Waiting for the first verified frame. No simulated screen is displayed.");
                });
            }
        });
        true
    }
}
impl Drop for Viewer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod managed_relay_input_tests {
    use super::*;

    #[test]
    fn reject_unpinned_or_malformed_hub_viewer_before_any_connection() {
        assert!(Viewer::start_relay(0, vec![4; 97], "ABCD-EFGH-JKLM-NPQR", false).is_err());
        assert!(Viewer::start_relay(34930, vec![4; 10], "ABCD-EFGH-JKLM-NPQR", false).is_err());
        assert!(Viewer::start_relay(34930, vec![3; 97], "ABCD-EFGH-JKLM-NPQR", false).is_err());
    }

    use aegis_attended::{
        serve_one_with_stop, LocalHostPermit, NoInput, StopSignal, SyntheticDesktop,
    };
    use aegis_host_engine::{CaptureBackend, HostError, RawDesktop};
    use p384::ecdsa::SigningKey;
    use rand_core::OsRng;
    struct Screen(u32);
    impl CaptureBackend for Screen {
        fn capture_png(&mut self) -> Result<(u32, u32, Vec<u8>), HostError> {
            Err(HostError::CaptureFailure)
        }
        fn capture_native(&mut self) -> Option<Result<RawDesktop, HostError>> {
            self.0 += 1;
            let mut rgba = vec![64; 160 * 90 * 4];
            if self.0 > 1 {
                rgba[(31 * 160 + 47) * 4] = 129;
            }
            Some(Ok(RawDesktop {
                width: 160,
                height: 90,
                rgba,
            }))
        }
    }
    #[test]
    fn local_display_test_composes_full_patch_and_unchanged_without_a_network() {
        let result = exercise_capture(Screen(0), [160, 90]).unwrap();
        assert!(result.contains("160 × 90 verified · 3 updates"));
        assert!(exercise_capture(Screen(0), [160, 91]).is_err());
    }
    #[test]
    fn local_cover_invalidates_pending_and_stale_clicks() {
        let visibility = LocalView::default();
        let prior = Instant::now();
        assert!(visibility.click(prior));
        visibility.set(false);
        assert!(!visibility.click(Instant::now()) && !visibility.admits(prior));
        std::thread::sleep(Duration::from_millis(2));
        visibility.set(true);
        assert!(!visibility.click(prior) && visibility.click(Instant::now()));
        assert!(!visibility.click(prior - Duration::from_secs(1)));
        assert!(!visibility.click(Instant::now() + Duration::from_secs(1)));
    }
    #[test]
    fn actual_viewer_worker_recovers_skipped_patches_and_clears_on_pause() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let key = SigningKey::random(&mut OsRng);
        let pin = key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let code = aegis_lan::new_one_time_code();
        let permit = LocalHostPermit {
            tenant: "lab".into(),
            device: "attended-host".into(),
            technician: "technician".into(),
            consent: Consent::ViewOnly,
            pairing_secret: aegis_lan::pairing_secret(&code).unwrap(),
            expires: Instant::now() + Duration::from_secs(20),
        };
        let guard = StopSignal::default();
        let worker = guard.clone();
        let server = thread::spawn(move || {
            serve_one_with_stop(
                &listener,
                &key,
                permit,
                Screen(0),
                NoInput,
                SyntheticDesktop,
                worker,
            )
        });
        let mut viewer = Viewer::start_relay(port, pin, &code, false).unwrap();
        let deadline = Instant::now() + Duration::from_secs(12);
        while !guard.conversation().enabled() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(guard.conversation().enabled());
        guard.conversation().send("Ready").unwrap();
        // Deliberately skip UI updates until the changing rectangle and a
        // subsequent unchanged heartbeat have replaced the original frame.
        thread::sleep(Duration::from_millis(500));
        let ctx = egui::Context::default();
        let mut seen = false;
        let mut draw = |v: &mut Viewer, width: f32| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 580.),
                )),
                ..Default::default()
            };
            let mut frame = ctx.run_ui(input, |ui| {
                assert!(v.show(ui, crate::palette(false)), "{}", v.status)
            });
            for delta in frame.textures_delta.set.values().flatten() {
                let egui::ImageData::Color(pixels) = &delta.image;
                if pixels.size == [160, 90] && pixels.pixels[31 * 160 + 47].r() == 129 {
                    seen = true;
                }
            }
            frame.textures_delta.clear();
        };
        while viewer.activity.totals.unchanged == 0 && Instant::now() < deadline {
            draw(&mut viewer, 1160.);
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(viewer.activity.totals.patches, 1);
        assert!(viewer.activity.regions);
        assert!(viewer.summary().is_some());
        viewer.activity.open = true;
        draw(&mut viewer, 480.);
        draw(&mut viewer, 1260.);
        viewer.activity.open = false;
        assert!(viewer.refresh_picture(Instant::now()));
        assert!(!viewer.refresh_picture(Instant::now()));
        while viewer.activity.ack == 0 && Instant::now() < deadline {
            draw(&mut viewer, 920.);
            thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(viewer.activity.ack, 1);
        assert_eq!(viewer.activity.totals.full, 2);
        assert_eq!(viewer.chat.unread, 1);
        assert_eq!(viewer.dimensions, Some((160, 90)));
        assert!(viewer.is_authenticated());
        assert!(
            super::super::browser::Tab::launch(viewer.wire.clone(), viewer.commands.clone())
                .is_err()
        );
        guard.conversation().set_browser(true);
        while !viewer.wire.peer_browser() && Instant::now() < deadline {
            draw(&mut viewer, 1160.);
            thread::sleep(Duration::from_millis(20));
        }
        let (tab, _) =
            super::super::browser::Tab::launch(viewer.wire.clone(), viewer.commands.clone())
                .unwrap();
        viewer.attach_tab(tab);
        // Do not draw the native UI until the worker has fed a real frame.
        while !viewer.tab.as_ref().unwrap().has_test_snapshot() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
        }
        assert!(viewer.tab.as_ref().unwrap().has_test_snapshot());
        while !guard.conversation().peer_browser() && Instant::now() < deadline {
            draw(&mut viewer, 1160.);
            thread::sleep(Duration::from_millis(20));
        }
        assert!(guard.conversation().peer_browser());
        viewer.set_visible(false);
        assert!(viewer.tab.is_none() && !viewer.wire.local_browser());
        for _ in 0..4 {
            draw(&mut viewer, 640.);
            thread::sleep(Duration::from_millis(75));
        }
        assert!(
            viewer.texture.is_none() && viewer.dimensions.is_none() && viewer.is_authenticated()
        );
        viewer.set_visible(true);
        assert!(viewer.texture.is_none());
        while viewer.texture.is_none() && Instant::now() < deadline {
            draw(&mut viewer, 900.);
            thread::sleep(Duration::from_millis(20));
        }
        assert!(viewer.texture.is_some() && viewer.local_view.admits(viewer.last_update.unwrap()));
        viewer.show_chat = true;
        viewer.wire.send("Received").unwrap();
        draw(&mut viewer, 640.);
        guard.pause_sharing();
        while !viewer.paused && Instant::now() < deadline {
            draw(&mut viewer, 1000.);
            thread::sleep(Duration::from_millis(20));
        }
        assert!(viewer.paused && viewer.texture.is_none() && viewer.frame_index.is_none());
        assert!(viewer.tab.is_none() && !viewer.wire.local_browser());
        assert_eq!(guard.conversation().take().unwrap().as_str(), "Received");
        guard.resume_view_only();
        viewer.show_chat = false;
        while viewer.paused && Instant::now() < deadline {
            draw(&mut viewer, 640.);
            thread::sleep(Duration::from_millis(20));
        }
        assert!(viewer.texture.is_some());
        viewer.stop();
        assert!(server.join().unwrap().is_ok());
        assert!(seen);
    }
    #[test]
    fn canvas_refuses_unknown_or_partial_baselines() {
        let mut canvas = Canvas::default();
        assert!(canvas
            .compose(RefreshFrame::Unchanged { base: 1, index: 2 })
            .is_err());
        let patch = |base, rect| RefreshFrame::Png {
            base,
            index: 2,
            width: 128,
            height: 128,
            rect,
            bytes: include_bytes!("../assets/aegis.png").to_vec(),
        };
        for rect in [[1, 0, 128, 128], [0, 0, 64, 64], [u32::MAX, 0, 2, 1]] {
            assert!(canvas.compose(patch(0, rect)).is_err());
        }
        assert!(canvas.compose(patch(1, [0, 0, 128, 128])).is_err());
        assert!(canvas.compose(patch(0, [0, 0, 128, 128])).is_ok());
        assert!(canvas.compose(patch(0, [0, 0, 128, 128])).is_err());
    }

    fn picture(pixels: Vec<u8>) -> RawDesktop {
        RawDesktop {
            width: 513,
            height: 289,
            rgba: pixels,
        }
    }
    fn initialized() -> (RawDesktop, Canvas) {
        let old = picture(vec![255; 513 * 289 * 4]);
        let first = old.changes(None).unwrap();
        let mut canvas = Canvas::default();
        canvas
            .compose(RefreshFrame::Png {
                base: 0,
                index: 1,
                width: 513,
                height: 289,
                rect: first.rect.unwrap(),
                bytes: first.png,
            })
            .unwrap();
        (old, canvas)
    }
    #[test]
    fn damaged_last_part_never_mutates_a_visible_frame() {
        let (old, mut canvas) = initialized();
        let mut new = picture(old.rgba.clone());
        new.rgba[0] = 36;
        new.rgba[(289 * 513 - 1) * 4 + 1] = 80;
        let before = canvas.image.clone().unwrap();
        for kind in 0..5 {
            let mut parts = new.updates(Some(&old), true).unwrap().regions;
            assert_eq!(parts.len(), 2);
            match kind {
                0 => parts[1].bytes.truncate(22),
                1 => parts[1].rect = parts[0].rect,
                2 => parts[1].rect[0] = u32::MAX,
                3 => parts[1].rect[1] = 289,
                _ => {}
            }
            assert!(canvas
                .compose(RefreshFrame::Regions {
                    base: if kind == 4 { 0 } else { 1 },
                    index: 2,
                    width: 513,
                    height: 289,
                    parts
                })
                .is_err());
            assert_eq!(canvas.index, 1);
            assert!(Arc::ptr_eq(&before, canvas.image.as_ref().unwrap()));
        }
    }
    #[test]
    fn separated_edits_reconstruct_every_pixel_and_recover_from_pause() {
        let (mut prev, mut canvas) = initialized();
        let mut seed = 3729u32;
        for index in 2..=42 {
            let mut next = picture(prev.rgba.clone());
            for &(x, y) in &[(0, 0), (512, 288), (63, 42), (337, 148), (96, 0)] {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                next.rgba[(y * 513 + x) * 4 + (index % 3) as usize] = (seed >> 24) as u8;
            }
            let delta = next.updates(Some(&prev), true).unwrap();
            assert!(delta.regions.len() > 1);
            let (paint, _) = canvas
                .compose(RefreshFrame::Regions {
                    base: index - 1,
                    index,
                    width: 513,
                    height: 289,
                    parts: delta.regions,
                })
                .unwrap();
            assert!(matches!(paint, Paint::Patches(_)));
            let image = canvas.image.as_ref().unwrap();
            assert!(image
                .pixels
                .iter()
                .zip(next.rgba.as_chunks::<4>().0)
                .all(|(a, b)| a.to_array() == *b));
            prev = next;
        }
        canvas.compose(RefreshFrame::Paused).unwrap();
        assert!(canvas.image.is_none());
        assert!(canvas
            .compose(RefreshFrame::Unchanged {
                base: 42,
                index: 43
            })
            .is_err());
        let first = prev.changes(None).unwrap();
        canvas
            .compose(RefreshFrame::Png {
                base: 0,
                index: 43,
                width: 513,
                height: 289,
                rect: first.rect.unwrap(),
                bytes: first.png,
            })
            .unwrap();
        assert_eq!(canvas.index, 43);
    }
}
