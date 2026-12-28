//! Original AEGIS Rust-native desktop interfaces.
//! Foreground attended sessions require local approval. Personal mode requires local configuration.
use aegis_common::{Device, DeviceLibrary, HealthResponse, UserSettings};
#[cfg(windows)]
mod account_ui;
#[cfg(any(windows, test))]
mod browser;
#[cfg(any(windows, test))]
mod conversation;
#[cfg(any(windows, test))]
mod handoff;
#[cfg(windows)]
mod hub_ui;
#[cfg(windows)]
mod join_ui;
#[cfg(any(windows, test))]
mod lan_ui;
#[cfg(windows)]
mod managed_full;
#[cfg(windows)]
mod managed_quick;
#[cfg(any(windows, test))]
mod personal;
#[cfg(windows)]
mod preapproval;
#[cfg(any(windows, test))]
mod session_ui;
#[cfg(any(windows, test))]
mod viewport;

use aegis_common::host_profile::{self, HostProfile};
use aegis_common::workspace::{self, DiagnosticJournal, ImportPreview};
use eframe::egui;
use zeroize::Zeroize;
// Masking an egui TextEdit does not discard its undo snapshots. A later
// interaction must never be able to restore a closed or cleared secret.
fn forget_secret_history(field: &egui::Response) {
    if let Some(mut state) = egui::TextEdit::load_state(&field.ctx, field.id) {
        state.clear_undoer();
        egui::TextEdit::store_state(&field.ctx, field.id, state);
    }
}
mod connect;
mod directory;
#[cfg(test)]
mod directory_render;
mod displays;
mod privacy;
mod readiness;
mod visual;
pub mod welcome;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::time::Instant;
use visual::Symbol;

#[cfg(windows)]
fn isolated_lab_opted_in() -> bool {
    std::env::var("AEGIS_ENABLE_ISOLATED_LAB").ok().as_deref() == Some("I_UNDERSTAND_LAB_ONLY")
}
use std::{
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edition {
    Desktop,
    Host,
    QuickSupport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum View {
    Remote,
    Devices,
    Favorites,
    Activity,
    Status,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SettingsSection {
    General,
    Account,
    Security,
    RemoteControl,
    Network,
    Advanced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostPage {
    Overview,
    Device,
    Security,
    Diagnostics,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DesktopLayout {
    ThreeColumns,
    TwoColumns,
    Stacked,
}

fn choose_layout(width: f32) -> DesktopLayout {
    // A third column needs a real 380px detail pane, not the 180px sliver
    // seen in prior engineering builds.  Keep the center >= 560px.
    if width >= 1250.0 {
        DesktopLayout::ThreeColumns
    } else if width >= 760.0 {
        DesktopLayout::TwoColumns
    } else {
        DesktopLayout::Stacked
    }
}

/// The previous interface inherited an OS-dependent panel fill, producing
/// black-on-black controls on some Windows drivers. Every surface and text
/// contrast now comes from an explicit, edition-independent palette.
#[derive(Clone, Copy)]
struct Palette {
    background: egui::Color32,
    surface: egui::Color32,
    elevated: egui::Color32,
    border: egui::Color32,
    ink: egui::Color32,
    muted: egui::Color32,
    accent: egui::Color32,
    brand: egui::Color32,
    accent_surface: egui::Color32,
    positive: egui::Color32,
    caution: egui::Color32,
}

fn palette(dark: bool) -> Palette {
    use egui::Color32 as C;
    if dark {
        Palette {
            background: C::from_rgb(11, 20, 40),
            surface: C::from_rgb(16, 32, 57),
            elevated: C::from_rgb(27, 40, 61),
            border: C::from_rgb(52, 70, 91),
            ink: C::from_rgb(242, 247, 255),
            muted: C::from_rgb(175, 192, 211),
            accent: C::from_rgb(99, 225, 205),
            brand: C::from_rgb(37, 84, 185),
            accent_surface: C::from_rgb(34, 73, 121),
            positive: C::from_rgb(97, 222, 174),
            caution: C::from_rgb(255, 203, 125),
        }
    } else {
        Palette {
            background: C::from_rgb(245, 248, 253),
            surface: C::WHITE,
            elevated: C::from_rgb(248, 251, 254),
            border: C::from_rgb(215, 224, 236),
            ink: C::from_rgb(20, 35, 64),
            muted: C::from_rgb(80, 98, 126),
            accent: C::from_rgb(32, 79, 182),
            brand: C::from_rgb(20, 86, 209),
            accent_surface: C::from_rgb(235, 243, 255),
            positive: C::from_rgb(12, 111, 86),
            caution: C::from_rgb(145, 87, 16),
        }
    }
}

fn pane(p: Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(egui::Stroke::new(1.0, p.border))
        .corner_radius(egui::CornerRadius::same(14))
        .inner_margin(egui::Margin::same(18))
}

fn eyebrow(ui: &mut egui::Ui, p: Palette, text: &str) {
    ui.label(visual::heading(ui, text, 11.3).color(p.muted));
}

/// Migration-only display adapter. Older saved private IPv4:port records
/// remain readable, but the M25 connection form never asks for a port.
fn normalize_saved_target(value: &str) -> String {
    if aegis_lan::parse_target(value).is_ok() {
        return value.to_owned();
    }
    if let Some((ip, port)) = value.rsplit_once(':') {
        if ip.parse::<std::net::Ipv4Addr>().is_ok() && port.parse::<u16>().is_ok() {
            return ip.to_owned();
        }
    }
    value.to_owned()
}

pub struct AegisApp {
    edition: Edition,
    #[cfg(windows)]
    resident: Resident,
    #[cfg(windows)]
    launch_pending: bool,
    #[cfg(windows)]
    rotate_waiting: bool,
    transport_test: readiness::Check,
    view: View,
    directory: directory::Directory,
    settings: UserSettings,
    settings_draft: Option<UserSettings>,
    settings_section: SettingsSection,
    host_page: HostPage,
    host_profile: HostProfile,
    host_profile_draft: Option<HostProfile>,
    host_profile_read_only: bool,
    partner_endpoint: String,
    matches: connect::Matches,
    managed_route: bool,
    give_help: bool,
    portable_consent: bool,
    privacy: privacy::Picker,
    #[cfg(windows)]
    hub_target: String,
    #[cfg(windows)]
    hub_code: String,
    internet_status: String,
    internet_updates: Receiver<String>,
    lan_lookup: Option<Receiver<Result<aegis_lan::LocatedHost, String>>>,
    lan_found: Option<aegis_lan::LocatedHost>,
    review_deadline: Option<Instant>,
    #[cfg(windows)]
    pending_ip: Option<(String, std::net::Ipv4Addr)>,
    last_verified_lan_ips: std::collections::HashMap<String, std::net::Ipv4Addr>,
    lan_fingerprint_confirmed: bool,
    lan_code_input: String,
    #[cfg(windows)]
    lan_share: Option<lan_ui::Sharing>,
    #[cfg(windows)]
    personal: personal::Access,
    #[cfg(windows)]
    lan_viewer: Option<lan_ui::Viewer>,
    #[cfg(any(windows, test))]
    last_session: Option<lan_ui::Summary>,
    #[cfg(windows)]
    hub_console: Option<hub_ui::Console>,
    #[cfg(windows)]
    managed_host_updates: Receiver<Option<aegis_common::ManagedHostStatus>>,
    #[cfg(windows)]
    managed_host_status: Option<aegis_common::ManagedHostStatus>,
    #[cfg(windows)]
    full_updates: Receiver<managed_full::FullStatus>,
    #[cfg(windows)]
    full_status: Option<managed_full::FullStatus>,
    #[cfg(windows)]
    quick_updates: Receiver<managed_quick::QuickStatus>,
    #[cfg(windows)]
    quick_status: Option<managed_quick::QuickStatus>,
    #[cfg(windows)]
    quick_commands: Option<mpsc::Sender<managed_quick::Command>>,
    lan_share_control: bool,
    lan_host_interface: String,
    local_events: DiagnosticJournal,
    checks_read_only: bool,
    library_tools: bool,
    quick_actions: bool,
    quick_query: String,
    import_path: String,
    import_preview: Option<ImportPreview>,
    last_export: String,
    #[cfg(windows)]
    lab_host_bind: String,
    #[cfg(windows)]
    lab_controller_ip: String,
    applied_theme: Option<bool>,
    devices: DeviceLibrary,
    settings_read_only: bool,
    devices_read_only: bool,
    selected: Option<String>,
    selected_group: Option<String>,
    confirm_delete: Option<String>,
    query: String,
    add_device: bool,
    edit_device: bool,
    device_name: String,
    device_endpoint: String,
    device_group: String,
    device_notes: String,
    show_settings: bool,
    message: String,
    health_checked: bool,
    health: Option<HealthResponse>,
    health_updates: Receiver<Option<HealthResponse>>,
    capture_preflight: Option<Receiver<String>>,
}

impl AegisApp {
    pub fn new(edition: Edition, open_settings: bool) -> Self {
        // Never silently overwrite corrupt existing settings/device libraries.
        let (settings, settings_error) = if edition == Edition::QuickSupport {
            // Portable client has no permanent user preferences or startup registration.
            (UserSettings::default(), None)
        } else {
            match aegis_common::read_settings() {
                Ok(v) => (v, None),
                Err(e) => (
                    UserSettings::default(),
                    Some(format!("Settings unavailable: {e}")),
                ),
            }
        };
        let (devices, devices_error) = if edition == Edition::QuickSupport {
            (DeviceLibrary::default(), None)
        } else {
            match aegis_common::read_devices() {
                Ok(v) => (v, None),
                Err(e) => (
                    DeviceLibrary::default(),
                    Some(format!("Device library unavailable: {e}")),
                ),
            }
        };
        let (local_events, checks_error) = if edition == Edition::QuickSupport {
            (DiagnosticJournal::default(), None)
        } else {
            match workspace::read_local_checks() {
                Ok(events) => (events, None),
                Err(e) => (
                    DiagnosticJournal::default(),
                    Some(format!("Local diagnostics unavailable: {e}")),
                ),
            }
        };
        let (host_profile, host_profile_error) = if edition == Edition::Host {
            match host_profile::read_host_profile() {
                Ok(profile) => (profile, None),
                Err(e) => (
                    HostProfile::default(),
                    Some(format!("Host labels unavailable: {e}")),
                ),
            }
        } else {
            (HostProfile::default(), None)
        };
        let warning = [
            settings_error.as_deref(),
            devices_error.as_deref(),
            checks_error.as_deref(),
            host_profile_error.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" / ");
        let (tx, health_updates) = mpsc::sync_channel(1);
        if edition != Edition::QuickSupport {
            thread::spawn(move || loop {
                if tx.send(aegis_common::probe_service().ok()).is_err() {
                    break;
                }
                thread::sleep(Duration::from_secs(2));
            });
        }
        #[cfg(windows)]
        let (_, managed_host_updates) = {
            let (tx, rx) = mpsc::channel();
            if edition == Edition::Host {
                thread::spawn(move || loop {
                    if tx.send(aegis_common::probe_managed_host().ok()).is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_secs(2));
                });
            }
            ((), rx)
        };
        // No public egress probe at startup. Diagnostics can request one explicitly.
        let (_, internet_updates) = mpsc::channel();
        #[cfg(windows)]
        let (quick_updates, quick_commands) = if edition == Edition::QuickSupport {
            let (rx, tx) = managed_quick::start();
            (rx, Some(tx))
        } else {
            let (_, rx) = mpsc::channel();
            (rx, None)
        };
        Self {
            edition,
            #[cfg(windows)]
            resident: Resident::default(),
            #[cfg(windows)]
            launch_pending: settings_error.is_none()
                && !std::env::args_os().any(|a| a == "--no-share"),
            #[cfg(windows)]
            rotate_waiting: false,
            transport_test: readiness::Check::default(),
            view: View::Remote,
            directory: directory::Directory {
                hub: true,
                ..Default::default()
            },
            settings,
            settings_draft: None,
            settings_section: SettingsSection::General,
            host_page: HostPage::Overview,
            host_profile,
            host_profile_draft: None,
            host_profile_read_only: host_profile_error.is_some(),
            partner_endpoint: String::new(),
            matches: connect::Matches::default(),
            #[cfg(windows)]
            managed_route: edition == Edition::Desktop
                && account_ui::path(false).is_some_and(|p| p.is_file()),
            #[cfg(not(windows))]
            managed_route: false,
            give_help: true,
            portable_consent: false,
            privacy: privacy::Picker::default(),
            #[cfg(windows)]
            hub_target: String::new(),
            #[cfg(windows)]
            hub_code: String::new(),
            internet_status: if edition == Edition::QuickSupport {
                "No external connectivity probe for portable edition".into()
            } else {
                "Internet check has not run. Direct LAN works offline.".into()
            },
            internet_updates,
            lan_lookup: None,
            lan_found: None,
            review_deadline: None,
            #[cfg(windows)]
            pending_ip: None,
            last_verified_lan_ips: std::collections::HashMap::new(),
            lan_fingerprint_confirmed: false,
            lan_code_input: String::new(),
            #[cfg(windows)]
            lan_share: None,
            #[cfg(windows)]
            personal: Default::default(),
            #[cfg(windows)]
            lan_viewer: None,
            #[cfg(any(windows, test))]
            last_session: None,
            #[cfg(windows)]
            hub_console: if matches!(edition, Edition::Desktop | Edition::Host) {
                Some(hub_ui::Console::new(edition == Edition::Host, false))
            } else {
                None
            },
            #[cfg(windows)]
            managed_host_updates,
            #[cfg(windows)]
            managed_host_status: None,
            #[cfg(windows)]
            full_updates: if edition == Edition::Desktop {
                managed_full::start()
            } else {
                mpsc::channel().1
            },
            #[cfg(windows)]
            full_status: None,
            #[cfg(windows)]
            quick_updates,
            #[cfg(windows)]
            quick_status: None,
            #[cfg(windows)]
            quick_commands,
            lan_share_control: false,
            lan_host_interface: String::new(),
            local_events,
            checks_read_only: checks_error.is_some(),
            library_tools: false,
            quick_actions: false,
            quick_query: String::new(),
            import_path: String::new(),
            import_preview: None,
            last_export: String::new(),
            #[cfg(windows)]
            lab_host_bind: String::new(),
            #[cfg(windows)]
            lab_controller_ip: String::new(),
            applied_theme: None,
            devices,
            settings_read_only: settings_error.is_some(),
            devices_read_only: devices_error.is_some(),
            selected: None,
            selected_group: None,
            confirm_delete: None,
            query: String::new(),
            add_device: false,
            edit_device: false,
            device_name: String::new(),
            device_endpoint: String::new(),
            device_group: "General".into(),
            device_notes: String::new(),
            show_settings: open_settings && edition != Edition::QuickSupport,
            message: warning,
            health_checked: false,
            health: None,
            health_updates,
            capture_preflight: None,
        }
    }

    /// Opt-in research-tool launcher. These tools are never included in the
    /// Full/Host production installer and are never executed by the service.
    /// Only the exact sibling executable name may be run; no PATH search or shell.
    #[cfg(windows)]
    fn open_isolated_lab_viewer(&mut self) {
        if !isolated_lab_opted_in() {
            self.message = "Isolated LAN lab is disabled. Set the explicit engineering opt-in only in a disposable VM.".into();
            return;
        }
        let path = match std::env::current_exe() {
            Ok(exe) => exe.with_file_name("aegis-viewer-lab.exe"),
            Err(e) => {
                self.message = format!("Cannot locate research kit: {e}");
                return;
            }
        };
        if !path.is_file() {
            self.message = "Research viewer not installed. Build the separate M23 isolated lab kit; it is not part of the Full installer.".into();
            return;
        }
        match std::process::Command::new(path).spawn() {
            Ok(_) => self.message = "Opened separate attended laboratory viewer. No connection started in Full; confirm the host pin and pairing secret manually.".into(),
            Err(e) => self.message = format!("Cannot launch research viewer: {e}"),
        }
    }

    /// A foreground console is mandatory: the host user must read the one-time
    /// pin and explicitly type APPROVE VIEW or APPROVE CONTROL. This never runs
    /// as a Windows service, so it cannot silently start a persistent or non-consensual session.
    #[cfg(windows)]
    fn open_isolated_lab_host(&mut self) {
        if self.edition != Edition::Host || !isolated_lab_opted_in() {
            return;
        }
        let addr: std::net::SocketAddr = match self.lab_host_bind.parse() {
            Ok(a) => a,
            Err(_) => {
                self.message = "Enter host LAN IPv4:port, for example 192.168.56.10:34920".into();
                return;
            }
        };
        let peer: std::net::Ipv4Addr = match self.lab_controller_ip.parse() {
            Ok(a) => a,
            Err(_) => {
                self.message = "Enter an exact isolated controller IPv4 address".into();
                return;
            }
        };
        let private = |ip: std::net::Ipv4Addr| {
            ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_unspecified()
                && !ip.is_multicast()
        };
        if !matches!(addr, std::net::SocketAddr::V4(a) if private(*a.ip()) && a.port() != 0)
            || !private(peer)
        {
            self.message = "Only an exact RFC1918 host:port and controller IP on an isolated lab VLAN are allowed.".into();
            return;
        }
        let path = match std::env::current_exe() {
            Ok(exe) => exe.with_file_name("aegis-attended-lab.exe"),
            Err(e) => {
                self.message = format!("Cannot locate host research kit: {e}");
                return;
            }
        };
        if !path.is_file() {
            self.message = "Research host binary not installed. Build the separate isolated lab toolkit first.".into();
            return;
        }
        match std::process::Command::new(path)
            .arg("--host-windows-private-lab")
            .arg(addr.to_string())
            .arg(peer.to_string())
            .creation_flags(0x00000010) // CREATE_NEW_CONSOLE; explicit local approval.
            .spawn() {
                Ok(_) => self.message = "Foreground research host console opened. Read the pin locally, approve each session and STOP when done. Not unattended.".into(),
                Err(e) => self.message = format!("Cannot start research host console: {e}"),
            }
    }

    fn expire_review(&mut self, now: Instant) {
        if self.review_deadline.is_some_and(|t| now >= t) {
            self.reset_lan_lookup();
            self.message="Connection details cleared after ten minutes. Find the invitation again and compare the fingerprint.".into();
        }
    }

    fn refresh_health(&mut self) {
        self.expire_review(Instant::now());
        while let Ok(snapshot) = self.health_updates.try_recv() {
            self.health_checked = true;
            self.health = snapshot;
        }
        if let Some(rx) = self.capture_preflight.as_ref() {
            match rx.try_recv() {
                Ok(result) => {
                    self.message = result;
                    self.capture_preflight = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.message =
                        "The capture check stopped unexpectedly. You can retry it.".into();
                    self.capture_preflight = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Ok(status) = self.internet_updates.try_recv() {
            self.internet_status = status;
        }
        if let Some(rx) = self.lan_lookup.as_ref() {
            let result = match rx.try_recv() {
                Ok(value) => value,
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => Err("Search stopped. Try again.".into()),
            };
            {
                let (diagnostic, successful) = match result {
                    Ok(host) => {
                        let diagnostic =
                            "Signed LAN invitation found. Fingerprint confirmation still required."
                                .to_string();
                        // Local lifetime only. The host always enforces the actual deadline.
                        self.review_deadline = Some(Instant::now() + Duration::from_secs(600));
                        self.message.clear();
                        // Do not trust a discovered IP as a verified fallback yet.
                        // The human must first compare the ephemeral host fingerprint.
                        self.lan_found = Some(host);
                        (diagnostic, true)
                    }
                    Err(err) => {
                        self.lan_found = None;
                        self.message = format!("LAN discovery failed. {err}. Check that the invitation is still open or try the host’s private IP.");
                        (
                            "Signed AEGIS LAN discovery: no endpoint found".to_string(),
                            false,
                        )
                    }
                };
                if !self.checks_read_only {
                    match workspace::append_local_check(&diagnostic, successful) {
                        Ok(events) => self.local_events = events,
                        Err(e) => {
                            self.checks_read_only = true;
                            self.message =
                                format!("{}; unable to save diagnostics: {e}", self.message);
                        }
                    }
                }
                self.lan_lookup = None;
            }
        }
    }
    fn service_text(&self) -> &'static str {
        if self.health.as_ref().is_some_and(|h| h.service_running) {
            "Service operational"
        } else if !self.health_checked {
            "Checking service…"
        } else {
            "Service unavailable"
        }
    }
    fn service_color(&self) -> egui::Color32 {
        let p = palette(self.settings.dark_theme);
        if self.health.as_ref().is_some_and(|h| h.service_running) {
            p.positive
        } else if !self.health_checked {
            p.muted
        } else {
            p.caution
        }
    }
    fn session_summary(&self) -> &'static str {
        #[cfg(windows)]
        if let Some(share) = self.lan_share.as_ref() {
            return match share.status() {
                lan_ui::ShareStatus::Connected if share.stop.is_paused() => "Screen paused",
                lan_ui::ShareStatus::Connected => "Sharing your screen",
                lan_ui::ShareStatus::Authenticating => "Verifying helper",
                lan_ui::ShareStatus::Waiting if share.stop.is_personal() => "Personal access on",
                lan_ui::ShareStatus::Waiting => "Invitation open",
                lan_ui::ShareStatus::Finished(_) => "Sharing ended",
            };
        }
        #[cfg(windows)]
        if let Some(viewer) = self.lan_viewer.as_ref() {
            if viewer.is_authenticated() {
                return "Encrypted session";
            }
            if viewer.active {
                return "Connecting";
            }
        }
        #[cfg(windows)]
        if self
            .hub_console
            .as_ref()
            .is_some_and(hub_ui::Console::armed)
        {
            return "Unattended enabled";
        }
        #[cfg(windows)]
        if self.hub_console.as_ref().is_some_and(hub_ui::Console::busy) {
            return "Hub request in progress";
        }
        "No active session"
    }

    fn has_live_session(&self) -> bool {
        #[cfg(windows)]
        {
            self.lan_share
                .as_ref()
                .is_some_and(lan_ui::Sharing::is_live)
                || self
                    .lan_viewer
                    .as_ref()
                    .is_some_and(lan_ui::Viewer::is_authenticated)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn unattended_enabled(&self) -> bool {
        #[cfg(windows)]
        {
            self.personal.active()
                || self
                    .hub_console
                    .as_ref()
                    .is_some_and(hub_ui::Console::armed)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
    fn readiness_text(&self) -> &'static str {
        match self.edition {
            Edition::Desktop => "Attended LAN and Managed Hub are available. For a personal password, open Settings → Advanced.",
            Edition::Host => "Unattended access requires a Host-issued key on a managed certificate Hub or a locally enabled personal password. Access while locked is disabled (secure Session-0 broker incomplete).",
            Edition::QuickSupport => "A visible LAN invitation starts view only. You approve each request. The portable Hub ID is for registration only.",
        }
    }

    fn apply_theme(&mut self, ctx: &egui::Context) {
        if self.applied_theme == Some(self.settings.dark_theme) {
            return;
        }
        // egui 0.37 keeps a separate Style for each theme. The removed
        // Context::style/set_style API must NOT be used here: it neither
        // compiles on 0.37 nor reliably selects the saved user theme.
        let theme = if self.settings.dark_theme {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        };
        if self.applied_theme.is_none() {
            visual::install_fonts(ctx);
        }
        ctx.set_theme(theme);
        let p = palette(self.settings.dark_theme);
        let mut style = (*ctx.style_of(theme)).clone();
        style.spacing.item_spacing = egui::vec2(9.0, 9.0);
        style
            .text_styles
            .insert(egui::TextStyle::Small, egui::FontId::proportional(12.5));
        style.spacing.button_padding = egui::vec2(12.0, 7.5);
        style
            .text_styles
            .insert(egui::TextStyle::Body, egui::FontId::proportional(14.0));
        style
            .text_styles
            .insert(egui::TextStyle::Button, egui::FontId::proportional(13.5));
        style
            .text_styles
            .insert(egui::TextStyle::Heading, egui::FontId::proportional(23.0));
        let mut visuals = if self.settings.dark_theme {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        visuals.override_text_color = Some(p.ink);
        visuals.panel_fill = p.background;
        visuals.window_fill = p.surface;
        visuals.extreme_bg_color = p.elevated;
        visuals.widgets.inactive.bg_fill = p.elevated;
        visuals.widgets.inactive.weak_bg_fill = p.elevated;
        visuals.widgets.hovered.bg_fill = p.accent_surface;
        visuals.widgets.active.bg_fill = p.accent_surface;
        visuals.selection.bg_fill = p.accent_surface;
        visuals.selection.stroke = egui::Stroke::new(1.0, p.accent);
        visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1., p.border);
        visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1., p.border);
        visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1., p.accent);
        visuals.widgets.active.bg_stroke = egui::Stroke::new(1., p.accent);
        visuals.widgets.hovered.weak_bg_fill = p.accent_surface;
        visuals.widgets.active.weak_bg_fill = p.accent_surface;
        visuals.hyperlink_color = p.accent;
        visuals.faint_bg_color = p.elevated;
        for state in [
            &mut visuals.widgets.inactive,
            &mut visuals.widgets.hovered,
            &mut visuals.widgets.active,
            &mut visuals.widgets.open,
        ] {
            state.corner_radius = egui::CornerRadius::same(8);
        }
        style.visuals = visuals;
        ctx.set_style_of(theme, style);
        self.applied_theme = Some(self.settings.dark_theme);
    }
    fn shell_title(&self) -> &'static str {
        match self.edition {
            Edition::Desktop => "AEGIS Remote",
            Edition::Host => "AEGIS Host",
            Edition::QuickSupport => "AEGIS Quick Support",
        }
    }
    fn header(&mut self, ui: &mut egui::Ui) {
        let p = palette(true);
        let style = ui.style_mut();
        let edge = egui::Color32::from_rgb(65, 94, 119);
        style.visuals.override_text_color = Some(p.ink);
        style.visuals.widgets.inactive.weak_bg_fill = egui::Color32::from_rgb(29, 63, 91);
        style.visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1., edge);
        style.visuals.widgets.hovered.weak_bg_fill = p.accent_surface;
        style.visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1., p.accent);
        style.visuals.widgets.active.weak_bg_fill = p.brand;
        let wide = ui.available_width() >= 880.0;
        ui.horizontal(|ui| {
            visual::emblem(ui);
            ui.label(visual::heading(ui, self.shell_title(), 20.).color(p.ink));
            if wide {
                ui.label(
                    egui::RichText::new("M71   ·   Preview")
                        .size(12.0)
                        .color(p.muted),
                );
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                #[cfg(windows)]
                if (self.lan_share.is_some()
                    || self
                        .hub_console
                        .as_ref()
                        .is_some_and(hub_ui::Console::armed))
                    && visual::stop(ui, "STOP sharing")
                {
                    self.end_sharing("Sharing stopped on this computer".into());
                }
                if self.edition != Edition::QuickSupport && ui.button("Settings").clicked() {
                    if self.settings_read_only {
                        if let Ok(latest) = aegis_common::read_settings() {
                            self.settings = latest;
                            self.settings_read_only = false;
                            self.message = "Preferences reloaded".into();
                        }
                    }
                    self.show_settings = true;
                    self.settings_section = SettingsSection::General;
                    self.settings_draft = None;
                }
                if self.edition == Edition::Desktop
                    && !self.has_live_session()
                    && ui
                        .button(if wide {
                            "Quick actions    Ctrl+K"
                        } else {
                            "Ctrl+K"
                        })
                        .clicked()
                {
                    self.quick_actions = true;
                    self.quick_query.clear();
                }
                if !self.has_live_session()
                    && !(self.edition == Edition::Desktop
                        && self.view == View::Remote
                        && !self.settings.allow_attended_lan
                        && wide
                        && self.lan_found.is_none())
                    && ui.available_width() > 115.
                    && ui
                        .button("Test this PC")
                        .on_hover_text("Check encrypted pairing using a local test picture")
                        .clicked()
                {
                    self.transport_test.launch();
                }
                if self.edition == Edition::QuickSupport && ui.available_width() > 165.0 {
                    ui.label(
                        egui::RichText::new("PORTABLE - NO SERVICE")
                            .color(p.muted)
                            .size(11.0),
                    );
                }
            });
        });
    }
    fn footer(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        let active = self.has_live_session();
        let wide = ui.available_width() > 705.0;
        ui.horizontal_wrapped(|ui| {
            visual::status(
                ui,
                if active { p.positive } else { p.muted },
                self.session_summary(),
            )
            .on_hover_text(self.readiness_text());
            if self.edition != Edition::QuickSupport && wide {
                ui.separator();
                ui.label(
                    egui::RichText::new(self.service_text())
                        .color(self.service_color())
                        .size(12.5),
                )
                .on_hover_text("The background service checks local health only.");
            }
            ui.separator();
            ui.label(
                egui::RichText::new(if self.unattended_enabled() {
                    "Unattended access on"
                } else {
                    "Unattended access off"
                })
                .size(12.5)
                .color(if self.unattended_enabled() {
                    p.caution
                } else {
                    p.muted
                }),
            );
            if wide {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new("AEGIS   /   3.6.0   ·   M71")
                            .size(12.)
                            .color(p.muted),
                    );
                });
            }
        });
    }
    fn sidebar(&mut self, ui: &mut egui::Ui) {
        let p = palette(true);
        ui.visuals_mut().override_text_color = Some(p.ink);
        ui.visuals_mut().hyperlink_color = p.accent;
        egui::Frame::new()
            .fill(p.surface)
            .inner_margin(egui::Margin::symmetric(12, 18))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if !self.directory.tenant.is_empty() {
                    egui::Frame::new()
                        .fill(egui::Color32::from_rgb(29, 49, 77))
                        .corner_radius(9)
                        .inner_margin(11)
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            eyebrow(ui, p, "WORKSPACE");
                            ui.add(
                                egui::Label::new(
                                    visual::heading(ui, &self.directory.tenant, 15.).color(p.ink),
                                )
                                .truncate(),
                            )
                            .on_hover_text(&self.directory.tenant);
                            if !self.directory.user.is_empty() {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&self.directory.user)
                                            .size(12.)
                                            .color(p.muted),
                                    )
                                    .truncate(),
                                );
                            }
                        });
                    ui.add_space(8.);
                } else {
                    eyebrow(ui, p, "WORKSPACE");
                }
                ui.add_space(5.0);
                for (view, name, icon) in [
                    (View::Remote, "Remote control", Symbol::Connect),
                    (View::Devices, "Computers", Symbol::Screen),
                    (View::Favorites, "Favorites", Symbol::Favorite),
                    (View::Activity, "Recent checks", Symbol::Clock),
                    (View::Status, "Diagnostics", Symbol::Pulse),
                ] {
                    let selected = self.view == view
                        && (view != View::Devices || self.selected_group.is_none());
                    if visual::nav(ui, p, icon, name, selected).clicked() {
                        self.view = view;
                        if view == View::Devices {
                            self.directory.saved = false;
                        }
                        self.selected = None;
                        self.selected_group = None;
                    }
                }
                ui.add_space(12.0);
                ui.separator();
                ui.add_space(9.0);
                eyebrow(ui, p, "SAVED GROUPS");
                let mut counts = std::collections::BTreeMap::<&str, usize>::new();
                for d in &self.devices.0 {
                    *counts.entry(&d.group).or_default() += 1;
                }
                if counts.is_empty() {
                    ui.label(
                        egui::RichText::new("Organize computers by site or team.")
                            .color(p.muted)
                            .size(13.0),
                    );
                    if ui.link("Add computer").clicked() {
                        self.new_computer();
                    }
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("nav_groups")
                        .max_height(230.0)
                        .show(ui, |ui| {
                            for (group, count) in counts {
                                let selected = self.view == View::Devices
                                    && self.selected_group.as_deref() == Some(group);
                                let name = if group.is_empty() { "Ungrouped" } else { group };
                                if ui
                                    .add_sized(
                                        [ui.available_width(), 33.0],
                                        egui::Button::new(format!("{name}   ({count})"))
                                            .truncate()
                                            .selected(selected),
                                    )
                                    .on_hover_text(name)
                                    .clicked()
                                {
                                    self.view = View::Devices;
                                    self.directory.saved = true;
                                    self.selected_group = Some(group.to_string());
                                    self.selected = None;
                                }
                            }
                        });
                }
            });
    }
    fn new_computer(&mut self) {
        self.add_device = true;
        self.edit_device = false;
        self.device_name.clear();
        self.device_endpoint.clear();
        self.device_group = self
            .selected_group
            .clone()
            .unwrap_or_else(|| "General".into());
        self.device_notes.clear();
    }
    /// Compact navigation replaces the wide fixed sidebar on small windows.
    fn compact_navigation(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        ui.horizontal_wrapped(|ui| {
            for (view, label) in [
                (View::Remote, "Remote control"),
                (View::Devices, "Computers"),
                (View::Favorites, "Favorites"),
                (View::Activity, "Recent checks"),
                (View::Status, "Diagnostics"),
            ] {
                if ui
                    .add(egui::Button::new(label).selected(self.view == view).fill(
                        if self.view == view {
                            p.accent_surface
                        } else {
                            p.elevated
                        },
                    ))
                    .clicked()
                {
                    self.view = view;
                    if view == View::Devices {
                        self.directory.saved = false;
                    }
                    self.selected = None;
                    self.selected_group = None;
                }
            }
        });
    }

    /// User action messages are shown above the workspace, not squeezed into
    /// the bottom status indicator where long errors can become unreadable.
    fn notification_banner(&mut self, ui: &mut egui::Ui) {
        #[cfg(any(windows, test))]
        if let Some(summary) = self.last_session {
            if summary.expired() || summary.banner(ui, palette(self.settings.dark_theme)) {
                self.last_session = None;
            }
        }
        if self.message.is_empty() {
            return;
        }
        let p = palette(self.settings.dark_theme);
        let mut dismiss = false;
        egui::Frame::new()
            .fill(p.accent_surface)
            .stroke(egui::Stroke::new(1.0, p.border))
            .corner_radius(egui::CornerRadius::same(9))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(&self.message).size(13.0).color(p.ink));
                    dismiss = ui.small_button("Dismiss").clicked();
                });
            });
        if dismiss {
            self.message.clear();
        }
        ui.add_space(10.0);
    }

    /// Responsive dashboard metrics; these are from persisted local records,
    /// never fabricated online-session counts.
    fn workspace_overview(&self, ui: &mut egui::Ui) {
        if ui.available_width() < 650.0 {
            return;
        }
        let p = palette(self.settings.dark_theme);
        let favorites = self.devices.0.iter().filter(|d| d.favorite).count();
        let groups = self
            .devices
            .0
            .iter()
            .map(|d| d.group.as_str())
            .collect::<std::collections::HashSet<_>>()
            .len();
        let counts = [
            ("SAVED COMPUTERS", self.devices.0.len()),
            ("FAVORITES", favorites),
            ("COLLECTIONS", groups),
        ];
        ui.columns(3, |columns| {
            for (column, (heading, count)) in columns.iter_mut().zip(counts) {
                egui::Frame::new()
                    .fill(p.surface)
                    .stroke(egui::Stroke::new(1.0, p.border))
                    .corner_radius(egui::CornerRadius::same(12))
                    .inner_margin(egui::Margin::same(15))
                    .show(column, |ui| {
                        eyebrow(ui, p, heading);
                        ui.label(
                            egui::RichText::new(count.to_string())
                                .size(29.0)
                                .strong()
                                .color(p.ink),
                        );
                    });
            }
        });
        ui.add_space(14.0);
    }

    fn device_list(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        pane(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    eyebrow(ui, p, "YOUR WORKSPACE");
                    ui.label(egui::RichText::new(match self.view {
                        View::Remote => "Remote control",
                        View::Devices => "Computers",
                        View::Favorites => "Favorites",
                        View::Activity => "Recent checks",
                        View::Status => "Diagnostics",
                    }).size(21.0).strong().color(p.ink));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Library tools").clicked() {
                        self.library_tools = true;
                        self.import_preview = None;
                    }
                    if ui.add(egui::Button::new("Add computer").fill(p.accent_surface)).clicked() {
                        self.add_device = true;
                        self.edit_device = false;
                        self.device_name.clear();
                        self.device_endpoint.clear();
                        self.device_group = self.selected_group.clone().unwrap_or_else(|| "General".into());
                        self.device_notes.clear();
                    }
                });
            });
            let count = self.devices.0.len();
            ui.label(egui::RichText::new(format!("{count} saved device{}  ·  Enrollment not established", if count == 1 { "" } else { "s" }))
                .size(12.0).color(p.muted));
            ui.add_space(5.0);
            ui.add(egui::TextEdit::singleline(&mut self.query)
                .desired_width(f32::INFINITY)
                .hint_text("Search name, group or address"));
            ui.add_space(4.0);
            if ui.small_button("↻  Reload saved devices").clicked() {
                match aegis_common::read_devices() {
                    Ok(devices) => {
                        self.matches.clear();self.devices = devices;
                        self.devices_read_only = false;
                        self.selected = None;
                        self.message = "Device library reloaded".into();
                    }
                    Err(e) => self.message = format!("Cannot reload device library: {e}"),
                }
            }
            ui.separator();
            if self.view == View::Status {
                ui.label(egui::RichText::new("Live service diagnostics are displayed on the right.")
                    .color(p.muted));
                return;
            }
            let needle = self.query.trim().to_lowercase();
            let mut entries = self.devices.0.iter().collect::<Vec<_>>();
            entries.sort_by(|a, b| a.group.to_lowercase().cmp(&b.group.to_lowercase())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
            let mut shown = 0usize;
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                let mut previous_group: Option<&str> = None;
                for d in entries {
                    if self.view == View::Favorites && !d.favorite { continue; }
                    if self.view == View::Devices && self.selected_group.as_ref().is_some_and(|g| g != &d.group) { continue; }
                    if !needle.is_empty() && !format!("{} {} {}", d.name, d.endpoint, d.group)
                        .to_lowercase().contains(&needle) { continue; }
                    shown += 1;
                    if previous_group != Some(&d.group) {
                        previous_group = Some(&d.group);
                        ui.add_space(7.0);
                        eyebrow(ui, p, if d.group.is_empty() { "UNGROUPED" } else { &d.group });
                        ui.add_space(4.0);
                    }
                    let selected = self.selected.as_deref() == Some(d.id.as_str());
                    egui::Frame::new()
                        .fill(if selected { p.accent_surface } else { p.elevated })
                        .corner_radius(egui::CornerRadius::same(9))
                        .inner_margin(egui::Margin::symmetric(12, 9))
                        .show(ui, |ui| {
                            let label = format!("{}{}", d.name, if d.favorite { "  (Favorite)" } else { "" });
                            if ui.add_sized([ui.available_width(), 25.0], egui::Button::new(label)
                                .selected(selected)).clicked() {
                                self.selected = Some(d.id.clone());
                            }
                            ui.label(egui::RichText::new(&d.endpoint).size(12.0).color(p.muted));
                        });
                    ui.add_space(5.0);
                }
                if shown == 0 {
                    // A real, readable onboarding state lives at the top of the
                    // center column. No horizontal placement or blank right pane.
                    ui.add_space(18.0);
                    egui::Frame::new()
                        .fill(p.elevated)
                        .stroke(egui::Stroke::new(1.0, p.border))
                        .corner_radius(egui::CornerRadius::same(13))
                        .inner_margin(egui::Margin::same(24))
                        .show(ui, |ui| {
                            eyebrow(ui, p, if needle.is_empty() { "GET STARTED" } else { "SEARCH RESULTS" });
                            ui.add_space(7.0);
                            ui.label(egui::RichText::new(if needle.is_empty() {
                                "Your computer library is ready"
                            } else { "No computers match your search" })
                                .size(21.0).strong().color(p.ink));
                            ui.add_space(8.0);
                            ui.label(egui::RichText::new(if needle.is_empty() {
                                "Add a computer by its private-LAN address, organize it into a collection and look up a signed invitation."
                            } else {
                                "Try a different name, group or address, or clear the search to see your saved computers."
                            }).color(p.muted).size(14.0));
                            ui.add_space(12.0);
                            if !needle.is_empty() {
                                if ui.button("Clear search").clicked() {
                                    self.query.clear();
                                }
                            } else if ui.add(egui::Button::new("Add your first computer")
                                .fill(p.accent_surface)).clicked() {
                                self.add_device = true;
                                self.edit_device = false;
                                self.device_name.clear();
                                self.device_endpoint.clear();
                                self.device_group = self.selected_group.clone().unwrap_or_else(|| "General".into());
                                self.device_notes.clear();
                            }
                        });
                    if needle.is_empty() {
                        ui.add_space(20.0);
                        eyebrow(ui, p, "WORKSPACE CAPABILITIES");
                        ui.add_space(4.0);
                        ui.label(egui::RichText::new("Saved computers, favorites, collection management and local diagnostics are available. Remote control is not enabled.")
                            .color(p.muted).size(14.0));
                    }
                }
            });
        });
    }
    fn device_detail(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        if self.view == View::Status {
            pane(p).show(ui, |ui| self.status_panel(ui));
            return;
        }
        let chosen = self
            .devices
            .0
            .iter()
            .find(|d| Some(d.id.as_str()) == self.selected.as_deref())
            .cloned();
        pane(p).show(ui, |ui| {
            if let Some(d) = chosen {
                eyebrow(ui, p, "SAVED DEVICE");
                ui.label(egui::RichText::new(&d.name).size(25.0).strong().color(p.ink));
                ui.colored_label(p.caution, "Not enrolled - presence unknown");
                ui.add_space(10.0);
                egui::Frame::new().fill(p.elevated)
                    .corner_radius(egui::CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(13))
                    .show(ui, |ui| {
                        eyebrow(ui, p, "DEVICE INFORMATION");
                        egui::Grid::new("aegis_device_information").num_columns(2)
                            .spacing([14.0, 13.0]).show(ui, |ui| {
                                ui.label("Address"); ui.label(&d.endpoint); ui.end_row();
                                ui.label("Collection"); ui.label(if d.group.is_empty() { "Ungrouped" } else { &d.group }); ui.end_row();
                                ui.label("Identity verified"); ui.colored_label(p.caution, "Not established"); ui.end_row();
                                ui.label("Trust status"); ui.colored_label(p.caution, "Untrusted address"); ui.end_row();
                                ui.label("Notes"); ui.label(if d.notes.is_empty() { "—" } else { &d.notes }); ui.end_row();
                            });
                    });
                ui.add_space(18.0);
                eyebrow(ui, p, "REMOTE SESSION");
                ui.label(egui::RichText::new("Find an attended LAN invitation")
                    .size(18.0).strong().color(p.ink));
                ui.label(egui::RichText::new("Saved addresses are not authorizations. Look up a signed invitation, verify its fingerprint directly with the host, and enter its one-time code.")
                    .color(p.muted));
                if visual::action(ui,p,"Open LAN session",true).clicked(){
                    self.start_partner(false,normalize_saved_target(&d.endpoint));
                }
                if ui.button("Use address in Remote control").clicked(){
                    self.directory.hub=false;
                    self.directory.partner=normalize_saved_target(&d.endpoint);
                    self.view = View::Remote;
                    self.message = format!("{} selected. Choose Connect to verify the invitation.", d.name);
                }
                ui.label(egui::RichText::new("For enrolled devices, choose Managed Hub on the Remote control page.")
                    .size(12.0).color(p.muted));
                ui.add_space(18.0);
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Edit details").clicked() {
                        self.edit_device = true;
                        self.add_device = true;
                        self.device_name = d.name.clone();
                        self.device_endpoint = d.endpoint.clone();
                        self.device_group = d.group.clone();
                        self.device_notes = d.notes.clone();
                    }
                    if ui.button(if d.favorite { "Remove favorite" } else { "Add to favorites" }).clicked() {
                        let mut next = self.devices.clone();
                        if let Some(target) = next.0.iter_mut().find(|x| x.id == d.id) {
                            target.favorite = !target.favorite;
                        }
                        self.commit_devices(next);
                    }
                    if ui.button("Remove device").clicked() {
                        self.confirm_delete = Some(d.id.clone());
                    }
                });
            } else {
                ui.add_space(25.0);
                eyebrow(ui, p, "DEVICE DETAILS");
                ui.label(egui::RichText::new("Your next connection starts here")
                    .color(p.ink).strong().size(23.0));
                ui.label(egui::RichText::new("Select a saved device to inspect its address, collection, notes, and availability. This list stays on this computer. Managed hosts appear separately under Managed Hub.")
                    .color(p.muted));
                ui.add_space(20.0);
                egui::Frame::new().fill(p.elevated).corner_radius(egui::CornerRadius::same(11))
                    .inner_margin(egui::Margin::same(16)).show(ui, |ui| {
                        ui.label(egui::RichText::new("What works now").strong().color(p.ink));
                        ui.label("• Manage saved private-LAN devices and favorites");
                        ui.label("• Organize collections and edit notes");
                        ui.label("• Inspect local background service diagnostics");
                        ui.add_space(10.0);
                        ui.colored_label(p.caution, "Confirm the fingerprint with the host every time you connect.");
                    });
            }
        });
    }
    /// Resolve a bounded AEGIS UDP invitation, never probe arbitrary TCP ports
    /// and never misinterpret the local status service as a session endpoint.
    fn reset_lan_lookup(&mut self) {
        // Dropping this receiver prevents an earlier lookup from committing a
        // result after the operator edits, cancels or replaces the target.
        self.lan_lookup = None;
        self.review_deadline = None;
        self.lan_found = None;
        self.lan_fingerprint_confirmed = false;
        self.lan_code_input.zeroize();
    }

    fn can_select_target(&mut self) -> bool {
        #[cfg(windows)]
        if self.hub_console.as_ref().is_some_and(hub_ui::Console::busy)
            || self.lan_viewer.is_some()
            || self.lan_share.is_some()
        {
            self.message = "End the current session before selecting another computer.".into();
            return false;
        }
        true
    }
    fn select_lan_target(&mut self, value: &str) -> bool {
        if !self.can_select_target() {
            return false;
        }
        self.reset_lan_lookup();
        #[cfg(windows)]
        self.hub_code.zeroize();
        self.managed_route = false;
        self.give_help = true;
        self.partner_endpoint = normalize_saved_target(value);
        self.directory.partner.clone_from(&self.partner_endpoint);
        self.directory.hub = false;
        true
    }

    fn probe_endpoint(&mut self, raw: String) {
        #[cfg(windows)]
        if self.hub_console.as_ref().is_some_and(hub_ui::Console::busy)
            || self.lan_viewer.is_some()
            || self.lan_share.is_some()
        {
            self.message = "End the current session before connecting to another computer.".into();
            return;
        }
        self.managed_route = false;
        self.give_help = true;
        let target = match aegis_lan::parse_target(&raw) {
            Ok(target) => target,
            Err(e) => {
                self.message = e.into();
                return;
            }
        };
        if self.lan_lookup.is_some() {
            self.message = "Another LAN discovery is in progress".into();
            return;
        }
        self.reset_lan_lookup();
        self.message.clear();
        let fallback = if self.settings.lan_ip_fallback {
            match &target {
                aegis_lan::Target::SupportId(id) => self.last_verified_lan_ips.get(id).copied(),
                aegis_lan::Target::Ip(_) => None,
            }
        } else {
            None
        };
        let (tx, rx) = mpsc::channel();
        self.lan_lookup = Some(rx);
        thread::spawn(move || {
            let result = aegis_lan::discover(&target).or_else(|primary| {
                if let (aegis_lan::Target::SupportId(id), Some(ip)) = (&target, fallback) {
                    let found = aegis_lan::discover(&aegis_lan::Target::Ip(ip))?;
                    if found.support_id == *id {
                        Ok(found)
                    } else {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "Fallback host identity changed; refusing invitation",
                        ))
                    }
                } else {
                    Err(primary)
                }
            });
            let _ = tx.send(result.map_err(|e| e.to_string()));
        });
    }

    #[cfg(windows)]
    fn windows_sign_in(&mut self) {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
        let mut path = [0u16; 1024];
        // SAFETY: the buffer is writable for exactly the given number of UTF-16 units.
        let n = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
        let opened = n > 0 && n < path.len() && {
            let dir = std::path::PathBuf::from(std::ffi::OsString::from_wide(&path[..n]));
            // Launch the native prompt only. Never supply a destination, a
            // support ID, stored secrets, policy changes or connection files.
            dir.is_absolute()
                && std::process::Command::new(dir.join("mstsc.exe"))
                    .current_dir(dir)
                    .arg("/prompt")
                    .spawn()
                    .is_ok()
        };
        self.message=if opened{"Windows Remote Desktop opened separately. Enter the approved PC name and use your Windows account."}else{"Windows Remote Desktop is unavailable. Contact your administrator."}.into();
    }
    fn remote_home(&mut self, ui: &mut egui::Ui) {
        #[cfg(windows)]
        if self.edition == Edition::Desktop {
            if let Some(identity) = self.full_status.as_ref() {
                let p = palette(self.settings.dark_theme);
                pane(p).show(ui, |ui| {
                    eyebrow(ui,p,"YOUR MANAGED HUB ID");
                    if identity.id.is_empty() {
                        ui.label(&identity.status);
                    } else {
                        ui.label(egui::RichText::new(&identity.id).monospace().size(24.).strong().color(p.accent));
                        ui.label(if identity.online {"Online · signed presence active"}else{"Offline · cannot receive new requests"});
                        if ui.small_button("Copy ID").clicked() {ui.ctx().copy_text(identity.id.clone());}
                    }
                    ui.label(egui::RichText::new("This managed ID does not grant remote-control permission; authorization and consent are separate.").small().color(p.muted));
                });
                ui.add_space(10.);
            }
        }

        let p = palette(self.settings.dark_theme);
        ui.label(visual::heading(ui, "Remote control", 27.).color(p.ink));
        ui.horizontal_wrapped(|ui| {
            if !self.directory.own.is_empty() {
                ui.label(egui::RichText::new("Your Hub ID").color(p.muted));
                let id = aegis_lan::display_id(&self.directory.own);
                ui.label(visual::heading(ui, &id, 17.).color(p.accent));
                if ui.link("Copy ID").clicked() {
                    ui.ctx().copy_text(self.directory.own.clone());
                }
                ui.separator();
            }
            if ui.link("Personal access").clicked() {
                self.show_settings = true;
                self.settings_section = SettingsSection::Advanced;
                self.settings_draft = None;
            }
            #[cfg(windows)]
            if self.edition==Edition::Desktop && ui.link("Windows sign-in via RDP")
                .on_hover_text("Opens Microsoft Remote Desktop separately. Requires an authorized Windows account and existing RDP access.").clicked(){
                self.windows_sign_in();
            }
            if ui.link("Account").clicked() {
                self.show_settings = true;
                self.settings_section = SettingsSection::Account;
                self.settings_draft = None;
            }
            #[cfg(windows)]
            if self
                .hub_console
                .as_ref()
                .is_some_and(hub_ui::Console::can_join)
                && ui.link("Join your Hub").clicked()
            {
                self.show_settings = true;
                self.settings_section = SettingsSection::Account;
                self.settings_draft = None;
            }
        });
        ui.add_space(8.);
        #[cfg(windows)]
        if let Some(hub) = self.hub_console.as_mut().filter(|h| h.needs_approval()) {
            pane(p).show(ui, |ui| hub.attended_panel(ui, self.lan_share.as_ref()));
            ui.add_space(8.);
        }
        if !self.settings.allow_attended_lan
            && !self.unattended_enabled()
            && self.lan_found.is_none()
            && (ui.available_width() >= 720. || ui.available_height() >= 440.)
        {
            self.onboarding(ui, p);
        }
        ui.add_space(4.0);
        if ui.available_width() >= 650.0 {
            ui.columns(2, |columns| {
                let (left, right) = columns.split_at_mut(1);
                self.allow_remote_control_panel(&mut left[0]);
                if self.edition == Edition::Desktop {
                    self.outbound_card(&mut right[0], p);
                } else {
                    self.connect_remote_computer_panel(&mut right[0]);
                }
            });
        } else {
            self.allow_remote_control_panel(ui);
            ui.add_space(10.);
            self.outbound_card(ui, p);
        }
        #[cfg(windows)]
        if let Some(hub) = self
            .hub_console
            .as_mut()
            .filter(|h| !h.needs_approval() && (h.full_receiver() || h.is_host()))
        {
            ui.collapsing("Incoming Hub access", |ui| {
                hub.attended_panel(ui, self.lan_share.as_ref())
            });
        }
        ui.add_space(4.0);
        pane(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                visual::title(ui, p, Symbol::Favorite, "Saved computers");
                if ui.button("Add computer").clicked() {
                    self.new_computer();
                }
                if ui.link("Open library").clicked() {
                    self.directory.saved = true;
                    self.view = View::Devices;
                    self.selected = None;
                    self.selected_group = None;
                }
            });
            if self.devices.0.is_empty() {
                ui.label(
                    egui::RichText::new(
                        "Save a private address for next time. Pairing codes are never saved.",
                    )
                    .color(p.muted),
                );
            } else {
                let mut chosen = None;
                for device in self
                    .devices
                    .0
                    .iter()
                    .filter(|d| d.favorite)
                    .chain(self.devices.0.iter().filter(|d| !d.favorite))
                    .take(4)
                {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        if ui.link(&device.name).clicked() {
                            chosen = Some(device.endpoint.clone());
                        }
                        ui.label(egui::RichText::new(&device.group).color(p.muted).size(13.0));
                        ui.monospace(normalize_saved_target(&device.endpoint));
                    });
                }
                if let Some(address) = chosen {
                    self.directory.hub = false;
                    self.directory.partner = normalize_saved_target(&address);
                    self.message =
                        "LAN address ready. Select Connect to review the invitation.".into();
                }
            }
        });
        ui.add_space(8.);
        ui.collapsing("How to connect safely", |ui| {
            ui.label("Direct LAN uses a temporary ID on the same subnet or a private IP on a routed network. No port is needed. Managed Hub uses a permanent ID and an enrolled certificate.");
            ui.label("Call someone you trust to compare the fingerprint. Give them the code only after it matches. Stop sharing at any time using the red button.");
            ui.label("Need a file? Pause sharing, choose Files and approve the offer. Save before resuming. Use M31 or later on both PCs.");
            ui.label("To use a browser on the helper PC, the host enables browser view. In Full choose Browser view. Closing the tab leaves Full connected.");
            if ui.button("Review security readiness").clicked() { self.configure_sharing(); }
        });
        // This separate, opt-in research interface is never installed with
        // Full and does not alter the production session capability flags.
        #[cfg(windows)]
        if isolated_lab_opted_in() {
            ui.add_space(14.0);
            egui::Frame::new().fill(p.accent_surface)
                .stroke(egui::Stroke::new(1.0, p.border))
                .corner_radius(egui::CornerRadius::same(12))
                .inner_margin(egui::Margin::same(16)).show(ui, |ui| {
                    eyebrow(ui, p, "SEPARATE RESEARCH LAB - NOT PRODUCTION SUPPORT");
                    ui.label(egui::RichText::new("Test an explicitly approved encrypted LAN session")
                        .size(17.0).strong().color(p.ink));
                    ui.label(egui::RichText::new("Requires the isolated M23 lab toolkit, the host user's manual approval, a pinned host identity, and a one-time pairing secret.")
                        .color(p.muted).size(13.0));
                    if ui.button("Open attended lab viewer").clicked() {
                        self.open_isolated_lab_viewer();
                    }
                });
        }
    }

    fn configure_sharing(&mut self) {
        self.show_settings = true;
        self.settings_section = SettingsSection::Security;
        self.settings_draft = None;
    }

    #[cfg(windows)]
    fn end_sharing(&mut self, result: String) {
        self.resident.retry = None;
        self.launch_pending = false;
        self.rotate_waiting = false;
        self.personal.stop();
        self.lan_share = None;
        self.privacy.clear();
        self.lan_share_control = false;
        self.portable_consent = false;
        // A portable random password never survives a completed/closed share.
        if self.edition == Edition::QuickSupport {
            if let Some(sender) = &self.quick_commands {
                let _ = sender.send(managed_quick::Command::Rotate);
            }
        }
        if let Some(hub) = self.hub_console.as_mut() {
            hub.disarm();
        }
        self.message = result;
    }

    #[cfg(windows)]
    fn launch_share(&mut self, ctx: &egui::Context) {
        if !self.launch_pending
            || self.resident.viewer
            || self.resident.retry.is_some_and(|t| Instant::now() < t)
            || (self.show_settings && !self.resident.hidden)
            || self.lan_share.is_some()
            || self.lan_viewer.is_some()
            || self.capture_preflight.is_some()
            || (self.edition == Edition::QuickSupport && !ctx.input(|i| i.focused))
        {
            return;
        }
        let portable = self.edition == Edition::QuickSupport;
        if !self.settings.auto_share || (portable && quick_opt_out().is_some_and(|p| p.exists())) {
            self.launch_pending = false;
            return;
        }
        if self.hub_console.as_ref().is_some_and(hub_ui::Console::busy) {
            return;
        }
        let personal = !portable && self.settings.personal_on_launch && personal::configured();
        if !personal && !self.settings.allow_attended_lan {
            self.launch_pending = false;
            return;
        }
        self.launch_pending = false;
        let result = if personal {
            self.personal.set_control(self.settings.personal_control);
            self.personal
                .start(&self.lan_host_interface, ctx.clone())
                .map_err(|e| e.to_string())
        } else {
            aegis_host_engine::windows::displays()
                .ok()
                .and_then(|v| v.into_iter().find(|d| d.primary))
                .ok_or_else(|| "Unlock the primary display to share.".to_owned())
                .and_then(|display| {
                    lan_ui::Sharing::start(
                        aegis_session::Consent::ViewOnly,
                        &self.lan_host_interface,
                        display,
                        None,
                    )
                })
        };
        match result {
            Ok(share) => {
                self.resident.retry = None;
                self.rotate_waiting = !personal;
                self.give_help = false;
                self.lan_share = Some(share);
                self.message = if personal {
                    "Personal access is on. Stop sharing to disconnect."
                } else {
                    "Ready for an invitation. Browser control needs your approval."
                }
                .into();
            }
            Err(e) => {
                self.message = format!("Could not start sharing. {e}");
                if !portable {
                    self.retry_share(10)
                }
            }
        }
    }
    #[cfg(windows)]
    fn retry_share(&mut self, seconds: u64) {
        self.launch_pending = self.settings.auto_share && !self.resident.viewer;
        self.resident.retry = Some(Instant::now() + Duration::from_secs(seconds));
    }
    fn allow_remote_control_panel(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        let portable = self.edition == Edition::QuickSupport;
        pane(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if self.edition == Edition::Desktop { ui.set_min_height(275.0); }
            visual::title(ui, p, Symbol::Screen, "Share this computer");
            #[cfg(windows)]
            if let Some(share) = self.lan_share.as_mut() {
                ui.label(visual::heading(ui,&share.display.title(),14.).color(p.accent));
                let scope = if share.area.is_some() { "Area only · View only" } else if share.consent == aegis_session::Consent::ViewOnly { "View only" } else if share.stop.is_personal() { "Mouse and web keyboard" } else { "View and pointer" };
                match share.status() {
                    lan_ui::ShareStatus::Waiting if share.stop.is_personal()=>{
                        let mins=share.expires.saturating_duration_since(Instant::now()).as_secs().div_ceil(60);
                        ui.colored_label(p.positive,format!("Personal access on  ·  {scope}"));
                        ui.small(format!("Renews in {}h {}m while available. Locking ends the session.",mins/60,mins%60));
                        visual::address_card(ui,p,"DIRECT LAN  ·  PERSONAL ID",&aegis_lan::display_id(&share.id),&share.ip.to_string());
                        eyebrow(ui,p,"VERIFY THIS FINGERPRINT BEFORE CONNECTING");
                        ui.monospace(connect::fingerprint(&share.fingerprint));
                    }
                    lan_ui::ShareStatus::Waiting if share.stop.is_preapproved()=>{ui.strong("Unattended · Checking access key");ui.label(scope);}
                    lan_ui::ShareStatus::Waiting => {
                        let remains = share.expires.saturating_duration_since(Instant::now()).as_secs_f32().ceil() as u64;
                        if remains > 0 {
                            ui.label(egui::RichText::new(format!("{scope}   ·   Expires in {}:{:02}", remains / 60, remains % 60)).color(p.positive).strong());
                            ui.add(egui::ProgressBar::new(remains as f32 / 600.).desired_height(4.0).fill(p.positive));
                            visual::address_card(ui,p,"YOUR LAN SUPPORT ID",&aegis_lan::display_id(&share.id),&share.ip.to_string());
                            eyebrow(ui, p, "VERIFY THIS FINGERPRINT FIRST");
                            ui.monospace(connect::fingerprint(&share.fingerprint));
                            eyebrow(ui, p, "ONE-TIME PAIRING CODE");
                            let focused=ui.input(|i|i.focused);
                            let now=Instant::now();
                            let copy;
                            if let Some((code,left))=share.visible_code(focused){
                                ui.label(egui::RichText::new(code).monospace().size(19.0).color(p.accent).strong());
                                let(hide,clicked)=ui.horizontal_wrapped(|ui|{
                                    (ui.button(format!("Hide code  ·  {left}s")).clicked(),ui.button("Copy code").clicked())
                                }).inner;
                                copy=clicked;
                                if hide{share.reveal.hide()}
                            }else{
                                ui.label(egui::RichText::new("•••• •••• •••• ••••").monospace().size(19.).color(p.muted));
                                copy=ui.horizontal_wrapped(|ui|{
                                    if ui.add_enabled(focused,egui::Button::new("Show code")).clicked(){share.reveal.show(now,share.expires);}
                                    ui.add_enabled(focused,egui::Button::new("Copy code")).clicked()
                                }).inner;
                            }
                            if copy && share.copy_code(ui.ctx()){self.message="Pairing code copied. Clear clipboard history after use.".into();}
                            ui.label(egui::RichText::new("Compare fingerprints by phone. Reveal the code only after they match.").size(13.0).color(p.caution));
                        } else { ui.label("Invitation expired"); }
                    }
                    lan_ui::ShareStatus::Authenticating => { ui.spinner(); ui.label("Verifying encrypted connection…"); }
                    lan_ui::ShareStatus::Connected => {
                        visual::status(ui, p.positive, "Your selected display is being shared");
                        ui.strong(scope);
                        ui.label("Lock this desktop or press Stop sharing to end access.");
                    }
                    lan_ui::ShareStatus::Finished(reason) => { ui.label(reason); }
                }
                if share.stop.is_personal() && matches!(share.status(),lan_ui::ShareStatus::Waiting) && self.settings.allow_attended_lan && !share.stop.has_personal_session() {
                    let requested=self.hub_console.as_mut().is_some_and(|h|h.invitation_prompt(ui,share));
                    if ui.button(if requested{"Prepare one-time code"}else{"Switch to a one-time invitation"}).clicked(){
                        // Keep the pending Hub request intact. Replace credentials only by
                        // local action, reserving one incoming controller at a time.
                        match lan_ui::Sharing::start(aegis_session::Consent::ViewOnly,&self.lan_host_interface,share.display,None){
                            Ok(next) if !share.stop.is_claimed()=>{
                                self.personal.stop();
                                self.lan_share=Some(next);
                                self.rotate_waiting=true;
                                self.message="Review the request before giving out the new code.".into();
                            }
                            Ok(_)=>self.message="Another session has already started.".into(),
                            Err(e)=>self.message=e,
                        }
                        return;
                    }
                }
                if visual::stop(ui, "STOP sharing") { self.end_sharing("Sharing stopped locally".into()); }
                return;
            }
            #[cfg(windows)]
            if self.hub_console.as_ref().is_some_and(hub_ui::Console::armed) {
                visual::status(ui,p.caution,"Unattended access enabled");
                ui.label("Waiting for the approved technician. Stop sharing to revoke the key.");
                return;
            }
            #[cfg(windows)]
            if self.lan_viewer.is_some() || self.hub_console.as_ref().is_some_and(hub_ui::Console::busy){
                ui.label("Finish the current connection before sharing this screen.");
                return;
            }
            ui.add_space(3.);
            ui.label(egui::RichText::new(if portable {
                "Choose a display or a fixed area. Your helper can view, but cannot click."
            } else {
                if self.settings.allow_attended_lan{"Choose a display or a fixed area. You can stop at any time."}else{"Share only with someone you trust."}
            }).color(p.muted));
            ui.add_space(4.);
            if !portable && !self.settings.allow_attended_lan {
                connect::guide(ui,p);
                ui.add_space(2.);
                if visual::action(ui, p, if self.edition==Edition::Desktop{"Open sharing preferences"}else{"Set up attended sharing"}, true).clicked() { self.configure_sharing(); }
                ui.label(egui::RichText::new("Sharing is off. Setup opens your security preferences.").color(p.muted).size(13.));
            } else {
                egui::Frame::new().fill(p.elevated).corner_radius(9).inner_margin(13).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui|{
                        ui.label(visual::heading(ui,&self.host_name(),15.).color(p.ink));
                        ui.label(egui::RichText::new("One attempt   ·   10 minutes to join").size(13.).color(p.muted));
                    });
                });
                ui.add_space(3.);
                if self.privacy.options(ui,p) {
                    self.lan_share_control=false;
                    self.portable_consent=false;
                }
                let area_only=self.privacy.area_only();
                let selected=self.privacy.display();
                if self.capture_preflight.is_some(){
                    ui.horizontal(|ui|{ui.spinner();ui.label("Checking the local picture…");});
                }else if ui.add_enabled(cfg!(windows) && selected.is_some() && self.privacy.ready(),egui::Button::new("Run local capture test"))
                    .on_hover_text("Capture and decode three updates from this exact selection. No pictures leave this PC.").clicked() {
                    #[cfg(windows)]
                    if let Some(display)=selected{
                        let area=self.privacy.selection();
                        if !area_only || area.is_some(){
                            let (tx,rx)=mpsc::channel();
                            self.capture_preflight=Some(rx);
                            if thread::Builder::new().name("aegis-test-display".into()).spawn(move||{
                                let _=tx.send(lan_ui::test_selection(display,area));
                            }).is_err(){
                                self.capture_preflight=None;
                                self.message="Cannot start the local picture test. Try again.".into();
                            }
                        }
                    }
                }
                let pointer_allowed=selected.is_some_and(|d|d.allows_pointer())&&!area_only;
                if portable {
                    ui.checkbox(&mut self.portable_consent, "I consent to one view-only session on this LAN.");
                } else if pointer_allowed {
                    ui.checkbox(&mut self.lan_share_control, "Allow pointer clicks for this invitation");
                } else if selected.is_some() {
                    ui.small("View only. Pointer clicks require the entire primary display.");
                }
                ui.collapsing("Network adapter", |ui| {
                    ui.label("Optional private IPv4 address for offline networks");
                    ui.add(egui::TextEdit::singleline(&mut self.lan_host_interface).char_limit(15)
                        .hint_text("Automatic").desired_width(f32::INFINITY));
                });
                let allow_pointer = !portable && self.lan_share_control && pointer_allowed;
                let button = if area_only { "Share selected area" } else if allow_pointer { "Start sharing with pointer" } else { "Start view-only sharing" };
                let start = visual::action(ui, p, button, cfg!(windows) && selected.is_some() && self.privacy.ready() && self.capture_preflight.is_none() && (!portable || self.portable_consent));
                #[cfg(windows)]
                if start.clicked() {
                    let mode = if allow_pointer { aegis_session::Consent::ViewAndControl } else { aegis_session::Consent::ViewOnly };
                    self.portable_consent = false;
                    self.lan_share_control = false;
                    let chosen=self.privacy.selection();
                    if area_only && chosen.is_none() {
                        self.message="Selection expired. Please choose an area again.".into();
                        return;
                    }
                    let Some(display)=selected else {self.message="Choose a display first.".into();return};
                    match lan_ui::Sharing::start(mode, &self.lan_host_interface,display,chosen) {
                        Ok(sharing) => {
                            self.reset_lan_lookup();
                            self.hub_code.zeroize();
                            self.transport_test.open=false;
                            self.privacy.clear();
                            self.give_help=false;
                            self.lan_share = Some(sharing);
                            self.message.clear();
                        }
                        Err(e) => self.message = e,
                    }
                }
                #[cfg(not(windows))]
                start.on_disabled_hover_text("Use an interactive Windows desktop to share.");
            }
        });
    }

    fn connect_remote_computer_panel(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        pane(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_height(275.0);
            visual::title(ui, p, Symbol::Connect, "Connect to a computer");
            #[cfg(windows)]
            if self.edition==Edition::Desktop && self.lan_share.is_some(){
                ui.label("Use Partner ID above to open another support window. Your incoming access stays on.");
                if ui.button("Browse my computers").clicked(){self.show_computers();}
                if ui.button("Direct LAN session").clicked(){self.open_support(false,String::new());}
                ui.separator();
            }
            #[cfg(windows)]
            if let Some(hub)=self.hub_console.as_mut().filter(|h|h.is_host()||(h.full_receiver()&&self.lan_share.is_some())){
                hub.attended_panel(ui,self.lan_share.as_ref());
                return;
            }
            #[cfg(windows)]
            if self.lan_share.is_some() {
                ui.label("Choose Hub for a permanent ID, or LAN for a local ID or address.");
                return;
            }
            #[cfg(windows)]
            let busy = self.hub_console.as_ref().is_some_and(hub_ui::Console::busy)
                || self.lan_viewer.is_some();
            #[cfg(not(windows))]
            let busy = false;
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .selectable_value(&mut self.managed_route, false, "Direct LAN")
                        .changed()
                    {
                        #[cfg(windows)]
                        self.hub_code.zeroize();
                    }
                    if ui
                        .selectable_value(&mut self.managed_route, true, "Managed Hub")
                        .changed()
                    {
                        self.reset_lan_lookup();
                    }
                });
            });
            if self.managed_route {
                #[cfg(windows)]
                if let Some(hub) = self.hub_console.as_mut() {
                    hub.technician_panel(
                        ui,
                        &mut self.hub_target,
                        &mut self.hub_code,
                        &mut self.lan_viewer,
                        self.settings.allow_attended_lan,
                    );
                }
                #[cfg(not(windows))]
                ui.label("Use the web console or sign in on Windows Full.");
                if !self.settings.allow_attended_lan && ui.link("Set up attended access").clicked()
                {
                    self.configure_sharing();
                }
                return;
            }
            connect::steps(ui,p,if self.lan_found.is_none(){0}else if self.lan_fingerprint_confirmed{2}else{1});
            ui.label(
                egui::RichText::new(if !self.devices.0.is_empty(){"Support ID, private IP or saved computer"}else if self.settings.prefer_support_id {
                    "Temporary Support ID or private IP"
                } else {
                    "Private IP or temporary Support ID"
                })
                .strong(),
            );
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.partner_endpoint)
                    .id_salt("lan_address")
                    .char_limit(100)
                    .margin(egui::Margin::symmetric(12, 11))
                    .hint_text(if self.devices.0.is_empty(){"1234-5678-9012-3456  or  192.168.1.25"}else{"Search by name, group or address"})
                    .desired_width(f32::INFINITY),
            );
            if edit.changed() {
                self.reset_lan_lookup();
            }
            let (suggestions,selected)=if self.lan_found.is_none()&&!busy&&!self.devices.0.is_empty(){
                self.matches.show(ui,p,&self.devices,&self.partner_endpoint)
            }else{(false,None)};
            if let Some(value)=selected{
                self.select_lan_target(&value);
                self.matches.clear();
                return;
            }
            let parsed = aegis_lan::parse_target(&self.partner_endpoint);
            let lookup = self.lan_lookup.is_some();
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let can_search = !busy && !lookup && parsed.is_ok() && self.lan_found.is_none();
            if self.lan_found.is_none() {
            if visual::action(
                ui,
                p,
                if lookup {
                    "Finding invitation…"
                } else {
                    "Find invitation"
                },
                can_search,
            )
            .clicked()
                || (enter && can_search)
            {
                self.probe_endpoint(self.partner_endpoint.trim().to_owned());
            }
            } else if ui.small_button("Change invitation").clicked(){
                self.reset_lan_lookup();
                self.partner_endpoint.clear();
                edit.request_focus();
                return;
            }
            if lookup {
                ui.horizontal(|ui| {
                    ui.spinner();
                    if ui.link("Cancel search").clicked() {
                        self.reset_lan_lookup();
                        self.message.clear();
                    }
                });
            } else if suggestions {
                // Selecting a suggestion does not initiate discovery.
            } else if !self.partner_endpoint.trim().is_empty() && parsed.is_err() {
                ui.label(
                    egui::RichText::new(
                        if self.devices.0.is_empty(){"Use 16 digits or a private IPv4 address. No port is needed."}else{"No saved match. Enter a 16-digit ID or private IP without a port."},
                    )
                    .size(13.)
                    .color(p.caution),
                );
            } else if self.lan_found.is_none() {
                ui.label(
                    egui::RichText::new(
                        "Ask the host to share, then compare fingerprints by phone.",
                    )
                    .size(13.5)
                    .color(p.muted),
                );
            }
            if self.settings.allow_attended_lan && !busy && !lookup && self.lan_found.is_none() && self.partner_endpoint.trim().is_empty() && ui.available_width()>=340. {
                ui.add_space(5.);
                egui::Frame::new().fill(p.elevated).inner_margin(13).corner_radius(10).show(ui,|ui|{
                    ui.set_min_width(ui.available_width());
                    ui.label(visual::heading(ui,"Help someone get started",15.).color(p.ink));
                    ui.label(egui::RichText::new("They can use Quick Support without installing anything. Ask them to choose the display they want to share.").size(13.).color(p.muted));
                    if ui.button("Copy setup instructions").on_hover_text("Copies plain text only. No addresses, IDs or codes.").clicked(){
                        ui.ctx().copy_text("Open the AEGIS package provided by your IT team. Choose Get help now, then Open Quick Support. Close private windows. Pick the display or area you want to share, confirm view-only access and start sharing. Tell me the temporary Support ID. Compare fingerprints with me by phone before revealing the one-time code. Stop sharing when finished.".into());
                        self.message="Setup instructions copied. Send them to the person you’re helping.".into();
                    }
                });
            }
            if let Some(host) = &self.lan_found {
                ui.separator();
                if let Some(deadline) = self.review_deadline {
                    let sec = deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs_f32()
                        .ceil() as u64;
                    ui.label(
                        egui::RichText::new(format!(
                            "Details clear in {sec}s. The host invitation can end sooner."
                        ))
                        .size(12.5)
                        .color(if sec <= 15 {
                            p.caution
                        } else {
                            p.muted
                        }),
                    );
                }
                ui.label(format!(
                    "{}   ·   {}",
                    aegis_lan::display_id(&host.support_id),
                    host.address.ip()
                ));
                eyebrow(ui,p,if host.personal{"PERSONAL ACCESS  ·  CHECK THE SAVED FINGERPRINT"}else{"COMPARE WITH THE HOST BY PHONE"});
                ui.label(
                    egui::RichText::new(connect::fingerprint(&host.fingerprint))
                        .monospace()
                        .size(18.0)
                        .color(p.accent),
                );
                ui.checkbox(
                    &mut self.lan_fingerprint_confirmed,
                    "I verified the host fingerprint out of band",
                );
                if !self.lan_fingerprint_confirmed {
                    self.lan_code_input.zeroize();
                }
                let code = ui.add_enabled(
                    self.lan_fingerprint_confirmed,
                    egui::TextEdit::singleline(&mut self.lan_code_input)
                        .password(true)
                        .id_salt(("lan_secret",self.review_deadline))
                        .char_limit(if host.personal{129}else{32})
                        .hint_text(if host.personal{"Personal password"}else{"One-time pairing code"})
                        .desired_width(f32::INFINITY),
                );
                forget_secret_history(&code);
                if self.lan_fingerprint_confirmed&&!host.personal{connect::code_progress(ui,p,&self.lan_code_input);}
                #[cfg(windows)]
                {
                    let ready = self.settings.allow_attended_lan
                        && self.lan_fingerprint_confirmed
                        && self
                            .review_deadline
                            .is_some_and(|limit| Instant::now() < limit)
                        && self.lan_viewer.is_none()
                        && (if host.personal{personal::valid(&self.lan_code_input)}else{aegis_lan::pairing_secret(&self.lan_code_input).is_ok()})
                        && !busy;
                    if visual::action(ui, p, if host.personal{"Connect with personal password"}else{"Connect with host consent"}, ready).clicked()
                        || (ready
                            && code.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                    {
                        let selected = host.clone();
                        match lan_ui::Viewer::start(selected, &self.lan_code_input) {
                            Ok(viewer) => {
                                if let std::net::IpAddr::V4(ip) = host.address.ip() {
                                    self.pending_ip = Some((host.support_id.clone(), ip));
                                }
                                self.lan_viewer = Some(viewer);
                                self.reset_lan_lookup();
                                self.message.clear();
                            }
                            Err(e) => self.message = e,
                        }
                    }
                }
                #[cfg(not(windows))]
                code.on_hover_text("Remote viewing requires Windows.");
                if !self.settings.allow_attended_lan
                    && ui.link("Enable sessions in Security").clicked()
                {
                    self.configure_sharing();
                }
            }
        });
    }

    fn recent_checks_page(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        pane(p).show(ui, |ui| {
            eyebrow(ui, p, "LOCAL ACTIVITY");
            ui.label(egui::RichText::new("Recent diagnostics")
                .size(23.0).strong().color(p.ink));
            ui.label(egui::RichText::new("Saved privately under your Windows profile. Only local AEGIS LAN discovery diagnostics; not remote-session history.")
                .color(p.muted).size(13.0));
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("Refresh history").clicked() {
                    match workspace::read_local_checks() {
                        Ok(events) => { self.local_events = events; self.checks_read_only = false; self.message = "History reloaded".into(); }
                        Err(e) => self.message = format!("Cannot reload diagnostic history: {e}"),
                    }
                }
                if ui.add_enabled(!self.checks_read_only && !self.local_events.events.is_empty(),
                    egui::Button::new("Clear local history")).clicked() {
                    match workspace::clear_local_checks(&self.local_events) {
                        Ok(()) => { self.local_events = DiagnosticJournal::default(); self.message = "Local diagnostic history cleared".into(); }
                        Err(e) => self.message = format!("History changed or cannot be cleared: {e}"),
                    }
                }
            });
            if self.checks_read_only {
                ui.colored_label(p.caution, "History is read-only until its existing data can be repaired.");
            }
            ui.add_space(12.0);
            if self.local_events.events.is_empty() {
                ui.label(egui::RichText::new("No local checks yet. Open Remote control to test a private-LAN address.")
                    .color(p.muted));
            } else {
                let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)
                    .unwrap_or_default().as_millis() as u64;
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    for event in &self.local_events.events {
                        egui::Frame::new().fill(p.elevated)
                            .corner_radius(egui::CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(12)).show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.colored_label(if event.successful { p.positive } else { p.caution },
                                        if event.successful { "REACHABLE" } else { "UNREACHABLE" });
                                    ui.label(egui::RichText::new(event.age_label(timestamp)).color(p.muted).size(12.0));
                                });
                                ui.label(egui::RichText::new(&event.result).color(p.ink));
                            });
                        ui.add_space(7.0);
                    }
                });
            }
        });
    }

    fn status_panel(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        eyebrow(ui, p, "SYSTEM HEALTH");
        if ui.button("Test encrypted connection on this PC").clicked() {
            self.transport_test.launch();
        }
        #[cfg(windows)]
        ui.small("This diagnostic tests the primary display. To check an area or another display, use Run local capture test under Share this computer.");
        #[cfg(windows)]
        if ui
            .add_enabled(
                self.capture_preflight.is_none() && !self.has_live_session(),
                egui::Button::new("Test local screen capture"),
            )
            .clicked()
        {
            self.host_start_capture_probe();
        }
        ui.label(&self.internet_status);
        ui.small("An Internet connection alone cannot issue a public Support ID. Sign in to your Hub to link this computer.");
        if ui
            .small_button("Recheck Internet egress")
            .on_hover_text("Checks DNS and TCP 443 to www.microsoft.com")
            .clicked()
        {
            let (tx, rx) = mpsc::channel();
            self.internet_updates = rx;
            self.internet_status = "Checking outbound connectivity…".into();
            thread::spawn(move || {
                let _ = tx.send(aegis_lan::probe_internet_egress().into());
            });
        }
        ui.label(
            egui::RichText::new("Local service diagnostics")
                .size(24.0)
                .strong()
                .color(p.ink),
        );
        ui.colored_label(self.service_color(), self.service_text());
        ui.add_space(10.0);
        egui::Frame::new()
            .fill(p.elevated)
            .corner_radius(egui::CornerRadius::same(10))
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                egui::Grid::new("aegis_service_diagnostics")
                    .num_columns(2)
                    .spacing([15.0, 13.0])
                    .show(ui, |ui| {
                        ui.label("Health endpoint");
                        ui.label("127.0.0.1:34918");
                        ui.end_row();
                        ui.label("Runtime");
                        ui.label(
                            self.health
                                .as_ref()
                                .map_or("Unavailable", |h| h.runtime.as_str()),
                        );
                        ui.end_row();
                        ui.label("Service version");
                        ui.label(
                            self.health
                                .as_ref()
                                .map_or("Unknown", |h| h.version.as_str()),
                        );
                        ui.end_row();
                        ui.label("Remote sessions");
                        ui.label(self.session_summary());
                        ui.end_row();
                        ui.label("Secure desktop");
                        ui.label("Windows sign-in required locally");
                        ui.end_row();
                    });
            });
        ui.add_space(13.0);
        ui.label(
            egui::RichText::new(
                "A running status service is not evidence of working remote control.",
            )
            .color(p.caution),
        );
        ui.label(egui::RichText::new("The diagnostics service checks its status every two seconds. Use a fresh invitation to test a real connection.")
            .color(p.muted));
    }
    /// Optimistic cross-process update. Never change UI state unless disk commit succeeded.
    fn commit_devices(&mut self, next: DeviceLibrary) -> bool {
        if self.devices_read_only {
            self.message = "Device library failed to load. Repair it before editing.".into();
            return false;
        }
        match aegis_common::write_devices_checked(&self.devices, &next) {
            Ok(()) => {
                self.devices = next;
                self.matches.clear();
                self.message = "Saved".into();
                true
            }
            Err(e) => {
                self.message = if e.kind() == std::io::ErrorKind::AlreadyExists {
                    "Device library changed in another window. Refresh before editing.".into()
                } else {
                    format!("Save failed: {e}")
                };
                false
            }
        }
    }
    fn confirm_delete_dialog(&mut self, ctx: &egui::Context) {
        let Some(id) = self.confirm_delete.clone() else {
            return;
        };
        let mut cancel = false;
        let mut delete = false;
        egui::Window::new("Remove saved computer")
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label("Remove this saved entry? This does not affect the remote computer.");
                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                    if ui.button("Remove").clicked() {
                        delete = true;
                    }
                });
            });
        if delete {
            let mut next = self.devices.clone();
            next.0.retain(|x| x.id != id);
            if self.commit_devices(next) {
                self.selected = None;
            }
        }
        if cancel || delete {
            self.confirm_delete = None;
        }
    }
    fn device_dialog(&mut self, ctx: &egui::Context) {
        if !self.add_device {
            return;
        }
        let mut open = true;
        let mut save = false;
        let mut cancel = false;
        let p = palette(self.settings.dark_theme);
        egui::Window::new(if self.edit_device {
            "Edit saved computer"
        } else {
            "Add a computer"
        })
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .default_width(515.0)
        .min_width(385.0)
        .show(ctx, |ui| {
            eyebrow(ui, p, "LOCAL COMPUTER LIBRARY");
            ui.label(egui::RichText::new(if self.edit_device {
                "Update computer details"
            } else {
                "Save a computer for quick access"
            }).color(p.ink).strong().size(21.0));
            ui.label(egui::RichText::new("Addresses remain untrusted until separate enrollment and authentication are available.")
                .size(13.0).color(p.muted));
            ui.add_space(10.0);
            ui.label(egui::RichText::new("Computer name").strong().color(p.ink));
            ui.add(egui::TextEdit::singleline(&mut self.device_name)
                .desired_width(f32::INFINITY)
                .hint_text("e.g. Front desk workstation"));
            ui.add_space(8.0);
            ui.label(egui::RichText::new("Private IPv4 address and port").strong().color(p.ink));
            ui.add(egui::TextEdit::singleline(&mut self.device_endpoint)
                .desired_width(f32::INFINITY)
                .hint_text("192.168.1.25 or 16-digit Support ID"));
            ui.add_space(8.0);
            ui.label(egui::RichText::new("Collection").strong().color(p.ink));
            ui.add(egui::TextEdit::singleline(&mut self.device_group)
                .desired_width(f32::INFINITY)
                .hint_text("General"));
            ui.add_space(8.0);
            ui.label(egui::RichText::new("Notes").strong().color(p.ink));
            ui.add(egui::TextEdit::multiline(&mut self.device_notes)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .hint_text("Optional context for your team"));
            ui.add_space(12.0);
            ui.separator();
            ui.horizontal(|ui| {
                if ui.add_enabled(!self.devices_read_only && !self.device_name.trim().is_empty()
                    && !self.device_endpoint.trim().is_empty(),
                    egui::Button::new("Save computer").fill(p.accent_surface)).clicked() {
                    save = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
            if self.devices_read_only {
                ui.colored_label(p.caution, "Device library is read-only until the existing data is repaired.");
            }
        });
        if save {
            if self.devices_read_only {
                self.message = "Refusing to overwrite invalid saved-device data".into();
                return;
            }
            let id = if self.edit_device {
                match self.selected.clone() {
                    Some(id) if self.devices.0.iter().any(|d| d.id == id) => id,
                    _ => {
                        self.message =
                            "Selected device no longer exists; refresh and try again".into();
                        return;
                    }
                }
            } else {
                let stamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                format!("dev-{stamp}-{}", self.devices.0.len())
            };
            let d = Device {
                id,
                name: self.device_name.trim().to_owned(),
                endpoint: self.device_endpoint.trim().to_owned(),
                group: self.device_group.trim().to_owned(),
                favorite: false,
                notes: self.device_notes.clone(),
            };
            match d.validate() {
                Ok(()) => {
                    let mut next = self.devices.clone();
                    if self.edit_device {
                        if let Some(target) = next.0.iter_mut().find(|x| x.id == d.id) {
                            let fav = target.favorite;
                            *target = d.clone();
                            target.favorite = fav;
                        }
                    } else {
                        next.0.push(d.clone());
                    }
                    if self.commit_devices(next) {
                        self.selected = Some(d.id);
                        self.add_device = false;
                    }
                }
                Err(e) => self.message = e.to_owned(),
            }
        }
        if !open || cancel {
            self.add_device = false;
        }
    }
    /// Explicit, human-reviewed JSON backup/import workflow. Imports never
    /// replace a saved device with the same ID or silently duplicate an IP.
    /// The current-user's existing library is protected by CAS on commit.
    fn library_tools_dialog(&mut self, ctx: &egui::Context) {
        if !self.library_tools || self.edition != Edition::Desktop {
            return;
        }
        let p = palette(self.settings.dark_theme);
        let mut open = true;
        let mut export = false;
        let mut preview_import = false;
        let mut merge_import = false;
        egui::Window::new("Computer library - backup & import")
            .open(&mut open).collapsible(false).resizable(true)
            .default_width(625.0).min_width(440.0)
            .show(ctx, |ui| {
                eyebrow(ui, p, "WORKSPACE DATA");
                ui.label(egui::RichText::new("Protect your saved computers")
                    .size(22.0).strong().color(p.ink));
                ui.label(egui::RichText::new("Backups contain computer names, private-LAN addresses and notes. They do not contain passwords or trusted device identities.")
                    .color(p.muted).size(13.0));
                ui.add_space(14.0);
                ui.label(egui::RichText::new("Export a backup").size(17.0).strong().color(p.ink));
                if ui.add_enabled(!self.devices_read_only, egui::Button::new("Export library to my profile"))
                    .clicked() { export = true; }
                if !self.last_export.is_empty() {
                    ui.label(egui::RichText::new(&self.last_export).color(p.muted).size(12.0));
                }
                ui.add_space(14.0);
                ui.separator();
                ui.label(egui::RichText::new("Import saved computers").size(17.0).strong().color(p.ink));
                ui.label(egui::RichText::new("Enter the absolute path to an AEGIS .json backup. Preview conflicts before merging.")
                    .color(p.muted).size(13.0));
                if ui.add(egui::TextEdit::singleline(&mut self.import_path)
                    .desired_width(f32::INFINITY)
                    .hint_text(r"C:\Users\...\AEGISRemote\Exports\aegis-computers-....json"))
                    .changed() { self.import_preview = None; }
                ui.add_space(9.0);
                if ui.add_enabled(!self.devices_read_only && !self.import_path.trim().is_empty(),
                    egui::Button::new("Preview import")).clicked() {
                    preview_import = true;
                }
                if let Some(preview) = self.import_preview.as_ref() {
                    ui.add_space(10.0);
                    egui::Frame::new().fill(p.elevated).corner_radius(egui::CornerRadius::same(9))
                        .inner_margin(egui::Margin::same(12)).show(ui, |ui| {
                            ui.label(format!("{} new computers  |  {} already saved  |  {} conflicts skipped",
                                preview.added, preview.already_present, preview.skipped_conflicts));
                            ui.label(egui::RichText::new("Conflicts are never overwritten. Importing a file does not enroll or trust its devices.")
                                .color(p.muted).size(12.0));
                            if ui.add_enabled(preview.added > 0 && !self.devices_read_only,
                                egui::Button::new(format!("Merge {} new computers", preview.added))
                                    .fill(p.accent_surface)).clicked() {
                                merge_import = true;
                            }
                        });
                }
            });
        if export {
            match workspace::export_device_backup() {
                Ok((path, count)) => {
                    self.last_export = path.display().to_string();
                    self.message =
                        format!("Exported {count} saved computers to {}", path.display());
                }
                Err(e) => self.message = format!("Export failed; existing library unchanged: {e}"),
            }
        }
        if preview_import {
            let path = std::path::Path::new(self.import_path.trim());
            match workspace::preview_device_import(path, &self.devices) {
                Ok(preview) => self.import_preview = Some(preview),
                Err(e) => {
                    self.import_preview = None;
                    self.message = format!("Import preview rejected: {e}");
                }
            }
        }
        if merge_import {
            if let Some(preview) = self.import_preview.clone() {
                let path = std::path::Path::new(self.import_path.trim());
                match preview.check_unchanged(path) {
                    Ok(()) => {
                        if self.commit_devices(preview.merged) {
                            self.import_preview = None;
                            self.message = format!(
                                "Imported {} computers; {} conflicts were skipped.",
                                preview.added, preview.skipped_conflicts
                            );
                        }
                    }
                    Err(e) => self.message = format!("Import aborted; re-preview the file: {e}"),
                }
            }
        }
        if !open {
            self.library_tools = false;
            self.import_preview = None;
        }
    }

    /// Command palette: focused, compact, searchable, and connected to actual
    /// application actions. No simulated connect action or inert menu rows.
    fn quick_actions_dialog(&mut self, ctx: &egui::Context) {
        if !self.quick_actions || self.edition != Edition::Desktop {
            return;
        }
        let p = palette(self.settings.dark_theme);
        let mut open = true;
        let mut next_view: Option<View> = None;
        let mut choose_device: Option<(String, String)> = None;
        let mut find_partner: Option<String> = None;
        let mut add = false;
        let mut tools = false;
        let mut show_preferences = false;
        let mut dismissed = false;
        egui::Window::new("AEGIS  |  Quick actions")
            .open(&mut open).collapsible(false).resizable(true)
            .default_width(595.0).min_width(450.0).default_height(470.0)
            .frame(egui::Frame::new().fill(p.surface).corner_radius(egui::CornerRadius::same(14))
                .inner_margin(egui::Margin::same(18)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("Find anything").size(23.0).strong().color(p.ink));
                    ui.add_space(8.0);
                    ui.colored_label(p.muted, "Ctrl+K  •  Esc to close");
                });
                ui.label(egui::RichText::new("Switch workspaces, open a saved computer, or find a private LAN partner.")
                    .color(p.muted).size(12.0));
                ui.add_space(12.0);
                ui.add(egui::TextEdit::singleline(&mut self.quick_query)
                    .hint_text("Search commands, computers, Support ID or LAN IP")
                    .desired_width(f32::INFINITY).font(egui::TextStyle::Button));
                if ui.input(|i| i.key_pressed(egui::Key::Escape)) { dismissed = true; }
                        ui.add_space(10.0);
                let needle = self.quick_query.trim().to_lowercase();
                egui::ScrollArea::vertical().max_height(375.0)
                    .id_salt("aegis_m25_command_palette_results").show(ui, |ui| {
                    if aegis_lan::parse_target(&needle).is_ok() {
                        eyebrow(ui, p, "CONNECT");
                        if ui.add_sized([ui.available_width(), 35.0],
                            egui::Button::new(format!("Find AEGIS endpoint  •  {}", self.quick_query.trim()))
                                .fill(p.accent_surface)).clicked() {
                            find_partner = Some(self.quick_query.trim().to_owned());
                        }
                        ui.add_space(7.0);
                    }
                    let mut shown = false;
                    for (view, icon, label, desc) in [
                        (View::Remote, "01", "Remote control", "Give help or connect to a LAN partner"),
                        (View::Devices, "02", "Computers & contacts", "Search your saved computer library"),
                        (View::Favorites, "03", "Favorites", "Jump to frequently used endpoints"),
                        (View::Activity, "04", "Recent checks", "Review bounded private-LAN checks"),
                        (View::Status, "05", "Diagnostics", "Inspect health and capture readiness"),
                    ] {
                        if needle.is_empty() || format!("{label} {desc}").to_lowercase().contains(&needle) {
                            if !shown { eyebrow(ui, p, "WORKSPACE"); shown = true; }
                            if ui.add_sized([ui.available_width(), 33.0],
                                egui::Button::new(format!("{icon}     {label}     ·     {desc}"))
                                    .fill(p.elevated)).clicked() {
                                next_view = Some(view);
                            }
                        }
                    }
                    let commands = [
                        ("Add computer", "Save a computer or LAN Support ID"),
                        ("Library tools", "Back up or import saved computers"),
                        ("Settings", "Open appearance, security and network settings"),
                    ];
                    let visible = commands.iter().any(|(label, desc)| needle.is_empty() ||
                        format!("{label} {desc}").to_lowercase().contains(&needle));
                    if visible {
                        ui.add_space(9.0);
                        eyebrow(ui, p, "TOOLS");
                        for (label, desc) in commands {
                            if (needle.is_empty() || format!("{label} {desc}").to_lowercase().contains(&needle))
                                && ui.add_sized([ui.available_width(), 33.0],
                                    egui::Button::new(format!("{label}    ·    {desc}")).fill(p.elevated)).clicked()
                            {
                                match label {
                                    "Add computer" => add = true,
                                    "Library tools" => tools = true,
                                    _ => show_preferences = true,
                                }
                            }
                        }
                    }
                    let devices = self.devices.0.iter().filter(|device| needle.is_empty() ||
                        format!("{} {} {}", device.name, device.group, device.endpoint)
                            .to_lowercase().contains(&needle))
                        .take(6).map(|d| (d.id.clone(), d.name.clone(), d.endpoint.clone(), d.group.clone()))
                        .collect::<Vec<_>>();
                    if !devices.is_empty() {
                        ui.add_space(9.0);
                        eyebrow(ui, p, "SAVED COMPUTERS");
                        for (id, name, endpoint, group) in devices {
                            if ui.add_sized([ui.available_width(), 35.0],
                                egui::Button::new(format!("{name}     ·     {group}  |  {endpoint}"))
                                    .fill(p.accent_surface)).clicked() {
                                choose_device = Some((id, endpoint));
                            }
                        }
                    } else if !shown && !visible && aegis_lan::parse_target(&needle).is_err() {
                        ui.add_space(15.0);
                        ui.colored_label(p.muted, "No matching commands or saved computers.");
                    }
                });
                ui.add_space(9.0);
                ui.separator();
                ui.label(egui::RichText::new("Secure LAN discovery never grants control. The partner must approve sharing and provide a one-time code.")
                    .color(p.muted).size(11.0));
            });
        if let Some(view) = next_view {
            self.view = view;
            self.selected = None;
            self.selected_group = None;
            self.quick_actions = false;
        }
        if let Some((id, endpoint)) = choose_device {
            self.directory.saved = true;
            self.view = View::Devices;
            self.selected_group = None;
            self.selected = Some(id);
            self.directory.hub = false;
            self.directory.partner = normalize_saved_target(&endpoint);
            self.quick_actions = false;
        }
        if let Some(value) = find_partner {
            self.quick_actions = false;
            self.start_partner(false, normalize_saved_target(&value));
        }
        if add {
            self.add_device = true;
            self.edit_device = false;
            self.device_name.clear();
            self.device_endpoint.clear();
            self.device_group = "General".into();
            self.device_notes.clear();
            self.quick_actions = false;
        }
        if tools {
            self.library_tools = true;
            self.import_preview = None;
            self.quick_actions = false;
        }
        if show_preferences {
            self.show_settings = true;
            self.settings_section = SettingsSection::General;
            self.settings_draft = None;
            self.quick_actions = false;
        }
        if !open || dismissed {
            self.quick_actions = false;
        }
    }

    fn settings_dialog(&mut self, ctx: &egui::Context) {
        #[cfg(windows)]
        if !self.show_settings || self.settings_section != SettingsSection::Advanced {
            self.personal.clear();
        }
        if self.edition == Edition::Host {
            self.host_settings_dialog(ctx);
            return;
        }
        if !self.show_settings {
            self.settings_draft = None;
            return;
        }
        if self.settings_draft.is_none() {
            self.settings_draft = Some(self.settings.clone());
        }
        let p = palette(self.settings.dark_theme);
        let show_desktop_logon = self.edition == Edition::Desktop;
        #[cfg(windows)]
        let mut activated = false;
        let settings_title = self.shell_title();
        let hub_identity = self.hub_status().to_owned();
        let settings_read_only = self.settings_read_only;
        let mut selected_section = self.settings_section;
        let draft = self
            .settings_draft
            .as_mut()
            .expect("settings draft initialized");
        let mut open = true;
        let mut apply = false;
        let mut cancel = false;
        #[cfg(windows)]
        let mut launch_lab_viewer = false;
        egui::Window::new(format!("{settings_title}  |  Settings"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(760.0)
            .min_width(440.0)
            .default_height(440.0)
            .max_width((ctx.content_rect().width()-32.).max(440.))
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for (section, label) in [
                        (SettingsSection::General, "General"),
                        (SettingsSection::Account, "Account"),
                        (SettingsSection::Security, "Security"),
                        (SettingsSection::RemoteControl, "Remote control"),
                        (SettingsSection::Network, "Network"),
                        (SettingsSection::Advanced, "Advanced"),
                    ] {
                        ui.selectable_value(&mut selected_section, section, label);
                    }
                });
                ui.separator();
                let room = (ctx.content_rect().height()-246.).clamp(150.,330.);
                egui::ScrollArea::vertical().id_salt(("settings", selected_section as u8))
                    .max_height(room).auto_shrink([false, true]).show(ui, |ui| {
                            match selected_section {
                                SettingsSection::General => {
                                    eyebrow(ui, p, "GENERAL OPTIONS");
                                    ui.label(egui::RichText::new("Appearance and startup")
                                        .size(20.0).strong().color(p.ink));
                                    ui.label(egui::RichText::new("These preferences are applied to your Windows user account when saved.")
                                        .color(p.muted).size(13.0));
                                    ui.add_space(12.0);
                                    ui.checkbox(&mut draft.dark_theme, "Use dark appearance");
                                    ui.checkbox(&mut draft.tray_on_logon, "Start status tray at Windows sign-in");
                                    ui.checkbox(&mut draft.show_tray_icon, "Show tray icon even when Full is closed");
                                    if show_desktop_logon {
                                        if draft.desktop_on_logon {
                                            ui.checkbox(&mut draft.desktop_on_logon, "Open Full at sign-in (existing user startup entry)");
                                        } else {
                                            ui.add_enabled(draft.tray_on_logon && draft.show_tray_icon,egui::Checkbox::new(&mut draft.open_with_tray,"Open Full with the tray at sign-in"));
                                        }
                                    }
                                    ui.add_space(12.0);
                                    ui.label(egui::RichText::new("Startup is not unattended remote access.")
                                        .color(p.caution).size(13.0));
                                }
                                SettingsSection::Account => {
                                    eyebrow(ui, p, "ACCOUNT & ORGANIZATION");
                                    #[cfg(windows)]
                                    if let Some(hub)=self.hub_console.as_mut(){
                                        hub.enrollment_panel(ui,"technician");
                                        ui.separator();
                                        if hub.certificate_profile(){
                                            ui.small("No single sign-on account is connected. This Managed Hub uses a separate client certificate.");
                                        }else{
                                            ui.small("Open Computers to see the devices linked to your company.");
                                        }
                                    }
                                    #[cfg(not(windows))]
                                    ui.label("No account connected. Sign in to the web console or use aegis-link team-login.");
                                    ui.small("Saved LAN computers stay local. The Hub manages your organization’s directory.");
                                }
                                SettingsSection::Security => {
                                    eyebrow(ui, p, "SESSION SECURITY");
                                    ui.heading("Attended access");
                                    ui.checkbox(&mut draft.allow_attended_lan, "Allow attended sessions on this computer");
                                    if !draft.allow_attended_lan {
                                        ui.colored_label(p.caution, "Remote sessions disabled for attended sharing and outgoing connections. Select the checkbox and save to enable them.");
                                    }
                                    ui.checkbox(&mut draft.auto_share,"Keep incoming access available while Full runs");
                                    ui.label("Each invitation still needs someone here to approve. An unused startup code rotates after ten minutes. Stop sharing pauses invitations until you restart sharing or reopen the app.");
                                    ui.label("Approve browser control only for a trusted helper. Lock ends the session. Stop sharing turns off the receiver.");
                                    ui.separator();
                                    ui.label(format!("Hub identity  ·  {hub_identity}"));
                                    #[cfg(windows)]
                                    if let Some(hub)=self.hub_console.as_mut(){hub.enrollment_panel(ui,"technician");}
                                    ui.separator();
                                    ui.label("Unattended access through a Managed Hub uses a separate Host-issued key.");
                                }
                                SettingsSection::RemoteControl => {
                                    eyebrow(ui, p, "REMOTE CONTROL");
                                    ui.label(egui::RichText::new("Connection policies")
                                        .size(20.0).strong().color(p.ink));
                                    ui.label("Foreground attended LAN (engineering): explicit host opt-in, temporary Support ID, one pairing attempt, pinned identity and encrypted screen frames.");
                                    ui.add_space(8.0);
                                    ui.checkbox(&mut draft.allow_attended_lan, "Enable consent-required attended LAN sessions");
                                    ui.colored_label(p.caution, "View-only is the default for each invitation. Pointer control must be approved separately at the host.");
                                    ui.label("Join an attended invitation within ten minutes. Paired sessions have no time cap. Stop, lock or disconnect to end the session.");
                                    ui.add_space(12.0);
                                    ui.label("The host may allow one browser tab on the helper PC. Pause sharing to exchange approved text, log or PNG files. Copying a chat message is always a local choice. Unattended sessions exclude files, helper tabs, elevation and recording.");
                                }
                                SettingsSection::Network => {
                                    eyebrow(ui, p, "NETWORK AND CONNECTIVITY");
                                    ui.label(egui::RichText::new("Network configuration")
                                        .size(20.0).strong().color(p.ink));
                                    ui.label("Local service health endpoint: 127.0.0.1:34918");
                                    ui.label("LAN discovery: signed AEGIS replies on UDP 34920-34927; session TCP port auto-selected from the same range.");
                                    ui.label("Enter a 16-digit LAN Support ID or a private IPv4 address. Do not enter a port.");
                                    ui.label(format!("Outbound connectivity: {}", self.internet_status));
                                    ui.add_space(10.0);
                                    ui.checkbox(&mut draft.prefer_support_id, "Prefer support ID when available");
                                    ui.checkbox(&mut draft.lan_ip_fallback, "Retry a previously discovered LAN Support ID at its last known private IP");
                                    ui.colored_label(p.caution, "Public Support IDs require Hub enrollment. Only Host can preauthorize an enrolled technician.");
                                    ui.label("DNS/TCP egress checks do not prove cloud enrollment or authenticate a partner.");
                                }
                                SettingsSection::Advanced => {
                                    #[cfg(windows)]
                                    if show_desktop_logon{
                                        let busy=self.hub_console.as_ref().is_some_and(hub_ui::Console::busy)||self.lan_viewer.is_some()||self.capture_preflight.is_some()||self.settings_read_only;
                                        password_settings(ui,draft);
                                        activated=self.personal.ui(ui,p,&mut self.lan_share,&mut self.lan_host_interface,busy);
                                        ui.add_space(10.);ui.separator();
                                    }
                                    eyebrow(ui, p, "ADVANCED AND TROUBLESHOOTING");
                                    ui.label(egui::RichText::new("Local diagnostics")
                                        .size(20.0).strong().color(p.ink));
                                    ui.label(format!("AEGIS version: {}", aegis_common::VERSION));
                                    ui.label(format!("Settings: {}", aegis_common::settings_path()
                                        .map_or_else(|_| "Unavailable".into(), |path| path.display().to_string())));
                                    ui.label(format!("Computer library: {}", aegis_common::devices_path()
                                        .map_or_else(|_| "Unavailable".into(), |path| path.display().to_string())));
                                    ui.add_space(12.0);
                                    ui.label("Use Diagnostics for live service checks. A service being online does not imply remote-session capability.");
                                    #[cfg(windows)]
                                    if isolated_lab_opted_in() {
                                        ui.add_space(13.0);
                                        ui.separator();
                                        eyebrow(ui, p, "ENGINEERING LAB - ISOLATED VMS ONLY");
                                        ui.colored_label(p.caution, "Not for production. No enrollment or centrally authorized grants by default.");
                                        if ui.button("Open separate attended lab viewer").clicked() {
                                            launch_lab_viewer = true;
                                        }
                                    }
                                }
                            }
                });
                ui.separator();
                if settings_read_only { ui.colored_label(p.caution, "Preferences could not be loaded. Saving is disabled to protect the original file."); }
                ui.horizontal(|ui| {
                    if ui.add_enabled(!settings_read_only,
                        egui::Button::new("Save preferences").fill(p.accent_surface)).clicked() {
                        apply = true;
                    }
                    if ui.button("Cancel").clicked() { cancel = true; }
                });
            });
        self.settings_section = selected_section;
        #[cfg(windows)]
        let changed_credentials = self.personal.take_credentials_changed();
        #[cfg(windows)]
        if changed_credentials {
            apply = true;
        }
        #[cfg(windows)]
        if launch_lab_viewer {
            self.open_isolated_lab_viewer();
        }
        #[cfg(windows)]
        if activated {
            self.view = View::Remote;
            self.reset_lan_lookup();
            self.hub_code.zeroize();
            self.transport_test.open = false;
            self.privacy.clear();
            self.give_help = false;
            self.message =
                "Personal access is on for this unlocked desktop. Use STOP sharing to turn it off."
                    .into();
            self.show_settings = false;
            self.settings_draft = None;
            return;
        }
        if apply {
            if self.settings_read_only {
                self.message = "Settings file failed to load; repair it before saving".into();
                return;
            }
            let next = self
                .settings_draft
                .clone()
                .unwrap_or_else(|| self.settings.clone());
            let desktop = std::env::current_exe()
                .unwrap_or_default()
                .with_file_name("aegis-remote.exe");
            match aegis_common::write_settings_applied(&self.settings, &next, &desktop) {
                Ok(()) => {
                    #[cfg(windows)]
                    if !next.allow_attended_lan && self.settings.allow_attended_lan {
                        self.disable_sessions();
                    }
                    #[cfg(windows)]
                    if self.settings.auto_share && !next.auto_share
                        || self.settings.personal_via_hub && !next.personal_via_hub
                    {
                        self.disable_sessions();
                    }
                    #[cfg(windows)]
                    if changed_credentials
                        || self.settings.auto_share != next.auto_share
                        || self.settings.personal_on_launch != next.personal_on_launch
                        || self.settings.personal_control != next.personal_control
                        || self.settings.personal_via_hub != next.personal_via_hub
                        || self.settings.allow_attended_lan != next.allow_attended_lan
                    {
                        self.end_sharing("Updating access preferences".into());
                        self.launch_pending = next.auto_share;
                    }
                    self.settings = next;
                    self.message = "Preferences saved".into();
                    #[cfg(windows)]
                    {
                        if self.settings.tray_on_logon && self.settings.show_tray_icon {
                            let tray = desktop.with_file_name("aegis-tray.exe");
                            if tray.is_file() {
                                if let Err(e) = std::process::Command::new(tray).spawn() {
                                    self.message =
                                        format!("Preferences saved; tray launch failed: {e}");
                                }
                            }
                        }
                    }
                    self.show_settings = false;
                    self.settings_draft = None;
                }
                Err(e) => {
                    self.message = if e.kind() == std::io::ErrorKind::AlreadyExists {
                        "Preferences changed in another window. Reopen Settings after refresh."
                            .into()
                    } else {
                        format!("Cannot save settings: {e}")
                    };
                }
            }
        }
        if !open || cancel {
            self.show_settings = false;
            self.settings_draft = None;
        }
    }

    /// Host is an endpoint-management surface, not a controller and not a
    /// QuickSupport session. A live service-health response must never be
    /// mistaken for authenticated unattended access.
    fn host_navigation(&mut self, ui: &mut egui::Ui) {
        let p = palette(true);
        ui.visuals_mut().override_text_color = Some(p.ink);
        ui.visuals_mut().hyperlink_color = p.accent;
        egui::Frame::new()
            .fill(p.surface)
            .inner_margin(egui::Margin::symmetric(12, 18))
            .show(ui, |ui| {
                eyebrow(ui, p, "HOST");
                for (page, label, icon) in [
                    (HostPage::Overview, "Overview", Symbol::Screen),
                    (HostPage::Device, "Device identity", Symbol::Identity),
                    (HostPage::Security, "Security & access", Symbol::Lock),
                    (HostPage::Diagnostics, "Diagnostics", Symbol::Pulse),
                ] {
                    if visual::nav(ui, p, icon, label, self.host_page == page).clicked() {
                        self.host_page = page;
                    }
                }
                ui.separator();
                ui.label(
                    egui::RichText::new("Check who is connected and stop sharing here.")
                        .color(p.muted)
                        .size(13.),
                );
            });
    }

    fn host_compact_navigation(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        ui.horizontal_wrapped(|ui| {
            for (page, label) in [
                (HostPage::Overview, "Overview"),
                (HostPage::Device, "Device"),
                (HostPage::Security, "Security"),
                (HostPage::Diagnostics, "Diagnostics"),
            ] {
                if ui
                    .add(
                        egui::Button::new(label)
                            .selected(self.host_page == page)
                            .fill(if self.host_page == page {
                                p.accent_surface
                            } else {
                                p.elevated
                            }),
                    )
                    .clicked()
                {
                    self.host_page = page;
                }
            }
        });
    }

    fn host_computer_name() -> String {
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "Local computer".to_owned())
    }

    fn host_name(&self) -> String {
        let preferred = self.host_profile.display_name.trim();
        if preferred.is_empty() {
            Self::host_computer_name()
        } else {
            preferred.to_owned()
        }
    }

    fn host_diagnostic_summary(&self) -> String {
        let status = self.service_text();
        let version = self
            .health
            .as_ref()
            .map_or("Unknown", |h| h.version.as_str());
        // No tokens, passwords, session secrets, saved-device addresses or
        // screen content may be copied by a Host diagnostic operation.
        format!(
            "AEGIS Host Engineering M71\nComputer: {}\nLocal display label: {}\nSite label: {}\nService: {}\nService version: {}\nLoopback health: 127.0.0.1:{}\nHub identity: {}\nUnattended access: {}\nAttended access enabled: {}\n",
            Self::host_computer_name(), self.host_name(), self.host_profile.site_label,
            status, version, aegis_common::HEALTH_PORT, self.hub_status(), if self.unattended_enabled(){"ENABLED FOR CURRENT DESKTOP"}else{"DISABLED"}, self.settings.allow_attended_lan
        )
    }

    #[cfg(windows)]
    fn host_start_capture_probe(&mut self) {
        if self.capture_preflight.is_some() || self.has_live_session() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.capture_preflight = Some(rx);
        thread::spawn(move || {
            let result = match aegis_host_engine::windows::local_capture_probe() {
                Ok((width, height)) => format!("Local screen-capture preflight passed: {width} x {height}. No pixels were saved or transmitted."),
                Err(e) => format!("Local screen-capture preflight failed: {e:?}"),
            };
            let _ = tx.send(result);
        });
    }

    fn host_overview(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        #[cfg(windows)]
        if let Some(managed) = self.managed_host_status.as_ref().filter(|m| m.enrolled) {
            pane(p).show(ui, |ui| {
                eyebrow(ui, p, "MANAGED HUB DEVICE ID");
                if managed.enrolled {
                    ui.label(egui::RichText::new(&managed.support_id).monospace().size(24.).strong().color(p.accent));
                    ui.label(if managed.online {"Online · Signed presence accepted"} else {"Offline · Cannot receive requests"});
                    if ui.small_button("Copy permanent ID").clicked() {
                        ui.ctx().copy_text(managed.support_id.clone());
                    }
                } else {
                    ui.label(egui::RichText::new(&managed.status).color(p.muted));
                }
                ui.label(egui::RichText::new("An ID is not a remote-access grant. Endpoint consent and separate authorization remain required.").color(p.muted).small());
            });
            ui.add_space(10.0);
        }
        ui.label(
            egui::RichText::new("Host overview")
                .size(28.)
                .strong()
                .color(p.ink),
        );
        ui.label(
            egui::RichText::new(
                "Closing this window keeps sharing active in the tray. Choose Stop sharing to end access.",
            )
            .color(p.muted),
        );
        ui.add_space(9.);
        self.allow_remote_control_panel(ui);
        #[cfg(windows)]
        if let Some(hub) = self.hub_console.as_mut() {
            ui.add_space(8.);
            pane(p).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                hub.host_panel(ui, self.lan_share.as_ref());
            });
        }
        ui.add_space(8.);
        if ui.available_width() >= 760.0 {
            ui.columns(2, |columns| {
                pane(p).show(&mut columns[0], |ui| self.host_identity_card(ui));
                pane(p).show(&mut columns[1], |ui| self.host_service_card(ui));
            });
        } else {
            pane(p).show(ui, |ui| self.host_identity_card(ui));
            pane(p).show(ui, |ui| self.host_service_card(ui));
        }
    }

    fn host_identity_card(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        eyebrow(ui, p, "DEVICE IDENTITY");
        ui.label(
            egui::RichText::new(self.host_name())
                .size(22.0)
                .strong()
                .color(p.ink),
        );
        ui.add_space(7.0);
        egui::Grid::new("host_overview_identity")
            .num_columns(2)
            .max_col_width(((ui.available_width() - 16.0) / 2.0).floor().max(80.0))
            .spacing([16.0, 9.0])
            .show(ui, |ui| {
                ui.label("Computer name");
                ui.label(Self::host_computer_name());
                ui.end_row();
                ui.label("Site label");
                ui.label(if self.host_profile.site_label.trim().is_empty() {
                    "Not set"
                } else {
                    self.host_profile.site_label.as_str()
                });
                ui.end_row();
                ui.label("LAN Support ID");
                #[cfg(windows)]
                if let Some(share) = self.lan_share.as_ref() {
                    ui.label(aegis_lan::display_id(&share.id));
                } else {
                    ui.colored_label(p.muted, "Start sharing to issue a temporary ID");
                }
                #[cfg(not(windows))]
                ui.label("Windows-only");
                ui.end_row();
                ui.label("Hub identity");
                ui.label(self.hub_status());
                ui.end_row();
            });
        ui.add_space(12.0);
        if ui.button("Edit local display labels").clicked() {
            self.settings_section = SettingsSection::Account;
            self.show_settings = true;
        }
    }

    fn host_service_card(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        eyebrow(ui, p, "BACKGROUND SERVICE");
        ui.label(
            egui::RichText::new(self.service_text())
                .size(22.0)
                .strong()
                .color(self.service_color()),
        );
        ui.label(
            egui::RichText::new("This service provides local diagnostics only.")
                .size(12.0)
                .color(p.muted),
        );
        ui.add_space(9.0);
        egui::Grid::new("host_overview_service")
            .num_columns(2)
            .max_col_width(((ui.available_width() - 16.0) / 2.0).floor().max(80.0))
            .spacing([16.0, 9.0])
            .show(ui, |ui| {
                ui.label("Service");
                ui.label(aegis_common::SERVICE_NAME);
                ui.end_row();
                ui.label("Startup");
                ui.label("Automatic by default");
                ui.end_row();
                ui.label("Loopback");
                ui.label(format!("127.0.0.1:{}", aegis_common::HEALTH_PORT));
                ui.end_row();
                ui.label("Desktop access");
                ui.colored_label(p.caution, "Disabled");
                ui.end_row();
            });
        ui.add_space(12.0);
        if ui.button("Open service diagnostics").clicked() {
            self.host_page = HostPage::Diagnostics;
        }
    }

    fn host_device_page(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        eyebrow(ui, p, "LOCAL DEVICE LABELS");
        ui.heading("Device identity");
        ui.label(egui::RichText::new("Custom labels are stored for the signed-in Windows user. They do not enroll the Host or grant remote access.").color(p.muted));
        ui.add_space(15.0);
        pane(p).show(ui, |ui| {
            egui::Grid::new("host_device_details")
                .num_columns(2)
                .spacing([30.0, 14.0])
                .show(ui, |ui| {
                    ui.label("Host display name");
                    ui.label(self.host_name());
                    ui.end_row();
                    ui.label("Windows computer");
                    ui.label(Self::host_computer_name());
                    ui.end_row();
                    ui.label("Site / location");
                    ui.label(if self.host_profile.site_label.is_empty() {
                        "Not set"
                    } else {
                        &self.host_profile.site_label
                    });
                    ui.end_row();
                    ui.label("Hub certificate");
                    ui.label(self.hub_status());
                    ui.end_row();
                });
            if !self.host_profile.administrator_note.is_empty() {
                ui.separator();
                eyebrow(ui, p, "LOCAL NOTE");
                ui.label(&self.host_profile.administrator_note);
            }
            ui.add_space(10.0);
            if ui.button("Edit Host labels").clicked() {
                self.settings_section = SettingsSection::Account;
                self.show_settings = true;
            }
        });
    }

    fn host_security_page(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        eyebrow(ui, p, "DEVICE & SESSION SECURITY");
        ui.heading("Security readiness");
        ui.label("Use Advanced for personal passwords or Host overview for managed keys. Access ends on lock, exit or Stop.");
        ui.add_space(15.0);
        pane(p).show(ui, |ui| {
            egui::Grid::new("host_readiness_matrix")
                .num_columns(2)
                .spacing([20.0, 14.0])
                .show(ui, |ui| {
                    ui.label("Local service heartbeat");
                    ui.colored_label(self.service_color(), self.service_text());
                    ui.end_row();
                    for (item, status) in [
                        ("Device enrollment", self.hub_status()),
                        ("Coordinator-signed grants", "Not integrated"),
                        ("Host user-session broker", "Not implemented"),
                        ("Attended LAN host STOP", "Interactive engineering mode"),
                        ("Production revocation broker", "Not integrated"),
                        (
                            "Unattended authorization",
                            if self.unattended_enabled() {
                                "Enabled for this desktop"
                            } else {
                                "Disabled"
                            },
                        ),
                        ("Inbound firewall exposure", "Not added by AEGIS installer"),
                    ] {
                        ui.label(item);
                        ui.colored_label(p.caution, status);
                        ui.end_row();
                    }
                });
            ui.add_space(16.0);
            ui.label(
                egui::RichText::new(
                    "A running service is not proof that anyone can access this desktop.",
                )
                .color(p.caution)
                .strong(),
            );
        });
    }

    fn host_diagnostics_page(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        eyebrow(ui, p, "SUPPORT & TROUBLESHOOTING");
        ui.heading("Host diagnostics");
        ui.label(egui::RichText::new("Safe local tests. No desktop pixels, credentials, or remote-session data leave this screen.")
            .color(p.muted));
        ui.add_space(15.0);
        pane(p).show(ui, |ui| {
            ui.label(egui::RichText::new("Service health").size(19.0).strong().color(p.ink));
            ui.colored_label(self.service_color(), self.service_text());
            ui.label(format!("Local health endpoint: 127.0.0.1:{}", aegis_common::HEALTH_PORT));
            ui.horizontal_wrapped(|ui| {
                if ui.button("Copy diagnostic summary").clicked() {
                    ui.ctx().copy_text(self.host_diagnostic_summary());
                    self.message = "Sanitized Host diagnostic summary copied to clipboard".into();
                }
                #[cfg(windows)]
                if ui.add_enabled(self.capture_preflight.is_none() && !self.has_live_session(),
                    egui::Button::new("Test local screen capture")).on_hover_text("Local diagnostic for the entire primary display.").clicked() {
                    self.host_start_capture_probe();
                }
            });
            if self.capture_preflight.is_some() {
                ui.label(egui::RichText::new("Capture preflight running…").color(p.muted));
            }
            ui.separator();
            ui.label("Copy the diagnostic summary when requesting assistance. It contains no one-time credentials or pairing secrets.");
        });
        #[cfg(windows)]
        if isolated_lab_opted_in() {
            ui.add_space(14.0);
            pane(p).show(ui, |ui| {
                eyebrow(ui, p, "SEPARATE ATTENDED RESEARCH KIT");
                ui.colored_label(p.caution, "Disposable VMs on an isolated private LAN only. Not installed with AEGIS Host.");
                ui.label("Host private IPv4:port");
                ui.add(egui::TextEdit::singleline(&mut self.lab_host_bind).desired_width(340.0).hint_text("192.168.56.10:34920"));
                ui.label("Authorized controller IPv4");
                ui.add(egui::TextEdit::singleline(&mut self.lab_controller_ip).desired_width(340.0).hint_text("192.168.56.20"));
                if ui.button("Open consent-required lab host").clicked() {
                    self.open_isolated_lab_host();
                }
            });
        }
    }

    fn host_workspace(&mut self, ui: &mut egui::Ui) {
        match self.host_page {
            HostPage::Overview => self.host_overview(ui),
            HostPage::Device => self.host_device_page(ui),
            HostPage::Security => self.host_security_page(ui),
            HostPage::Diagnostics => self.host_diagnostics_page(ui),
        }
    }

    fn host_settings_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            self.settings_draft = None;
            self.host_profile_draft = None;
            return;
        }
        // Local drafts avoid borrowing separate mutable fields of self into
        // egui's closure; persist only after the UI has finished this frame.
        let mut settings_draft = self
            .settings_draft
            .clone()
            .unwrap_or_else(|| self.settings.clone());
        let mut profile_draft = self
            .host_profile_draft
            .clone()
            .unwrap_or_else(|| self.host_profile.clone());
        let mut section = self.settings_section;
        let p = palette(self.settings.dark_theme);
        let mut open = true;
        let mut save_preferences = false;
        let mut save_labels = false;
        let mut reload_labels = false;
        let mut close_settings = false;
        let settings_ok = !self.settings_read_only;
        let profile_ok = !self.host_profile_read_only;
        egui::Window::new("AEGIS Host  |  Settings")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(760.0)
            .min_width(440.0)
            .max_width((ctx.content_rect().width()-32.).max(440.))
            .default_height(420.0)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                let narrow = ui.available_width() < 640.0;
                if narrow {
                    ui.horizontal_wrapped(|ui| {
                        for (tab, name) in [
                            (SettingsSection::General, "General"),
                            (SettingsSection::Account, "Identity"),
                            (SettingsSection::Security, "Security"),
                            (SettingsSection::Network, "Network"),
                            (SettingsSection::Advanced, "Advanced"),
                        ] {
                            if ui.add(egui::Button::new(name).selected(section == tab)).clicked() {
                                section = tab;
                            }
                        }
                    });
                }
                ui.horizontal_top(|ui| {
                    if !narrow {
                        ui.vertical(|ui| {
                            ui.set_width(160.0);
                            for (tab, name) in [
                                (SettingsSection::General, "General"),
                                (SettingsSection::Account, "Device identity"),
                                (SettingsSection::Security, "Security"),
                                (SettingsSection::Network, "Network"),
                                (SettingsSection::Advanced, "Advanced"),
                            ] {
                                if ui.add_sized([150.0, 37.0],
                                    egui::Button::new(name).selected(section == tab)
                                        .fill(if section == tab { p.accent_surface } else { p.elevated }))
                                    .clicked() {
                                    section = tab;
                                }
                            }
                        });
                    }
                    ui.vertical(|ui| {
                        ui.set_min_width(if narrow { 320.0 } else { 405.0 });
                        egui::ScrollArea::vertical().id_salt(("host-settings", section as u8)).max_height((ctx.content_rect().height()-225.).clamp(160.,345.)).show(ui, |ui| {
                            match section {
                                SettingsSection::General => {
                                    eyebrow(ui, p, "APPEARANCE & STARTUP");
                                    ui.heading("Local preferences");
                                    ui.checkbox(&mut settings_draft.dark_theme, "Use dark appearance");
                                    ui.checkbox(&mut settings_draft.tray_on_logon, "Run status tray at Windows sign-in");
                                    ui.checkbox(&mut settings_draft.show_tray_icon, "Show tray icon even when Host is closed");
                                    ui.add_enabled(settings_draft.tray_on_logon && settings_draft.show_tray_icon,egui::Checkbox::new(&mut settings_draft.open_with_tray,"Open Host with the tray at sign-in"));
                                    ui.colored_label(p.caution,"The diagnostics service starts separately when Windows boots.");
                                    if ui.add_enabled(settings_ok,
                                        egui::Button::new("Save local preferences").fill(p.accent_surface)).clicked() {
                                        save_preferences = true;
                                    }
                                }
                                SettingsSection::Account => {
                                    eyebrow(ui, p, "HOST DISPLAY IDENTITY");
                                    ui.heading("Local labels");
                                    ui.label("Local labels are per-user notes. They do not change Hub enrollment.");
                                    ui.label("Host display name");
                                    ui.add(egui::TextEdit::singleline(&mut profile_draft.display_name).desired_width(f32::INFINITY)
                                        .hint_text("Defaults to Windows computer name"));
                                    ui.label("Site / building label");
                                    ui.add(egui::TextEdit::singleline(&mut profile_draft.site_label).desired_width(f32::INFINITY)
                                        .hint_text("Optional local site label"));
                                    ui.label("Administrator note (local only)");
                                    ui.add(egui::TextEdit::multiline(&mut profile_draft.administrator_note)
                                        .desired_rows(3).desired_width(f32::INFINITY));
                                    if ui.add_enabled(profile_ok,
                                        egui::Button::new("Save local labels").fill(p.accent_surface)).clicked() {
                                        save_labels = true;
                                    }
                                    if ui.button("Reload local labels").clicked() {
                                        reload_labels = true;
                                    }
                                }
                                SettingsSection::Security => {
                                    eyebrow(ui, p, "SECURITY & PERMISSIONS");
                                    ui.heading("Attended access");
                                    ui.checkbox(&mut settings_draft.allow_attended_lan, "Allow attended sessions on this computer");
                                    ui.checkbox(&mut settings_draft.auto_share,"Keep incoming access available while Host runs");
                                    ui.label("Approve browser control locally for each request. Stop sharing turns off incoming access.");
                                    ui.label("Use Host overview for unattended access. Turning off attended access and saving also ends current sharing.");
                                    if !settings_ok { ui.colored_label(p.caution, "Preferences could not be read. Saving is disabled."); }
                                    if ui.add_enabled(settings_ok,
                                        egui::Button::new("Save security preferences").fill(p.accent_surface)).clicked() {
                                        save_preferences = true;
                                    }
                                }
                                SettingsSection::Network => {
                                    eyebrow(ui, p, "NETWORK");
                                    ui.heading("Local diagnostics endpoint");
                                    ui.label(format!("127.0.0.1:{} (loopback only)", aegis_common::HEALTH_PORT));
                                    ui.label("Foreground attended LAN uses TCP and signed UDP on automatically selected ports 34920-34927, while sharing is enabled.");
                                    ui.label("No public firewall rules, proxy, relay or unattended LAN listener are installed.");
                                    ui.label(format!("Internet egress check: {}", self.internet_status));
                                }
                                SettingsSection::Advanced | SettingsSection::RemoteControl => {
                                    eyebrow(ui, p, "ADVANCED");
                                    #[cfg(windows)]
                                    {
                                        password_settings(ui,&mut settings_draft);
                                        if ui.add_enabled(settings_ok,egui::Button::new("Save access settings")).clicked(){save_preferences=true;}
                                        let busy=self.hub_console.as_ref().is_some_and(hub_ui::Console::busy)||self.lan_viewer.is_some()||self.capture_preflight.is_some()||self.settings_read_only;
                                        if self.personal.ui(ui,p,&mut self.lan_share,&mut self.lan_host_interface,busy){close_settings=true;}
                                        ui.separator();
                                    }
                                    ui.heading("Support information");
                                    ui.label(format!("Version {}", aegis_common::VERSION));
                                    ui.label(format!("Host labels: {}", host_profile::host_profile_path()
                                        .map_or_else(|_| "Unavailable".into(), |path| path.display().to_string())));
                                    ui.label("Use Host diagnostics to copy a sanitized local support summary.");
                                }
                            }
                        });
                    });
                });
                ui.separator();
                if ui.button("Close settings").clicked() { close_settings = true; }
            });
        self.settings_section = section;
        #[cfg(windows)]
        let changed_credentials = self.personal.take_credentials_changed();
        #[cfg(windows)]
        if changed_credentials {
            save_preferences = true;
        }
        self.settings_draft = Some(settings_draft.clone());
        self.host_profile_draft = Some(profile_draft.clone());
        if reload_labels {
            match host_profile::read_host_profile() {
                Ok(latest) => {
                    self.host_profile = latest.clone();
                    self.host_profile_draft = Some(latest);
                    self.host_profile_read_only = false;
                    self.message = "Host labels reloaded from disk".into();
                }
                Err(e) => self.message = format!("Could not reload Host labels: {e}"),
            }
        }
        if save_preferences {
            let host_exe = std::env::current_exe().unwrap_or_default();
            match aegis_common::write_settings_applied(&self.settings, &settings_draft, &host_exe) {
                Ok(()) => {
                    #[cfg(windows)]
                    if !settings_draft.allow_attended_lan {
                        self.disable_sessions();
                    }
                    #[cfg(windows)]
                    if self.settings.auto_share && !settings_draft.auto_share
                        || self.settings.personal_via_hub && !settings_draft.personal_via_hub
                    {
                        self.disable_sessions();
                    }
                    #[cfg(windows)]
                    if changed_credentials
                        || self.settings.auto_share != settings_draft.auto_share
                        || self.settings.personal_on_launch != settings_draft.personal_on_launch
                        || self.settings.personal_control != settings_draft.personal_control
                        || self.settings.personal_via_hub != settings_draft.personal_via_hub
                        || self.settings.allow_attended_lan != settings_draft.allow_attended_lan
                    {
                        self.end_sharing("Updating access preferences".into());
                        self.launch_pending = settings_draft.auto_share;
                    }
                    #[cfg(windows)]
                    if changed_credentials {
                        close_settings = true;
                    }
                    self.settings = settings_draft;
                    self.message = "Host preferences saved for this Windows account".into();
                }
                Err(e) => self.message = format!("Could not save Host preferences: {e}"),
            }
        }
        if save_labels {
            match host_profile::write_host_profile_checked(&self.host_profile, &profile_draft) {
                Ok(()) => {
                    self.host_profile = profile_draft;
                    self.message = "Host labels saved. Your Hub enrollment is unchanged.".into();
                }
                Err(e) => self.message = format!("Could not save local Host labels: {e}"),
            }
        }
        if !open || close_settings {
            self.show_settings = false;
            self.settings_draft = None;
            self.host_profile_draft = None;
        }
    }

    /// Portable, attended-only client. No service, saved Host profile, Host
    /// settings or isolated-lab controls are reachable through this page.
    fn hub_status(&self) -> &str {
        #[cfg(windows)]
        if let Some(console) = &self.hub_console {
            return console.enrollment_label();
        }
        "Unavailable"
    }

    #[cfg(windows)]
    fn disable_sessions(&mut self) {
        self.end_sharing(String::new());
        self.lan_viewer = None;
        self.pending_ip = None;
        self.reset_lan_lookup();
        self.hub_code.zeroize();
        if let Some(hub) = self.hub_console.as_mut() {
            hub.cancel();
        }
    }

    fn standalone_page(&mut self, ui: &mut egui::Ui) {
        let p = palette(self.settings.dark_theme);
        eyebrow(ui, p, "PORTABLE SUPPORT");
        #[cfg(windows)]
        if let Some(path) = quick_opt_out() {
            let mut auto = !path.exists();
            if ui
                .checkbox(&mut auto, "Start sharing when Quick Support opens")
                .changed()
            {
                let result = if auto {
                    std::fs::remove_file(&path)
                } else {
                    std::fs::create_dir_all(path.parent().unwrap())
                        .and_then(|()| std::fs::File::create_new(&path).map(|_| ()))
                };
                if result.is_err() {
                    self.message = "Could not save the Quick Support preference.".into();
                } else if !auto {
                    self.end_sharing("Automatic sharing is off.".into());
                }
            }
        }
        #[cfg(windows)]
        if let Some(status) = self.quick_status.as_ref() {
            pane(p).show(ui, |ui| {
                eyebrow(ui, p, "TEMPORARY MANAGED HUB ID");
                if !status.id.is_empty() {
                    ui.label(egui::RichText::new(&status.id).monospace().size(25.0).strong().color(p.accent));
                    ui.horizontal_wrapped(|ui| {
                        if ui.small_button("Copy ID").clicked() {ui.ctx().copy_text(status.id.clone());}
                        ui.label(if status.online {"Online · leased identity"} else {"Offline · access unavailable"});
                    });
                }
                if status.online && !status.password.is_empty() {
                    eyebrow(ui,p,"RANDOM ROTATING CODE · LAB ONLY");
                    ui.label(egui::RichText::new(&status.password).monospace().size(18.0).color(p.ink));
                    if ui.button("Rotate random code").clicked() {
                        if let Some(sender)=&self.quick_commands {
                            let _=sender.send(managed_quick::Command::Rotate);
                        }
                    }
                }
                ui.label(egui::RichText::new(&status.message).small().color(p.muted));
                ui.colored_label(p.caution,"Hub ID and code are NOT yet authorized for remote-control sessions. Use attended LAN until native session authorization is integrated.");
            });
            ui.add_space(9.0);
        }
        self.allow_remote_control_panel(ui);
        #[cfg(windows)]
        if self.lan_share.is_some() {
            return;
        }
        ui.add_space(6.);
        ui.label(egui::RichText::new("The LAN invitation code is available while sharing. The separate leased Hub ID is above. Closing the app ends the portable identity; no service or startup task is installed.").color(p.muted));
    }
}

impl Drop for AegisApp {
    fn drop(&mut self) {
        self.lan_code_input.zeroize();
        #[cfg(windows)]
        {
            if let Some(sender) = self.quick_commands.take() {
                let _ = sender.send(managed_quick::Command::Stop);
            }
            if let Some(status) = self.quick_status.as_mut() {
                status.password.zeroize();
            }
            self.disable_sessions();
        }
    }
}

impl eframe::App for AegisApp {
    #[cfg(windows)]
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick(ctx);
        self.window_lifecycle(ctx);
        ctx.request_repaint_after(Duration::from_millis(250));
    }
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render(ui);
    }
}

impl AegisApp {
    #[cfg(windows)]
    fn tick(&mut self, ctx: &egui::Context) {
        self.refresh_health();
        #[cfg(windows)]
        self.launch_share(ctx);
        #[cfg(windows)]
        while let Ok(next) = self.managed_host_updates.try_recv() {
            self.managed_host_status = next;
        }
        #[cfg(windows)]
        while let Ok(next) = self.full_updates.try_recv() {
            self.full_status = Some(next);
        }
        #[cfg(windows)]
        while let Ok(next) = self.quick_updates.try_recv() {
            if let Some(previous) = self.quick_status.as_mut() {
                previous.password.zeroize();
            }
            self.quick_status = Some(next);
        }
        #[cfg(windows)]
        if let Some(share) = self.lan_share.as_mut() {
            self.last_session = None;
            if !ctx.input(|i| i.focused) {
                share.reveal.hide();
            }
            share.retire_code();
            if let lan_ui::ShareStatus::Finished(reason) = share.status() {
                if self.rotate_waiting
                    && (self.edition != Edition::QuickSupport
                        || (!share.stop.is_claimed() && Instant::now() >= share.expires))
                {
                    let claimed = share.stop.is_claimed();
                    let delay = if !claimed && Instant::now() >= share.expires {
                        0
                    } else if share.stop.was_authenticated() {
                        1
                    } else {
                        5
                    };
                    self.end_sharing(reason);
                    self.retry_share(delay);
                } else if share.stop.is_personal() {
                    match self.personal.resume(share) {
                        Ok(next) => {
                            self.lan_share = Some(next);
                            self.message =
                                "Personal access is still on. Use STOP sharing to end access."
                                    .into();
                        }
                        Err(note) => {
                            let cooldown = self.personal.locked_out();
                            let restart = self.settings.personal_on_launch
                                && !share.stop.is_paused()
                                && !share.stop.pointer_removed();
                            self.end_sharing(note);
                            if restart {
                                self.retry_share(if cooldown { 900 } else { 8 });
                            }
                        }
                    }
                } else if share.stop.is_preapproved()
                    && self
                        .hub_console
                        .as_ref()
                        .is_some_and(hub_ui::Console::armed)
                {
                    self.privacy.clear();
                    self.lan_share = None;
                    self.message = reason;
                } else {
                    self.end_sharing(reason);
                }
            }
        }
        #[cfg(windows)]
        if let Some(console) = self.hub_console.as_mut() {
            console.poll();
            console.update_directory(&mut self.directory);
            console.poll_managed(&mut self.lan_share);
            let ready = self.lan_share.as_ref().filter(|s| s.is_live());
            let pw_share = ready.is_some_and(|s| s.stop.is_personal());
            let password = self.settings.personal_via_hub && pw_share;
            let active = ready.is_some() && (!pw_share || self.settings.allow_attended_lan);
            let enhanced = (
                self.settings.allow_id_requests && self.settings.allow_attended_lan,
                password
                    && ready.is_some_and(|s| s.consent == aegis_session::Consent::ViewAndControl),
            );
            console.advertise(active || password, password, enhanced);
            if let Some(share) = self.lan_share.as_ref().filter(|_| password) {
                console.poll_password(share);
            }
            if self.lan_viewer.is_none() {
                console.stop_viewer();
            }
            if console.take_reset_code() {
                self.hub_code.zeroize();
            }
        }
    }
    fn render(&mut self, ui: &mut egui::Ui) {
        #[cfg(not(windows))]
        self.refresh_health();
        if self.edition == Edition::Desktop
            && !self.has_live_session()
            && ui
                .ctx()
                .input(|input| input.modifiers.command && input.key_pressed(egui::Key::K))
        {
            self.quick_actions = true;
            self.quick_query.clear();
        }
        ui.ctx().request_repaint_after(Duration::from_millis(300));
        self.apply_theme(ui.ctx());
        let current_theme = if self.settings.dark_theme {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        };
        let active_style = ui.ctx().style_of(current_theme);
        ui.set_style(active_style);
        let p = palette(self.settings.dark_theme);

        // Cover the complete root even when a session returns before normal panel layout.
        ui.painter().rect_filled(ui.max_rect(), 0, p.background);
        let show_bar = self.edition == Edition::Desktop;
        #[cfg(windows)]
        let show_bar = show_bar && self.lan_viewer.is_none();
        if show_bar {
            egui::Panel::top("partner_bar")
                .exact_size(62.)
                .frame(
                    egui::Frame::new()
                        .fill(egui::Color32::from_rgb(16, 32, 57))
                        .inner_margin(egui::Margin::symmetric(16, 10)),
                )
                .resizable(false)
                .show(ui, |ui| self.desktop_bar(ui, p));
        }
        // Each independent viewer window owns one transport and its local prompts.
        #[cfg(windows)]
        if let Some(viewer) = self.lan_viewer.as_mut() {
            self.last_session = None;
            let visible = viewer.show(ui, p);
            if viewer.is_authenticated() && visible {
                if let Some((id, ip)) = self.pending_ip.take() {
                    if self.last_verified_lan_ips.len() >= 64 {
                        self.last_verified_lan_ips.clear()
                    }
                    self.last_verified_lan_ips.insert(id, ip);
                }
            }
            if !visible || !viewer.active {
                self.last_session = viewer.summary();
                self.pending_ip = None;
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::Fullscreen(false));
                self.message = if viewer.active && viewer.personal {
                    "Disconnected. Use Direct LAN to reconnect while personal access remains on."
                        .into()
                } else if viewer.active {
                    "Disconnected. Start another invitation to reconnect.".into()
                } else {
                    viewer.status.clone()
                };
                self.lan_viewer = None;
                self.transport_test.open = false;
                if let Some(hub) = self.hub_console.as_mut() {
                    hub.stop_viewer();
                }
            }
            return;
        }
        #[cfg(windows)]
        if self.resident.viewer {
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(p.background)
                        .inner_margin(egui::Margin::same(24)),
                )
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if self.view == View::Devices {
                                ui.label(visual::heading(ui, "Computers", 26.).color(p.ink));
                                self.directory_page(ui, p);
                            } else {
                                let offset = ((ui.available_width() - 730.) / 2.).max(0.);
                                egui::Frame::new()
                                    .inner_margin(egui::Margin::symmetric(
                                        offset.min(125.) as i8,
                                        10,
                                    ))
                                    .show(ui, |ui| {
                                        if !self.message.is_empty() {
                                            ui.label(&self.message);
                                        }
                                        self.connect_remote_computer_panel(ui);
                                    });
                            }
                        });
                });
            self.settings_dialog(ui.ctx());
            return;
        }
        #[cfg(windows)]
        if let Some(share) = self.lan_share.as_mut() {
            if matches!(share.status(), lan_ui::ShareStatus::Connected) {
                if conversation::host_session(
                    ui,
                    p,
                    &share.stop,
                    &mut share.chat,
                    share.stop.web_control()
                        || share.consent == aegis_session::Consent::ViewAndControl,
                    share.area,
                    &share.display.title(),
                ) {
                    self.end_sharing("Sharing stopped on this computer".into());
                }
                return;
            }
        }
        // The preview owns its own screen. Never leave underlying invitation
        // actions clickable while the user decides what is private.
        if self.privacy.show(ui, p) {
            return;
        }
        // Panel layout is mandatory: egui::Ui::horizontal() vertically centers
        // child Uis; allocating full-height columns into it moved nav/search to
        // mid-screen and caused them to overlap. The old giant blank detail
        // column was displayed even with no selected computer.
        if self.edition != Edition::Desktop {
            egui::Panel::top("aegis_global_header")
                .exact_size(66.0)
                .frame(
                    egui::Frame::new()
                        .fill(egui::Color32::from_rgb(15, 30, 59))
                        .inner_margin(egui::Margin::symmetric(21, 13)),
                )
                .show(ui, |ui| self.header(ui));
        }
        egui::Panel::bottom("aegis_global_status")
            .exact_size(40.0)
            .frame(
                egui::Frame::new()
                    .fill(p.surface)
                    .inner_margin(egui::Margin::symmetric(21, 9)),
            )
            .show(ui, |ui| self.footer(ui));

        if self.edition == Edition::Desktop {
            let layout = choose_layout(ui.available_width());
            let wide = layout == DesktopLayout::ThreeColumns;
            let show_detail = wide
                && self.selected.is_some()
                && (self.view == View::Favorites
                    || (self.view == View::Devices && self.directory.saved));
            let show_sidebar = layout != DesktopLayout::Stacked;

            if show_sidebar {
                egui::Panel::left("aegis_workspace_navigation")
                    .exact_size(214.0)
                    .frame(egui::Frame::new().fill(palette(true).surface))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("aegis_navigation_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| self.sidebar(ui));
                    });
            }
            if show_detail {
                egui::Panel::right("aegis_selected_computer")
                    .exact_size(384.0)
                    .frame(
                        egui::Frame::new()
                            .fill(p.background)
                            .inner_margin(egui::Margin::symmetric(8, 10)),
                    )
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("aegis_computer_detail_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| self.device_detail(ui));
                    });
            }
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(p.background)
                        .inner_margin(egui::Margin::symmetric(25, 20)),
                )
                .show(ui, |ui| {
                    if !show_sidebar {
                        self.compact_navigation(ui);
                        ui.add_space(12.0);
                    }
                    self.notification_banner(ui);
                    #[cfg(windows)]
                    if self.view != View::Remote
                        && self
                            .hub_console
                            .as_ref()
                            .is_some_and(hub_ui::Console::needs_approval)
                    {
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(p.caution, "Incoming support request");
                            if ui.button("Review request").clicked() {
                                self.view = View::Remote;
                            }
                        });
                        ui.add_space(8.);
                    }
                    match self.view {
                        View::Remote => {
                            egui::ScrollArea::vertical()
                                .id_salt("aegis_remote_home_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| self.remote_home(ui));
                        }
                        View::Activity => {
                            self.recent_checks_page(ui);
                        }
                        View::Status => {
                            egui::ScrollArea::vertical()
                                .id_salt("aegis_diagnostics_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| self.status_panel(ui));
                        }
                        View::Devices | View::Favorites => {
                            if self.view == View::Devices {
                                self.directory_tabs(ui, p);
                            }
                            if self.view == View::Devices && !self.directory.saved {
                                egui::ScrollArea::vertical()
                                    .auto_shrink([false, false])
                                    .id_salt("computer_workspace")
                                    .show(ui, |ui| self.directory_page(ui, p));
                            } else if self.selected.is_some() && !show_detail {
                                // On narrower viewports a selected computer takes
                                // over the center pane; Back restores the list.
                                if ui.button("Back to computers").clicked() {
                                    self.selected = None;
                                }
                                ui.add_space(10.0);
                                egui::ScrollArea::vertical()
                                    .id_salt("aegis_detail_compact_scroll")
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| self.device_detail(ui));
                            } else {
                                if self.view == View::Devices {
                                    self.workspace_overview(ui);
                                }
                                self.device_list(ui);
                            }
                        }
                    }
                });
        } else if self.edition == Edition::Host {
            let host_navigation_sidebar = ui.available_width() >= 850.0;
            if host_navigation_sidebar {
                egui::Panel::left("aegis_host_navigation")
                    .exact_size(225.0)
                    .frame(egui::Frame::new().fill(palette(true).surface))
                    .show(ui, |ui| self.host_navigation(ui));
            }
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(p.background)
                        .inner_margin(egui::Margin::symmetric(16, 14)),
                )
                .show(ui, |ui| {
                    self.notification_banner(ui);
                    if !host_navigation_sidebar {
                        self.host_compact_navigation(ui);
                        ui.add_space(12.0);
                    }
                    egui::ScrollArea::vertical()
                        .id_salt("aegis_host_workspace_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.host_workspace(ui));
                });
        } else {
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(p.background)
                        .inner_margin(egui::Margin::symmetric(16, 14)),
                )
                .show(ui, |ui| {
                    self.notification_banner(ui);
                    egui::ScrollArea::vertical()
                        .id_salt("aegis_portable_host_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.set_max_width(ui.available_width().min(940.0));
                            self.standalone_page(ui);
                        });
                });
        }
        let ctx = ui.ctx().clone();
        self.device_dialog(&ctx);
        self.library_tools_dialog(&ctx);
        self.quick_actions_dialog(&ctx);
        self.settings_dialog(&ctx);
        self.confirm_delete_dialog(&ctx);
        self.check_dialog(&ctx);
    }
}

#[cfg(windows)]
fn quick_opt_out() -> Option<std::path::PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|p| p.join("AEGISRemote").join("quick-auto-share-off"))
}
#[cfg(windows)]
fn password_settings(ui: &mut egui::Ui, settings: &mut UserSettings) {
    ui.checkbox(
        &mut settings.allow_id_requests,
        "Accept attended requests by exact ID from other companies on this Hub",
    );
    ui.checkbox(
        &mut settings.personal_on_launch,
        "Keep personal access available while AEGIS runs",
    );
    ui.checkbox(
        &mut settings.personal_control,
        "Allow mouse control and web typing with this personal password",
    );
    ui.checkbox(
        &mut settings.personal_via_hub,
        "Allow my Hub technicians to connect using this PC’s personal password",
    );
    ui.small("Save preferences to apply changes. When enabled, access resumes after unlock. Stop sharing or Exit AEGIS ends access. Your Hub never receives the password.");
}

pub fn launch(edition: Edition) -> eframe::Result {
    #[cfg(windows)]
    if edition != Edition::QuickSupport
        && std::env::args_os()
            .nth(1)
            .is_some_and(|v| v == "--personal-file")
    {
        let Some(file) = std::env::args_os().nth(2) else {
            std::process::exit(2)
        };
        let allow = std::env::args_os()
            .nth(3)
            .is_some_and(|v| v == "--hub-password");
        if personal::provision(std::path::Path::new(&file), allow).is_err() {
            std::process::exit(4);
        }
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("--check-transport") {
        match aegis_attended::check_local_transport() {
            Ok(duration) => {
                println!("Local transport passed in {} ms", duration.as_millis());
                return Ok(());
            }
            Err(err) => {
                eprintln!("Local transport failed: {err}");
                std::process::exit(5);
            }
        }
    }
    #[cfg(windows)]
    let viewer = edition == Edition::Desktop
        && std::env::args_os()
            .nth(1)
            .is_some_and(|v| v == "--support-window");
    #[cfg(windows)]
    let _instance = if !viewer && edition != Edition::QuickSupport {
        use aegis_common::resident::{self, Notice};
        let host = edition == Edition::Host;
        match resident::acquire(host) {
            Ok(Some(f)) => {
                for action in [
                    Notice::Stop,
                    Notice::Exit,
                    Notice::Open,
                    Notice::Settings,
                    Notice::Access,
                    Notice::Diagnostics,
                    Notice::Computers,
                    Notice::Shared,
                    Notice::Pending,
                    Notice::Listening,
                ] {
                    resident::take(host, action);
                }
                if let Ok(exe) = std::env::current_exe() {
                    let tray = exe.with_file_name("aegis-tray.exe");
                    if tray.is_file() {
                        let _ = std::process::Command::new(tray).spawn();
                    }
                }
                Some(f)
            }
            Ok(None) => {
                let _ = resident::send(
                    host,
                    if std::env::args_os().any(|a| a == "--settings") {
                        Notice::Settings
                    } else if !host && std::env::args_os().any(|a| a == "--computers") {
                        Notice::Computers
                    } else {
                        Notice::Open
                    },
                );
                return Ok(());
            }
            Err(_) => {
                eprintln!("AEGIS cannot open the private Windows runtime directory.");
                std::process::exit(4);
            }
        }
    } else {
        None
    };
    let title = match edition {
        Edition::Desktop => "AEGIS Remote",
        Edition::Host => "AEGIS Host",
        Edition::QuickSupport => "AEGIS Quick Support",
    };
    #[cfg(windows)]
    let title = if viewer {
        "AEGIS · Support session"
    } else {
        title
    };
    let size = match edition {
        Edition::Desktop => [1280.0, 760.0],
        Edition::Host => [1050.0, 720.0],
        Edition::QuickSupport => [760.0, 730.0],
    };
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(size)
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../assets/aegis.png"))
                    .expect("embedded application icon"),
            )
            .with_min_inner_size(if edition == Edition::Desktop {
                [640.0, 520.0]
            } else if edition == Edition::Host {
                [600.0, 480.0]
            } else {
                [480.0, 440.0]
            }),
        ..Default::default()
    };
    let settings = std::env::args().any(|x| x == "--settings");
    eframe::run_native(
        title,
        opts,
        Box::new(move |_cc| {
            let app = AegisApp::new(edition, settings);
            #[cfg(windows)]
            let app = {
                let mut app = app;
                app.resident.viewer = viewer;
                if !viewer
                    && !settings
                    && edition == Edition::Desktop
                    && std::env::args_os().any(|a| a == "--computers")
                {
                    app.show_computers();
                }
                app.directory.hub = account_ui::path(false).is_some_and(|p| p.is_file())
                    || app
                        .hub_console
                        .as_ref()
                        .is_some_and(hub_ui::Console::enrolled);
                if viewer {
                    app.launch_pending = false;
                    app.directory.hub = std::env::args().nth(2).as_deref() == Some("hub");
                    app.give_help = true;
                    let id = std::env::args().nth(3).unwrap_or_default();
                    if std::env::args().nth(2).as_deref() == Some("hub") {
                        if id.is_empty() {
                            app.view = View::Devices;
                        }
                        app.directory.partner.clone_from(&id);
                        app.hub_target = id;
                        app.managed_route = true;
                    } else {
                        app.select_lan_target(&id);
                    }
                }
                app
            };
            Ok(Box::new(app))
        }),
    )
}

#[cfg(windows)]
#[derive(Default)]
struct Resident {
    tray_probe: Option<Instant>,
    checked: Option<Instant>,
    viewer: bool,
    exiting: bool,
    children: Vec<std::process::Child>,
    retry: Option<Instant>,
    hidden: bool,
    hide_requested: Option<Instant>,
}
#[cfg(windows)]
impl AegisApp {
    fn open_support(&mut self, hub: bool, target: String) {
        if self.resident.children.len() >= 8 {
            self.message = "Eight support windows are open. Close a viewer to open another.".into();
            return;
        }
        if !target.is_empty()
            && !matches!(
                aegis_lan::parse_target(&target),
                Ok(aegis_lan::Target::SupportId(_))
            )
            && (hub || aegis_lan::parse_target(&target).is_err())
        {
            self.message = "Enter a 16-digit ID or use LAN for a private IPv4 address.".into();
            return;
        }
        let result = std::env::current_exe().and_then(|exe| {
            std::process::Command::new(exe)
                .arg("--support-window")
                .arg(if hub { "hub" } else { "lan" })
                .arg(target)
                .arg("--no-share")
                .spawn()
        });
        match result {
            Ok(child) => {
                self.resident.children.push(child);
                self.directory.partner.clear();
                self.message.clear();
            }
            Err(e) => self.message = format!("Cannot open support window. {e}"),
        }
    }
    fn restore_main(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand as V;
        self.resident.hidden = false;
        self.resident.hide_requested = None;
        ctx.send_viewport_cmd(V::Visible(true));
        ctx.send_viewport_cmd(V::Minimized(false));
        ctx.send_viewport_cmd(V::Focus);
    }
    fn window_lifecycle(&mut self, ctx: &egui::Context) {
        use aegis_common::resident::{self, Notice};
        use egui::ViewportCommand as V;
        if self.edition == Edition::QuickSupport || self.resident.exiting {
            return;
        }
        if !ctx.input(|i| i.viewport().close_requested())
            && self
                .resident
                .checked
                .is_some_and(|last| last.elapsed() < Duration::from_millis(200))
        {
            return;
        }
        self.resident.checked = Some(Instant::now());
        if self.resident.viewer {
            if !resident::running(false) {
                self.resident.exiting = true;
                self.disable_sessions();
                ctx.send_viewport_cmd(V::Close);
            }
            return;
        }
        let host = self.edition == Edition::Host;
        self.resident
            .children
            .retain_mut(|c| matches!(c.try_wait(), Ok(None)));
        if resident::take(host, Notice::Exit) {
            self.resident.exiting = true;
            self.disable_sessions();
            ctx.send_viewport_cmd(V::Close);
            return;
        }
        if resident::take(host, Notice::Stop) {
            self.end_sharing("Stopped from the tray".into());
        }
        let settings = resident::take(host, Notice::Settings);
        let open = resident::take(host, Notice::Open);
        let approval = self
            .hub_console
            .as_ref()
            .is_some_and(hub_ui::Console::needs_approval);
        let computers = resident::take(host, Notice::Computers);
        let access = resident::take(host, Notice::Access);
        let diagnostics = resident::take(host, Notice::Diagnostics);
        if self
            .resident
            .tray_probe
            .is_none_or(|v| v.elapsed() > Duration::from_secs(1))
        {
            self.resident.tray_probe = Some(Instant::now());
            let live = self.lan_share.as_ref();
            resident::report(host, Notice::Pending, approval);
            resident::report(
                host,
                Notice::Shared,
                live.is_some_and(|v| matches!(v.status(), lan_ui::ShareStatus::Connected)),
            );
            resident::report(host, Notice::Listening, live.is_some_and(|v| v.is_live()));
            if self.resident.hidden && !resident::tray_ready() {
                self.restore_main(ctx);
                self.message =
                    "Tray unavailable. AEGIS was restored so you can manage access.".into();
                Self::start_tray();
            }
        }
        if open || settings || access || diagnostics || computers {
            self.restore_main(ctx);
            if computers
                && self
                    .lan_share
                    .as_ref()
                    .is_some_and(|s| matches!(s.status(), lan_ui::ShareStatus::Connected))
            {
                self.open_support(true, String::new());
            } else if settings || access {
                self.show_settings = true;
                if access {
                    self.settings_section = SettingsSection::Advanced;
                }
            } else if computers || diagnostics {
                self.show_settings = false;
                self.give_help = false;
                self.directory.saved = false;
                self.view = if diagnostics {
                    View::Status
                } else {
                    View::Devices
                };
                self.host_page = HostPage::Diagnostics;
                self.selected_group = None;
                self.selected = None;
            } else if approval {
                self.show_settings = false;
                self.host_page = HostPage::Overview;
                self.give_help = false;
                self.view = View::Remote;
            }
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(V::CancelClose);
            if self.resident.hide_requested.is_none() {
                self.resident.hide_requested = Some(Instant::now());
                if !resident::tray_ready() {
                    Self::start_tray();
                }
            }
        }
        if let Some(at) = self.resident.hide_requested {
            if resident::tray_ready() {
                self.resident.hide_requested = None;
                self.resident.hidden = true;
                if let Some(share) = self.lan_share.as_mut() {
                    share.reveal.hide();
                }
                self.hub_code.zeroize();
                ctx.send_viewport_cmd(V::Visible(false));
            } else if at.elapsed() >= Duration::from_secs(4) {
                self.resident.hide_requested = None;
                self.message =
                    "Tray failed to start. Keep this window open or repair the installation."
                        .into();
            }
        }
    }
    fn start_tray() {
        if let Ok(exe) = std::env::current_exe() {
            let tray = exe.with_file_name("aegis-tray.exe");
            if tray.is_file() {
                let _ = std::process::Command::new(tray).spawn();
            }
        }
    }
}

#[cfg(test)]
mod m9_ui_tests {
    use super::*;
    #[test]
    fn password_widget_does_not_retain_a_restorable_snapshot() {
        let mut secret = String::from("test field contents");
        egui::__run_test_ui(|ui| {
            let field = ui.add(egui::TextEdit::singleline(&mut secret).password(true));
            let mut state = egui::TextEdit::load_state(ui.ctx(), field.id).unwrap();
            let mut undoer = state.undoer();
            let cleared = (egui::text::CCursorRange::default(), String::new());
            undoer.add_undo(&(cleared.0, secret.clone()));
            assert!(undoer.has_undo(&cleared));
            state.set_undoer(undoer);
            state.store(ui.ctx(), field.id);
            forget_secret_history(&field);
            let after = egui::TextEdit::load_state(ui.ctx(), field.id)
                .unwrap()
                .undoer();
            assert!(!after.has_undo(&cleared) && !after.has_redo(&cleared));
        });
    }
    #[test]
    fn adaptive_layout_fits_compact_and_wide_windows() {
        assert_eq!(choose_layout(440.0), DesktopLayout::Stacked);
        assert_eq!(choose_layout(759.9), DesktopLayout::Stacked);
        assert_eq!(choose_layout(760.0), DesktopLayout::TwoColumns);
        assert_eq!(choose_layout(1249.9), DesktopLayout::TwoColumns);
        assert_eq!(choose_layout(1250.0), DesktopLayout::ThreeColumns);
        assert_eq!(choose_layout(1920.0), DesktopLayout::ThreeColumns);
    }
    #[test]
    fn both_palettes_keep_small_text_readable() {
        fn luminance(c: egui::Color32) -> f32 {
            let channels = [c.r(), c.g(), c.b()].map(|v| {
                let value = f32::from(v) / 255.0;
                if value <= 0.04045 {
                    value / 12.92
                } else {
                    ((value + 0.055) / 1.055).powf(2.4)
                }
            });
            channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722
        }
        fn ratio(a: egui::Color32, b: egui::Color32) -> f32 {
            let first = luminance(a);
            let second = luminance(b);
            (first.max(second) + 0.05) / (first.min(second) + 0.05)
        }
        for dark in [false, true] {
            let p = palette(dark);
            assert!(ratio(p.ink, p.surface) >= 7.0, "main text AA/AAA contrast");
            assert!(
                ratio(p.muted, p.surface) >= 4.5,
                "muted small text AA contrast"
            );
            assert!(
                ratio(p.caution, p.surface) >= 4.5,
                "readiness warning contrast"
            );
        }
    }

    #[test]
    fn quick_support_starts_without_persistent_user_or_device_state() {
        let app = AegisApp::new(Edition::QuickSupport, true);
        assert!(app.devices.0.is_empty());
        assert!(!app.show_settings);
        assert!(app.health.is_none());
        assert!(app.lan_lookup.is_none());
    }
    #[test]
    fn local_review_limit_clears_the_code_pin_and_host_together() {
        let mut a = AegisApp::new(Edition::QuickSupport, false);
        a.lan_code_input = "ephemeral".into();
        a.lan_fingerprint_confirmed = true;
        a.lan_found = Some(aegis_lan::LocatedHost {
            personal: false,
            address: "127.0.0.1:1234".parse().unwrap(),
            support_id: "test".into(),
            identity_sec1: vec![],
            fingerprint: "test".into(),
        });
        let t = Instant::now();
        a.review_deadline = Some(t);
        a.expire_review(t - Duration::from_millis(1));
        assert!(a.lan_found.is_some() && a.lan_fingerprint_confirmed);
        a.expire_review(t);
        assert!(
            a.lan_found.is_none() && a.lan_code_input.is_empty() && !a.lan_fingerprint_confirmed
        );
        assert!(a.review_deadline.is_none() && a.last_verified_lan_ips.is_empty());
    }
    #[test]
    fn replacing_a_target_discards_stale_lookups_and_secrets() {
        let mut app = AegisApp::new(Edition::QuickSupport, false);
        let (tx, rx) = std::sync::mpsc::channel();
        app.lan_lookup = Some(rx);
        app.lan_code_input = "12345678".into();
        app.lan_fingerprint_confirmed = true;
        app.managed_route = true;
        assert!(app.select_lan_target("192.168.0.9"));
        assert!(tx.send(Err("old".into())).is_err());
        assert!(app.lan_code_input.is_empty());
        assert!(!app.lan_fingerprint_confirmed && !app.managed_route);
        assert_eq!(app.partner_endpoint, "192.168.0.9");
    }

    #[test]
    fn render_all_editions_and_security_in_compact_and_wide_layouts() {
        for edition in [Edition::Desktop, Edition::Host, Edition::QuickSupport] {
            for (w, h) in [(640., 520.), (1280., 760.)] {
                let ctx = egui::Context::default();
                let mut app = AegisApp::new(Edition::QuickSupport, false);
                app.edition = edition;
                for i in 0..5 {
                    app.show_settings = i >= 2 && edition != Edition::QuickSupport;
                    app.settings_section = SettingsSection::Security;
                    let mut output = ctx.run_ui(
                        egui::RawInput {
                            screen_rect: Some(egui::Rect::from_min_size(
                                egui::Pos2::ZERO,
                                egui::vec2(w, h),
                            )),
                            ..Default::default()
                        },
                        |ui| app.render(ui),
                    );
                    let painted = !output.shapes.is_empty();
                    output.textures_delta.clear();
                    assert!(painted);
                    assert!(!app.has_live_session());
                    assert!(!app.portable_consent);
                }
            }
        }
    }
}
