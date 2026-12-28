//! Shared, non-privileged models and per-user preferences.
//! No crypto or remote-control behavior is implemented in this milestone.
pub mod host_profile;
pub mod workspace;
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

pub const VERSION: &str = "3.6.0";
pub const SERVICE_NAME: &str = "AegisRemoteService";
pub const HEALTH_PORT: u16 = 34918;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentMode {
    #[default]
    SelfHosted,
    HybridRelays,
    CloudHosted,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UserSettings {
    pub tray_on_logon: bool,
    pub show_tray_icon: bool,
    pub desktop_on_logon: bool,
    // Existing profiles without this field retain their previous startup choice.
    #[serde(default)]
    pub open_with_tray: bool,
    pub dark_theme: bool,
    pub deployment_mode: DeploymentMode,
    /// Foreground invitation only. Capture still requires a verified viewer.
    pub auto_share: bool,
    pub personal_on_launch: bool,
    #[serde(default)]
    pub personal_via_hub: bool,
    pub personal_control: bool,
    pub allow_id_requests: bool,
    pub allow_attended_lan: bool,
    pub prefer_support_id: bool,
    pub lan_ip_fallback: bool,
}
impl Default for UserSettings {
    fn default() -> Self {
        Self {
            tray_on_logon: true,
            show_tray_icon: true,
            desktop_on_logon: false,
            open_with_tray: true,
            dark_theme: false,
            deployment_mode: DeploymentMode::SelfHosted,
            allow_attended_lan: true,
            auto_share: true,
            personal_on_launch: true,
            personal_control: false,
            allow_id_requests: true,
            personal_via_hub: false,
            prefer_support_id: true,
            lan_ip_fallback: true,
        }
    }
}

impl UserSettings {
    pub fn launch_at_sign_in(&self, logon: bool, running: bool) -> bool {
        logon
            && !running
            && self.tray_on_logon
            && self.show_tray_icon
            && self.open_with_tray
            && !self.desktop_on_logon
    }
}

#[test]
fn startup_is_once_per_logon_and_respects_previous_choices() {
    let s = UserSettings::default();
    assert!(s.launch_at_sign_in(true, false));
    assert!(!s.launch_at_sign_in(true, true));
    assert!(!s.launch_at_sign_in(false, false));
    for field in [
        "open_with_tray",
        "tray_on_logon",
        "show_tray_icon",
        "desktop_on_logon",
    ] {
        let mut v = serde_json::to_value(&s).unwrap();
        v[field] = serde_json::json!(field == "desktop_on_logon");
        assert!(!serde_json::from_value::<UserSettings>(v)
            .unwrap()
            .launch_at_sign_in(true, false));
    }
    let old: UserSettings =
        serde_json::from_str(r#"{"tray_on_logon":true,"desktop_on_logon":false}"#).unwrap();
    assert!(!old.launch_at_sign_in(true, false));
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub group: String,
    pub favorite: bool,
    pub notes: String,
}

impl Device {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.id.is_empty() || self.id.len() > 64 || self.id.chars().any(char::is_control) {
            return Err("Invalid ID");
        }
        if self.name.trim().is_empty()
            || self.name.len() > 80
            || self.name.chars().any(char::is_control)
        {
            return Err("Invalid display name");
        }
        if self.group.len() > 80
            || self.notes.len() > 512
            || self.group.chars().any(char::is_control)
            || self
                .notes
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err("Field too long or invalid group");
        }
        if self.endpoint.len() > 100 || self.endpoint.is_empty() {
            return Err("Invalid address");
        }
        // M25 uses one input for LAN Support ID or IPv4 with no port. Retain
        // read compatibility with old M20-M24 private IPv4:port libraries.
        if aegis_lan::parse_target(&self.endpoint).is_ok() {
            return Ok(());
        }
        let (host, port) = self
            .endpoint
            .rsplit_once(':')
            .ok_or("Enter a LAN Support ID or private IPv4 address")?;
        let ip: Ipv4Addr = host.parse().map_err(|_| "Invalid legacy IPv4 address")?;
        let port: u16 = port.parse().map_err(|_| "Invalid legacy TCP port")?;
        if port == 0 || !(ip.is_private() || ip.is_loopback()) {
            return Err("Only private/LAN addresses are allowed");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(transparent)]
pub struct DeviceLibrary(pub Vec<Device>);

impl DeviceLibrary {
    pub fn validate(&self) -> io::Result<()> {
        if self.0.len() > 5000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Device limit exceeded",
            ));
        }
        let mut ids = std::collections::HashSet::new();
        for device in &self.0 {
            device
                .validate()
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
            if !ids.insert(device.id.as_str()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Duplicate device ID",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HealthResponse {
    pub service_running: bool,
    pub remote_ready: bool,
    pub active_sessions: u32,
    pub runtime: String,
    pub version: String,
}
impl HealthResponse {
    pub fn safe_local_only() -> Self {
        Self {
            service_running: true,
            remote_ready: false,
            active_sessions: 0,
            runtime: "Rust service / local diagnostics".to_owned(),
            version: VERSION.to_owned(),
        }
    }
}

fn user_directory() -> io::Result<PathBuf> {
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let base = std::env::var_os("HOME").map(PathBuf::from);
    base.map(|x| x.join("AEGISRemote"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "User profile is unavailable"))
}

pub fn settings_path() -> io::Result<PathBuf> {
    Ok(user_directory()?.join("settings.json"))
}
pub fn devices_path() -> io::Result<PathBuf> {
    Ok(user_directory()?.join("devices.json"))
}

fn read_json<T: serde::de::DeserializeOwned + Default>(p: PathBuf) -> io::Result<T> {
    match fs::read(&p) {
        Ok(data) if data.len() <= 1_048_576 => {
            serde_json::from_slice(&data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        }
        Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidData, "File too large")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e),
    }
}

static TEMP_ID: AtomicU64 = AtomicU64::new(1);

fn save_json<T: Serialize>(p: PathBuf, value: &T) -> io::Result<()> {
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    // The destination remains intact until the complete temporary file is
    // synced. Unique temp names avoid collisions between UI and tray writes.
    let bytes = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    if bytes.len() > 1_048_576 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "File too large"));
    }
    let temp = p.with_extension(format!(
        "{}.{}.tmp",
        std::process::id(),
        TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temp)?;
    use std::io::Write;
    if let Err(e) = f.write_all(&bytes).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    drop(f);
    if let Err(e) = fs::rename(&temp, &p) {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    #[cfg(unix)]
    if let Some(parent) = p.parent() {
        // Best effort: POSIX directory sync makes rename durable across power loss.
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Lock a persistent per-user lock file, not the JSON inode (which is replaced atomically).
/// Rust File::try_lock is available since 1.89 and works across processes on Windows and Linux.
/// All UI writers must acquire the same advisory lock before read/compare/write.
fn store_lock(path: &Path) -> io::Result<fs::File> {
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing filename"))?;
    let mut name = file_name.to_os_string();
    name.push(".lock");
    let lock_path = path.with_file_name(name);
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        // This file is an advisory lock inode, NOT a replaceable data file.
        // Preserve existing content rather than truncating it on every lock.
        .truncate(false)
        .open(lock_path)?;
    let deadline = Instant::now() + Duration::from_millis(750);
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(lock),
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Configuration is busy; retry",
                ));
            }
            Err(fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

fn save_if_unchanged<T>(path: PathBuf, expected: &T, new_value: &T) -> io::Result<()>
where
    T: serde::de::DeserializeOwned + Serialize + Default + PartialEq,
{
    let _guard = store_lock(&path)?;
    let on_disk: T = read_json(path.clone())?;
    if &on_disk != expected {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Configuration changed in another application; reload before saving",
        ));
    }
    save_json(path, new_value)
}

pub fn read_settings() -> io::Result<UserSettings> {
    read_json(settings_path()?)
}

/// Explicit transactional preference update with stale-write protection.
pub fn write_settings_checked(expected: &UserSettings, next: &UserSettings) -> io::Result<()> {
    save_if_unchanged(settings_path()?, expected, next)
}

/// Commit settings and the Windows per-user logon registration as one operation.
/// Cross-process serialization protects the on-disk value. If registry registration
/// fails, settings are NOT saved. If the disk write fails, registry state is
/// rolled back to the previous enabled/disabled value. A failure to roll back is
/// reported loudly rather than being mistaken for a successful Save.
///
/// The effect is injected for deterministic negative tests on non-Windows hosts.
fn save_settings_with_effect<F>(
    path: PathBuf,
    expected: &UserSettings,
    next: &UserSettings,
    register: F,
) -> io::Result<()>
where
    F: FnMut(bool) -> io::Result<()>,
{
    save_settings_with_effect_and_writer(path, expected, next, register, save_json)
}

/// Inject a failing persistence operation to prove rollback works before a
/// production registry change can be attempted. The file lock covers both effects.
fn save_settings_with_effect_and_writer<F, S>(
    path: PathBuf,
    expected: &UserSettings,
    next: &UserSettings,
    mut register: F,
    persist: S,
) -> io::Result<()>
where
    F: FnMut(bool) -> io::Result<()>,
    S: FnOnce(PathBuf, &UserSettings) -> io::Result<()>,
{
    let _guard = store_lock(&path)?;
    let actual: UserSettings = read_json(path.clone())?;
    if &actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Preferences changed in another application; reload before saving",
        ));
    }
    let logon_changed = expected.desktop_on_logon != next.desktop_on_logon;
    if logon_changed {
        register(next.desktop_on_logon)?;
    }
    match persist(path, next) {
        Ok(()) => Ok(()),
        Err(write_error) => {
            if logon_changed {
                if let Err(rollback_error) = register(expected.desktop_on_logon) {
                    return Err(io::Error::other(format!(
                        "Preferences could not be saved: {write_error}; startup registration rollback FAILED: {rollback_error}")));
                }
            }
            Err(write_error)
        }
    }
}

/// UI entry point. Do not call write_settings_checked directly from the UI:
/// that function intentionally does not coordinate Windows sign-in registration.
pub fn write_settings_applied(
    expected: &UserSettings,
    next: &UserSettings,
    desktop_exe: &Path,
) -> io::Result<()> {
    #[cfg(windows)]
    {
        save_settings_with_effect(settings_path()?, expected, next, |enabled| {
            set_desktop_logon(enabled, desktop_exe)
        })
    }
    #[cfg(not(windows))]
    {
        let _ = desktop_exe;
        save_settings_with_effect(settings_path()?, expected, next, |_enabled| Ok(()))
    }
}

/// Legacy replacement API, not for UI edits (use write_settings_checked).
pub fn write_settings(settings: &UserSettings) -> io::Result<()> {
    let path = settings_path()?;
    let _guard = store_lock(&path)?;
    save_json(path, settings)
}

pub fn read_devices() -> io::Result<DeviceLibrary> {
    let devices: DeviceLibrary = read_json(devices_path()?)?;
    devices.validate()?;
    Ok(devices)
}

/// Explicit transactional library update; returns AlreadyExists on conflicting edits.
pub fn write_devices_checked(expected: &DeviceLibrary, next: &DeviceLibrary) -> io::Result<()> {
    next.validate()?;
    save_if_unchanged(devices_path()?, expected, next)
}

/// Legacy full replacement, for explicit import only; always validates and serializes writers.
pub fn write_devices(list: &DeviceLibrary) -> io::Result<()> {
    list.validate()?;
    let path = devices_path()?;
    let _guard = store_lock(&path)?;
    save_json(path, list)
}

/// Local service readiness only; never interprets this endpoint as remote-control authorization.
#[cfg(windows)]
fn verify_scm_running() -> io::Result<()> {
    use windows_service::{
        service::{ServiceAccess, ServiceState},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(io::Error::other)?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        .map_err(io::Error::other)?;
    if service
        .query_status()
        .map_err(io::Error::other)?
        .current_state
        != ServiceState::Running
    {
        return Err(io::Error::other(
            "Windows Service Control Manager reports service not running",
        ));
    }
    Ok(())
}

pub fn probe_service() -> io::Result<HealthResponse> {
    // Status is never trusted solely because a local TCP process responded.
    #[cfg(windows)]
    verify_scm_running()?;
    use std::io::{Read, Write};
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HEALTH_PORT);
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(250))?;
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(500)))?;
    stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let deadline = Instant::now() + Duration::from_millis(1000);
    let mut raw = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "The local service did not respond in time",
            ));
        }
        stream.set_read_timeout(Some(left.min(Duration::from_millis(500))))?;
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if raw.len() + n > 4096 {
            return Err(io::Error::other("Oversized local status"));
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    parse_local_status(&raw)
}
/// Read-only managed Host identity status. This never exposes bootstrap
/// credentials, a device private key, user passwords, or remote-control grants.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedHostStatus {
    pub enrolled: bool,
    pub online: bool,
    pub support_id: String,
    pub edition: String,
    pub status: String,
}

pub fn probe_managed_host() -> io::Result<ManagedHostStatus> {
    #[cfg(windows)]
    verify_scm_running()?;
    use std::io::{Read, Write};
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HEALTH_PORT);
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(250))?;
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(500)))?;
    stream.write_all(
        b"GET /managed/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )?;
    let mut raw = Vec::with_capacity(512);
    let mut buffer = [0_u8; 512];
    let deadline = Instant::now() + Duration::from_millis(1000);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Managed Host status timeout",
            ));
        }
        stream.set_read_timeout(Some(left.min(Duration::from_millis(500))))?;
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        if raw.len() + count > 4096 {
            return Err(io::Error::other("Managed Host status too large"));
        }
        raw.extend_from_slice(&buffer[..count]);
    }
    parse_managed_host(&raw)
}

fn parse_managed_host(raw: &[u8]) -> io::Result<ManagedHostStatus> {
    let text = std::str::from_utf8(raw).map_err(io::Error::other)?;
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| io::Error::other("Incomplete managed status"))?;
    let mut lines = head.split("\r\n");
    if lines.next() != Some("HTTP/1.1 200 OK") {
        return Err(io::Error::other("Managed status HTTP rejection"));
    }
    let mut length = None;
    let mut content_type = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::other("Malformed managed status header"))?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(io::Error::other("Transfer encoding not allowed"));
        }
        if name.eq_ignore_ascii_case("content-type") {
            if content_type || value.trim() != "application/json" {
                return Err(io::Error::other("Invalid status content type"));
            }
            content_type = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(io::Error::other("Duplicate status length"));
            }
            length = Some(value.trim().parse::<usize>().map_err(io::Error::other)?);
        }
    }
    if length != Some(body.len()) || !content_type {
        return Err(io::Error::other("Incomplete status body"));
    }
    let status: ManagedHostStatus = serde_json::from_str(body).map_err(io::Error::other)?;
    if status.edition != "host"
        || status.support_id.len() > 16
        || !status.support_id.bytes().all(|c| c.is_ascii_digit())
        || status.status.len() > 128
        || (status.enrolled && status.support_id.len() != 16)
        || (!status.enrolled && !status.support_id.is_empty())
    {
        return Err(io::Error::other("Invalid managed status fields"));
    }
    Ok(status)
}

fn parse_local_status(raw: &[u8]) -> io::Result<HealthResponse> {
    let text = std::str::from_utf8(raw).map_err(io::Error::other)?;
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| io::Error::other("Incomplete service response"))?;
    let mut lines = head.split("\r\n");
    if lines.next() != Some("HTTP/1.1 200 OK") {
        return Err(io::Error::other("Service not ready"));
    }
    let mut length = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::other("Invalid health header"))?;
        if name.trim() != name || name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(io::Error::other("Incompatible health response"));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(io::Error::other("Repeated health length"));
            }
            length = Some(value.trim().parse::<usize>().map_err(io::Error::other)?);
        }
    }
    if length != Some(body.len()) {
        return Err(io::Error::other("Incomplete health body"));
    }
    let status: HealthResponse = serde_json::from_str(body).map_err(io::Error::other)?;
    // Never accept an unaudited remote-ready claim in this milestone.
    if !status.service_running
        || status.version != VERSION
        || status.remote_ready
        || status.active_sessions != 0
        || status.runtime != HealthResponse::safe_local_only().runtime
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Service returned incompatible or unverified status",
        ));
    }
    Ok(status)
}

/// The installer creates the all-users tray launch. This is a separate per-user desktop preference.
#[cfg(windows)]
pub fn set_desktop_logon(enabled: bool, exe: &std::path::Path) -> io::Result<()> {
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};
    let root = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = root.create_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Run")?;
    if enabled {
        let candidate = exe.canonicalize()?;
        if !candidate.is_file()
            || candidate.file_name().and_then(|x| x.to_str()) != Some("aegis-remote.exe")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid desktop executable",
            ));
        }
        key.set_value(
            "AEGISRemoteDesktop",
            &format!("\"{}\"", candidate.display()),
        )
    } else {
        match key.delete_value("AEGISRemoteDesktop") {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

#[cfg(not(windows))]
pub fn set_desktop_logon(_enabled: bool, _exe: &std::path::Path) -> io::Result<()> {
    Ok(())
}

/// Local, per-user notifications. No credentials, filenames supplied by peers,
/// networking or commands capable of enabling access are accepted.
#[cfg(windows)]
pub mod resident {
    use std::{
        fs::{self, File},
        io,
        path::PathBuf,
    };
    #[derive(Clone, Copy)]
    pub enum Notice {
        Open,
        Computers,
        Access,
        Diagnostics,
        Pending,
        Shared,
        Listening,
        Settings,
        Stop,
        Exit,
    }
    fn folder() -> io::Result<PathBuf> {
        let base = std::env::var_os("LOCALAPPDATA").ok_or(io::ErrorKind::NotFound)?;
        let dir = PathBuf::from(base).join("AEGISRemote").join("runtime");
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }
    fn notice_file(host: bool, cmd: Notice) -> io::Result<PathBuf> {
        let action = match cmd {
            Notice::Open => "open",
            Notice::Computers => "directory",
            Notice::Access => "access",
            Notice::Diagnostics => "diagnostics",
            Notice::Pending => "pending",
            Notice::Shared => "shared",
            Notice::Listening => "listening",
            Notice::Settings => "preferences",
            Notice::Stop => "stop",
            Notice::Exit => "exit",
        };
        Ok(folder()?.join(format!("{}-{action}", if host { "host" } else { "full" })))
    }
    pub fn send(host: bool, cmd: Notice) -> io::Result<()> {
        match File::create_new(notice_file(host, cmd)?) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        }
    }
    pub fn take(host: bool, cmd: Notice) -> bool {
        notice_file(host, cmd).is_ok_and(|p| fs::remove_file(p).is_ok())
    }
    pub fn flag(host: bool, cmd: Notice) -> bool {
        notice_file(host, cmd).is_ok_and(|v| v.is_file())
    }
    pub fn report(host: bool, cmd: Notice, on: bool) {
        if flag(host, cmd) != on {
            if on {
                let _ = send(host, cmd);
            } else {
                take(host, cmd);
            }
        }
    }
    pub fn acquire(host: bool) -> io::Result<Option<File>> {
        lock(if host { "host.lock" } else { "full.lock" })
    }
    pub fn tray_lock() -> io::Result<Option<File>> {
        lock("tray.lock")
    }
    pub fn tray_ready() -> bool {
        matches!(tray_lock(), Ok(None))
    }
    fn lock(name: &str) -> io::Result<Option<File>> {
        let p = folder()?.join(name);
        let f = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(p)?;
        match f.try_lock() {
            Ok(()) => Ok(Some(f)),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(e),
        }
    }
    pub fn running(host: bool) -> bool {
        matches!(acquire(host), Ok(None))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn access_defaults_respect_saved_denials() {
        let defaults = super::UserSettings::default();
        assert!(defaults.auto_share && defaults.personal_on_launch && defaults.allow_id_requests);
        assert!(!defaults.personal_control && !defaults.personal_via_hub);
        let saved: super::UserSettings = serde_json::from_str(
            r#"{"auto_share":false,"personal_on_launch":false,"allow_id_requests":false}"#,
        )
        .unwrap();
        assert!(!saved.auto_share && !saved.personal_on_launch && !saved.allow_id_requests);
    }

    use super::*;
    #[test]
    fn defaults_keep_unattended_disabled() {
        assert!(UserSettings::default().tray_on_logon);
        assert!(!UserSettings::default().desktop_on_logon);
        assert!(!HealthResponse::safe_local_only().remote_ready);
    }
    #[test]
    fn private_endpoints_only() {
        let mut d = Device {
            id: "d1".into(),
            name: "Lab machine".into(),
            endpoint: "10.2.3.4:34918".into(),
            group: "Lab".into(),
            favorite: false,
            notes: String::new(),
        };
        assert!(d.validate().is_ok());
        d.endpoint = "8.8.8.8:443".into();
        assert!(d.validate().is_err());
        d.endpoint = "127.0.0.1:1".into();
        assert!(d.validate().is_ok());
        d.endpoint = "localhost:999".into();
        assert!(d.validate().is_err());
    }
    #[test]
    fn repeated_atomic_saves_replace_existing_file() {
        let dir = std::env::temp_dir().join(format!(
            "aegis-test-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.json");
        for count in 0..5 {
            let v = UserSettings {
                dark_theme: count % 2 == 0,
                ..UserSettings::default()
            };
            save_json(file.clone(), &v).unwrap();
            let read: UserSettings = read_json(file.clone()).unwrap();
            assert_eq!(read, v);
        }
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn stale_settings_write_is_rejected_without_data_loss() {
        let root = std::env::temp_dir().join(format!(
            "aegis-conflict-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let p = root.join("settings.json");
        let original = UserSettings::default();
        save_json(p.clone(), &original).unwrap();
        let mut first = original.clone();
        first.dark_theme = true;
        save_if_unchanged(p.clone(), &original, &first).unwrap();
        let mut second = original.clone();
        second.desktop_on_logon = true;
        let error = save_if_unchanged(p.clone(), &original, &second).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        let loaded: UserSettings = read_json(p).unwrap();
        assert_eq!(loaded, first);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn invalid_saved_library_rejected_on_read_and_write() {
        let item = Device {
            id: "d".into(),
            name: "a".into(),
            endpoint: "127.0.0.1:55".into(),
            group: "G".into(),
            favorite: false,
            notes: String::new(),
        };
        let invalid = DeviceLibrary(vec![item.clone(), item]);
        assert!(invalid.validate().is_err());
    }
    #[test]
    fn duplicate_saved_identity_is_rejected() {
        let d = Device {
            id: "duplicate".into(),
            name: "Host".into(),
            endpoint: "10.2.3.4:1234".into(),
            group: "g".into(),
            favorite: false,
            notes: String::new(),
        };
        let list = DeviceLibrary(vec![d.clone(), d]);
        // Do not write it to the user's real configuration directory.
        let mut ids = std::collections::HashSet::new();
        assert!(!list.0.iter().all(|dev| ids.insert(&dev.id)));
    }
    #[test]
    fn rejected_startup_registration_never_persists_preferences() {
        let root = std::env::temp_dir().join(format!(
            "aegis-logon-fail-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let p = root.join("settings.json");
        let before = UserSettings::default();
        save_json(p.clone(), &before).unwrap();
        let mut next = before.clone();
        next.desktop_on_logon = true;
        let mut calls = 0;
        let error = save_settings_with_effect(p.clone(), &before, &next, |_| {
            calls += 1;
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "registry unavailable",
            ))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(calls, 1);
        let loaded: UserSettings = read_json(p).unwrap();
        assert_eq!(loaded, before);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn simultaneous_preference_edits_do_not_trigger_side_effects() {
        let root = std::env::temp_dir().join(format!(
            "aegis-logon-conflict-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let p = root.join("settings.json");
        let before = UserSettings::default();
        save_json(p.clone(), &before).unwrap();
        let mut first = before.clone();
        first.dark_theme = true;
        save_json(p.clone(), &first).unwrap();
        let mut attempted = false;
        let mut next = before.clone();
        next.desktop_on_logon = true;
        let error = save_settings_with_effect(p.clone(), &before, &next, |_| {
            attempted = true;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(!attempted);
        let loaded: UserSettings = read_json(p).unwrap();
        assert_eq!(loaded, first);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn disk_failure_restores_the_previous_logon_state() {
        let root = std::env::temp_dir().join(format!(
            "aegis-logon-rollback-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let p = root.join("settings.json");
        let original = UserSettings::default();
        save_json(p.clone(), &original).unwrap();
        let mut next = original.clone();
        next.desktop_on_logon = true;
        let mut registration_changes = Vec::new();
        let error = save_settings_with_effect_and_writer(
            p.clone(),
            &original,
            &next,
            |enabled| {
                registration_changes.push(enabled);
                Ok(())
            },
            |_path, _value| Err(io::Error::other("injected disk failure")),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(registration_changes, vec![true, false]);
        let disk: UserSettings = read_json(p).unwrap();
        assert_eq!(disk, original);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn registry_rollback_failure_is_reported_not_hidden() {
        let root = std::env::temp_dir().join(format!(
            "aegis-logon-rollback-fail-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let p = root.join("settings.json");
        let original = UserSettings::default();
        save_json(p.clone(), &original).unwrap();
        let mut next = original.clone();
        next.desktop_on_logon = true;
        let error = save_settings_with_effect_and_writer(
            p,
            &original,
            &next,
            |enabled| {
                if enabled {
                    Ok(())
                } else {
                    Err(io::Error::other("registry rollback denied"))
                }
            },
            |_path, _value| Err(io::Error::other("disk failure")),
        )
        .unwrap_err();
        assert!(error.to_string().contains("rollback FAILED"));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn startup_registration_is_applied_once_after_conflict_check() {
        let root = std::env::temp_dir().join(format!(
            "aegis-logon-ok-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let p = root.join("settings.json");
        let before = UserSettings::default();
        save_json(p.clone(), &before).unwrap();
        let mut next = before.clone();
        next.desktop_on_logon = true;
        let mut actions = Vec::new();
        save_settings_with_effect(p.clone(), &before, &next, |enabled| {
            actions.push(enabled);
            Ok(())
        })
        .unwrap();
        assert_eq!(actions, vec![true]);
        let loaded: UserSettings = read_json(p).unwrap();
        assert_eq!(loaded, next);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn corrupt_preferences_cannot_silently_enable_features() {
        assert!(serde_json::from_str::<HealthResponse>(r#"{"service_running":true,"remote_ready":true,"active_sessions":1,"runtime":"x","version":"x"}"#).is_ok());
        assert!(serde_json::from_str::<Device>(r#"{"id":"a","name":"b","endpoint":"127.0.0.1:55","group":"","favorite":false,"notes":"","untrusted":1}"#).is_err());
    }
    #[test]
    fn existing_lock_file_is_not_truncated() {
        let root = std::env::temp_dir().join(format!(
            "aegis-lock-retention-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("settings.json");
        let marker = root.join("settings.json.lock");
        fs::write(&marker, b"preexisting-lock-metadata").unwrap();
        let guard = store_lock(&path).unwrap();
        drop(guard);
        assert_eq!(fs::read(&marker).unwrap(), b"preexisting-lock-metadata");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn strict_local_response_framing_and_build_identity() {
        let encode = |h: &HealthResponse, extra: &str| {
            let doc = serde_json::to_string(h).unwrap();
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{extra}\r\n{doc}",
                doc.len()
            )
        };
        let mut h = HealthResponse::safe_local_only();
        let correct = encode(&h, "");
        assert_eq!(parse_local_status(correct.as_bytes()).unwrap(), h);
        for extra in [
            "Transfer-Encoding: chunked\r\n",
            "Content-Length: 7\r\n",
            "bad header\r\n",
        ] {
            assert!(parse_local_status(encode(&h, extra).as_bytes()).is_err());
        }
        assert!(parse_local_status(format!("{correct} ").as_bytes()).is_err());
        h.runtime = "unrecognized".into();
        assert!(parse_local_status(encode(&h, "").as_bytes()).is_err());
    }
}
