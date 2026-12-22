//! Personal access is configured locally on Full and Host. There is no Hub credential or registry
//! entry. The stable host key also gives each password a new, random salt.
use p384::ecdsa::SigningKey;
use zeroize::Zeroizing;

pub fn valid(value: &str) -> bool {
    let n = value.chars().count();
    (15..=128).contains(&n)
        && !value.chars().any(char::is_control)
        && !value.trim().is_empty()
        && value
            .chars()
            .collect::<std::collections::HashSet<_>>()
            .len()
            >= 5
        && ![
            "password12345678",
            "123456789012345",
            "1234567890123456",
            "qwertyuiopasdfgh",
            "passwordpassword",
            "letmeinletmeinletmein",
        ]
        .iter()
        .any(|s| value.eq_ignore_ascii_case(s))
}
#[cfg(any(windows, test))]
pub struct Profile {
    pub identity: SigningKey,
    pub verifier: Zeroizing<[u8; 32]>,
}
#[cfg(any(windows, test))]
impl Profile {
    fn new(password: &str) -> anyhow::Result<Self> {
        anyhow::ensure!(
            valid(password),
            "Use 15–128 characters. Choose a unique phrase with several unrelated words."
        );
        let identity = SigningKey::random(&mut rand_core::OsRng);
        let public = identity.verifying_key().to_encoded_point(false);
        let verifier = aegis_hub::join::derive_key(password, public.as_bytes());
        Ok(Self { identity, verifier })
    }
    fn bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut raw = Zeroizing::new(Vec::with_capacity(80));
        let key = Zeroizing::new(self.identity.to_bytes());
        raw.extend_from_slice(&key);
        raw.extend_from_slice(&*self.verifier);
        raw
    }
    fn from_bytes(raw: &[u8]) -> anyhow::Result<Self> {
        anyhow::ensure!(raw.len() == 80, "Invalid profile");
        let identity =
            SigningKey::from_slice(&raw[..48]).map_err(|_| anyhow::anyhow!("Invalid host key"))?;
        let mut verifier = Zeroizing::new([0; 32]);
        verifier.copy_from_slice(&raw[48..]);
        Ok(Self { identity, verifier })
    }
}
#[cfg(any(windows, test))]
fn backoff(failures: &mut u8, authenticated: bool) -> Option<std::time::Duration> {
    if authenticated {
        *failures = 0;
    } else {
        *failures = failures.saturating_add(1);
    }
    let seconds = match *failures {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4 => 8,
        _ => return None,
    };
    Some(std::time::Duration::from_secs(seconds))
}

// Once a monitor loses the desktop, returning to it cannot revive this scope.
fn monitor_tick(current: &mut Option<aegis_attended::StopSignal>, valid: bool) -> bool {
    if !valid {
        if let Some(stop) = current.take() {
            stop.cancel();
        }
        return true;
    }
    current
        .as_ref()
        .is_some_and(aegis_attended::StopSignal::is_cancelled)
}

#[cfg(windows)]
pub use local::Access;
#[cfg(windows)]
pub(crate) use local::{configured, provision};
#[cfg(windows)]
mod local {
    use super::*;
    use crate::{lan_ui::Sharing, visual, Palette};
    use aegis_attended::StopSignal;
    use aegis_host_engine::{
        display::Display,
        windows::{displays, PinnedScreen},
    };
    use aegis_hub::{
        join::protect,
        ledger::{assert_private, private_read, write_private_new},
    };
    use aegis_session::Consent;
    use anyhow::{Context, Result};
    use eframe::egui;
    use std::{
        fs::{self, File, OpenOptions},
        path::PathBuf,
        sync::{Arc, Mutex},
        thread,
        time::{Duration, Instant},
    };
    use zeroize::Zeroize;
    const PURPOSE: &[u8] = b"AEGIS-PERSONAL-V1";
    const PROFILE: &str = "PersonalAccess-v1.dat";
    fn path() -> Result<PathBuf> {
        Ok(crate::join_ui::profile_dir()?.join(PROFILE))
    }
    fn lock() -> Result<File> {
        let path = crate::join_ui::profile_dir()?.join("personal.lock");
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        f.try_lock()
            .context("Personal access is in use in another window. Stop it there first.")?;
        Ok(f)
    }
    fn write(password: &str) -> Result<()> {
        let _guard = lock()?;
        let profile = Profile::new(password)?;
        let sealed = protect(&profile.bytes(), false, PURPOSE)
            .context("Windows could not protect this password.")?;
        let dest = path()?;
        if dest.try_exists()? {
            assert_private(&dest, false)?;
        }
        let stage = dest.with_file_name(format!("{}.tmp", aegis_hub::model::fresh_id()));
        write_private_new(&stage, &sealed)?;
        if let Err(e) = fs::rename(&stage, &dest) {
            let _ = fs::remove_file(stage);
            return Err(e.into());
        }
        Ok(())
    }
    pub(crate) fn configured() -> bool {
        path().is_ok_and(|p| p.is_file())
    }
    pub(crate) fn provision(file: &std::path::Path, hub: bool) -> Result<()> {
        anyhow::ensure!(
            file.is_absolute() && !path()?.try_exists()?,
            "Supply an absolute path and configure only a new profile."
        );
        let encrypted = private_read(file, 4096)?;
        let raw = protect(&encrypted, true, b"AEGIS-PERSONAL-SETUP-1")?;
        let password = std::str::from_utf8(&raw)?;
        let current = aegis_common::read_settings()?;
        let mut next = current.clone();
        next.auto_share = true;
        next.personal_on_launch = true;
        next.personal_via_hub = hub;
        let _guard = lock()?;
        let profile = Profile::new(password)?;
        let dest = path()?;
        let sealed = protect(&profile.bytes(), false, PURPOSE)?;
        write_private_new(&dest, &sealed)?;
        if let Err(e) = aegis_common::write_settings_checked(&current, &next) {
            let _ = fs::remove_file(dest);
            return Err(e.into());
        }
        Ok(())
    }
    fn remove() -> Result<()> {
        let _guard = lock()?;
        let dest = path()?;
        assert_private(&dest, false)?;
        fs::remove_file(dest)?;
        Ok(())
    }
    // Keep checking the original display even between connections and when
    // the window is minimized. Losing the unlocked desktop is irreversible
    // for this authorization, including during a handshake or retry delay.
    type ActiveSignal = Arc<Mutex<Option<StopSignal>>>;
    fn monitor(
        display: Display,
        until: Instant,
        signal: StopSignal,
        ui: egui::Context,
    ) -> Result<ActiveSignal> {
        let active = Arc::new(Mutex::new(Some(signal)));
        let weak = Arc::downgrade(&active);
        thread::Builder::new()
            .name("aegis-personal-desktop".into())
            .spawn(move || {
                while let Some(active) = weak.upgrade() {
                    let valid = Instant::now() < until && PinnedScreen(display).check().is_ok();
                    let repaint = match active.lock() {
                        Ok(mut current) => monitor_tick(&mut current, valid),
                        Err(_) => return,
                    };
                    // Never call egui while holding the connection mutex.
                    drop(active);
                    if repaint {
                        ui.request_repaint();
                    }
                    if !valid {
                        return;
                    }
                    thread::sleep(Duration::from_millis(250));
                }
            })
            .context("Desktop safety monitor unavailable. Access remains off.")?;
        Ok(active)
    }

    struct Armed {
        _lock: File,
        signal: ActiveSignal,
        profile: Profile,
        display: Display,
        mode: Consent,
        until: Instant,
        failures: u8,
    }
    #[derive(Default)]
    pub struct Access {
        credentials_changed: bool,
        next: Zeroizing<String>,
        confirm: Zeroizing<String>,
        pointer: bool,
        understood: bool,
        deleting: bool,
        notice: String,
        active: Option<Armed>,
    }
    impl Access {
        pub fn take_credentials_changed(&mut self) -> bool {
            std::mem::take(&mut self.credentials_changed)
        }
        pub fn set_control(&mut self, allow: bool) {
            self.pointer = allow;
        }
        pub fn locked_out(&self) -> bool {
            self.active.as_ref().is_some_and(|a| a.failures >= 5)
        }
        pub fn active(&self) -> bool {
            self.active.is_some()
        }
        pub fn clear(&mut self) {
            self.next.zeroize();
            self.confirm.zeroize();
            self.pointer = false;
            self.understood = false;
            self.deleting = false;
        }
        pub fn stop(&mut self) {
            self.active = None;
            self.clear();
            self.notice.clear();
        }
        pub(crate) fn start(&mut self, interface: &str, context: egui::Context) -> Result<Sharing> {
            let guard = lock()?;
            let protected = private_read(&path()?, 4096)?;
            let raw = protect(&protected, true, PURPOSE).context(
                "This Windows account could not unlock the profile. Replace the password locally.",
            )?;
            let profile = Profile::from_bytes(&raw)?;
            let display = displays()
                .ok()
                .and_then(|items| items.into_iter().find(|d| d.primary))
                .context("Unlock your primary display and try again.")?;
            let mode = if self.pointer {
                Consent::ViewAndControl
            } else {
                Consent::ViewOnly
            };
            let until = Instant::now() + Duration::from_secs(24 * 3600);
            let share =
                Sharing::personal(mode, interface, display, &profile, until, Duration::ZERO)
                    .map_err(anyhow::Error::msg)?;
            let signal = monitor(display, until, share.stop.clone(), context)?;
            self.active = Some(Armed {
                _lock: guard,
                signal,
                profile,
                display,
                mode,
                until,
                failures: 0,
            });
            self.notice.clear();
            self.clear();
            Ok(share)
        }
        pub fn resume(&mut self, previous: &Sharing) -> Result<Sharing, String> {
            let Some(active) = &mut self.active else {
                return Err("Personal access is off.".into());
            };
            let mut current = active
                .signal
                .lock()
                .map_err(|_| "Personal access stopped. Enable it again locally.")?;
            if current.is_none()
                || !previous.stop.personal_reconnect_allowed()
                || active.until <= Instant::now()
                || PinnedScreen(active.display).check().is_err()
            {
                return Err("Personal access is off. Check the primary display and re-enable access locally when ready.".into());
            }
            let delay = backoff(&mut active.failures, previous.stop.was_authenticated()).ok_or(
                "Five unsuccessful connections. Automatic access is paused for 15 minutes.",
            )?;
            let next = Sharing::personal(
                active.mode,
                &previous.ip.to_string(),
                active.display,
                &active.profile,
                active.until,
                delay,
            )?;
            *current = Some(next.stop.clone());
            Ok(next)
        }
        pub fn ui(
            &mut self,
            ui: &mut egui::Ui,
            p: Palette,
            share: &mut Option<Sharing>,
            interface: &mut String,
            busy: bool,
        ) -> bool {
            ui.heading("Personal password");
            ui.label("Use a private network or enable access for Hub technicians. The password stays on this PC.");
            if let Some(s) = share.as_ref().filter(|s| s.stop.is_personal()) {
                ui.colored_label(p.positive, "Personal access is on");
                ui.label(format!("{}  ·  {}", aegis_lan::display_id(&s.id), s.ip));
                ui.monospace(crate::connect::fingerprint(&s.fingerprint));
                if visual::stop(ui, "Stop personal access") {
                    *share = None;
                    self.stop();
                }
                return false;
            }
            if busy || share.is_some() {
                self.clear();
                ui.label("End your current session before changing personal access.");
                return false;
            }
            let installed = match path().and_then(|x| Ok(x.try_exists()?)) {
                Ok(v) => v,
                Err(_) => {
                    ui.colored_label(p.caution, "Your private Windows profile is unavailable.");
                    return false;
                }
            };
            if !self.notice.is_empty() {
                ui.colored_label(p.accent, &self.notice);
            }
            ui.strong(if installed {
                "Saved on this PC  ·  Access off"
            } else {
                "No password set  ·  Access off"
            });
            let mut action = None;
            if installed {
                ui.label("Anyone with this password can reconnect without a prompt and see the entire primary display. Closing to the tray keeps access available. Lock ends the current session. Stop sharing or exit to turn access off.");
                ui.checkbox(
                    &mut self.pointer,
                    "Also allow pointer control and browser typing for this session",
                );
                ui.collapsing("Network adapter", |ui| {
                    ui.add(
                        egui::TextEdit::singleline(interface)
                            .hint_text("Automatic or private IPv4")
                            .char_limit(15),
                    );
                });
                ui.checkbox(
                    &mut self.understood,
                    "I authorize password access to my primary display",
                );
                if visual::action(
                    ui,
                    p,
                    "Enable personal access",
                    self.understood
                        && !self.deleting
                        && self.next.is_empty()
                        && self.confirm.is_empty(),
                )
                .clicked()
                {
                    match self.start(interface, ui.ctx().clone()) {
                        Ok(s) => {
                            *share = Some(s);
                            return true;
                        }
                        Err(e) => self.notice = e.to_string(),
                    }
                }
                ui.separator();
            }
            ui.strong(if installed {
                "Change password"
            } else {
                "Set password"
            });
            ui.small("Saving a password enables access when automatic personal access is selected. Use 15–128 characters. Choose a unique passphrase with several unrelated words. Changing it also rotates your ID and fingerprint.");
            let sensitive_field = ui.add(
                egui::TextEdit::singleline(&mut *self.next)
                    .id_salt("new-personal")
                    .password(true)
                    .char_limit(129)
                    .hint_text("New password")
                    .desired_width(f32::INFINITY),
            );
            crate::forget_secret_history(&sensitive_field);
            let sensitive_field = ui.add(
                egui::TextEdit::singleline(&mut *self.confirm)
                    .id_salt("confirm-personal")
                    .password(true)
                    .char_limit(129)
                    .hint_text("Repeat password")
                    .desired_width(f32::INFINITY),
            );
            crate::forget_secret_history(&sensitive_field);
            let matches = self.next == self.confirm;
            if !self.next.is_empty() && !valid(&self.next) {
                ui.colored_label(p.caution, "Use a longer, more varied passphrase.");
            } else if !self.confirm.is_empty() && !matches {
                ui.colored_label(p.caution, "The passwords do not match.");
            }
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        matches && valid(&self.next) && !self.deleting,
                        egui::Button::new("Save password and preferences"),
                    )
                    .clicked()
                {
                    action = Some(write(&self.next).map(|_| {
                        "Saved. Personal access follows the automatic access preferences."
                    }));
                }
                if installed && ui.button("Remove password").clicked() {
                    self.deleting = true;
                }
                if ui.link("Clear").clicked() {
                    self.clear();
                }
            });
            if self.deleting {
                ui.label("Remove this PC’s password and personal ID?");
                ui.horizontal(|ui| {
                    if ui.button("Remove permanently").clicked() {
                        action = Some(remove().map(|_| "Personal password removed."));
                    }
                    if ui.button("Keep password").clicked() {
                        self.deleting = false;
                    }
                });
            }
            if let Some(result) = action {
                self.credentials_changed = result.is_ok();
                self.clear();
                self.notice = match result {
                    Ok(s) => s.into(),
                    Err(e) => e.to_string(),
                };
            }
            ui.small("Saving or removing a password also applies your current preferences.");
            false
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locking_during_an_idle_or_minimized_session_latches_off() {
        let stop = aegis_attended::StopSignal::default();
        assert!(stop.bind_personal());
        let mut current = Some(stop.clone());
        assert!(!monitor_tick(&mut current, true));
        assert!(monitor_tick(&mut current, false));
        assert!(stop.is_cancelled() && current.is_none());
        assert!(!monitor_tick(&mut current, true));
        assert!(current.is_none());
    }
    #[test]
    fn password_policy_and_rotation() {
        for bad in [
            "",
            "short",
            "password12345678",
            "aaaaaaaaaaaaaaaaa",
            "this password\nhas a newline",
            &"a".repeat(129),
        ] {
            assert!(!valid(bad));
        }
        let pass = "violet piano lake / 雪";
        let a = Profile::new(pass).unwrap();
        let b = Profile::new(pass).unwrap();
        let decoded = Profile::from_bytes(&a.bytes()).unwrap();
        assert!(Profile::from_bytes(&a.bytes()[..79]).is_err());
        assert!(a.verifier != b.verifier && decoded.verifier == a.verifier);
        let public = decoded.identity.verifying_key().to_encoded_point(false);
        assert!(!a
            .bytes()
            .windows(pass.len())
            .any(|slice| slice == pass.as_bytes()));
        assert!(aegis_hub::join::derive_key(pass, public.as_bytes()) == a.verifier);
        assert!(
            aegis_hub::join::derive_key("this is a different password", public.as_bytes())
                != a.verifier
        );
    }
    #[cfg(windows)]
    #[test]
    fn windows_seals_the_profile_and_rejects_wrong_purpose_or_damage() {
        use aegis_hub::join::protect;
        let profile = Profile::new("violet lake / piano - 53").unwrap();
        let mut sealed = protect(&profile.bytes(), false, b"AEGIS-PERSONAL-V1").unwrap();
        assert!(protect(&sealed, true, b"AEGIS-JOIN-RETRY-V1").is_err());
        let raw = protect(&sealed, true, b"AEGIS-PERSONAL-V1").unwrap();
        assert!(Profile::from_bytes(&raw).unwrap().verifier == profile.verifier);
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert!(protect(&sealed, true, b"AEGIS-PERSONAL-V1").is_err());
    }
    #[test]
    fn repeated_failure_requires_local_reenable() {
        let mut n = 0;
        for expected in [1, 2, 4, 8] {
            assert_eq!(backoff(&mut n, false).unwrap().as_secs(), expected);
        }
        assert_eq!(backoff(&mut n, false), None);
        assert!(backoff(&mut n, true).unwrap().is_zero());
        assert_eq!(n, 0);
    }
}
