//! Guided Hub enrollment. File dialogs and network/crypto operations run off
//! the render thread. The user verifies the destination before any contact.
use aegis_hub::{
    join::{unlock, Card},
    ledger::{assert_private, create_private_dir},
};
use anyhow::{ensure, Context, Result};
use eframe::egui;
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

pub fn profile_dir() -> Result<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("No local Windows profile.")?)
        .join("AEGISRemote");
    ensure!(dir.is_absolute(), "Windows profile path must be absolute.");
    if !dir.try_exists()? {
        create_private_dir(&dir)?;
    }
    assert_private(&dir, true)?;
    Ok(dir)
}

enum ResultStep {
    File(Option<PathBuf>),
    Review(Box<Card>),
    Installed,
}
#[derive(Default)]
pub struct Join {
    choice: Option<PathBuf>,
    code: Zeroizing<String>,
    card: Option<Box<Card>>,
    deadline: Option<Instant>,
    running: Option<Receiver<Result<ResultStep>>>,
    error: String,
    checked: bool,
    installing: bool,
}
impl Join {
    pub fn installing(&self) -> bool {
        self.installing
    }
    fn run(&mut self, op: impl FnOnce() -> Result<ResultStep> + Send + 'static) {
        let (tx, rx) = mpsc::sync_channel(1);
        self.error.clear();
        self.running = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(op());
        });
    }
    pub fn poll(&mut self) -> bool {
        if self.deadline.is_some_and(|t| Instant::now() >= t) && self.running.is_none() {
            *self = Self::default();
            self.error = "Invitation closed after inactivity. Open it again to continue.".into();
        }
        let Some(rx) = self.running.as_ref() else {
            return false;
        };
        let result = match rx.try_recv() {
            Ok(x) => x,
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(_) => Err(anyhow::anyhow!(
                "The enrollment window was interrupted. Try again."
            )),
        };
        self.running = None;
        self.installing = false;
        self.checked = false;
        self.deadline = Some(Instant::now() + Duration::from_secs(180));
        match result {
            Err(e) => self.error = e.to_string(),
            Ok(ResultStep::File(f)) => {
                self.choice = f;
                self.code.zeroize();
            }
            Ok(ResultStep::Review(card)) => self.card = Some(card),
            Ok(ResultStep::Installed) => {
                *self = Self::default();
                return true;
            }
        }
        false
    }
    pub fn show(&mut self, ui: &mut egui::Ui, role: &str) {
        ui.heading("Join your Hub");
        if self.running.is_some() {
            ui.horizontal_wrapped(|ui| {
                ui.spinner();
                ui.label(if self.installing {
                    "Verifying the Hub and saving your identity…"
                } else {
                    "Opening your invitation…"
                });
            });
            ui.ctx().request_repaint_after(Duration::from_millis(150));
            return;
        }
        if !self.error.is_empty() {
            ui.colored_label(ui.visuals().warn_fg_color, &self.error);
        }
        if let Some(card) = self.card.as_ref() {
            let item = card.identity();
            ui.strong(format!("{}  ·  {}", item.tenant, item.alias));
            if item.role == "host" {
                ui.label(format!("Host  ·  {}", item.support_id));
            } else {
                ui.label("Full  ·  Technician");
            }
            ui.monospace(card.origin());
            ui.checkbox(
                &mut self.checked,
                "I verified this Hub address and identity with IT",
            );
            if ui
                .add_enabled(self.checked, egui::Button::new("Join Hub"))
                .clicked()
            {
                let Some(card) = self.card.take() else { return };
                self.installing = true;
                self.run(move || {
                    ensure!(
                        std::env::var_os("AEGIS_HUB_CLIENT_CONFIG").is_none(),
                        "An administrator has configured this identity."
                    );
                    let dest = profile_dir()?.join("HubIdentity");
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(card.install(&dest))?;
                    Ok(ResultStep::Installed)
                });
                return;
            }
        } else {
            ui.label(if role == "host" {
                "Use the Host invitation from IT."
            } else {
                "Use the Full technician invitation from IT."
            });
            if ui
                .button(if self.choice.is_some() {
                    "Choose another invitation"
                } else {
                    "Open invitation (.aegis)"
                })
                .clicked()
            {
                self.run(||{
                    let file=crate::handoff::pick_invitation().map_err(anyhow::Error::msg)?;
                    if let Some(path)=&file{
                        use std::path::{Component,Prefix};
                        ensure!(matches!(path.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)))&&path.extension().is_some_and(|ext|ext.eq_ignore_ascii_case("aegis")),"Choose a local .aegis file.");
                        use std::os::windows::ffi::OsStrExt;
                        let root:Vec<_>=path.ancestors().last().context("Choose a local file.")?.as_os_str().encode_wide().chain([0]).collect();
                        // SAFETY: root is a NUL-terminated drive root kept alive through the call.
                        ensure!(matches!(unsafe{windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr())},2|3),"Save the invitation to this PC first.");
                    }
                    Ok(ResultStep::File(file))
                });
                return;
            }
            let Some(path) = self.choice.as_ref() else {
                return;
            };
            ui.small(path.file_name().unwrap_or_default().to_string_lossy());
            ui.label("Enter the 16-character code IT shared separately.");
            let code = ui.add(
                egui::TextEdit::singleline(&mut *self.code)
                    .password(true)
                    .hint_text("Activation code")
                    .char_limit(32)
                    .desired_width(f32::INFINITY),
            );
            crate::forget_secret_history(&code);
            if code.changed() {
                self.deadline = Some(Instant::now() + Duration::from_secs(180));
            }
            let count = self.code.chars().filter(|&c| c != ' ' && c != '-').count();
            if ui
                .add_enabled(count == 16, egui::Button::new("Review invitation"))
                .clicked()
                || (count == 16
                    && code.lost_focus()
                    && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            {
                let code = std::mem::take(&mut self.code);
                let file = path.clone();
                let expected = role.to_owned();
                self.run(move || {
                    Ok(ResultStep::Review(Box::new(unlock(
                        &file, &code, &expected,
                    )?)))
                });
                return;
            }
        }
        if ui.link("Cancel enrollment").clicked() {
            *self = Self::default();
        }
    }
}
