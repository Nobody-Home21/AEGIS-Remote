//! Account sign-in for the interactive desktop. Passwords never enter app settings.
use aegis_hub::{client::Client, model::valid_name};
use anyhow::{Context, Result};
use eframe::egui;
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver},
    time::Duration,
};
use zeroize::Zeroizing;

pub fn path(host: bool) -> Option<PathBuf> {
    let p = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    p.is_absolute().then(|| {
        p.join("AEGISRemote")
            .join(if host { "TeamHost" } else { "TeamFull" })
            .join("team.device")
    })
}
pub struct Account {
    host: bool,
    pub linked: bool,
    pub support: String,
    origin: String,
    tenant: String,
    user: String,
    name: String,
    password: Zeroizing<String>,
    confirm: bool,
    forget: bool,
    job: Option<Receiver<Result<()>>>,
    error: String,
}
impl Account {
    pub fn new(host: bool) -> Self {
        Self {
            host,
            linked: false,
            support: String::new(),
            origin: String::new(),
            tenant: String::new(),
            user: String::new(),
            name: std::env::var("COMPUTERNAME").unwrap_or_default(),
            password: Default::default(),
            confirm: false,
            forget: false,
            job: None,
            error: String::new(),
        }
    }
    pub fn load(&mut self, p: &std::path::Path) {
        self.linked = p.file_name().is_some_and(|s| s == "team.device") && p.is_file();
        self.support.clear();
        if self.linked {
            if let Ok((url, tenant, user, _, support)) = Client::team_info(p) {
                self.origin = url;
                self.tenant = tenant;
                self.user = user;
                self.support = support;
            } else {
                self.error = "This Windows profile cannot open the saved device credential.".into();
            }
        }
    }
    pub fn running(&self) -> bool {
        self.job.is_some()
    }
    pub fn poll(&mut self) -> bool {
        let Some(job) = &self.job else { return false };
        let result = match job.try_recv() {
            Ok(v) => v,
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(_) => Err(anyhow::anyhow!("Sign-in stopped. Try again.")),
        };
        self.job = None;
        self.confirm = false;
        let local = std::mem::take(&mut self.forget);
        match result {
            Ok(()) => {
                self.error.clear();
                if local {
                    self.error="This PC is disconnected locally. Revoke its old link in the previous Hub console.".into();
                    self.origin.clear();
                    self.user.clear();
                    self.tenant.clear();
                }
                true
            }
            Err(e) => {
                self.error = e.to_string();
                false
            }
        }
    }
    fn start(&mut self) {
        let (tx, rx) = mpsc::channel();
        self.error.clear();
        self.job = Some(rx);
        let password = std::mem::take(&mut self.password);
        let host = self.host;
        let signout = self.linked;
        let forget = self.forget;
        let mut url = self.origin.trim().to_owned();
        if !url.contains("://") {
            url = format!("https://{url}");
        }
        let (user, name) = (self.user.trim().to_owned(), self.name.trim().to_owned());
        std::thread::spawn(move || {
            let r = (|| -> Result<()> {
                let file = path(host).context("Windows profile unavailable")?;
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                if signout && forget {
                    return Client::forget_team(&file);
                }
                if signout {
                    return rt.block_on(Client::team_logout(&file)).context("Cannot reach the Hub to sign out. Reconnect or revoke this computer in the console.");
                }
                let _ = crate::join_ui::profile_dir()?;
                rt.block_on(Client::team_login(
                    file.parent().context("Profile unavailable")?,
                    &url,
                    "",
                    &user,
                    if host { "host" } else { "full" },
                    &name,
                    &password,
                ))?;
                Ok(())
            })();
            let _ = tx.send(r);
        });
    }
    pub fn show(&mut self, ui: &mut egui::Ui, locked: bool) {
        if !self.error.is_empty() {
            ui.colored_label(ui.visuals().warn_fg_color, &self.error);
        }
        if self.running() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Contacting your Hub…");
            });
            ui.ctx().request_repaint_after(Duration::from_millis(120));
            return;
        }
        if self.linked {
            ui.strong(format!("{}   /   {}", self.tenant, self.user));
            ui.label(format!(
                "This computer   ·   {}",
                aegis_lan::display_id(&self.support)
            ));
            ui.hyperlink_to("Manage computers in your browser", &self.origin);
            if locked {
                ui.small("End the current session or stop sharing to sign out.");
                return;
            }
            if self.forget {
                ui.label("Disconnect here without contacting the Hub? It will keep the old device entry until its administrator revokes it.");
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Disconnect locally").clicked() {
                        self.start();
                    }
                    if ui.button("Cancel").clicked() {
                        self.forget = false;
                    }
                });
            } else if self.confirm {
                ui.label("Remove this PC from the directory and sign out?");
                ui.horizontal(|ui| {
                    if ui.button("Sign out and unlink").clicked() {
                        self.start()
                    }
                    if ui.button("Cancel").clicked() {
                        self.confirm = false;
                    }
                });
            } else {
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button("Sign out…").clicked() {
                        self.confirm = true;
                    }
                    if ui.small_button("Forget this PC…").clicked() {
                        self.forget = true;
                    }
                });
            }
            return;
        }
        ui.strong("Sign in to your Hub");
        ui.small("Use the address and account provided by your organization.");
        let field = |ui: &mut egui::Ui, title: &str, value: &mut String, hint: &str| {
            ui.label(title);
            ui.add(
                egui::TextEdit::singleline(value)
                    .hint_text(hint)
                    .desired_width(f32::INFINITY),
            );
        };
        field(ui, "Hub address", &mut self.origin, "support.example.com");
        ui.small("Your username and password identify the company automatically.");
        field(ui, "Username", &mut self.user, "Your username");
        ui.label("Password");
        let response = ui.add(
            egui::TextEdit::singleline(&mut *self.password)
                .password(true)
                .desired_width(f32::INFINITY),
        );
        crate::forget_secret_history(&response);
        field(ui, "Computer name", &mut self.name, "Office-PC");
        let username = self.user.trim();
        let user_ok = valid_name(username)
            || username
                .split_once('@')
                .is_some_and(|(u, t)| valid_name(u) && valid_name(t));
        let valid = user_ok && valid_name(self.name.trim());
        if (!username.is_empty() && !user_ok)
            || (!self.name.is_empty() && !valid_name(self.name.trim()))
        {
            ui.small("Use 1–64 letters, digits, dots, hyphens or underscores. Begin with a letter or digit.");
        }
        ui.add_space(6.);
        if ui
            .add_enabled(
                valid && !locked && !self.password.is_empty() && !self.origin.trim().is_empty(),
                egui::Button::new("Sign in and link this PC")
                    .min_size(egui::vec2(ui.available_width(), 34.)),
            )
            .clicked()
        {
            self.start();
        }
        ui.small("Linking lists this PC in your company directory. Check Security for sharing on launch. Attended requests need your approval.");
    }
}
