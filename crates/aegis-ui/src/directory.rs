//! Full's directory uses verified Hub data only. Local address-book entries
//! stay in Saved contacts, with their own editing and grouping controls.
use super::{egui, eyebrow, pane, visual, AegisApp, Palette, SettingsSection, Symbol, View};
use egui::{vec2, Align, Align2, Color32, FontId, Layout, RichText, Vec2};
#[derive(Default)]
pub(super) struct Directory {
    pub(super) rows: Vec<Computer>,
    pub(super) tenant: String,
    pub(super) user: String,
    pub(super) own: String,
    pub(super) issue: String,
    pub(super) saved: bool,
    pub(super) query: String,
    pub(super) selected: String,
    pub(super) copied: Option<(String, f64)>,
    pub(super) availability: usize,
    pub(super) partner: String,
    pub(super) hub: bool,
}
pub(super) struct Computer {
    pub(super) name: String,
    pub(super) id: String,
    pub(super) edition: String,
    pub(super) personal: bool,
    pub(super) otp: bool,
    pub(super) ready: bool,
    pub(super) online: bool,
    pub(super) busy: bool,
}
impl Computer {
    fn label(&self, own: &str, p: Palette) -> (&'static str, Color32) {
        if self.id == own {
            ("This PC", p.accent)
        } else if self.busy {
            ("Busy", p.caution)
        } else if self.ready {
            ("Ready", p.positive)
        } else if self.online {
            ("Online", p.accent)
        } else {
            ("Offline", p.muted)
        }
    }
    fn available(&self, own: &str) -> bool {
        self.ready && !self.busy && self.id != own
    }
}
// Match the console artwork with vector primitives at the actual display scale.
fn directory_monitor(ui: &mut egui::Ui) {
    let (stage, _) = ui.allocate_exact_size(vec2(ui.available_width(), 88.), egui::Sense::hover());
    let center = stage.center() - vec2(0., 6.);
    let paint = ui.painter();
    let rgb = Color32::from_rgb;
    for (dy, w, h, r, color) in [
        (36., 18., 12., 1, rgb(147, 169, 196)),
        (42., 46., 4., 2, rgb(124, 146, 171)),
        (0., 121., 70., 6, rgb(21, 41, 72)),
    ] {
        paint.rect_filled(
            egui::Rect::from_center_size(center + vec2(0., dy), vec2(w, h)),
            r,
            color,
        );
    }
    let inner = egui::Rect::from_center_size(center, vec2(113., 62.));
    let cp = paint.with_clip_rect(inner.intersect(ui.clip_rect()));
    let mut mesh = egui::Mesh::default();
    for (pt, tint) in [
        (inner.left_top(), rgb(36, 98, 206)),
        (inner.right_top(), rgb(63, 166, 231)),
        (inner.left_bottom(), rgb(126, 224, 245)),
        (inner.right_bottom(), rgb(255, 242, 191)),
    ] {
        mesh.colored_vertex(pt, tint);
    }
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(1, 3, 2);
    cp.add(egui::Shape::mesh(mesh));
    cp.circle_filled(center + vec2(20., -10.), 9., rgb(255, 250, 215));
    let triangle = |points: [(f32, f32); 3], color| {
        cp.add(egui::Shape::convex_polygon(
            points
                .into_iter()
                .map(|(x, y)| center + vec2(x, y))
                .collect(),
            color,
            egui::Stroke::NONE,
        ));
    };
    let far = rgb(82, 158, 232);
    triangle([(-80., 32.), (-23., -10.), (42., 32.)], far);
    triangle([(-12., 32.), (39., -6.), (89., 32.)], far);
    triangle([(-35., -1.), (-23., -10.), (-13., -3.)], rgb(232, 249, 250));
    triangle([(28., 2.), (39., -6.), (47., 0.)], rgb(232, 249, 250));
    triangle([(-60., -14.), (38., 32.), (-60., 32.)], rgb(46, 94, 203));
    triangle([(-40., 32.), (58., -2.), (58., 32.)], rgb(34, 67, 153));
    triangle([(-60., 1.), (34., 32.), (-60., 32.)], rgb(24, 47, 119));
    triangle([(-31., 32.), (58., 11.), (58., 32.)], rgb(17, 125, 180));
    triangle([(-4., 32.), (58., 19.), (58., 32.)], rgb(19, 189, 187));
}
fn hint(ui: &mut egui::Ui, p: Palette, text: impl Into<String>) {
    ui.label(RichText::new(text).size(13.).color(p.muted));
}
fn compact(ui: &mut egui::Ui, text: &str, active: bool) -> egui::Response {
    ui.add(
        egui::Button::new(text)
            .selected(active)
            .min_size(vec2(0., 32.))
            .corner_radius(7),
    )
}
fn field(
    ui: &mut egui::Ui,
    p: Palette,
    value: &mut String,
    id: &str,
    hint: &str,
    width: f32,
) -> egui::Response {
    egui::Frame::new()
        .inner_margin(egui::Margin::symmetric(11, 0))
        .corner_radius(8)
        .fill(p.surface)
        .stroke(egui::Stroke::new(1., p.border))
        .show(ui, |ui| {
            ui.visuals_mut().override_text_color = Some(p.ink);
            ui.visuals_mut().weak_text_color = Some(p.muted);
            ui.add_sized(
                [width - 24., 36.],
                egui::TextEdit::singleline(value)
                    .char_limit(80)
                    .id_salt(id)
                    .frame(egui::Frame::NONE)
                    .text_color(p.ink)
                    .align(Align2::LEFT_CENTER)
                    .hint_text(hint),
            )
        })
        .inner
}
fn quick_button(ui: &mut egui::Ui, title: &str, active: bool) -> bool {
    ui.add(
        egui::Button::new(RichText::new(title).color(Color32::WHITE).size(13.5))
            .fill(if active {
                Color32::from_rgb(43, 96, 222)
            } else {
                Color32::from_rgb(34, 58, 94)
            })
            .stroke(egui::Stroke::NONE)
            .corner_radius(7)
            .min_size(vec2(0., 35.)),
    )
    .clicked()
}
impl AegisApp {
    pub(super) fn show_computers(&mut self) {
        #[cfg(windows)]
        if self.resident.viewer
            && self
                .hub_console
                .as_ref()
                .is_some_and(super::hub_ui::Console::busy)
        {
            self.message = "Finish or cancel the current request first.".into();
            return;
        }
        #[cfg(windows)]
        if self
            .lan_share
            .as_ref()
            .is_some_and(|s| matches!(s.status(), super::lan_ui::ShareStatus::Connected))
        {
            self.open_support(true, String::new());
            return;
        }
        self.view = View::Devices;
        self.selected = None;
        self.selected_group = None;
        self.directory.saved = false;
        self.directory.availability = 0;
        self.directory.query.clear();
        self.show_settings = false;
    }
    fn account_page(&mut self) {
        self.settings_section = SettingsSection::Account;
        self.show_settings = true;
        self.settings_draft = None;
    }
    pub(super) fn start_partner(&mut self, hub: bool, id: String) {
        #[cfg(windows)]
        {
            if self.resident.viewer {
                if self
                    .hub_console
                    .as_ref()
                    .is_some_and(super::hub_ui::Console::busy)
                {
                    self.message = "Finish or cancel the current request first.".into();
                    return;
                }
                self.directory.hub = hub;
                self.directory.partner.clone_from(&id);
                zeroize::Zeroize::zeroize(&mut self.hub_code);
                self.managed_route = hub;
                if hub {
                    self.hub_target = id;
                } else {
                    self.select_lan_target(&id);
                }
                self.view = View::Remote;
            } else {
                self.open_support(hub, id);
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (hub, id);
            self.message = "Open the web desk or Windows Full for live control.".into();
        }
    }
    pub(super) fn desktop_bar(&mut self, ui: &mut egui::Ui, p: Palette) {
        let width = ui.available_width();
        let narrow = width < 800.;
        ui.spacing_mut().item_spacing.x = 6.;
        ui.spacing_mut().button_padding = vec2(11., 6.);
        ui.horizontal_centered(|ui| {
            visual::emblem(ui);
            if !narrow {
                ui.add_space(4.);
                ui.label(visual::heading(ui, "AEGIS", 19.).color(Color32::WHITE));
                if width > 1060. {
                    ui.label(
                        RichText::new("Remote")
                            .size(18.)
                            .color(Color32::from_rgb(168, 192, 232)),
                    );
                }
                ui.add_space(12.);
            }
            if quick_button(ui, if self.directory.hub { "Hub" } else { "LAN" }, false) {
                self.directory.hub = !self.directory.hub;
            }
            let reserve = if width > 1080. {
                425.
            } else if narrow {
                275.
            } else {
                351.
            };
            let w = (ui.available_width() - reserve).clamp(126., 405.);
            let edit = field(
                ui,
                p,
                &mut self.directory.partner,
                "partner_id",
                if self.directory.hub {
                    "Enter partner ID"
                } else {
                    "LAN ID or address"
                },
                w,
            );
            if quick_button(ui, "Connect", true)
                || (edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            {
                if self.directory.partner.trim().is_empty() {
                    edit.request_focus();
                } else {
                    self.start_partner(
                        self.directory.hub,
                        self.directory.partner.trim().to_string(),
                    );
                }
            }
            if self.view != View::Devices
                && quick_button(
                    ui,
                    if narrow { "PCs" } else { "Computers" },
                    self.view == View::Devices,
                )
            {
                self.show_computers();
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                #[cfg(windows)]
                if (self.lan_share.is_some()
                    || self
                        .hub_console
                        .as_ref()
                        .is_some_and(super::hub_ui::Console::armed))
                    && visual::stop(ui, if width > 920. { "Stop sharing" } else { "Stop" })
                {
                    self.end_sharing("Sharing stopped on this computer".into());
                }
                if quick_button(ui, "Settings", false) {
                    if self.settings_read_only {
                        if let Ok(latest) = aegis_common::read_settings() {
                            self.settings = latest;
                            self.settings_read_only = false;
                        }
                    }
                    self.show_settings = true;
                    self.settings_section = SettingsSection::General;
                    self.settings_draft = None;
                }
                if ui.available_width() > 88.
                    && quick_button(
                        ui,
                        if self.directory.user.is_empty() {
                            "Sign in"
                        } else {
                            "Account"
                        },
                        false,
                    )
                {
                    self.account_page();
                }
                if ui.available_width() > 82.
                    && !self.has_live_session()
                    && quick_button(ui, "Ctrl+K", false)
                {
                    self.quick_actions = true;
                    self.quick_query.clear();
                }
            });
        });
    }
    pub(super) fn directory_tabs(&mut self, ui: &mut egui::Ui, p: Palette) {
        ui.horizontal_wrapped(|ui| {
            ui.label(visual::heading(ui, "Computers", 26.).color(p.ink));
            ui.add_space(12.);
            if compact(ui, "Hub directory", !self.directory.saved).clicked() {
                self.show_computers();
            }
            if compact(ui, "Saved contacts", self.directory.saved).clicked() {
                self.directory.saved = true;
                self.selected = None;
                self.selected_group = None;
            }
        });
        ui.add_space(11.);
    }
    pub(super) fn directory_page(&mut self, ui: &mut egui::Ui, p: Palette) {
        let mut connect = None;
        let mut account = false;
        let d = &mut self.directory;
        let own = &d.own;
        let width = ui.available_width();
        let tall = ui
            .available_height()
            .min(ui.ctx().content_rect().height() - 180.)
            .max(310.);
        let split = width >= 554.;
        let small = width < 660. || ui.ctx().content_rect().height() < 580.;
        let left = if split {
            (width * 0.586).min(width - if small { 251. } else { 290. })
        } else {
            width
        };
        let list_height = if split {
            tall
        } else {
            (tall * 0.53).clamp(240., 375.)
        };
        let count = d.rows.iter().filter(|r| r.available(own)).count();
        let title = if d.tenant.is_empty() {
            "Your workspace".to_string()
        } else {
            d.tenant.clone()
        };
        let mut list = |ui: &mut egui::Ui| {
            pane(p).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.set_min_height((list_height - 40.).max(180.));
                if !small {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::Label::new(visual::heading(ui, &title, 17.).color(p.ink))
                                .truncate(),
                        )
                        .on_hover_text(&title);
                        hint(
                            ui,
                            p,
                            format!("{} computers   ·   {count} ready", d.rows.len()),
                        );
                    });
                }
                let w = ui.available_width();
                let search = field(
                    ui,
                    p,
                    &mut d.query,
                    "directory_search",
                    "Search name or support ID",
                    w,
                )
                .on_hover_text(
                    "Find a computer   Ctrl+F  ·  ↑ ↓ to select  ·  Page Up / Down to jump",
                );
                if ui.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::F)) {
                    search.request_focus();
                }
                let previous_filter = d.availability;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.;
                    let all = if w > 365. { "All computers" } else { "All" };
                    for (kind, label) in [all, "Ready", "Busy", "Offline"].into_iter().enumerate() {
                        if compact(ui, label, d.availability == kind).clicked() {
                            d.availability = kind;
                        }
                    }
                });
                ui.separator();
                let q = d.query.trim().to_lowercase();
                let id = q.replace([' ', '-'], "");
                let matches: Vec<_> = d
                    .rows
                    .iter()
                    .filter(|r| {
                        (match d.availability {
                            1 => r.available(own),
                            2 => r.busy && r.id != *own,
                            3 => !r.busy && !r.ready && !r.online && r.id != *own,
                            _ => true,
                        }) && (q.is_empty()
                            || r.name.to_lowercase().contains(&q)
                            || (!id.is_empty() && r.id.contains(&id)))
                    })
                    .collect();
                if !matches.iter().any(|r| r.id == d.selected) {
                    d.selected = matches.first().map_or_else(String::new, |r| r.id.clone());
                }
                let mut scroll_to = if search.changed() || previous_filter != d.availability {
                    let index = matches.iter().position(|r| r.id == d.selected).unwrap_or(0);
                    Some(index.saturating_sub(1) as f32 * 62.)
                } else {
                    None
                };
                if !matches.is_empty() && search.has_focus() {
                    let step: isize = ui.input(|i| {
                        if i.key_pressed(egui::Key::PageDown) {
                            return 5;
                        }
                        if i.key_pressed(egui::Key::PageUp) {
                            return -5;
                        }
                        if i.key_pressed(egui::Key::ArrowDown) {
                            1
                        } else if i.key_pressed(egui::Key::ArrowUp) {
                            -1
                        } else {
                            0
                        }
                    });
                    if step != 0 {
                        let i = matches.iter().position(|r| r.id == d.selected).unwrap_or(0);
                        let next = i.saturating_add_signed(step).min(matches.len() - 1);
                        d.selected.clone_from(&matches[next].id);
                        scroll_to = Some((next.saturating_sub(1) as f32) * 62.);
                    }
                }
                if matches.is_empty() {
                    ui.add_space(12.);
                    if !d.issue.is_empty() {
                        hint(ui, p, &d.issue);
                    } else if !q.is_empty() || d.availability != 0 {
                        hint(ui, p, "No matching computers.");
                        if ui.link("Clear filters").clicked() {
                            d.availability = 0;
                            d.query.clear();
                        }
                    } else if d.tenant.is_empty() {
                        hint(ui, p, "Sign in to see your company’s computers.");
                        if visual::action(ui, p, "Sign in to the Hub", true).clicked() {
                            account = true;
                        }
                    } else {
                        hint(
                            ui,
                            p,
                            "No linked computers yet. Sign in on a PC using Full or Host.",
                        );
                    }
                } else {
                    ui.spacing_mut().item_spacing.y = 3.;
                    let mut list = egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .id_salt("hub_directory_rows");
                    if let Some(offset) = scroll_to {
                        list = list.vertical_scroll_offset(offset);
                    }
                    list.max_height((list_height - if small { 139. } else { 181. }).max(96.))
                        .show_rows(ui, 59., matches.len(), |ui, range| {
                            for r in &matches[range] {
                                let (rect, resp) = ui.allocate_exact_size(
                                    vec2(ui.available_width(), 59.),
                                    egui::Sense::click(),
                                );
                                let selected = r.id == d.selected;
                                let (status, col) = r.label(own, p);
                                let at = rect.left_center();
                                let bg = if selected {
                                    p.accent_surface
                                } else if resp.hovered() || resp.has_focus() {
                                    p.elevated
                                } else {
                                    p.surface
                                };
                                ui.painter().rect_filled(rect, 8, bg);
                                if selected {
                                    ui.painter().rect_filled(
                                        egui::Rect::from_center_size(
                                            at + vec2(1.5, 0.),
                                            vec2(3., 31.),
                                        ),
                                        2,
                                        p.accent,
                                    );
                                }
                                if resp.has_focus() {
                                    ui.painter().rect_stroke(
                                        rect,
                                        8,
                                        egui::Stroke::new(1., p.accent),
                                        egui::StrokeKind::Inside,
                                    );
                                }
                                ui.painter().rect_filled(
                                    egui::Rect::from_center_size(
                                        at + vec2(23., 0.),
                                        vec2(30., 30.),
                                    ),
                                    8,
                                    if selected { p.accent } else { p.accent_surface },
                                );
                                visual::symbol(
                                    ui,
                                    at + vec2(23., 0.),
                                    if selected { p.surface } else { p.muted },
                                    Symbol::Screen,
                                );
                                let mut clip = rect;
                                clip.min.x += 43.;
                                clip.max.x -= 80.;
                                let px =
                                    ui.painter().with_clip_rect(clip.intersect(ui.clip_rect()));
                                px.text(
                                    at + vec2(43., -10.),
                                    Align2::LEFT_CENTER,
                                    &r.name,
                                    FontId::proportional(14.5),
                                    p.ink,
                                );
                                px.text(
                                    at + vec2(43., 10.),
                                    Align2::LEFT_CENTER,
                                    aegis_lan::display_id(&r.id),
                                    FontId::proportional(12.),
                                    p.muted,
                                );
                                let badge = rect.right_center() - vec2(13., 0.);
                                let chip = egui::Rect::from_center_size(
                                    rect.right_center() - vec2(40., 0.),
                                    vec2(69., 25.),
                                );
                                ui.painter().rect_filled(chip, 12, col.gamma_multiply(0.09));
                                let text = ui.painter().text(
                                    badge,
                                    Align2::RIGHT_CENTER,
                                    status,
                                    FontId::proportional(12.),
                                    col,
                                );
                                ui.painter().circle_filled(
                                    text.left_center() - vec2(8., 0.),
                                    3.4,
                                    col,
                                );
                                resp.widget_info(|| {
                                    egui::WidgetInfo::selected(
                                        egui::Role::Button,
                                        true,
                                        selected,
                                        format!(
                                            "{} · {} · {}",
                                            r.name,
                                            status,
                                            aegis_lan::display_id(&r.id)
                                        ),
                                    )
                                });
                                let resp = resp.on_hover_text(format!(
                                    "{} · {}\n{} · {}",
                                    r.name,
                                    status,
                                    r.edition,
                                    aegis_lan::display_id(&r.id)
                                ));
                                if resp.clicked() {
                                    d.selected.clone_from(&r.id)
                                }
                                if resp.double_clicked() && r.available(own) {
                                    connect = Some(r.id.clone())
                                }
                                resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                            }
                        });
                }
            });
        };
        let start = ui.cursor().min;
        ui.allocate_ui_with_layout(
            Vec2::new(left, list_height),
            Layout::top_down(Align::Min),
            |ui| list(ui),
        );
        let (origin, rw) = if split {
            (start + vec2(left + 16., 0.), width - left - 16.)
        } else {
            (ui.cursor().min, width)
        };
        let rect = egui::Rect::from_min_size(origin, vec2(rw, tall));
        ui.scope_builder(egui::UiBuilder::new().max_rect(rect).layout(Layout::top_down(Align::Min)),|ui|{
            pane(p).show(ui,|ui|{
                ui.set_min_width(ui.available_width());
                if let Some(r)=d.rows.iter().find(|r|r.id==d.selected){
                    if !small && ui.ctx().content_rect().height()>=670.{
                        eyebrow(ui,p,"SELECTED COMPUTER");
                        directory_monitor(ui);
                        ui.add_space(8.);
                    }
                    let (label,color)=r.label(own,p);
                    ui.horizontal(|ui|{
                        let (rect,_)=ui.allocate_exact_size(vec2(42.,42.),egui::Sense::hover());
                        ui.painter().rect_filled(rect,11,p.accent_surface);
                        visual::symbol(ui,rect.center(),p.accent,Symbol::Screen);
                        ui.vertical(|ui|{
                            ui.add(egui::Label::new(visual::heading(ui,&r.name,18.).color(p.ink)).truncate()).on_hover_text(&r.name);
                            visual::status(ui,color,label);
                        });
                    });
                    if !small{ui.add_space(7.);}ui.separator();
                    eyebrow(ui,p,"PARTNER ID");
                    ui.horizontal_wrapped(|ui|{
                        ui.label(visual::heading(ui,&aegis_lan::display_id(&r.id),if small{13.}else{15.}).color(p.ink));
                        let now=ui.input(|i|i.time);
                        let done=d.copied.as_ref().is_some_and(|(id,end)|id==&r.id&&*end>now);
                        if ui.link(if done{"Copied"}else{"Copy"}).on_hover_text("Copy this partner ID").clicked(){
                            ui.ctx().copy_text(r.id.clone());
                            d.copied=Some((r.id.clone(),now+2.));
                            ui.ctx().request_repaint_after(std::time::Duration::from_secs(2));
                        }
                    });
                    if !small {
                         ui.horizontal_wrapped(|ui|{
                          hint(ui,p,format!("AEGIS {}",r.edition));
                          if r.id!=*own && r.available(own) && r.personal{
                           ui.label(RichText::new(" ·  Personal access").size(12.).color(p.muted));
                          }
                         });
                         ui.add_space(7.);
                        }
                    if r.id==*own{
                        hint(ui,p,"You are using this computer. Manage who can reach it from the account settings.");
                        if visual::action(ui,p,"Manage this PC",true).clicked(){account=true;}
                    }else{
                        if visual::action(ui,p,"Review connection",r.available(own)).clicked(){connect=Some(r.id.clone())}
                        hint(ui,p,if r.busy{"This PC is in another session."}else if !r.online && !r.ready{"This computer is offline. Ask its owner to reconnect to the Hub."}else if !r.ready{"Online. Ask the owner to start sharing on this computer."}else if r.personal&&r.otp{"Personal password or one-time code. Choose in the support window."}else if r.personal{"Use the personal password set on this computer."}else{"The person at this computer approves access."});
                    }
                }else{
                    visual::title(ui,p,Symbol::Connect,"Connect by ID");
                    hint(ui,p,"Enter a partner ID in the top bar to request access. The owner chooses whether to accept.");
                    ui.add_space(12.);ui.separator();ui.add_space(6.);
                    if ui.link("Account settings").clicked(){account=true;}
                }
            });
            if !d.user.is_empty() && !split{
                ui.add_space(9.);
                hint(ui,p,format!("Signed in as {}",d.user));
            }
        });
        if let Some(id) = connect {
            self.start_partner(true, id);
        }
        if account {
            self.account_page();
        }
    }
    pub(super) fn outbound_card(&mut self, ui: &mut egui::Ui, p: Palette) {
        pane(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_height(275.);
            visual::title(ui, p, Symbol::Connect, "Control another computer");
            ui.add_space(6.);
            ui.horizontal_wrapped(|ui| {
                if compact(ui, "Hub", self.directory.hub).clicked() {
                    self.directory.hub = true;
                }
                if compact(ui, "Direct LAN", !self.directory.hub).clicked() {
                    self.directory.hub = false;
                }
            });
            let w = ui.available_width();
            let edit = field(
                ui,
                p,
                &mut self.directory.partner,
                "home_target",
                if self.directory.hub {
                    "Partner ID"
                } else {
                    "Private address or LAN ID"
                },
                w,
            );
            let entered = !self.directory.partner.trim().is_empty();
            if visual::action(ui, p, "Connect", entered).clicked()
                || (entered && edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            {
                self.start_partner(
                    self.directory.hub,
                    self.directory.partner.trim().to_string(),
                );
            }
            ui.add_space(5.);
            let n = self
                .directory
                .rows
                .iter()
                .filter(|r| r.available(&self.directory.own))
                .count();
            if ui
                .link(format!("Browse computers    ·    {n} ready"))
                .clicked()
            {
                self.show_computers();
            }
            hint(ui, p, "Each connection opens in its own window.");
        });
    }
}
