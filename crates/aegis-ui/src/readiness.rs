//! Client-side engineering diagnostics. The channel test uses synthetic pixels
//! and loopback only. No test contacts a remote computer or issues a click.
use super::{eyebrow, palette, visual, AegisApp, Edition, Symbol};
use eframe::egui::{self, RichText};
use std::{sync::mpsc, time::Duration};

#[derive(Default)]
pub(super) struct Check {
    pub open: bool,
    copied: bool,
    route: Option<bool>,
    pending: Option<mpsc::Receiver<Result<Duration, String>>>,
    result: Option<Result<Duration, String>>,
}
impl Check {
    fn start(&mut self) {
        if self.pending.is_some() {
            return;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.copied = false;
        self.route = None;
        self.result = None;
        self.pending = Some(rx);
        if std::thread::Builder::new()
            .name("aegis-readiness".into())
            .spawn(move || {
                let _ =
                    tx.send(aegis_attended::check_local_transport().map_err(|err| err.to_string()));
            })
            .is_err()
        {
            self.pending = None;
            self.result = Some(Err("Could not start the test worker".into()));
        }
    }
    fn poll(&mut self) {
        if let Some(rx) = &self.pending {
            self.result = Some(match rx.try_recv() {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => {
                    Err("Test worker stopped. Try again.".into())
                }
            });
            self.route = Some(aegis_lan::choose_private_interface().is_ok());
            self.pending = None;
        }
    }
    pub fn launch(&mut self) {
        self.open = true;
        self.start();
    }
}
impl AegisApp {
    pub(super) fn onboarding(&mut self, ui: &mut egui::Ui, p: super::Palette) {
        let passed = matches!(self.transport_test.result, Some(Ok(_)));
        let compact = ui.available_width() < 820.;
        let title = if passed {
            "Local connection verified"
        } else {
            "Set up your first session"
        };
        let hint = if passed {
            "Enable attended access, then find or share an invitation."
        } else {
            "Test the encrypted connection without sharing your screen."
        };
        let text = |ui: &mut egui::Ui| {
            ui.spacing_mut().item_spacing.y = 4.;
            ui.label(visual::heading(ui, title, 17.).color(p.ink));
            ui.label(RichText::new(hint).color(p.muted).size(13.5));
        };
        let mut controls = |ui: &mut egui::Ui| {
            ui.horizontal_wrapped(|ui| {
                let check = if passed { "Test again" } else { "Test this PC" };
                if ui
                    .add(
                        egui::Button::new(RichText::new(check).color(p.ink))
                            .fill(p.surface)
                            .corner_radius(8),
                    )
                    .clicked()
                {
                    self.transport_test.launch();
                }
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("Set up access")
                                .color(egui::Color32::WHITE)
                                .strong(),
                        )
                        .fill(p.brand)
                        .corner_radius(8),
                    )
                    .clicked()
                {
                    self.configure_sharing();
                }
            });
        };
        egui::Frame::new()
            .fill(p.accent_surface)
            .inner_margin(egui::Margin::symmetric(19, 10))
            .corner_radius(14)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if compact {
                    text(ui);
                    controls(ui);
                } else {
                    ui.horizontal(|ui| {
                        if ui.available_width() > 770. {
                            visual::paired_devices(ui, p);
                            ui.add_space(5.);
                        }
                        ui.allocate_ui_with_layout(
                            egui::vec2((ui.available_width() - 260.).max(290.), 52.),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.add_space(4.);
                                text(ui);
                            },
                        );
                        controls(ui);
                    });
                }
            });
    }
    pub(super) fn check_dialog(&mut self, ctx: &egui::Context) {
        self.transport_test.poll();
        if !self.transport_test.open {
            return;
        }
        let p = palette(self.settings.dark_theme);
        let mut open = true;
        let mut setup = false;
        let mut done = false;
        egui::Window::new("Test this PC").open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER,egui::Vec2::ZERO)
            .collapsible(false).resizable(false)
            .default_width((ctx.content_rect().width()-80.).clamp(250.,515.))
            .show(ctx,|ui|{
                egui::ScrollArea::vertical().max_height((ctx.content_rect().height()-122.).max(190.)).show(ui,|ui|{
                    eyebrow(ui,p,"LOCAL DIAGNOSTICS");
                    visual::title(ui,p,Symbol::Pulse,"Connection check");
                    ui.label(RichText::new("A test picture travels through an encrypted connection inside this PC. Your screen stays private.").color(p.muted));
                    ui.separator();
                    if let Some(result)=&self.transport_test.result{
                        match result {
                            Ok(elapsed)=>{
                                visual::status(ui,p.positive,"Encrypted round trip passed");
                                ui.label(format!("Pairing, separate screen regions, refresh, chat, a paused file handoff and resume passed in {} ms.",elapsed.as_millis()));
                            }
                            Err(message)=>{
                                visual::status(ui,p.caution,"Local connection check failed");
                                ui.label(message);
                                ui.label("Confirm this PC allows local loopback connections and try again.");
                            }
                        }
                    }else{
                        ui.horizontal(|ui|{ui.spinner();ui.label("Testing an encrypted connection…");});
                        ctx.request_repaint_after(Duration::from_millis(75));
                    }
                    ui.separator();
                    if let Some(route)=self.transport_test.route{
                        visual::status(ui,if route{p.positive}else{p.caution},if route{"Private network route detected"}else{"No default private IPv4 route"});
                        if !route{ui.label("Check your LAN or choose Network adapter before you share.");}
                    }
                    if self.edition!=Edition::QuickSupport{
                        visual::status(ui,self.service_color(),self.service_text());
                        if self.health.is_none(){
                            ui.label("The local service provides diagnostics. Check the installation if it stays offline.");
                        }
                        if self.settings.allow_attended_lan{visual::status(ui,p.positive,"Attended sessions enabled");}
                        else{
                            visual::status(ui,p.caution,"Attended sessions are off");
                            if ui.link("Open security preferences").clicked(){setup=true;}
                        }
                    }else{ui.label("Quick Support runs without a service and shares in view-only mode.");}
                    ui.label(RichText::new("The network check reads the local route. Use two PCs to confirm reachability and check the picture.").color(p.muted).size(13.));
                    #[cfg(windows)]
                    if ui.add_enabled(self.capture_preflight.is_none() && !self.has_live_session(),egui::Button::new("Test local screen capture")).on_hover_text("Capture once on this PC. No screen data is saved or transmitted.").clicked(){self.host_start_capture_probe();done=true;}
                    if self.transport_test.result.is_some() && ui.link(if self.transport_test.copied{"Summary copied"}else{"Copy test summary"}).clicked(){
                        let mode=match self.edition{Edition::Desktop=>"Full",Edition::Host=>"Host",Edition::QuickSupport=>"Quick Support"};
                        let result=if matches!(self.transport_test.result,Some(Ok(_))){"PASS"}else{"FAIL"};
                        let service=if self.edition==Edition::QuickSupport{"Not required"}else{self.service_text()};
                        let route=if self.transport_test.route==Some(true){"found"}else{"not found"};
                        ui.ctx().copy_text(format!("AEGIS M66 / {mode} / Local pairing and transfer {result} / Private route {route} / Diagnostics {service} / Real screen and two-PC connection unverified"));
                        self.transport_test.copied=true;
                    }
                });
                ui.horizontal_wrapped(|ui|{
                    if ui.add_enabled(self.transport_test.pending.is_none(),egui::Button::new("Run again")).clicked(){self.transport_test.start();}
                    if ui.button("Done").clicked(){done=true}
                });
            });
        self.transport_test.open = open && !done && !setup;
        if setup {
            self.configure_sharing();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ready_dialog_runs_outside_the_event_loop_and_closes() {
        let mut check = Check::default();
        check.launch();
        check.launch();
        let end = std::time::Instant::now() + Duration::from_secs(12);
        while check.pending.is_some() && std::time::Instant::now() < end {
            check.poll();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(check.result.as_ref().is_some_and(Result::is_ok));
        let mut app = AegisApp::new(Edition::QuickSupport, false);
        app.transport_test = check;
        let ctx = egui::Context::default();
        for _ in 0..2 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(480., 440.),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| app.render(ui));
            output.textures_delta.clear();
        }
        assert!(app.transport_test.open);
        app.transport_test.open = false;
        assert!(app.transport_test.pending.is_none());
    }
}
