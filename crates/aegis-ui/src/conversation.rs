//! Shared in-call chat and local consent controls. Nothing is written to the profile.
use super::{eyebrow, pane, visual, Palette};
use aegis_attended::{Conversation, StopSignal};
use eframe::egui::{self, RichText};
use std::collections::VecDeque;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

#[derive(Default)]
pub struct Chat {
    messages: VecDeque<(bool, Zeroizing<String>)>,
    draft: String,
    error: Option<&'static str>,
    pub unread: usize,
    pub(super) files: super::handoff::Files,
    copied_until: Option<std::time::Instant>,
}
impl Drop for Chat {
    fn drop(&mut self) {
        self.draft.zeroize();
    }
}
impl Chat {
    fn append(&mut self, mine: bool, text: Zeroizing<String>) {
        if self.messages.len() >= 48 {
            self.messages.pop_front();
        }
        self.messages.push_back((mine, text));
        if !mine {
            self.unread = self.unread.saturating_add(1);
        }
    }
    pub fn poll(&mut self, wire: &Conversation) {
        while let Some(text) = wire.take() {
            self.append(false, text);
        }
    }
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        p: Palette,
        wire: &Conversation,
        peer: &str,
        allow_files: bool,
    ) {
        self.poll(wire);
        if allow_files {
            self.files.tabs(ui, wire, self.unread);
        }
        if allow_files && self.files.selected {
            self.files.show(ui, p, wire);
            return;
        }
        self.unread = 0;
        let height = (ui.available_height() - 128.).max(66.);
        ui.horizontal_wrapped(|ui| {
            ui.strong("Session chat");
            if wire.pending() > 0 {
                ui.small("Sending…");
            }
            if self
                .copied_until
                .is_some_and(|end| std::time::Instant::now() < end)
            {
                ui.small("Text copied on this PC");
            } else {
                ui.small(RichText::new("Clears on disconnect").color(p.muted));
            }
        });
        ui.separator();
        egui::ScrollArea::vertical()
            .id_salt("live_notes")
            .stick_to_bottom(true)
            .max_height(height)
            .min_scrolled_height(height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if self.messages.is_empty() {
                    ui.add_space(8.);
                    ui.label(
                        RichText::new(
                            "Send a short message here. Keep passwords and pairing codes private.",
                        )
                        .color(p.muted),
                    );
                }
                for (mine, text) in &self.messages {
                    egui::Frame::new()
                        .fill(if *mine { p.accent_surface } else { p.elevated })
                        .inner_margin(9)
                        .corner_radius(8)
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal_wrapped(|ui|{
                                ui.label(RichText::new(if *mine { "You" } else { peer })
                                    .color(if *mine { p.accent } else { p.muted })
                                    .size(12.).strong());
                                if !*mine && ui.small_button("Copy text").on_hover_text("Copy this message to your local clipboard. It may remain after disconnect.").clicked(){
                                    ui.ctx().copy_text(text.to_string());
                                    self.copied_until=Some(std::time::Instant::now()+Duration::from_secs(2));
                                }
                            });
                            ui.add(
                                egui::Label::new(
                                    RichText::new(text.as_str()).size(14.).color(p.ink),
                                )
                                .wrap()
                                .selectable(false),
                            );
                        });
                    ui.add_space(3.);
                }
            });
        ui.add_space(5.);
        let edit = ui.add(
            egui::TextEdit::singleline(&mut self.draft)
                .char_limit(240)
                .hint_text("Write a message")
                .desired_width(f32::INFINITY)
                .margin(egui::Margin::symmetric(9, 7)),
        );
        let enabled = !self.draft.trim().is_empty() && wire.enabled();
        let mut send =
            enabled && edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.horizontal(|ui| {
            send |= ui
                .add_enabled(
                    enabled,
                    egui::Button::new(RichText::new("Send").strong().color(egui::Color32::WHITE))
                        .fill(p.brand)
                        .min_size(egui::vec2(76., 30.)),
                )
                .clicked();
            ui.small(format!("{} / 240", self.draft.chars().count()));
        });
        if send {
            match wire.send(self.draft.trim()) {
                Ok(()) => {
                    self.append(true, Zeroizing::new(self.draft.trim().to_owned()));
                    self.draft.zeroize();
                    self.error = None;
                    edit.request_focus();
                }
                Err(reason) => self.error = Some(reason),
            }
        }
        if let Some(problem) = self.error {
            ui.colored_label(p.caution, problem);
        }
    }
}

pub fn clock(duration: Duration) -> String {
    let seconds = duration.as_secs_f64().ceil() as u64;
    format!("{}:{:02}", seconds / 60, seconds % 60)
}
pub fn host_session(
    root: &mut egui::Ui,
    p: Palette,
    stop: &StopSignal,
    chat: &mut Chat,
    control: bool,
    area: Option<aegis_host_engine::region::Selection>,
    display: &str,
) -> bool {
    let mut finish = false;
    let wire = stop.conversation();
    let paused = stop.is_paused();
    let pointer = control && !stop.pointer_removed();
    let time = stop.elapsed();
    root.ctx().request_repaint_after(Duration::from_millis(100));
    egui::Panel::top("active_sharing")
        .frame(egui::Frame::new().fill(p.surface).inner_margin(14))
        .show(root, |ui| {
            ui.horizontal(|ui| {
                visual::emblem(ui);
                ui.strong("AEGIS Remote");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    finish = visual::stop(ui, "STOP sharing");
                    ui.label(
                        RichText::new(format!("{} elapsed", clock(time)))
                            .monospace()
                            .color(if stop.remaining().is_some_and(|d| d.as_secs() < 30) {
                                p.caution
                            } else {
                                p.muted
                            }),
                    );
                });
            });
        });
    egui::CentralPanel::default().frame(egui::Frame::new().fill(p.background).inner_margin(15)).show(root,|ui|{
        let status=|ui:&mut egui::Ui|{
            pane(p).show(ui,|ui|{
                ui.set_min_width(ui.available_width());
                ui.label(visual::heading(ui,display,14.).color(p.accent));
                if let Some(a)=area{
                    let [x,y,w,h]=a.rect();
                    eyebrow(ui,p,&format!("FIXED AREA   ·   {w} × {h}   ·   ({x}, {y})"));
                }else{eyebrow(ui,p,"ENTIRE DISPLAY");}
                ui.label(RichText::new(if paused{"Sharing paused"}else if area.is_some(){"Sharing selected area"}else{"Sharing your screen"}).size(23.).strong().color(if paused{p.caution}else{p.ink}));
                visual::status(ui,if paused{p.caution}else{p.positive},
                    if paused{"No new images or clicks"}else if pointer&&stop.web_control(){"Mouse and keyboard approved"}else if pointer{"Pointer clicks approved"}else{"View only"});
                if area.is_some(){ui.small("Keep private windows outside this rectangle. Stop sharing to select a new area.");}
                ui.add_space(8.);
                if wire.enabled() && visual::action(ui,p,if paused{"Resume view only"}else{"Pause screen sharing"},true).clicked(){
                    if paused{stop.resume_view_only()}else{stop.pause_sharing()}
                }
                if pointer {
                    if ui.button("Remove input access").clicked(){stop.remove_pointer();}
                    ui.label(RichText::new("Pausing also removes input access for this session.").size(13.).color(p.caution));
                }
                if stop.is_web_session(){visual::status(ui,p.accent,if stop.is_personal(){"Personal password"}else if stop.is_preapproved(){"Unattended · preauthorized"}else{"Encrypted Web session"});ui.small(if wire.exchange()&&stop.is_personal(){"Automatic file delivery is on. Check Downloads / AEGIS Inbox."}else if wire.exchange(){"Open Files & clipboard to review offers or send text. Pause before handling private information."}else{"Stop sharing to end access."});}else if wire.supports_tools() && !paused{
                    let mut permitted=wire.local_browser();
                    if ui.checkbox(&mut permitted,"Allow browser view on helper PC").changed(){wire.set_browser(permitted);}
                    if permitted && wire.peer_browser(){visual::status(ui,p.accent,"Helper browser is open");}
                    else{ui.small("A local browser tab can show this session with the same permissions. Pause to close it.");}
                }
                if !wire.enabled(){
                    ui.small("Chat and pause need a compatible viewer. Use Stop to end sharing.");
                }else if paused && stop.is_web_session(){ui.small("Chat remains available during pause.");}else if paused{
                    ui.small("Chat and file handoff are available. Save files before resuming.");
                }else{
                    ui.small("Pause before opening private information. Already sent images cannot be recalled.");
                }
            });
        };
        let mut messages=|ui:&mut egui::Ui|{
            pane(p).show(ui,|ui|{
                ui.set_min_width(ui.available_width());
                chat.show(ui,p,&wire,if stop.is_personal(){"Personal session"}else if stop.is_preapproved(){"Enrolled technician"}else if stop.is_web_session(){"Web client"}else{"Helper"},!stop.is_web_session()||wire.exchange());
            });
        };
        if ui.available_width()>=690. && wire.enabled() {
            ui.columns(2,|columns|{
                egui::ScrollArea::vertical().id_salt("host_permission_scroll").show(&mut columns[0],|ui|status(ui));
                messages(&mut columns[1]);
            });
        } else {
            egui::ScrollArea::vertical().id_salt("host_sharing_scroll").show(ui,|ui|{
                status(ui);
                if wire.enabled(){ui.add_space(10.);messages(ui);}
            });
        }
    });
    finish
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_controls_draw_at_minimum_and_wide_layouts() {
        let stop = StopSignal::default();
        let mut chat = Chat::default();
        for (width, height) in [(480., 440.), (1050., 720.)] {
            let ctx = egui::Context::default();
            for dark in [false, true] {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, height),
                    )),
                    ..Default::default()
                };
                let mut output = ctx.run_ui(input, |ui| {
                    assert!(!host_session(
                        ui,
                        crate::palette(dark),
                        &stop,
                        &mut chat,
                        true,
                        None,
                        "Display 1 · Primary · 1920 × 1080"
                    ))
                });
                output.textures_delta.clear();
                stop.pause_sharing();
            }
        }
        assert_eq!(clock(Duration::from_millis(60100)), "1:01");
        assert_eq!(clock(Duration::ZERO), "0:00");
        for i in 0..100 {
            chat.append(false, Zeroizing::new(i.to_string()));
        }
        assert_eq!(chat.messages.len(), 48);
        assert_eq!(chat.unread, 100);
    }
}
