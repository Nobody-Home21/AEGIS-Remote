//! Metadata-only inventory. Never substitute the primary for a missing choice.
use super::{egui, visual, Palette};
use aegis_host_engine::display::Display;
use std::{
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};

type Inventory = Result<Vec<Display>, &'static str>;
#[derive(Default)]
pub struct Displays {
    entries: Vec<Display>,
    current: Option<Display>,
    queried: bool,
    initial: bool,
    pending: Option<(Receiver<Inventory>, Instant)>,
    error: Option<&'static str>,
}
fn inventory() -> Inventory {
    #[cfg(windows)]
    {
        aegis_host_engine::windows::displays()
            .map_err(|_| "Cannot read the display layout. Check the local console and refresh.")
    }
    #[cfg(not(windows))]
    Err("Display selection needs a Windows console.")
}

fn restore<T: PartialEq + Copy>(entries: &[T], old: Option<T>, first: bool) -> Option<T> {
    if first {
        entries.first().copied()
    } else {
        old.filter(|e| entries.contains(e))
    }
}
impl Displays {
    pub fn current(&self) -> Option<Display> {
        self.current.filter(|d| {
            self.pending.is_none() && self.error.is_none() && d.layout.validate().is_ok()
        })
    }
    fn refresh(&mut self) {
        if self.pending.is_some() {
            return;
        }
        self.initial = !self.queried;
        self.queried = true;
        self.error = None;
        let (tx, rx) = mpsc::sync_channel(1);
        if std::thread::Builder::new()
            .name("aegis-monitor-list".into())
            .spawn(move || {
                let _ = tx.send(inventory());
            })
            .is_err()
        {
            self.error = Some("Could not start the display check. Try Refresh.");
            return;
        }
        self.pending = Some((rx, Instant::now()));
    }
    fn poll(&mut self) -> bool {
        let Some((rx, start)) = &self.pending else {
            return false;
        };
        let answer = match rx.try_recv() {
            Ok(v) => v,
            Err(mpsc::TryRecvError::Empty) if start.elapsed() < Duration::from_secs(6) => {
                return false
            }
            _ => Err("Display check timed out. Try Refresh."),
        };
        self.pending = None;
        match answer {
            Ok(entries) if !entries.is_empty() => {
                self.current = restore(&entries, self.current, self.initial);
                self.entries = entries;
            }
            Ok(_) => self.error = Some("No local display was found."),
            Err(e) => self.error = Some(e),
        }
        true
    }
    fn card(&self, ui: &mut egui::Ui, d: Display, width: f32, p: Palette) -> bool {
        let selected = self.current == Some(d);
        let [w, h] = d.layout.size;
        let [x, y] = d.layout.origin;
        let title = format!("Display {}", d.layout.monitor);
        let caption = if d.primary {
            "Primary"
        } else if x < 0 {
            "Left"
        } else if x > 0 {
            "Right"
        } else if y < 0 {
            "Above"
        } else {
            "Below"
        };
        let ok = d.layout.validate().is_ok();
        let fill = if selected {
            p.accent_surface
        } else {
            p.surface
        };
        let response = ui.add_enabled(
            ok,
            egui::Button::new("")
                .min_size(egui::vec2(width, 75.))
                .fill(fill)
                .stroke(egui::Stroke::new(
                    if selected { 1.5 } else { 1. },
                    if selected { p.accent } else { p.border },
                ))
                .corner_radius(10),
        );
        let r = response.rect;
        let c = if selected { p.accent } else { p.muted };
        let pen = ui.painter();
        let size = if w >= h {
            egui::vec2(32., 21.)
        } else {
            egui::vec2(20., 30.)
        };
        let center = r.left_center() + egui::vec2(29., -2.);
        let icon = egui::Rect::from_center_size(center, size);
        pen.rect_stroke(icon, 3, egui::Stroke::new(1.5, c), egui::StrokeKind::Inside);
        pen.line_segment(
            [
                icon.center_bottom(),
                icon.center_bottom() + egui::vec2(0., 4.),
            ],
            egui::Stroke::new(1.5, c),
        );
        pen.line_segment(
            [
                icon.center_bottom() + egui::vec2(-6., 4.),
                icon.center_bottom() + egui::vec2(6., 4.),
            ],
            egui::Stroke::new(1.5, c),
        );
        pen.text(
            center,
            egui::Align2::CENTER_CENTER,
            d.layout.monitor.to_string(),
            egui::FontId::proportional(12.),
            c,
        );
        let left = r.left_center() + egui::vec2(55., 0.);
        pen.text(
            left - egui::vec2(0., 18.),
            egui::Align2::LEFT_CENTER,
            &title,
            egui::FontId::proportional(14.),
            p.ink,
        );
        pen.text(
            left,
            egui::Align2::LEFT_CENTER,
            format!("{w} × {h}"),
            egui::FontId::proportional(12.),
            p.muted,
        );
        pen.text(
            left + egui::vec2(0., 17.),
            egui::Align2::LEFT_CENTER,
            if ok { caption } else { "Unsupported" },
            egui::FontId::proportional(12.),
            c,
        );
        if selected && width > 166. {
            let dot = r.right_top() + egui::vec2(-17., 18.);
            pen.circle_filled(dot, 8., p.accent);
            pen.line_segment(
                [dot + egui::vec2(-3.5, 0.), dot + egui::vec2(-1., 3.)],
                egui::Stroke::new(1.7, egui::Color32::WHITE),
            );
            pen.line_segment(
                [dot + egui::vec2(-1., 3.), dot + egui::vec2(4., -3.)],
                egui::Stroke::new(1.7, egui::Color32::WHITE),
            );
        }
        response.widget_info(|| {
            egui::WidgetInfo::selected(egui::Role::RadioButton, ok, selected, d.title())
        });
        response
            .on_disabled_hover_text("Choose a display up to 8,294,400 pixels and 7680 × 4320.")
            .on_hover_text(format!("{}\nDesktop position ({x}, {y})", d.title()))
            .clicked()
    }
    pub fn show(&mut self, ui: &mut egui::Ui, p: Palette) -> bool {
        if !self.queried && cfg!(windows) {
            self.refresh()
        }
        let mut changed = self.poll();
        ui.horizontal_wrapped(|ui| {
            ui.label(visual::heading(ui, "Display to share", 14.).color(p.ink));
            if ui
                .add_enabled(
                    cfg!(windows) && self.pending.is_none(),
                    egui::Button::new("Refresh").small(),
                )
                .clicked()
            {
                self.refresh();
                changed = true;
            }
        });
        if let Some(e) = self.error {
            ui.colored_label(p.caution, e);
        } else if self.pending.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Reading display settings…");
            });
            ui.ctx().request_repaint_after(Duration::from_millis(80));
        } else if self.entries.is_empty() {
            ui.small("Displays are listed on Windows.");
        } else {
            let mut select = None;
            if self.entries.len() <= 4 {
                let space = ui.spacing().item_spacing.x;
                let cols = if self.entries.len() > 1 && ui.available_width() > 320. {
                    2
                } else {
                    1
                };
                let width =
                    ((ui.available_width() - space * (cols as f32 - 1.)) / cols as f32).floor();
                for row in self.entries.chunks(cols) {
                    ui.horizontal(|ui| {
                        for &d in row {
                            if self.card(ui, d, width, p) {
                                select = Some(d)
                            }
                        }
                    });
                }
            } else {
                egui::ComboBox::from_id_salt("share_monitor")
                    .width(ui.available_width())
                    .selected_text(
                        self.current
                            .map_or_else(|| "Choose a display".to_owned(), Display::title),
                    )
                    .show_ui(ui, |ui| {
                        for &d in &self.entries {
                            ui.add_enabled_ui(d.layout.validate().is_ok(), |ui| {
                                if ui
                                    .selectable_label(self.current == Some(d), d.title())
                                    .clicked()
                                {
                                    select = Some(d)
                                }
                            });
                        }
                    });
            }
            if let Some(d) = select {
                if self.current != Some(d) {
                    changed = true
                }
                self.current = Some(d);
            }
            if self.current().is_none() {
                ui.colored_label(p.caution, "Choose a supported display to continue.");
            }
        }
        changed
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_implicit_switch_when_previous_display_disappears() {
        assert_eq!(restore(&[2, 1], None, true), Some(2));
        assert_eq!(restore(&[2, 1], Some(1), false), Some(1));
        assert_eq!(restore(&[2], Some(1), false), None);
        assert_eq!(restore(&[9], None, false), None);
    }
    #[test]
    fn disconnected_or_slow_inventory_fails_closed() {
        let (tx, rx) = mpsc::sync_channel(1);
        let mut screens = Displays {
            pending: Some((rx, Instant::now() - Duration::from_secs(7))),
            ..Default::default()
        };
        assert!(screens.poll());
        assert!(screens.current().is_none() && screens.error.is_some());
        assert!(tx.send(Ok(vec![])).is_err());
    }
}
