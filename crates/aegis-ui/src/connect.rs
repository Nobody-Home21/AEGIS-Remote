//! Local address suggestions. Choosing an entry only fills in the address.
//! A new invitation, fingerprint comparison and one-time code are still required.
use super::{egui, normalize_saved_target, visual, Device, DeviceLibrary, Palette};
use egui::{vec2, Color32, RichText, Stroke, Ui};

#[derive(Default)]
pub(super) struct Matches {
    last: String,
    choices: Vec<usize>,
}
impl Matches {
    pub fn clear(&mut self) {
        self.last.clear();
        self.choices.clear()
    }
    fn refresh(&mut self, devices: &DeviceLibrary, query: &str) {
        let query = query.trim();
        if self.last == query {
            return;
        }
        self.clear();
        if query.chars().count() < 2 || query.len() > 100 || aegis_lan::parse_target(query).is_ok()
        {
            return;
        }
        self.last.push_str(query);
        let normalized = query.to_lowercase();
        let terms: Vec<_> = normalized.split_whitespace().collect();
        let mut best: Vec<((u8, bool, usize), usize)> = Vec::with_capacity(4);
        for (i, item) in devices.0.iter().enumerate() {
            let name = item.name.to_lowercase();
            let group = item.group.to_lowercase();
            let addr = normalize_saved_target(&item.endpoint);
            if !terms
                .iter()
                .all(|t| name.contains(t) || group.contains(t) || addr.contains(t))
                || aegis_lan::parse_target(&addr).is_err()
            {
                continue;
            }
            let score = if name == normalized {
                0
            } else if name.starts_with(&normalized) || addr.starts_with(&normalized) {
                1
            } else {
                2
            };
            let rank = (score, !item.favorite, i);
            let at = best.partition_point(|(a, _)| *a < rank);
            if at < 3 {
                best.insert(at, (rank, i));
                best.truncate(3);
            }
        }
        self.choices.extend(best.into_iter().map(|(_, i)| i))
    }
    pub fn show(
        &mut self,
        ui: &mut Ui,
        p: Palette,
        devices: &DeviceLibrary,
        query: &str,
    ) -> (bool, Option<String>) {
        self.refresh(devices, query);
        if self.choices.is_empty() {
            return (false, None);
        }
        let mut chosen = None;
        egui::Frame::new()
            .fill(p.elevated)
            .corner_radius(9)
            .inner_margin(10)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                crate::eyebrow(ui, p, "SAVED COMPUTERS");
                for &i in &self.choices {
                    if let Some(item) = devices.0.get(i) {
                        if row(ui, p, item) {
                            chosen = Some(item.endpoint.clone())
                        }
                    }
                }
                ui.small("Choose a computer to fill in its address.");
            });
        (true, chosen)
    }
}
fn row(ui: &mut Ui, p: Palette, item: &Device) -> bool {
    let address = normalize_saved_target(&item.endpoint);
    let detail = if item.group.trim().is_empty() {
        address
    } else {
        format!("{}   ·   {}", address, item.group)
    };
    let label = if item.favorite {
        format!("★  {}", item.name)
    } else {
        item.name.clone()
    };
    let w = ui.available_width();
    let btn = egui::Button::new(
        egui::RichText::new(format!("{label}\n{detail}"))
            .size(13.)
            .color(p.ink),
    )
    .min_size(vec2(w, 44.))
    .corner_radius(7)
    .fill(p.surface)
    .stroke(Stroke::new(1., p.border));
    ui.add(btn)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}
pub(super) fn steps(ui: &mut Ui, p: Palette, stage: usize) {
    let width = ui.available_width();
    if width < 240. {
        return;
    }
    let (rect, _) = ui.allocate_exact_size(vec2(width, 32.), egui::Sense::hover());
    let painter = ui.painter();
    let part = width / 3.;
    for (i, caption) in ["Find", "Verify", "Join"].iter().enumerate() {
        let c = rect.left_center() + vec2(12. + part * i as f32, 0.);
        let active = i <= stage;
        painter.circle_filled(c, 10., if active { p.brand } else { p.border });
        painter.text(
            c,
            egui::Align2::CENTER_CENTER,
            if i < stage {
                "✓".into()
            } else {
                (i + 1).to_string()
            },
            egui::FontId::proportional(12.),
            if active { Color32::WHITE } else { p.ink },
        );
        let end = painter.text(
            c + vec2(17., 0.),
            egui::Align2::LEFT_CENTER,
            *caption,
            egui::FontId::proportional(13.),
            if active { p.accent } else { p.muted },
        );
        if i < 2 && part > 85. {
            painter.line_segment(
                [end.right_center() + vec2(8., 0.), c + vec2(part - 18., 0.)],
                Stroke::new(1.5, if i < stage { p.accent } else { p.border }),
            );
        }
    }
}

pub(super) fn fingerprint(text: &str) -> String {
    if text.len() != 20 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return text.to_string();
    }
    (0..20)
        .step_by(4)
        .map(|n| &text[n..n + 4])
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn guide(ui: &mut Ui, p: Palette) {
    egui::Frame::new().fill(p.elevated).corner_radius(10).inner_margin(egui::Margin::symmetric(14,10)).show(ui,|ui|{
        ui.set_min_width(ui.available_width());
        ui.spacing_mut().item_spacing.y=5.;
        ui.label(visual::heading(ui,"You choose what’s visible",15.).color(p.ink));
        ui.label(RichText::new("Preview one display or select an area. You can pause or stop sharing at any time.").size(13.).color(p.muted));
        ui.label(RichText::new("One attempt   ·   10 minutes to join").size(12.5).color(p.accent).strong());
    });
}
pub(super) fn code_progress(ui: &mut Ui, p: Palette, text: &str) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    let n = trimmed
        .bytes()
        .filter(|b| !matches!(*b, b' ' | b'-'))
        .count();
    let (message, color) = if !trimmed
        .bytes()
        .all(|b| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789 -".contains(&b.to_ascii_uppercase()))
    {
        (
            "Use the code from Show code. It never includes I, O, 0 or 1.".to_string(),
            p.caution,
        )
    } else if n < 16 {
        (format!("{n} of 16 characters"), p.muted)
    } else if aegis_lan::valid_code_format(trimmed) {
        ("16 characters entered. Ready to submit.".into(), p.positive)
    } else {
        (
            "Enter 16 characters, optionally in four groups of four.".into(),
            p.caution,
        )
    };
    ui.label(RichText::new(message).color(color).size(13.));
}
#[cfg(test)]
mod tests {
    use super::*;
    fn device(name: &str, group: &str, addr: &str, favorite: bool) -> Device {
        Device {
            id: name.into(),
            name: name.into(),
            group: group.into(),
            favorite,
            endpoint: addr.into(),
            notes: "ConfidentialNotes".into(),
        }
    }
    #[test]
    fn saved_search_prefers_exact_names_then_favorites_and_never_reads_notes() {
        let data = DeviceLibrary(vec![
            device("Desk 5", "West", "10.0.0.5", false),
            device("Desk 2", "East", "10.0.0.2:34922", true),
            device("Desk", "West", "10.0.0.1", false),
            device("Desk 3", "East", "127.0.0.1:9000", true),
            device("Desk 8", "South", "10.0.0.8", false),
        ]);
        let mut found = Matches::default();
        found.refresh(&data, "Desk");
        assert_eq!(found.choices, vec![2, 1, 0]);
        found.refresh(&data, "eAsT desk");
        assert_eq!(found.choices, vec![1]);
        found.refresh(&data, "10.0.0.");
        assert_eq!(found.choices, vec![1, 0, 2]);
        for x in [
            "",
            "D",
            "10.0.0.2",
            "confidentialnotes",
            "1234 5678 1234 5678",
        ] {
            found.refresh(&data, x);
            assert!(found.choices.is_empty());
        }
    }
    #[test]
    fn fingerprint_groups_preserve_every_character() {
        let raw = "19BA95B01BA58473C5F2";
        assert_eq!(fingerprint(raw), "19BA 95B0 1BA5 8473 C5F2");
        assert_eq!(fingerprint(raw).replace(' ', ""), raw);
        assert_eq!(fingerprint("£bad"), "£bad");
    }
}
