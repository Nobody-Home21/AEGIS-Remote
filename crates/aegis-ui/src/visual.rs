//! Small resolution-independent graphics for the native egui controls.
use super::{egui, Palette};
use egui::{vec2, Color32, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Ui};

/// Bundle the same fonts on every Windows installation, including offline PCs.
/// Keep the original fallback chains for scripts and symbols outside Inter.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    for (name, source) in [
        (
            "Inter",
            include_bytes!("../assets/inter/Inter_400Regular.ttf").as_slice(),
        ),
        (
            "Inter Bold",
            include_bytes!("../assets/inter/Inter_700Bold.ttf").as_slice(),
        ),
    ] {
        fonts.font_data.insert(
            name.into(),
            std::sync::Arc::new(egui::FontData::from_static(source)),
        );
    }
    let normal = fonts
        .families
        .entry(egui::FontFamily::Proportional)
        .or_default();
    normal.insert(0, "Inter".into());
    let mut bold = normal.clone();
    bold.insert(0, "Inter Bold".into());
    fonts
        .families
        .insert(egui::FontFamily::Name("Heading".into()), bold);
    ctx.set_fonts(fonts);
}

pub fn heading(ui: &Ui, text: &str, size: f32) -> RichText {
    let family = egui::FontFamily::Name("Heading".into());
    let label = RichText::new(text).size(size);
    if ui.fonts(|f| f.families().contains(&family)) {
        label.family(family)
    } else {
        label.strong()
    }
}

#[derive(Clone, Copy)]
pub enum Symbol {
    Connect,
    Screen,
    Favorite,
    Clock,
    Pulse,
    Lock,
    Identity,
}

pub fn emblem(ui: &mut Ui) {
    let (r, _) = ui.allocate_exact_size(vec2(38.0, 38.0), Sense::hover());
    let painter = ui.painter();
    let c = r.center();
    let at = |x, y| c + vec2(x, y);
    painter.rect_filled(r, 11, Color32::from_rgb(49, 90, 222));
    painter.line(
        vec![
            at(-10.0, 8.0),
            at(-1.0, -10.0),
            at(1.0, -10.0),
            at(10.0, 8.0),
        ],
        Stroke::new(3.5, Color32::WHITE),
    );
    painter.line_segment(
        [at(-3.0, 4.0), at(4.0, 4.0)],
        Stroke::new(3.5, Color32::from_rgb(74, 229, 199)),
    );
}

pub(super) fn symbol(ui: &Ui, c: Pos2, col: Color32, which: Symbol) {
    let painter = ui.painter();
    let at = |x, y| c + vec2(x, y);
    let stroke = Stroke::new(1.65, col);
    let line = |xy: &[(f32, f32)]| {
        painter.line(xy.iter().map(|&(x, y)| at(x, y)).collect(), stroke);
    };
    match which {
        Symbol::Connect => {
            line(&[(-8., -4.), (7., -4.), (3., -8.)]);
            line(&[(7., -4.), (3., 0.)]);
            line(&[(8., 4.), (-7., 4.), (-3., 8.)]);
            line(&[(-7., 4.), (-3., 0.)]);
        }
        Symbol::Screen => {
            painter.rect_stroke(
                Rect::from_min_max(at(-9., -7.), at(9., 5.)),
                3,
                stroke,
                StrokeKind::Inside,
            );
            line(&[(0., 5.), (0., 8.)]);
            line(&[(-4., 8.), (4., 8.)]);
        }
        Symbol::Favorite => line(&[
            (0., -9.),
            (3., -3.),
            (9., -2.),
            (5., 2.),
            (6., 8.),
            (0., 5.),
            (-6., 8.),
            (-5., 2.),
            (-9., -2.),
            (-3., -3.),
            (0., -9.),
        ]),
        Symbol::Clock => {
            painter.circle_stroke(c, 8., stroke);
            line(&[(0., -5.), (0., 0.), (4., 2.)]);
        }
        Symbol::Pulse => line(&[
            (-9., 0.),
            (-5., 0.),
            (-2., -7.),
            (2., 7.),
            (5., 0.),
            (9., 0.),
        ]),
        Symbol::Lock => {
            painter.rect_stroke(
                Rect::from_min_max(at(-7., -1.), at(7., 9.)),
                2,
                stroke,
                StrokeKind::Inside,
            );
            line(&[
                (-4., -1.),
                (-4., -6.),
                (-2., -8.),
                (2., -8.),
                (4., -6.),
                (4., -1.),
            ]);
            line(&[(0., 3.), (0., 5.)]);
        }
        Symbol::Identity => {
            painter.circle_stroke(at(0., -5.), 3.5, stroke);
            line(&[
                (-7., 8.),
                (-7., 5.),
                (-4., 2.),
                (4., 2.),
                (7., 5.),
                (7., 8.),
            ]);
        }
    }
}

pub fn nav(ui: &mut Ui, p: Palette, icon: Symbol, name: &str, selected: bool) -> egui::Response {
    let color = if selected { p.accent } else { p.ink };
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 42.), Sense::click());
    let fill = if selected {
        p.accent_surface
    } else if response.hovered() || response.has_focus() {
        p.elevated
    } else {
        p.surface
    };
    ui.painter().rect_filled(rect, 8, fill);
    if selected {
        ui.painter().rect_filled(
            Rect::from_center_size(rect.left_center() + vec2(2., 0.), vec2(3., 22.)),
            2,
            p.accent,
        );
    }
    if response.has_focus() {
        ui.painter()
            .rect_stroke(rect, 8, Stroke::new(1., p.accent), StrokeKind::Inside);
    }
    symbol(ui, rect.left_center() + vec2(20., 0.), color, icon);
    let label = ui.painter().text(
        rect.left_center() + vec2(39., 0.),
        egui::Align2::LEFT_CENTER,
        name,
        egui::FontId::proportional(13.5),
        color,
    );
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, selected, name));
    let response = if label.right() > rect.right() {
        response.on_hover_text(name)
    } else {
        response
    };
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn title(ui: &mut Ui, p: Palette, icon: Symbol, title: &str) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(vec2(36., 36.), Sense::hover());
        ui.painter().rect_filled(r, 10, p.accent_surface);
        symbol(ui, r.center(), p.accent, icon);
        ui.label(heading(ui, title, 18.).color(p.ink));
    });
}

pub fn action(ui: &mut Ui, p: Palette, title: &str, enabled: bool) -> egui::Response {
    let (bg, fg) = if enabled {
        (p.brand, Color32::WHITE)
    } else {
        (p.border, p.ink)
    };
    let response = ui.add_enabled(
        enabled,
        egui::Button::new(heading(ui, title, 14.).color(fg))
            .min_size(vec2(ui.available_width(), 41.))
            .fill(bg)
            .stroke(Stroke::NONE)
            .corner_radius(9),
    );
    if response.hovered() && enabled {
        ui.painter().rect_stroke(
            response.rect,
            9,
            Stroke::new(2., p.accent),
            StrokeKind::Inside,
        );
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

#[cfg(any(windows, test))]
pub fn stop(ui: &mut Ui, name: &str) -> bool {
    ui.add(
        egui::Button::new(RichText::new(name).color(Color32::WHITE).strong())
            .fill(Color32::from_rgb(179, 46, 65))
            .corner_radius(8),
    )
    .clicked()
}

pub fn status(ui: &mut Ui, color: Color32, label: &str) -> egui::Response {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.;
        let (r, _) = ui.allocate_exact_size(vec2(9., 9.), Sense::hover());
        ui.painter().circle_filled(r.center(), 3.7, color);
        ui.label(RichText::new(label).color(color).size(13.).strong());
    })
    .response
}

/// A pair of physical screens and a shield for the first-run panel.
pub fn paired_devices(ui: &mut Ui, p: Palette) {
    let (r, _) = ui.allocate_exact_size(vec2(122., 64.), Sense::hover());
    let c = r.center();
    let a = |x, y| c + vec2(x, y);
    let painter = ui.painter();
    for x in [-33., 33.] {
        let screen = Rect::from_center_size(a(x, -3.), vec2(51., 34.));
        painter.rect_filled(screen.translate(vec2(2., 3.)), 6, p.border);
        painter.rect_filled(screen, 5, p.surface);
        painter.rect_stroke(screen, 5, Stroke::new(1.65, p.accent), StrokeKind::Inside);
        painter.rect_filled(screen.shrink(5.), 2, p.accent_surface);
        painter.line_segment([a(x, 14.), a(x, 19.)], Stroke::new(2., p.accent));
        painter.line_segment([a(x - 9., 20.), a(x + 9., 20.)], Stroke::new(2., p.accent));
    }
    symbol(ui, a(-33., -3.), p.accent, Symbol::Connect);
    symbol(ui, a(33., -3.), p.accent, Symbol::Identity);
    painter.circle_filled(a(0., 3.), 16., p.surface);
    painter.circle_filled(a(0., 3.), 13.5, p.brand);
    painter.line(
        vec![a(-6., 3.), a(-1., 8.), a(7., -2.)],
        Stroke::new(2.3, Color32::WHITE),
    );
}

#[cfg(windows)]
pub(super) fn address_card(ui: &mut Ui, p: Palette, label: &str, id: &str, ip: &str) {
    egui::Frame::new()
        .fill(p.accent_surface)
        .corner_radius(11)
        .inner_margin(14)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 5.;
            ui.horizontal_wrapped(|ui| {
                ui.label(heading(ui, label, 11.).color(p.accent));
                if ui.small_button("Copy ID").clicked() {
                    ui.ctx().copy_text(id.to_owned());
                }
            });
            let size = if ui.available_width() < 268. {
                18.
            } else {
                23.
            };
            ui.label(
                RichText::new(id)
                    .monospace()
                    .size(size)
                    .strong()
                    .color(p.ink),
            );
            ui.label(
                RichText::new(format!("Private address   {ip}"))
                    .size(12.5)
                    .color(p.muted),
            );
        });
}
