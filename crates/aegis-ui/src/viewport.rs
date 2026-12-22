//! All navigation is local. Only deliberate clicks inside visible picture
//! pixels may reach the already-authorized session. The overview never can.
use super::egui::{self, Color32, Pos2, Rect, Stroke, StrokeKind, Ui, Vec2};
const LEVELS: [f32; 10] = [0.125, 0.25, 0.5, 0.75, 1., 1.25, 1.5, 2., 2.5, 3.];

pub struct Camera {
    fixed: Option<f32>, // physical pixels per remote pixel
    zoom: f32,
    center: Vec2, // normalized source coordinates
    pan: bool,
    show_map: bool,
    pressed: Option<(Rect, Rect)>,
    in_map: bool,
}
impl Default for Camera {
    fn default() -> Self {
        Self {
            fixed: None,
            zoom: 1.,
            center: Vec2::splat(0.5),
            pan: false,
            show_map: true,
            pressed: None,
            in_map: false,
        }
    }
}
fn unit(rect: Rect, pos: Pos2) -> Vec2 {
    ((pos - rect.min) / rect.size()).clamp(Vec2::ZERO, Vec2::splat(1.))
}
fn pixel(clip: Rect, rect: Rect, pos: Pos2, [w, h]: [usize; 2]) -> Option<(i32, i32)> {
    if w == 0
        || h == 0
        || !pos.is_finite()
        || !rect.is_finite()
        || !rect.is_positive()
        || !clip.contains(pos)
        || !rect.contains(pos)
        || pos.x >= rect.right()
        || pos.y >= rect.bottom()
    {
        return None;
    }
    let at = unit(rect, pos);
    Some((
        ((at.x * w as f32) as usize).min(w - 1) as i32,
        ((at.y * h as f32) as usize).min(h - 1) as i32,
    ))
}
impl Camera {
    pub fn image_changed(&mut self) {
        self.pressed = None;
    }
    pub fn reset(&mut self) {
        *self = Self {
            show_map: self.show_map,
            pan: self.pan,
            ..Self::default()
        };
    }
    fn change(&mut self, next: f32) {
        self.fixed = Some(next.clamp(LEVELS[0], 3.));
        self.pressed = None;
    }
    fn step(&mut self, up: bool) {
        let z = self.fixed.unwrap_or(self.zoom);
        if up {
            if let Some(v) = LEVELS.iter().find(|&&v| v > z + 0.001) {
                self.change(*v)
            }
        } else if let Some(v) = LEVELS.iter().rev().find(|&&v| v < z - 0.001) {
            self.change(*v)
        } else {
            self.reset()
        }
    }
    pub fn toolbar(&mut self, ui: &mut Ui, pointer: bool) {
        if ui.selectable_label(self.fixed.is_none(), "Fit").clicked() {
            self.reset()
        }
        if ui
            .selectable_label(self.fixed == Some(1.), "Actual size")
            .clicked()
        {
            self.change(1.)
        }
        if ui.button("−").on_hover_text("Zoom out").clicked() {
            self.step(false)
        }
        ui.monospace(format!("{:.0}%", self.fixed.unwrap_or(self.zoom) * 100.));
        if ui
            .add_enabled(self.fixed.unwrap_or(self.zoom) < 3., egui::Button::new("+"))
            .on_hover_text("Zoom in")
            .clicked()
        {
            self.step(true)
        }
        if self.fixed.is_some() {
            ui.toggle_value(&mut self.show_map, "Map")
                .on_hover_text("Show the draggable overview when zoomed in.");
        }
        if pointer
            && ui
                .toggle_value(&mut self.pan, "Pan")
                .on_hover_text("Drag the picture without sending clicks.")
                .changed()
        {
            self.pressed = None;
        }
    }
    fn place(&mut self, clip: Rect, raw: Vec2, dpi: f32) -> Rect {
        self.zoom = self
            .fixed
            .unwrap_or_else(|| ((clip.size() / raw).min_elem() * dpi).min(3.));
        let size = raw * (self.zoom / dpi);
        let margin = (clip.size() / size * 0.5).min(Vec2::splat(0.5));
        self.center = self.center.clamp(margin, Vec2::splat(1.) - margin);
        Rect::from_min_size(clip.center() - size * self.center, size)
    }
    fn map(&self, clip: Rect, image: Rect) -> Option<Rect> {
        if !self.show_map
            || clip.width() < 380.
            || clip.height() < 220.
            || (image.width() <= clip.width() + 0.5 && image.height() <= clip.height() + 0.5)
        {
            return None;
        }
        let size = image.size() * (egui::vec2(145., 93.) / image.size()).min_elem();
        if size.min_elem() < 12. {
            return None;
        }
        Some(Rect::from_min_max(
            clip.max - size - Vec2::splat(15.),
            clip.max - Vec2::splat(15.),
        ))
    }
    pub fn draw(
        &mut self,
        ui: &mut Ui,
        texture: &egui::TextureHandle,
        approved: bool,
    ) -> Option<(i32, i32, bool)> {
        let clip = ui.available_rect_before_wrap().intersect(ui.clip_rect());
        if !clip.is_finite() || clip.width() < 4. || clip.height() < 4. {
            self.pressed = None;
            return None;
        }
        let dpi = ui.ctx().pixels_per_point();
        let raw = texture.size_vec2();
        let mut rect = self.place(clip, raw, dpi);
        let map = self.map(clip, rect);
        let rsp = ui.interact(
            clip,
            ui.scope_id().with("canvas"),
            egui::Sense::click_and_drag(),
        );
        let hover = rsp.hover_pos();
        let on_map = |pos| map.is_some_and(|m| m.expand(7.).contains(pos));
        let can_send = approved && !self.pan;
        if !can_send {
            self.pressed = None
        }
        if ui.input(|i| i.pointer.any_pressed()) {
            self.in_map = hover.is_some_and(on_map);
            self.pressed = hover
                .filter(|pos| !self.in_map && can_send && rect.contains(*pos))
                .map(|_| (clip, rect));
        }
        let mut moved = false;
        if let Some(m) = map.filter(|_| self.in_map) {
            if let Some(pos) = rsp.interact_pointer_pos() {
                if rsp.clicked() || rsp.dragged() {
                    self.center = unit(m, pos);
                    moved = true;
                }
            }
        } else if rsp.dragged() {
            self.center -= rsp.drag_delta() / rect.size();
            moved = true;
        }
        if let Some(pos) = hover {
            if !on_map(pos) {
                let scroll = ui.input(|i| i.smooth_scroll_delta);
                if scroll != Vec2::ZERO {
                    self.center -= scroll / rect.size();
                    moved = true;
                }
            }
            if rsp.dragged() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing)
            } else if on_map(pos) || !can_send {
                ui.ctx().set_cursor_icon(egui::CursorIcon::Grab)
            } else if rect.contains(pos) {
                ui.ctx().set_cursor_icon(egui::CursorIcon::Default)
            }
        }
        if moved {
            self.pressed = None;
            rect = self.place(clip, raw, dpi);
        }
        let painter = ui.painter().with_clip_rect(clip);
        let uv = Rect::from_min_max(Pos2::ZERO, egui::pos2(1., 1.));
        painter.image(texture.id(), rect, uv, Color32::WHITE);
        if let Some(m) = map {
            painter.rect_filled(m.expand(7.), 6, Color32::from_rgb(11, 30, 53));
            painter.image(texture.id(), m, uv, Color32::from_gray(160));
            let portion = rect.intersect(clip);
            let visible = Rect::from_min_max(
                m.min + unit(rect, portion.min) * m.size(),
                m.min + unit(rect, portion.max) * m.size(),
            );
            painter.rect_filled(
                visible,
                1,
                Color32::from_rgba_unmultiplied(11, 210, 180, 38),
            );
            painter.rect_stroke(
                visible,
                1,
                Stroke::new(2., Color32::from_rgb(84, 255, 220)),
                StrokeKind::Inside,
            );
        }
        if can_send
            && (rsp.clicked() || rsp.secondary_clicked())
            && self.pressed.take() == Some((clip, rect))
        {
            let pos = rsp.interact_pointer_pos()?;
            if !on_map(pos) && !self.in_map {
                let (x, y) = pixel(clip, rect, pos, texture.size())?;
                return Some((x, y, rsp.secondary_clicked()));
            }
        }
        if ui.input(|i| i.pointer.any_released()) {
            self.pressed = None;
            self.in_map = false
        }
        None
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_size_and_letterboxing_preserve_pixel_coordinates() {
        let mut view = Camera::default();
        let clip = Rect::from_min_size(egui::pos2(40., 20.), egui::vec2(800., 600.));
        let raw = egui::vec2(1920., 1080.);
        let fit = view.place(clip, raw, 1.5);
        assert_eq!(fit.size(), egui::vec2(800., 450.));
        assert_eq!(pixel(clip, fit, clip.min, [1920, 1080]), None);
        assert_eq!(
            pixel(clip, fit, clip.center(), [1920, 1080]),
            Some((960, 540))
        );
        view.change(1.);
        let actual = view.place(clip, raw, 1.5);
        assert_eq!(actual.size(), egui::vec2(1280., 720.));
        assert_eq!(pixel(clip, actual, actual.min, [1920, 1080]), None);
        assert_eq!(pixel(clip, actual, clip.min, [1920, 1080]), Some((360, 90)));
    }
    #[test]
    fn extreme_pan_clamps_both_axes_and_map_respects_space() {
        let mut view = Camera::default();
        view.change(3.);
        let clip = Rect::from_min_size(Pos2::ZERO, egui::vec2(640., 480.));
        let raw = egui::vec2(1200., 1920.);
        view.center = egui::vec2(-8., 22.);
        let rect = view.place(clip, raw, 2.);
        assert!(
            (rect.left() - clip.left()).abs() < 0.001
                && (rect.bottom() - clip.bottom()).abs() < 0.001
        );
        let map = view.map(clip, rect).unwrap();
        assert!(clip.contains_rect(map));
        view.step(false);
        assert_eq!(view.fixed, Some(2.5));
        view.reset();
        let rect = view.place(clip, raw, 2.);
        assert!(view.map(clip, rect).is_none());
    }
    #[test]
    fn real_pointer_gestures_never_send_a_map_or_pan_click() {
        use egui::{Event, Modifiers, PointerButton};
        let ctx = egui::Context::default();
        let mut camera = Camera::default();
        camera.change(1.);
        let texture = ctx.load_texture(
            "synthetic desktop",
            egui::ColorImage::filled([1200, 800], Color32::BLACK),
            egui::TextureOptions::NEAREST,
        );
        let tick = |camera: &mut Camera, approved: bool, events: Vec<Event>| {
            let mut sent = None;
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(640., 480.))),
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| sent = camera.draw(ui, &texture, approved));
            output.textures_delta.clear();
            sent
        };
        tick(&mut camera, true, vec![]);
        let middle = egui::pos2(320., 240.);
        let map = egui::pos2(595., 410.);
        let button = |pos, pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        let gesture = |cam: &mut Camera, approved: bool, start: Pos2, end: Pos2| {
            assert_eq!(tick(cam, approved, vec![Event::PointerMoved(start)]), None);
            assert_eq!(tick(cam, approved, vec![button(start, true)]), None);
            if start != end {
                assert_eq!(tick(cam, approved, vec![Event::PointerMoved(end)]), None);
            }
            tick(cam, approved, vec![button(end, false)])
        };
        assert_eq!(
            gesture(&mut camera, true, middle, middle),
            Some((600, 400, false))
        );
        tick(&mut camera, true, vec![button(middle, true)]);
        camera.image_changed();
        assert_eq!(tick(&mut camera, true, vec![button(middle, false)]), None);
        assert_eq!(gesture(&mut camera, false, middle, middle), None);
        camera.pan = true;
        assert_eq!(gesture(&mut camera, true, middle, middle), None);
        camera.reset();
        assert!(camera.pan);
        assert_eq!(gesture(&mut camera, true, middle, middle), None);
        camera.change(1.);
        assert!(camera.pan);
        camera.pan = false;
        let old = camera.center;
        assert_eq!(gesture(&mut camera, true, map, map), None);
        assert_ne!(camera.center, old);
        let old = camera.center;
        assert_eq!(
            gesture(&mut camera, true, middle, middle + egui::vec2(90., 42.)),
            None
        );
        assert_ne!(camera.center, old);
    }
}
