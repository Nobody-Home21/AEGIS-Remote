//! Local-only selection. Selection is disabled until the user draws a valid
//! rectangle. Cancel, timeout and layout errors never imply full-screen consent.
use super::{displays::Displays, egui, Palette};
use aegis_host_engine::display::Display;
use aegis_host_engine::region::{Layout, Selection};
use egui::{Color32, Pos2, Rect, RichText, TextureHandle, Ui};
use std::{
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};

type Snapshot = Result<(Layout, egui::ColorImage), &'static str>;
const PREVIEW_TIME: Duration = Duration::from_secs(60);
const APPLY_TIME: Duration = Duration::from_secs(120);

#[derive(Default)]
pub struct Picker {
    displays: Displays,
    area: bool,
    chosen: Option<(Selection, Instant)>,
    waiting: Option<Receiver<Snapshot>>,
    preview: Option<Preview>,
    started: Option<Instant>,
    error: Option<&'static str>,
}
struct Preview {
    layout: Layout,
    picture: TextureHandle,
    anchor: Option<Pos2>,
    draw: Option<[u32; 4]>,
}

fn preview(selected: Display) -> Snapshot {
    #[cfg(windows)]
    {
        let layout = selected.layout;
        let mut raw = aegis_host_engine::windows::PinnedScreen(selected)
            .preview()
            .map_err(|_| {
                "Cannot preview this display. Return to the unlocked Windows console and try again."
            })?;
        // Limit GPU texture size independently of the actual physical area.
        let mut image =
            image::RgbaImage::from_raw(raw.width, raw.height, std::mem::take(&mut raw.rgba))
                .ok_or("Invalid display pixels")?;
        let mut small = if raw.width > 1440 || raw.height > 900 {
            let factor = (1440. / raw.width as f32).min(900. / raw.height as f32);
            let resized = image::imageops::resize(
                &image,
                ((raw.width as f32 * factor) as u32).max(1),
                ((raw.height as f32 * factor) as u32).max(1),
                image::imageops::FilterType::Nearest,
            );
            image.as_mut().fill(0);
            resized
        } else {
            image
        };
        let result = (
            layout,
            egui::ColorImage::from_rgba_unmultiplied(
                [small.width() as usize, small.height() as usize],
                small.as_raw(),
            ),
        );
        small.as_mut().fill(0);
        Ok(result)
    }
    #[cfg(not(windows))]
    {
        let _ = selected;
        Err("Use an interactive Windows console to preview a display.")
    }
}

// Round toward the inside of the user's drag. This matters on fractional DPI
// and with letterboxing, especially at the right and bottom edges.
fn physical(bounds: Rect, a: Pos2, b: Pos2, [w, h]: [u32; 2]) -> Option<[u32; 4]> {
    if !bounds.is_positive()
        || !bounds.is_finite()
        || !a.is_finite()
        || !b.is_finite()
        || !bounds.contains(a)
    {
        return None;
    }
    let selection = Rect::from_two_pos(a, bounds.clamp(b));
    let to_x = |x: f32| ((x - bounds.left()) / bounds.width()).clamp(0., 1.) * w as f32;
    let to_y = |y: f32| ((y - bounds.top()) / bounds.height()).clamp(0., 1.) * h as f32;
    let (x, y) = (
        to_x(selection.left()).ceil() as u32,
        to_y(selection.top()).ceil() as u32,
    );
    let (r, d) = (
        to_x(selection.right()).floor() as u32,
        to_y(selection.bottom()).floor() as u32,
    );
    Some([x, y, r.checked_sub(x)?, d.checked_sub(y)?])
}
fn screen_rect(rect: Rect, [x, y, w, h]: [u32; 4], size: [u32; 2]) -> Rect {
    let pixel = rect.size() / egui::vec2(size[0] as f32, size[1] as f32);
    Rect::from_min_size(
        rect.min + pixel * egui::vec2(x as f32, y as f32),
        pixel * egui::vec2(w as f32, h as f32),
    )
}
impl Picker {
    pub fn display(&self) -> Option<Display> {
        self.displays.current()
    }
    pub fn area_only(&self) -> bool {
        self.area
    }
    pub fn ready(&self) -> bool {
        !self.area || self.selection().is_some()
    }
    pub fn selection(&self) -> Option<Selection> {
        self.chosen
            .filter(|(_, at)| at.elapsed() < APPLY_TIME)
            .map(|x| x.0)
    }
    pub fn clear(&mut self) {
        self.close();
        self.chosen = None;
        self.error = None;
    }
    fn close(&mut self) {
        self.waiting = None;
        self.preview = None;
        self.started = None;
    }
    fn begin(&mut self) {
        self.clear();
        let Some(selected) = self.display() else {
            self.error = Some("Choose a display first.");
            return;
        };
        let (tx, rx) = mpsc::sync_channel(1);
        self.waiting = Some(rx);
        self.started = Some(Instant::now());
        if std::thread::Builder::new()
            .name("aegis-local-preview".into())
            .spawn(move || {
                let _ = tx.send(preview(selected));
            })
            .is_err()
        {
            self.close();
            self.error = Some("Could not start a preview. Try again.")
        }
    }
    pub fn options(&mut self, ui: &mut Ui, p: Palette) -> bool {
        let display_changed = self.displays.show(ui, p);
        if display_changed {
            self.clear()
        }
        let old = self.area;
        let mut requested = false;
        let enabled = self.display().is_some() && cfg!(windows);
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.area, false, "Entire display");
            ui.selectable_value(&mut self.area, true, "Area only");
            if self.area != old {
                self.clear()
            }
            if !self.area
                && ui
                    .add_enabled(enabled, egui::Button::new("Preview display…"))
                    .on_hover_text("View a local snapshot before opening an invitation.")
                    .clicked()
            {
                self.begin();
                requested = true;
            }
        });
        if self.area {
            if let Some(sel) = self.selection() {
                let [x, y, w, h] = sel.rect();
                ui.label(
                    RichText::new(format!("{w} × {h} at ({x}, {y})   ·   View only"))
                        .color(p.accent)
                        .strong(),
                );
                ui.small("Anything moved into this area will be visible.");
            } else {
                if self.chosen.take().is_some() {
                    self.error = Some("Selection expired. Choose an area again.")
                }
                ui.small("Choose a fixed part of this display. The preview stays on this PC.");
            }
            let label = if self.selection().is_some() {
                "Change area…"
            } else {
                "Preview and choose area…"
            };
            if ui.add_enabled(enabled, egui::Button::new(label)).clicked() {
                self.begin();
                requested = true;
            }
        }
        if let Some(error) = self.error {
            ui.colored_label(p.caution, error);
        }
        display_changed || old != self.area || requested
    }
    pub fn show(&mut self, root: &mut Ui, p: Palette) -> bool {
        let Some(start) = self.started else {
            return false;
        };
        if start.elapsed() >= PREVIEW_TIME
            || (self.waiting.is_some() && start.elapsed() >= Duration::from_secs(10))
        {
            self.close();
            self.error = Some("Local preview expired. Try again.");
            return false;
        }
        root.ctx().request_repaint_after(Duration::from_millis(100));
        if let Some(rx) = self.waiting.as_ref() {
            let result = match rx.try_recv() {
                Ok(x) => Some(x),
                Err(mpsc::TryRecvError::Disconnected) => Some(Err("Preview stopped. Try again.")),
                Err(mpsc::TryRecvError::Empty) => None,
            };
            if let Some(result) = result {
                self.waiting = None;
                match result {
                    Ok((layout, image)) => {
                        self.preview = Some(Preview {
                            layout,
                            picture: root.ctx().load_texture(
                                "local-preview",
                                image,
                                egui::TextureOptions::LINEAR,
                            ),
                            anchor: None,
                            draw: None,
                        });
                    }
                    Err(e) => {
                        self.close();
                        self.error = Some(e);
                        return false;
                    }
                }
            }
        }
        let mut cancel = root.input(|i| i.key_pressed(egui::Key::Escape));
        let mut accept = None;
        egui::Panel::top("area_title").frame(egui::Frame::new().fill(p.surface).inner_margin(13)).show(root,|ui|{
            ui.horizontal_wrapped(|ui|{
                ui.label(super::visual::heading(ui,if self.area{"Choose an area"}else{"Preview display"},19.).color(p.ink));
                if let Some(pic)=self.preview.as_ref(){ui.strong(format!("Display {}  ·  {} × {}",pic.layout.monitor,pic.layout.size[0],pic.layout.size[1]));}
                ui.colored_label(p.accent,format!("Local preview  ·  {}s",60-start.elapsed().as_secs().min(60)));
                if ui.button("Cancel").clicked(){cancel=true;}
            });
            ui.label(if self.area{"Drag over the part to share. New windows inside it will also be visible."}else{"This snapshot stays on your PC. Check the display before starting an invitation."});
        });
        if let Some(pic) = self.preview.as_mut() {
            egui::Panel::bottom("area_done").frame(egui::Frame::new().fill(p.surface).inner_margin(12)).show(root,|ui|{
                if !self.area{
                    ui.horizontal_wrapped(|ui|{
                        if ui.button("Back to sharing").clicked(){cancel=true;}
                        if ui.button("Choose an area instead").clicked(){self.area=true;}
                        ui.small("Sharing is off.");
                    });
                    return;
                }
                let sel=pic.draw.and_then(|r|Selection::new(pic.layout,r).ok());
                ui.horizontal_wrapped(|ui|{
                    if ui.add_enabled(sel.is_some()&&pic.anchor.is_none(),egui::Button::new(RichText::new("Use this area").strong().color(Color32::WHITE)).fill(p.brand).min_size(egui::vec2(115.,36.))).clicked(){accept=sel}
                    if ui.button("Reset").clicked(){pic.draw=None;}
                    if let Some(sel)=sel{
                        let [_,_,w,h]=sel.rect();ui.strong(format!("{w} × {h}   ·   View only"));
                    }else{ui.small("Select at least 32 × 32 pixels and less than the full screen.");}
                });
                ui.small("This does not start sharing. Review the area before you invite your helper.");
            });
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(Color32::from_rgb(11, 26, 43))
                        .inner_margin(16),
                )
                .show(root, |ui| {
                    let room = ui.available_rect_before_wrap();
                    let [w, h] = pic.layout.size;
                    let size = egui::vec2(w as f32, h as f32);
                    let rect = Rect::from_center_size(
                        room.center(),
                        size * (room.width() / size.x).min(room.height() / size.y).max(0.),
                    );
                    let response = ui
                        .interact(rect, ui.scope_id().with("choose_area"), egui::Sense::drag())
                        .on_hover_cursor(if self.area {
                            egui::CursorIcon::Crosshair
                        } else {
                            egui::CursorIcon::Default
                        });
                    ui.painter().image(
                        pic.picture.id(),
                        rect,
                        Rect::from_min_max(Pos2::ZERO, egui::pos2(1., 1.)),
                        Color32::WHITE,
                    );
                    if !self.area {
                        return;
                    }
                    if response.drag_started() {
                        pic.draw = None;
                        pic.anchor = ui
                            .input(|i| i.pointer.press_origin())
                            .filter(|point| rect.contains(*point));
                    }
                    if let Some(a) = pic.anchor {
                        if let Some(b) = ui.input(|i| i.pointer.interact_pos()) {
                            pic.draw = physical(rect, a, b, pic.layout.size)
                        }
                        if !ui.input(|i| i.pointer.primary_down()) {
                            pic.anchor = None;
                        }
                    }
                    if let Some(r) = pic.draw {
                        let selected = screen_rect(rect, r, pic.layout.size);
                        let overlay = Color32::from_black_alpha(170);
                        for (a, b) in [
                            (rect.min, egui::pos2(rect.right(), selected.top())),
                            (egui::pos2(rect.left(), selected.bottom()), rect.max),
                            (
                                egui::pos2(rect.left(), selected.top()),
                                selected.left_bottom(),
                            ),
                            (
                                selected.right_top(),
                                egui::pos2(rect.right(), selected.bottom()),
                            ),
                        ] {
                            ui.painter()
                                .rect_filled(Rect::from_two_pos(a, b), 0, overlay);
                        }
                        ui.painter().rect_stroke(
                            selected,
                            1,
                            egui::Stroke::new(2., Color32::from_rgb(71, 236, 205)),
                            egui::StrokeKind::Inside,
                        );
                    }
                });
        } else {
            egui::CentralPanel::default().show(root, |ui| {
                ui.spinner();
                ui.label("Preparing a local preview…");
            });
        }
        if cancel {
            self.close()
        } else if let Some(sel) = accept {
            self.close();
            self.chosen = Some((sel, Instant::now()));
        }
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn layout() -> Layout {
        Layout {
            monitor: 42,
            size: [1920, 1080],
            origin: [0; 2],
            rotation_bits: 0,
            scale_bits: 1.25f32.to_bits(),
        }
    }
    #[test]
    fn physical_selection_rounds_inward_and_handles_reverse_drags() {
        let r = Rect::from_min_size(egui::pos2(30., 12.), egui::vec2(640., 360.));
        let a = egui::pos2(31.5, 12.25);
        let b = egui::pos2(330.2, 162.7);
        assert_eq!(physical(r, a, b, [1920, 1080]), Some([5, 1, 895, 451]));
        assert_eq!(
            physical(r, a, b, [1920, 1080]),
            physical(r, b, a, [1920, 1080])
        );
        assert!(physical(r, Pos2::ZERO, b, [1920, 1080]).is_none());
        assert!(physical(r, Pos2::new(f32::NAN, 0.), b, [1920, 1080]).is_none());
        assert_eq!(
            physical(r, a, r.max + egui::vec2(800., 400.), [1920, 1080]),
            Some([5, 1, 1915, 1079])
        );
    }
    #[test]
    fn failed_or_expired_preview_does_not_fall_back_to_full() {
        let mut picker = Picker {
            area: true,
            ..Default::default()
        };
        assert!(!picker.ready());
        let selection = Selection::new(layout(), [0, 0, 320, 240]).unwrap();
        picker.chosen = Some((selection, Instant::now()));
        assert!(picker.ready());
        picker.chosen = Some((selection, Instant::now() - APPLY_TIME));
        assert!(!picker.ready());
        picker.clear();
        assert!(!picker.ready() && picker.area_only());
    }
    #[test]
    fn preview_drag_changes_only_the_local_draft_and_escape_releases_the_image() {
        use egui::{Event, Modifiers, PointerButton};
        let (tx, rx) = mpsc::sync_channel(1);
        tx.send(Ok((
            layout(),
            egui::ColorImage::filled([160, 90], Color32::LIGHT_BLUE),
        )))
        .unwrap();
        let mut picker = Picker {
            area: true,
            waiting: Some(rx),
            started: Some(Instant::now()),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        let tick = |picker: &mut Picker, events: Vec<Event>| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(940., 700.))),
                events,
                ..Default::default()
            };
            let mut output =
                ctx.run_ui(input, |ui| assert!(picker.show(ui, crate::palette(false))));
            output.textures_delta.clear();
        };
        let a = egui::pos2(160., 175.);
        let b = egui::pos2(624., 429.);
        let button = |pos, pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        tick(&mut picker, vec![]);
        tick(&mut picker, vec![Event::PointerMoved(a)]);
        tick(&mut picker, vec![button(a, true)]);
        tick(&mut picker, vec![Event::PointerMoved(b)]);
        tick(&mut picker, vec![button(b, false)]);
        let draft = picker.preview.as_ref().unwrap().draw.unwrap();
        assert!(Selection::new(layout(), draft).is_ok());
        assert!(!picker.ready());
        tick(
            &mut picker,
            vec![Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
        );
        assert!(
            picker.preview.is_none()
                && picker.started.is_none()
                && picker.area_only()
                && !picker.ready()
        );
    }
}
