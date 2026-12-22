//! Render the same layout and glyph atlas as the desktop without an OS
//! compositor. All directory entries in this fixture are synthetic.
use super::{directory::Computer, egui, AegisApp, Edition, View};
use egui::{pos2, vec2, ColorImage, Rect, TextureId};
use std::collections::HashMap;

#[test]
fn desktop_directory_layout() {
    for (w, h, page, dark) in [
        (1120, 690, "computers", false),
        (932, 625, "compact", false),
        (680, 550, "narrow", false),
        (1100, 710, "night", true),
        (1100, 710, "home", false),
        (1050, 660, "empty", false),
    ] {
        let mut app = AegisApp::new(Edition::QuickSupport, false);
        app.edition = Edition::Desktop;
        app.settings.dark_theme = dark;
        app.message.clear();
        app.show_computers();
        app.directory.hub = true;
        if page == "home" {
            app.view = View::Remote;
        }
        if page != "empty" {
            let d = &mut app.directory;
            d.tenant = "Harbor".into();
            d.user = "Morgan".into();
            for (i, name) in [
                "Studio North",
                "Reception",
                "Sales Laptop",
                "Conference Room",
                "Archive",
                "Service Desk",
            ]
            .into_iter()
            .enumerate()
            {
                d.rows.push(Computer {
                    name: name.into(),
                    id: format!("732{}18504206137{}", i, i),
                    edition: if i % 2 == 0 { "Host" } else { "Full" }.into(),
                    ready: i < 3,
                    online: i != 4,
                    busy: i == 3,
                    personal: i == 0,
                    otp: true,
                });
            }
            d.own.clone_from(&d.rows[5].id);
        }
        let ctx = egui::Context::default();
        let mut atlas = HashMap::<TextureId, ColorImage>::new();
        for i in 0..4 {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(pos2(0., 0.), vec2(w as f32, h as f32))),
                    ..Default::default()
                },
                |ui| app.render(ui),
            );
            for (id, t) in out
                .textures_delta
                .set
                .drain()
                .flat_map(|(id, updates)| updates.into_iter().map(move |t| (id, t)))
            {
                let egui::ImageData::Color(src) = t.image;
                if let Some([x, y]) = t.pos {
                    let dst = atlas.get_mut(&id).unwrap();
                    for j in 0..src.size[1] {
                        let at = (y + j) * dst.size[0] + x;
                        let first = j * src.size[0];
                        dst.pixels[at..at + src.size[0]]
                            .copy_from_slice(&src.pixels[first..first + src.size[0]]);
                    }
                } else {
                    atlas.insert(id, (*src).clone());
                }
            }
            if i == 3 {
                let prim = ctx.tessellate(out.shapes, out.pixels_per_point);
                assert!(!prim.is_empty());
                if let Some(dir) = std::env::var_os("AEGIS_UI_PREVIEW") {
                    let mut image = image::RgbImage::new(w, h);
                    for p in prim {
                        let egui::epaint::Primitive::Mesh(m) = p.primitive else {
                            continue;
                        };
                        let Some(tex) = atlas.get(&m.texture_id) else {
                            continue;
                        };
                        for tri in m.indices.as_chunks::<3>().0 {
                            let [a, b, c] = [0, 1, 2].map(|k| m.vertices[tri[k] as usize]);
                            let rect = Rect::from_two_pos(a.pos, b.pos)
                                .union(Rect::from_two_pos(b.pos, c.pos))
                                .intersect(p.clip_rect);
                            let u = b.pos - a.pos;
                            let v = c.pos - a.pos;
                            let cross = |l: egui::Vec2, r: egui::Vec2| l.x * r.y - l.y * r.x;
                            let area = cross(u, v);
                            if area.abs() < 0.00001 {
                                continue;
                            }
                            for y in rect.min.y as u32..(rect.max.y.ceil() as u32).min(h) {
                                for x in rect.min.x as u32..(rect.max.x.ceil() as u32).min(w) {
                                    let d = pos2(x as f32 + 0.5, y as f32 + 0.5) - a.pos;
                                    let l = cross(d, v) / area;
                                    let r = cross(u, d) / area;
                                    let t = 1. - l - r;
                                    if l.min(r).min(t) < -0.0001 {
                                        continue;
                                    }
                                    let uv = a.uv + (b.uv - a.uv) * l + (c.uv - a.uv) * r;
                                    let [tw, th] = tex.size;
                                    let sample = tex.pixels[((uv.x * tw as f32) as usize)
                                        .min(tw - 1)
                                        + tw * ((uv.y * th as f32) as usize).min(th - 1)];
                                    let color = |k: usize| {
                                        (a.color[k] as f32 * t
                                            + b.color[k] as f32 * l
                                            + c.color[k] as f32 * r)
                                            * (sample[k] as f32 / 255.)
                                    };
                                    let old = image.get_pixel_mut(x, y);
                                    let alpha = 1. - color(3) / 255.;
                                    for k in 0..3 {
                                        old[k] = (color(k) + old[k] as f32 * alpha).round() as u8;
                                    }
                                }
                            }
                        }
                    }
                    image
                        .save(std::path::Path::new(&dir).join(format!("{page}.png")))
                        .unwrap();
                }
            }
        }
        if page != "home" && page != "empty" {
            assert_eq!(app.directory.selected, app.directory.rows[0].id);
            assert!(app.view == View::Devices);
        }
    }
}

#[test]
fn toolbar_opens_directory_and_switches_between_contacts_and_hub() {
    use egui::{Event, Modifiers, PointerButton};
    let mut app = AegisApp::new(Edition::QuickSupport, false);
    app.edition = Edition::Desktop;
    app.message.clear();
    app.view = View::Remote;
    app.directory.hub = true;
    let ctx = egui::Context::default();
    let paint = |app: &mut AegisApp, events| {
        ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0., 0.), vec2(932., 625.))),
                events,
                ..Default::default()
            },
            |ui| app.render(ui),
        )
        .textures_delta
        .clear();
    };
    for _ in 0..3 {
        paint(&mut app, Vec::new());
    }
    let click = |app: &mut AegisApp, x, y| {
        let pos = pos2(x, y);
        for pressed in [true, false] {
            paint(
                app,
                vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed,
                        modifiers: Modifiers::default(),
                    },
                ],
            );
        }
        paint(app, Vec::new());
    };
    click(&mut app, 690., 30.);
    assert!(app.view == View::Devices && !app.directory.saved);
    click(&mut app, 578., 98.);
    assert!(app.directory.saved);
    click(&mut app, 443., 98.);
    assert!(!app.directory.saved && app.view == View::Devices);
    assert!(!app.has_live_session());
}
