//! Render the same layout and glyph atlas as the desktop without an OS
//! compositor. All directory entries in this fixture are synthetic.
use super::{directory::Computer, egui, AegisApp, Edition, View};
use egui::{pos2, vec2, ColorImage, Rect, TextureId};
use std::collections::HashMap;

#[test]
fn desktop_directory_layout() {
    for (w, h, page, dark) in [
        (1280, 760, "full", false),
        (932, 625, "remote", false),
        (1050, 720, "host", false),
        (640, 520, "host-small", false),
        (760, 730, "quick", false),
        (480, 440, "quick-small", false),
        (640, 520, "minimum", false),
        (980, 680, "settings", false),
        (640, 520, "settings-small", false),
        (936, 625, "saved", false),
        (1120, 690, "computers", false),
        (932, 625, "compact", false),
        (932, 625, "dpi-125", false),
        (932, 625, "dpi-150", false),
        (932, 625, "dpi-200", false),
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
        if matches!(page, "home" | "remote") || page.starts_with("settings") {
            app.view = View::Remote;
        }
        if page.starts_with("host") {
            app.edition = Edition::Host;
            app.view = View::Remote;
        }
        if page.starts_with("quick") {
            app.edition = Edition::QuickSupport;
            app.view = View::Remote;
        }
        if page.starts_with("settings") {
            app.show_settings = true;
            app.settings_section = super::SettingsSection::Security;
        }
        if page == "saved" {
            app.directory.saved = true;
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
        let scale = match page {
            "dpi-125" => 1.25,
            "dpi-150" => 1.5,
            "dpi-200" => 2.0,
            _ => 1.0,
        };
        let ctx = egui::Context::default();
        let mut atlas = HashMap::<TextureId, ColorImage>::new();
        for i in 0..24 {
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0., 0.), vec2(w as f32, h as f32))),
                ..Default::default()
            };
            input
                .viewports
                .get_mut(&egui::ViewportId::ROOT)
                .unwrap()
                .native_pixels_per_point = Some(scale);
            let mut out = ctx.run_ui(input, |ui| app.render(ui));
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
            // Allow the real settings window to finish fading in before sampling pixels.
            if i == 23 {
                assert_eq!(out.pixels_per_point, scale);
                let w = (w as f32 * scale).round() as u32;
                let h = (h as f32 * scale).round() as u32;
                let prim = ctx.tessellate(out.shapes, out.pixels_per_point);
                assert!(!prim.is_empty());
                for part in &prim {
                    if let egui::epaint::Primitive::Mesh(mesh) = &part.primitive {
                        assert!(mesh
                            .vertices
                            .iter()
                            .all(|v| v.pos.is_finite() && v.uv.is_finite()));
                    }
                }
                if let Some(dir) = std::env::var_os("AEGIS_UI_PREVIEW") {
                    std::fs::create_dir_all(&dir).expect("create layout capture directory");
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
                            for y in (rect.min.y * scale) as u32
                                ..((rect.max.y * scale).ceil() as u32).min(h)
                            {
                                for x in (rect.min.x * scale) as u32
                                    ..((rect.max.x * scale).ceil() as u32).min(w)
                                {
                                    let d =
                                        pos2((x as f32 + 0.5) / scale, (y as f32 + 0.5) / scale)
                                            - a.pos;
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
                    // Detect a partial background like the old unpainted bottom half.
                    for y in [h / 4, h / 2, h * 3 / 4, h - 8] {
                        let dark_pixels = (0..w)
                            .filter(|x| image.get_pixel(*x, y).0.iter().all(|v| *v < 10))
                            .count();
                        assert!(
                            dark_pixels < w as usize / 3,
                            "{page} has a blank band at {y}"
                        );
                    }
                    image
                        .save(std::path::Path::new(&dir).join(format!("{page}.png")))
                        .unwrap();
                }
            }
        }
        if app.view == View::Devices && !app.directory.saved && page != "empty" {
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
    for (i, name) in ["Studio North", "Reception", "Offline"]
        .into_iter()
        .enumerate()
    {
        app.directory.rows.push(Computer {
            name: name.into(),
            id: format!("732018504206137{i}"),
            edition: "Host".into(),
            ready: i < 2,
            online: i < 2,
            busy: false,
            personal: false,
            otp: true,
        });
    }
    click(&mut app, 690., 30.);
    assert!(app.view == View::Devices && !app.directory.saved);
    assert_eq!(app.directory.selected, "7320185042061370");
    click(&mut app, 350., 378.);
    assert_eq!(app.directory.selected, "7320185042061371");
    click(&mut app, 355., 202.);
    for (key, id) in [
        (egui::Key::ArrowUp, "7320185042061370"),
        (egui::Key::ArrowDown, "7320185042061371"),
    ] {
        for pressed in [true, false] {
            paint(
                &mut app,
                vec![Event::Key {
                    key,
                    physical_key: None,
                    pressed,
                    repeat: false,
                    modifiers: Modifiers::default(),
                }],
            );
        }
        assert_eq!(app.directory.selected, id);
        assert!(!app.has_live_session());
    }
    paint(&mut app, vec![Event::Text("OFFLINE".to_owned())]);
    assert_eq!(app.directory.selected, "7320185042061372");
    click(&mut app, 400., 247.);
    assert_eq!(app.directory.availability, 2);
    click(&mut app, 472., 247.);
    assert_eq!(app.directory.availability, 3);
    assert_eq!(app.directory.selected, "7320185042061372");
    click(&mut app, 335., 247.);
    assert!(app.directory.availability == 1 && app.directory.selected.is_empty());
    click(&mut app, 440., 98.);
    assert!(app.directory.availability == 0 && app.directory.query.is_empty());
    click(&mut app, 578., 98.);
    assert!(app.directory.saved);
    click(&mut app, 443., 98.);
    assert!(!app.directory.saved && app.view == View::Devices);
    assert!(!app.has_live_session());
}

#[test]
fn directory_keeps_selection_by_id_across_refresh_and_removal() {
    let mut app = AegisApp::new(Edition::QuickSupport, false);
    app.edition = Edition::Desktop;
    app.show_computers();
    app.message.clear();
    let ctx = egui::Context::default();
    let frame = |app: &mut AegisApp| {
        ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0., 0.), vec2(1080., 700.))),
                ..Default::default()
            },
            |ui| app.render(ui),
        )
        .textures_delta
        .clear();
    };
    for i in 0..2500 {
        app.directory.rows.push(Computer {
            name: format!("Site {i}"),
            id: format!("123456780123{i:04}"),
            edition: "Full".into(),
            personal: false,
            otp: true,
            ready: i % 2 == 0,
            online: true,
            busy: i % 3 == 0,
        });
    }
    app.directory.query = "1234-5678 0123-0134".into();
    frame(&mut app);
    assert_eq!(app.directory.selected, "1234567801230134");
    app.directory.query.clear();
    app.directory.rows.reverse();
    frame(&mut app);
    assert_eq!(app.directory.selected, "1234567801230134");
    app.directory.rows.clear();
    app.directory.issue = "Connection lost".into();
    frame(&mut app);
    assert!(app.directory.selected.is_empty());
    assert!(!app.has_live_session());
}
