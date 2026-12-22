//! Independent AEGIS Web edition, compiled to WASM and deployed separately.
//! Browser sessions are NOT enabled without authenticated signaling and a
//! verified remote-control transport. There is no default anonymous login.
#[cfg(target_arch = "wasm32")]
mod web {
    use eframe::egui;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen::JsCast;

    #[derive(Default)]
    struct WebPreview {
        theme_applied: bool,
        receiving: bool,
        ready: [bool; 3],
    }

    impl eframe::App for WebPreview {
        fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
            let background = egui::Color32::from_rgb(11, 19, 33);
            let surface = egui::Color32::from_rgb(21, 33, 51);
            let bright = egui::Color32::from_rgb(243, 248, 255);
            let secondary = egui::Color32::from_rgb(178, 194, 211);
            let cyan = egui::Color32::from_rgb(86, 213, 226);
            let warn = egui::Color32::from_rgb(255, 205, 131);
            if !self.theme_applied {
                // egui 0.37 removed Context::style/set_style. Keep the
                // browser preview on the same explicit theme-specific API
                // that the Full and Host editions use. No fallback styling.
                ui.ctx().set_theme(egui::Theme::Dark);
                let mut style = (*ui.ctx().style_of(egui::Theme::Dark)).clone();
                let mut visuals = egui::Visuals::dark();
                visuals.override_text_color = Some(bright);
                visuals.panel_fill = background;
                visuals.window_fill = surface;
                visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(35, 58, 79);
                visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1., secondary);
                style.spacing.icon_width = 19.;
                style.visuals = visuals;
                style.spacing.item_spacing = egui::vec2(12.0, 12.0);
                style
                    .text_styles
                    .insert(egui::TextStyle::Body, egui::FontId::proportional(15.0));
                ui.ctx().set_style_of(egui::Theme::Dark, style);
                self.theme_applied = true;
            }
            // Apply the new style to the current root Ui, not just next-frame
            // child panels. Otherwise the first paint can inherit OS colors.
            let active_style = ui.ctx().style_of(egui::Theme::Dark);
            ui.set_style(active_style);
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(background).inner_margin(egui::Margin::same(20)))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.set_max_width(ui.available_width().min(840.));
                        ui.add_space(10.);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(egui::RichText::new("AEGIS Remote").strong().size(21.));
                            ui.colored_label(cyan, "WEB  /  ENGINEERING PREVIEW");
                        });
                        ui.separator();
                        ui.add_space(18.);
                        ui.label(egui::RichText::new("Prepare a support session").size(29.).strong());
                        ui.label(egui::RichText::new("Plan a private network session with the Windows apps. This checklist stays in your browser until you reload.").color(secondary));
                        ui.add_space(10.);
                        ui.horizontal_wrapped(|ui| {
                            if ui.selectable_value(&mut self.receiving,false,"Give help").changed()
                                || ui.selectable_value(&mut self.receiving,true,"Get help").changed() {
                                self.ready.fill(false);
                            }
                        });
                        egui::Frame::new().fill(surface).corner_radius(egui::CornerRadius::same(14))
                            .inner_margin(egui::Margin::same(20)).show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                let steps=if self.receiving {[
                                    "Open Quick Support for view only. Choose Test this PC to check local pairing first.",
                                    "Close anything private on your primary monitor. Start sharing when you are ready.",
                                    "Call your helper. Compare the fingerprint before giving them the one-time code."
                                ]} else {[
                                    "Open Full on Windows. Allow attended sessions in Settings under Security and save.",
                                    "Use Test this PC to check local pairing. Choose Direct LAN and find the temporary ID or private IP.",
                                    "Compare the fingerprint with the host by phone. Only then enter the one-time code in Full."
                                ]};
                                for (checked,step) in self.ready.iter_mut().zip(steps){ui.checkbox(checked,step);}
                                let count=self.ready.iter().filter(|v|**v).count();
                                ui.add(egui::ProgressBar::new(count as f32/3.).fill(egui::Color32::from_rgb(0,110,107)).text(format!("{count} of 3 steps")));
                                if ui.button("Reset checklist").clicked(){ self.ready.fill(false); }
                        });
                        ui.add_space(12.);
                        ui.colored_label(warn, "Remote control is unavailable in this preview.");
                        ui.label("Always enter the code in the Windows app. The host can stop sharing at any time. No password or pairing code is collected here.");
                        ui.collapsing("During your session",|ui|{
                            ui.label("Use Chat & files in Full. Keep passwords private. A copied message may stay on your local clipboard.");
                            ui.label("Pause sharing for file handoff. Accept only expected files and save before resuming. Use M31 or later on both PCs.");
                            ui.label("For a live browser tab, the host selects Allow browser view on helper PC. In Full choose Browser view. This checklist cannot open a session.");
                            ui.label("The sharing PC can pause images and resume in view-only mode. A fresh invitation is needed for pointer access.");
                            ui.label("Use Save data to check the screen less often. Full screen is available in the Windows viewer. Escape restores the window.");
                        });
                        ui.collapsing("Connection tips",|ui|{
                            ui.label("If discovery times out, try the host's private IP. A temporary ID uses broadcast discovery on the same subnet.");
                            ui.label("An invitation expires after two minutes or one attempt. Ask the host to start a new invitation and check the new fingerprint.");
                            ui.label("Managed Hub requires a separately enrolled client certificate. A Hub identity alone does not authorize screen access.");
                        });
                    });
                });
        }
    }

    fn show_boot_error() {
        if let Some(error_panel) = web_sys::window()
            .and_then(|window| window.document())
            .and_then(|document| document.get_element_by_id("boot-error"))
        {
            let _ = error_panel.set_attribute("style", "display: flex");
        }
    }

    #[wasm_bindgen(start)]
    pub fn start() {
        wasm_bindgen_futures::spawn_local(async {
            let canvas = web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.get_element_by_id("aegis_canvas"))
                .and_then(|element| element.dyn_into::<web_sys::HtmlCanvasElement>().ok());
            let Some(canvas) = canvas else {
                show_boot_error();
                return;
            };
            let runner = eframe::WebRunner::new();
            // Failed WebGL/WASM startup is visible rather than a black canvas.
            // Never open a network path or bypass authentication as a fallback.
            if runner
                .start(
                    canvas,
                    eframe::WebOptions::default(),
                    Box::new(|_cc| Ok(Box::new(WebPreview::default()))),
                )
                .await
                .is_err()
            {
                show_boot_error();
            }
        });
    }
}
