//! Local-only session diagnostics. There is deliberately no peer-supplied
//! text, address, display title, file name or transcript in this record.
use super::*;
use eframe::egui::{vec2, RichText, Stroke, Ui};
use std::collections::VecDeque;

#[derive(Default, Clone, Copy)]
pub(super) struct Counts {
    pub full: u32,
    pub grouped: u32,
    pub partial: u32,
    pub patches: u32,
    pub unchanged: u32,
    pub bytes: u64,
}
impl Counts {
    pub(super) fn add(&mut self, paint: &Paint, bytes: usize) {
        match paint {
            Paint::Hide => return,
            Paint::Same => self.unchanged += 1,
            Paint::Full => self.full += 1,
            Paint::Patches(parts) => {
                self.partial += 1;
                self.patches += parts.len() as u32;
                if parts.len() > 1 {
                    self.grouped += 1
                }
            }
        }
        self.bytes += bytes as u64;
    }
    fn total(&self) -> u32 {
        self.full + self.partial + self.unchanged
    }
}

// A five-second sliding rate over the worker's cumulative counter. A skipped UI
// tick cannot omit the bytes that arrived between two rendered frames.
#[derive(Default)]
pub(super) struct Activity {
    pub open: bool,
    pub started: Option<Instant>,
    pub totals: Counts,
    pub capable: bool,
    pub regions: bool,
    pub request: Option<Instant>,
    pub copied: Option<Instant>,
    pub ack: u32,
    pub refreshes: u32,
    pub samples: VecDeque<(Instant, u64)>,
}
impl Activity {
    pub(super) fn record(&mut self, now: Instant, totals: Counts, ack: u32) {
        self.totals = totals;
        self.ack = ack;
        while self.samples.len() >= 48
            || self
                .samples
                .front()
                .is_some_and(|(t, _)| now.saturating_duration_since(*t) > Duration::from_secs(5))
        {
            self.samples.pop_front();
        }
        self.samples.push_back((now, totals.bytes));
    }
    pub(super) fn rate(&self, now: Instant) -> Option<u64> {
        let (start, base) = self.samples.front()?;
        let (end, bytes) = self.samples.back()?;
        let dt = end.saturating_duration_since(*start);
        if dt < Duration::from_secs(1)
            || now.saturating_duration_since(*end) > Duration::from_secs(2)
        {
            return None;
        }
        Some((bytes.saturating_sub(*base) as f64 / dt.as_secs_f64()).round() as u64)
    }
    fn ready(&self, now: Instant) -> bool {
        self.capable
            && self.ack == self.refreshes
            && self
                .request
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(3))
    }
}

fn amount(bytes: u64) -> String {
    if bytes >= 1048576 {
        format!("{:.2} MiB", bytes as f64 / 1048576.)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.)
    } else {
        format!("{bytes} B")
    }
}
fn route(via_hub: bool) -> &'static str {
    if via_hub {
        "Managed Hub"
    } else {
        "Direct LAN"
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Summary {
    via_hub: bool,
    counts: Counts,
    elapsed: Duration,
    timing: Option<(u32, u32)>,
    captured: Instant,
}
impl Summary {
    pub(crate) fn expired(&self) -> bool {
        self.captured.elapsed() >= Duration::from_secs(300)
    }
    fn text(self) -> String {
        let c = self.counts;
        let timing = self.timing.map_or_else(
            || "No visible samples".into(),
            |(median, p95)| format!("Median {median} ms  /  P95 {p95} ms"),
        );
        format!("AEGIS M66 • {}\nElapsed {}\nScreen updates {}  /  Full {}  /  Partial {}  /  Unchanged {}\nGrouped updates {}  /  Individual regions {}\nPNG image data {} bytes\nRecent request to display (up to 48 visible updates)  {}",route(self.via_hub),clock(self.elapsed),c.total(),c.full,c.partial,c.unchanged,c.grouped,c.patches,c.bytes,timing)
    }
    pub(crate) fn banner(self, ui: &mut Ui, p: Palette) -> bool {
        let mut remove = false;
        egui::Frame::new().fill(p.surface).corner_radius(10).stroke(Stroke::new(1.,p.border)).inner_margin(12).show(ui,|ui|{
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui|{
                ui.label(visual::heading(ui,"Last session",15.).color(p.ink));
                ui.label(RichText::new(format!("{}   ·   {}   ·   {} updates   ·   {} PNG",route(self.via_hub),clock(self.elapsed),self.counts.total(),amount(self.counts.bytes))).size(13.).color(p.muted));
                if ui.small_button("Copy summary").on_hover_text("Copy only timing and image totals. Clipboard text can outlive the session.").clicked(){
                    ui.ctx().copy_text(self.text());
                    ui.data_mut(|d|d.insert_temp(egui::Id::unique("session_copy_notice"),Instant::now()));
                }
                remove=ui.small_button("Clear").clicked();
                if ui.data(|d|d.get_temp::<Instant>(egui::Id::unique("session_copy_notice"))).is_some_and(|t|t>=self.captured && t.elapsed()<Duration::from_secs(3)){
                    ui.colored_label(p.accent,"Copied");
                }
            });
        });
        ui.add_space(9.);
        remove
    }
}

fn row(ui: &mut Ui, p: Palette, label: &str, value: impl ToString) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(13.).color(p.muted));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(value.to_string())
                    .size(13.)
                    .strong()
                    .color(p.ink),
            );
        });
    });
}
fn chart(ui: &mut Ui, p: Palette, values: &[u32]) {
    let (r, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), 61.), egui::Sense::hover());
    let paint = ui.painter();
    for j in 1..=3 {
        let y = r.bottom() - r.height() * (j as f32 / 3.);
        paint.line_segment(
            [egui::pos2(r.left(), y), egui::pos2(r.right(), y)],
            Stroke::new(1., p.border),
        );
    }
    let high = values.iter().copied().max().unwrap_or_default();
    let scale = [50, 100, 250, 500, 1000, 2000]
        .into_iter()
        .find(|&v| v >= high)
        .unwrap_or(2000);
    let slot = r.width() / 48.;
    for (i, v) in values.iter().rev().enumerate() {
        let x = r.right() - slot * (i as f32 + 0.5);
        let h = (*v as f32 / scale as f32).clamp(0.035, 1.) * r.height();
        paint.rect_filled(
            egui::Rect::from_min_size(
                egui::pos2(x - slot * 0.34, r.bottom() - h),
                vec2(slot * 0.68, h),
            ),
            1,
            if *v > 450 { p.caution } else { p.accent },
        );
    }
    response.on_hover_text(
        format!("Latest update on the right. Each bar represents one request to display. Chart scale 0–{scale} ms."),
    );
}

impl Viewer {
    pub(crate) fn summary(&self) -> Option<Summary> {
        let started = self.activity.started?;
        let captured = Instant::now();
        (self.activity.totals.total() > 0).then(|| Summary {
            via_hub: self.via_hub,
            counts: self.activity.totals,
            elapsed: captured.saturating_duration_since(started),
            timing: self.timings.stats(),
            captured,
        })
    }
    pub(super) fn refresh_picture(&mut self, now: Instant) -> bool {
        if !self.is_authenticated()
            || self.paused
            || !self.local_view.visible()
            || !self.activity.ready(now)
            || self.deadline.is_none_or(|d| now >= d)
        {
            return false;
        }
        let next = self.activity.refreshes + 1;
        if self.commands.try_send(Control::Refresh(next)).is_err() {
            return false;
        }
        self.activity.refreshes = next;
        self.activity.request = Some(now);
        true
    }
    pub(super) fn insights(&mut self, ui: &mut Ui, p: Palette) {
        ui.horizontal(|ui| {
            visual::title(ui, p, visual::Symbol::Pulse, "Session details");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Close").clicked() {
                    self.activity.open = false;
                }
            });
        });
        ui.add_space(6.);
        egui::ScrollArea::vertical().id_salt("connection_details").auto_shrink([false,false]).show(ui,|ui|{
            ui.spacing_mut().item_spacing.y=6.;
            let now=Instant::now();
            let stale=!fresh_frame(now,self.last_update);
            let (title,hint,ink)=if self.paused{
                ("Paused by host","The host can resume in view-only mode.",p.caution)
            }else if self.last_update.is_none(){
                ("Awaiting image","Waiting for the first complete image.",p.muted)
            }else if stale{
                ("Waiting for update","Clicks are suspended until a current image arrives.",p.caution)
            }else if self.timings.stats().is_some_and(|(median,_)|median>=450){
                ("Delayed updates","Try Save data and close any unnecessary browser view.",p.caution)
            }else{
                ("Receiving updates","Includes capture, transport, decoding and display time.",p.positive)
            };
            egui::Frame::new().fill(p.elevated).inner_margin(12).corner_radius(10).stroke(Stroke::new(1.,p.border)).show(ui,|ui|{
                ui.set_min_width(ui.available_width());
                visual::status(ui,ink,title);
                ui.label(RichText::new(hint).size(13.).color(p.muted));
                let samples=self.timings.samples();
                if let Some((med,p95))=self.timings.stats(){
                    ui.add_space(2.);
                    chart(ui,p,&samples);
                    row(ui,p,"Median",format!("{med} ms"));
                    row(ui,p,"95th percentile",format!("{p95} ms"));
                    ui.small(format!("{} recent visible updates",samples.len()));
                }
            });
            if self.activity.capable && !self.paused{
                ui.add_space(4.);
                let ready=self.activity.ready(now) && self.deadline.is_some_and(|d|d>now);
                let label=if self.activity.ack!=self.activity.refreshes{"Refreshing…"}else if ready{"Refresh picture"}else if self.activity.request.is_some(){"Picture refreshed"}else{"Awaiting picture"};
                if visual::action(ui,p,label,ready).on_hover_text("Request a complete picture with the next screen update. Keeps the current session.").clicked(){self.refresh_picture(now);}
            }
            let c=self.activity.totals;
            ui.add_space(4.);
            crate::eyebrow(ui,p,"CONNECTION");
            row(ui,p,"Route",route(self.via_hub));
            if let Some(start)=self.activity.started{row(ui,p,"Elapsed",clock(now.saturating_duration_since(start)))}
            row(ui,p,"Delivery",if self.activity.regions{"Multiple regions"}else if self.activity.capable{"Single region"}else{"Full images"});
            if let Some((w,h))=self.dimensions{row(ui,p,"Shared image",format!("{w} × {h}"))}
            if !self.paused {
                row(ui,p,"Request interval",format!("{} ms", self.interval.as_millis()));
            }
            ui.separator();
            crate::eyebrow(ui,p,"SCREEN UPDATES");
            row(ui,p,"Full images",c.full);
            row(ui,p,"Partial updates",c.partial);
            if self.activity.regions{row(ui,p,"With multiple regions",c.grouped);}
            row(ui,p,"Unchanged",c.unchanged);
            row(ui,p,"PNG received",amount(c.bytes));
            if !self.paused && !stale{
                if let Some(speed)=self.activity.rate(now){row(ui,p,"Recent PNG rate",format!("{}/s",amount(speed)))}
            }
            ui.label(RichText::new("Image data excludes transport overhead, chat and files.").color(p.muted).size(12.));
            if let Some(summary)=self.summary(){
                if ui.add_sized([ui.available_width(),32.],egui::Button::new(if self.activity.copied.is_some_and(|t|t.elapsed()<Duration::from_secs(3)){"Summary copied"}else{"Copy summary"})).on_hover_text("Only timing and transfer totals. Any copied text can remain after disconnect.").clicked(){
                    ui.ctx().copy_text(summary.text());self.activity.copied=Some(now);
                }
            }
        });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rates_cooldown_and_missing_replies() {
        let t = Instant::now();
        let mut a = Activity {
            capable: true,
            ..Default::default()
        };
        a.record(
            t,
            Counts {
                bytes: 120,
                ..Default::default()
            },
            0,
        );
        assert_eq!(a.rate(t), None);
        a.record(
            t + Duration::from_secs(2),
            Counts {
                bytes: 2520,
                ..Default::default()
            },
            0,
        );
        assert_eq!(a.rate(t + Duration::from_secs(2)), Some(1200));
        assert_eq!(a.rate(t + Duration::from_secs(5)), None);
        a.request = Some(t);
        a.refreshes = 1;
        assert!(!a.ready(t + Duration::from_secs(4)));
        a.ack = 1;
        assert!(!a.ready(t + Duration::from_secs(2)));
        assert!(a.ready(t + Duration::from_secs(3)));
        for i in 0..900 {
            a.record(
                t + Duration::from_secs(9) + Duration::from_millis(i),
                Counts::default(),
                1,
            )
        }
        assert!(a.samples.len() <= 48);
    }
    #[test]
    fn summary_expires_and_counts_updates_not_regions() {
        let summary = Summary {
            via_hub: false,
            counts: Counts {
                full: 2,
                partial: 4,
                grouped: 3,
                patches: 12,
                unchanged: 7,
                bytes: 1024,
            },
            elapsed: Duration::from_secs(41),
            captured: Instant::now() - Duration::from_secs(301),
            timing: Some((40, 79)),
        };
        assert!(summary.expired());
        assert!(summary.text().contains("Screen updates 13 "));
        assert!(summary.text().contains("PNG image data 1024 bytes"));
    }
}
