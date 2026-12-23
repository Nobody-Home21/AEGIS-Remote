//! Offline, non-elevated edition chooser. Only three fixed relative paths
//! are eligible. The final installer digests are compiled into its own bin.
use super::{egui, palette, visual};
use egui::{Color32, RichText, Ui};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver},
    time::Duration,
};

type Pins = [&'static str; 3];
type ResultText = Result<(), &'static str>;
const PROGRAMS: [&str; 3] = [
    "Full/AEGISFull-3.6.0-Engineering-Setup.exe",
    "QuickSupport/AEGISQuickSupport-3.6.0.exe",
    "Host/AEGISHost-3.6.0-Engineering-Setup.exe",
];
const ROLES: [(&str, &str, &str); 3] = [
    ("Give help", "Full", "Install Full"),
    ("Get help now", "Quick Support", "Open Quick Support"),
    ("Set up a host", "Host", "Install Host"),
];
fn check_path(path: &Path, directory: bool) -> ResultText {
    let m = fs::symlink_metadata(path)
        .map_err(|_| "Missing file or folder. Extract the complete ZIP first.")?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return Err("Extract to a local folder without links.");
        }
    }
    if m.file_type().is_symlink() || (directory && !m.is_dir()) || (!directory && !m.is_file()) {
        return Err("Unexpected file type or link. Use a clean local extraction.");
    }
    Ok(())
}
struct Checked {
    _file: File,
    #[cfg(windows)]
    path: PathBuf,
}
fn verify(root: &Path, program: usize, pin: &str) -> Result<Checked, &'static str> {
    if pin.len() != 64 || !pin.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("This copy has no build hashes. Use the packaged start screen.");
    }
    let name = PROGRAMS.get(program).ok_or("Choose a valid edition.")?;
    let path = root.join("Windows").join(name);
    for dir in path.ancestors().skip(1).take(3) {
        check_path(dir, true)?;
    }
    check_path(&path, false)?;
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Prevent in-place modification and replacement while we validate
        // the target and pass its absolute path to the Windows shell.
        options.share_mode(1);
    }
    let mut file = options
        .open(&path)
        .map_err(|_| "Cannot read this program. Check folder permissions.")?;
    let size = file
        .metadata()
        .map_err(|_| "Cannot read program size.")?
        .len();
    if !(1..=256 * 1024 * 1024).contains(&size) {
        return Err("Unexpected program size. Extract again.");
    }
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut read = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|_| "Could not finish reading the selected program.")?;
        if n == 0 {
            break;
        }
        read += n as u64;
        if read > size {
            return Err("The file changed. Extract again.");
        }
        h.update(&buf[..n]);
    }
    if read != size || !hex::encode(h.finalize()).eq_ignore_ascii_case(pin) {
        return Err("File mismatch. Use a fresh copy of the entire M67 package.");
    }
    Ok(Checked {
        _file: file,
        #[cfg(windows)]
        path,
    })
}
#[cfg(windows)]
fn open(checked: &Checked) -> ResultText {
    use std::{os::windows::ffi::OsStrExt, ptr::null};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let wide: Vec<_> = checked.path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the checked EXE's absolute path is NUL terminated and remains
    // alive with its read guard for this call. No arguments or custom verb.
    let code = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            null(),
            wide.as_ptr(),
            null(),
            null(),
            1,
        )
    } as isize;
    if code > 32 {
        Ok(())
    } else {
        Err("Windows did not open the program. Check for a canceled prompt or publisher policy.")
    }
}
#[cfg(not(windows))]
fn open(_: &Checked) -> ResultText {
    Err("Open this package on a Windows x64 PC.")
}

enum Event {
    Checked([ResultText; 3]),
    Opened(ResultText),
    Tested(Result<Duration, &'static str>),
}

pub struct Welcome {
    root: PathBuf,
    pins: Pins,
    selected: usize,
    results: Option<[ResultText; 3]>,
    pending: Option<Receiver<Event>>,
    busy: &'static str,
    notice: Option<Result<String, &'static str>>,
    tested: Option<Duration>,
    fonts: bool,
}
impl Welcome {
    fn new(root: PathBuf, pins: Pins) -> Self {
        Self {
            root,
            pins,
            selected: 0,
            results: None,
            pending: None,
            busy: "",
            notice: None,
            tested: None,
            fonts: false,
        }
    }
    fn submit(&mut self, label: &'static str, job: impl FnOnce() -> Event + Send + 'static) {
        if self.pending.is_some() {
            return;
        }
        self.busy = label;
        self.notice = None;
        let (tx, rx) = mpsc::sync_channel(1);
        if std::thread::Builder::new()
            .name("aegis-start-check".into())
            .spawn(move || {
                let _ = tx.send(job());
            })
            .is_ok()
        {
            self.pending = Some(rx)
        } else {
            self.notice = Some(Err("Cannot start the local check. Try again."))
        }
    }
    fn scan(&mut self) {
        if self.pending.is_some() {
            return;
        }
        self.results = None;
        let pins = self.pins;
        let root = self.root.clone();
        self.submit("Checking all three programs…", move || {
            Event::Checked(std::array::from_fn(|n| verify(&root, n, pins[n]).map(drop)))
        });
    }
    fn ready(&self) -> bool {
        self.results.is_some_and(|r| r.iter().all(Result::is_ok)) && self.pending.is_none()
    }
    fn test(&mut self) {
        if !self.ready() {
            return;
        }
        self.tested = None;
        self.submit("Testing a local session…", || {
            Event::Tested(
                aegis_attended::check_local_transport()
                    .map_err(|_| "The local test failed. Review loopback and endpoint policy."),
            )
        });
    }
    fn launch(&mut self) {
        if !self.ready() {
            return;
        }
        let n = self.selected;
        let root = self.root.clone();
        let pin = self.pins[n];
        self.submit("Verifying the selected program again…", move || {
            Event::Opened(verify(&root, n, pin).and_then(|checked| open(&checked)))
        });
    }
    fn poll(&mut self) {
        let Some(rx) = &self.pending else { return };
        let outcome = match rx.try_recv() {
            Ok(event) => Some(event),
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => None,
        };
        self.pending = None;
        match outcome {
            Some(Event::Checked(results)) => self.results = Some(results),
            Some(Event::Opened(Ok(()))) => {
                self.notice = Some(Ok(
                    "Launch requested. Follow the prompts in the new window.".into(),
                ))
            }
            Some(Event::Opened(Err(e))) => {
                self.results = None;
                self.notice = Some(Err(e))
            }
            Some(Event::Tested(Ok(d))) => self.tested = Some(d),
            Some(Event::Tested(Err(e))) => self.notice = Some(Err(e)),
            None => self.notice = Some(Err("The check stopped. Select Check again.")),
        }
    }
    fn role(&mut self, ui: &mut Ui, n: usize) {
        let p = palette(false);
        let selected = n == self.selected;
        let response = ui.add_enabled(
            self.pending.is_none(),
            egui::Button::new("")
                .min_size(egui::vec2(ui.available_width(), 65.))
                .corner_radius(12)
                .fill(if selected {
                    p.accent_surface
                } else {
                    p.surface
                })
                .stroke(egui::Stroke::new(
                    1.,
                    if selected { p.accent } else { p.border },
                )),
        );
        let r = response.rect;
        let center = r.left_center() + egui::vec2(23., 0.);
        let painter = ui.painter();
        painter.circle_stroke(
            center,
            8.,
            egui::Stroke::new(1.5, if selected { p.accent } else { p.muted }),
        );
        if selected {
            painter.circle_filled(center, 4.5, p.accent);
        }
        for (s, y, pt, color) in [
            (ROLES[n].0, -11., 15., p.ink),
            (ROLES[n].1, 11., 13., p.muted),
        ] {
            painter.text(
                r.left_center() + egui::vec2(43., y),
                egui::Align2::LEFT_CENTER,
                s,
                egui::FontId::proportional(pt),
                color,
            );
        }
        if response.clone().on_hover_text(ROLES[n].0).clicked() {
            self.selected = n;
            self.notice = None;
        }
        response.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::Role::RadioButton,
                response.enabled(),
                selected,
                ROLES[n].0,
            )
        });
    }
    fn detail(&mut self, ui: &mut Ui) {
        let p = palette(false);
        let n = self.selected;
        let steps=match n{
            0=>["Install Full on the helper PC.","Enable attended sessions in Settings → Security.","Find the host in Direct LAN. Confirm the fingerprint by phone, then enter the code."],
            1=>["Open the portable app. No installation is needed.","Choose one display or a fixed area. Confirm view-only access.","Compare fingerprints by phone, then select Show code."],
            _=>["Install Host on the PC that will receive help.","Enable attended sessions in Settings → Security.","Choose what to share. Only the entire primary display can allow clicks."],
        };
        super::pane(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            visual::title(
                ui,
                p,
                if n == 0 {
                    visual::Symbol::Connect
                } else {
                    visual::Symbol::Screen
                },
                ROLES[n].1,
            );
            ui.add_space(4.);
            for (i, step) in steps.iter().enumerate() {
                ui.horizontal_top(|ui| {
                    ui.label(visual::heading(ui, &format!("0{}", i + 1), 12.).color(p.accent));
                    ui.add(egui::Label::new(RichText::new(*step).color(p.ink).size(14.)).wrap());
                });
            }
            ui.add_space(3.);
            if visual::action(ui, p, ROLES[n].2, self.ready()).clicked() {
                self.launch();
            }
            ui.label(
                RichText::new(if n == 1 {
                    "Direct LAN only. Closing Quick Support ends sharing."
                } else {
                    "Administrator approval is required. Install Full or Host on a PC, never both."
                })
                .size(12.)
                .color(p.muted),
            );
        });
    }
    pub fn render(&mut self, root: &mut Ui) {
        self.poll();
        if !self.fonts {
            visual::install_fonts(root.ctx());
            root.ctx().set_theme(egui::Theme::Light);
            self.fonts = true;
        }
        if self.pending.is_some() {
            root.ctx().request_repaint_after(Duration::from_millis(66));
        }
        let p = palette(false);
        let style = root.style_mut();
        style.visuals = egui::Visuals::light();
        style.wrap_mode = Some(egui::TextWrapMode::Wrap);
        style.visuals.override_text_color = Some(p.ink);
        style.spacing.item_spacing = egui::vec2(12., 10.);
        style.spacing.button_padding = egui::vec2(12., 8.);
        egui::Panel::top("welcome_top")
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(14, 40, 65))
                    .inner_margin(16),
            )
            .show(root, |ui| {
                ui.horizontal(|ui| {
                    visual::emblem(ui);
                    ui.label(visual::heading(ui, "AEGIS Remote", 20.).color(Color32::WHITE));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new("M36   /   Windows x64")
                                .size(13.)
                                .color(Color32::from_rgb(201, 223, 240)),
                        );
                    });
                });
            });
        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.background).inner_margin(22)).show(root,|ui|{
            egui::ScrollArea::vertical().auto_shrink([false,false]).show(ui,|ui|{
                ui.label(visual::heading(ui,"How will you use this PC?",25.).color(p.ink));
                ui.label(RichText::new("Unsigned engineering build. Use only on approved test computers.").color(p.caution).size(13.));
                ui.add_space(4.);
                if ui.available_width()>=645.{
                    ui.horizontal_top(|ui|{
                        ui.allocate_ui_with_layout(egui::vec2(222.,0.),egui::Layout::top_down(egui::Align::Min),|ui|{
                            ui.set_min_width(222.);
                            for i in 0..3{self.role(ui,i)}
                        });
                        ui.vertical(|ui|self.detail(ui));
                    });
                }else{
                    for i in 0..3{self.role(ui,i)}
                    self.detail(ui);
                }
                ui.add_space(4.);
                egui::Frame::new().fill(p.surface).inner_margin(15).corner_radius(12).show(ui,|ui|{
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui|{
                        if self.pending.is_some(){
                            ui.spinner();ui.label(self.busy);
                        }else if let Some(results)=self.results{
                            if let Some((n,Err(reason)))=results.iter().enumerate().find(|(_,r)|r.is_err()){
                                ui.colored_label(p.caution,format!("{} · {}",ROLES[n].1,reason));
                            }else{
                                visual::status(ui,p.positive,"3 program hashes verified");
                            }
                        }
                        if ui.add_enabled(self.pending.is_none(),egui::Button::new("Check again")).clicked(){self.scan();}
                        if ui.add_enabled(self.ready(),egui::Button::new("Test this PC")).clicked(){self.test();}
                    });
                    if let Some(note)=&self.notice{
                        match note{Ok(msg)=>{ui.colored_label(p.accent,msg);},Err(msg)=>{ui.colored_label(p.caution,*msg);}}
                    }
                    if let Some(d)=self.tested{
                        ui.colored_label(p.positive,format!("Encrypted local session passed in {} ms. No screen was captured.",d.as_millis()));
                    }else{
                        ui.label(RichText::new("The optional test uses a generated picture, chat and file data on this PC.").size(13.).color(p.muted));
                    }
                });
                ui.label(RichText::new("Open START-HERE.html for the setup guide and two-computer checklist.").size(12.5).color(p.muted));
            });
        });
    }
}
impl eframe::App for Welcome {
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        self.render(ui)
    }
}

pub fn run(pins: Pins) -> eframe::Result {
    let Ok(path) = std::env::current_exe() else {
        std::process::exit(2)
    };
    let Some(root) = path.parent() else {
        std::process::exit(2)
    };
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--verify-only")) {
        for (i, pin) in pins.iter().enumerate() {
            if let Err(reason) = verify(root, i, pin) {
                eprintln!("{reason}");
                std::process::exit(4);
            }
            println!("PASS {}", ROLES[i].1);
        }
        return Ok(());
    }
    let mut app = Welcome::new(root.to_path_buf(), pins);
    app.scan();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([880., 635.])
            .with_min_inner_size([495., 495.])
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../assets/aegis.png"))
                    .expect("included icon"),
            ),
        ..Default::default()
    };
    eframe::run_native(
        "AEGIS Remote | Get started",
        options,
        Box::new(move |_| Ok(Box::new(app))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const PIN: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    struct Set(PathBuf);
    impl Set {
        fn make() -> Self {
            let folder =
                std::env::temp_dir().join(format!("aegis start {}", aegis_hub::model::fresh_id()));
            fs::create_dir(&folder).unwrap();
            for p in PROGRAMS {
                let path = folder.join("Windows").join(p);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, b"abc").unwrap();
            }
            Self(folder)
        }
    }
    impl Drop for Set {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn wait(app: &mut Welcome) {
        let t = std::time::Instant::now();
        while app.pending.is_some() && t.elapsed() < Duration::from_secs(8) {
            app.poll();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(app.pending.is_none());
    }
    #[test]
    fn startup_check_does_not_launch_or_accept_mixed_editions() {
        let fixture = Set::make();
        let mut app = Welcome::new(fixture.0.clone(), [PIN; 3]);
        assert!(!app.ready());
        app.scan();
        wait(&mut app);
        assert!(app.ready() && app.notice.is_none() && app.tested.is_none());
        let p = fixture.0.join("Windows").join(PROGRAMS[1]);
        fs::write(&p, b"abd").unwrap();
        assert!(verify(&fixture.0, 1, PIN).is_err());
        app.scan();
        wait(&mut app);
        assert!(!app.ready());
        assert!(app.results.unwrap()[1].is_err());
        fs::remove_file(p).unwrap();
        assert!(verify(&fixture.0, 1, PIN).is_err());
        assert!(verify(&fixture.0, 0, "").is_err());
        assert!(verify(&fixture.0, 3, PIN).is_err());
    }
    #[test]
    fn launcher_can_run_local_test_after_verification() {
        let fixture = Set::make();
        let mut app = Welcome::new(fixture.0.clone(), [PIN; 3]);
        app.test();
        assert!(app.pending.is_none());
        app.scan();
        wait(&mut app);
        app.test();
        wait(&mut app);
        assert!(app.tested.is_some() && app.notice.is_none());
    }
    #[cfg(unix)]
    #[test]
    fn file_and_edition_links_are_refused_even_if_content_matches() {
        use std::os::unix::fs::symlink;
        let f = Set::make();
        let base = f.0.join("Windows");
        let program = base.join(PROGRAMS[1]);
        fs::remove_file(&program).unwrap();
        symlink(base.join(PROGRAMS[0]), &program).unwrap();
        assert!(verify(&f.0, 1, PIN).is_err());
        fs::rename(base.join("Full"), base.join("Relocated")).unwrap();
        symlink(base.join("Relocated"), base.join("Full")).unwrap();
        assert!(verify(&f.0, 0, PIN).is_err());
    }
    #[test]
    fn launch_screen_both_layouts_all_choices() {
        let fixture = Set::make();
        let mut app = Welcome::new(fixture.0.clone(), [PIN; 3]);
        app.scan();
        wait(&mut app);
        let ctx = egui::Context::default();
        for w in [495., 684., 880.] {
            for role in 0..3 {
                app.selected = role;
                for _ in 0..2 {
                    let input = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(w, 635.),
                        )),
                        ..Default::default()
                    };
                    let mut output = ctx.run_ui(input, |root| app.render(root));
                    output.textures_delta.clear();
                    assert!(output.shapes.len() > 10 && app.pending.is_none() && app.ready());
                }
            }
        }
    }
}
