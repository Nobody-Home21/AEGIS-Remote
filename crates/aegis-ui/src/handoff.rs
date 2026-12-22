//! Local-only file chooser. No incoming path ever reaches File::open.
//! Only negotiated Web exchanges allow offers outside a native pause.
use super::{visual, Palette};
use aegis_attended::{
    transfer::{valid_filename, Phase, FILE_LIMIT},
    Conversation,
};
use eframe::egui;
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::mpsc,
};
use zeroize::Zeroizing;
type Task = Result<(), &'static str>;
#[derive(Default)]
pub(super) struct Files {
    pub(super) selected: bool,
    worker: Option<mpsc::Receiver<Task>>,
    problem: Option<&'static str>,
    seen: Option<u64>,
    clip: String,
    received: Option<Zeroizing<String>>,
    clip_status: Option<&'static str>,
    epoch: Option<u64>,
}
impl Drop for Files {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.clip.zeroize();
    }
}
fn restricted(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use std::path::{Component, Prefix};
        use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
        let mut parts = path.components();
        let Some(Component::Prefix(p)) = parts.next() else {
            return true;
        };
        let Prefix::Disk(drive) = p.kind() else {
            return true;
        };
        if !matches!(parts.next(), Some(Component::RootDir))
            || parts.any(|c| !matches!(c, Component::Normal(_)))
        {
            return true;
        }
        let root = [drive as u16, 58, 92, 0];
        // SAFETY: root holds a NUL-terminated UTF-16 drive root for the call.
        if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
            return true;
        }
        for part in path.ancestors() {
            match fs::symlink_metadata(part) {
                Ok(metadata) if metadata.file_attributes() & 0x400 != 0 => return true,
                Err(e) if part != path || e.kind() != std::io::ErrorKind::NotFound => return true,
                _ => {}
            }
        }
    }
    !path.is_absolute() || path.ancestors().any(|p| p.is_symlink())
}
fn checked_name(path: &Path) -> Result<&str, &'static str> {
    let name = path
        .file_name()
        .and_then(|x| x.to_str())
        .filter(|x| valid_filename(x))
        .ok_or("Use a simple name ending in .txt, .log, .pdf, .jpg, .jpeg or .png.")?;
    if restricted(path) {
        return Err("Use an ordinary local folder without links.");
    }
    Ok(name)
}
fn read_selected(path: &Path) -> Result<(String, Zeroizing<Vec<u8>>), &'static str> {
    let name = checked_name(path)?;
    let file = fs::File::open(path).map_err(|_| "Could not open the selected file.")?;
    let info = file
        .metadata()
        .map_err(|_| "Cannot read this file's details.")?;
    if !info.is_file() || info.len() == 0 || info.len() > FILE_LIMIT as u64 {
        return Err("Choose a regular file between 1 byte and 16 MiB.");
    }
    let mut data = Zeroizing::new(Vec::with_capacity(info.len() as usize));
    file.take(FILE_LIMIT as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| "Could not finish reading the file.")?;
    if data.len() != info.len() as usize {
        return Err("The file changed. Select it again.");
    }
    Ok((name.to_string(), data))
}
fn save_selected(path: &Path, name: &str, data: &[u8]) -> Task {
    let chosen = checked_name(path)?;
    if !valid_filename(name)
        || !chosen
            .to_ascii_lowercase()
            .ends_with(&name[name.len() - 4..].to_ascii_lowercase())
    {
        return Err("Keep the original file type.");
    }
    let mut output = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|_| {
            "Choose a new name in a writable folder. Existing files are never replaced."
        })?;
    if output
        .write_all(data)
        .and_then(|_| output.sync_all())
        .is_err()
    {
        drop(output);
        let _ = fs::remove_file(path);
        return Err("Writing failed. Check free space and retry.");
    }
    Ok(())
}

#[cfg(windows)]
fn pick(save: Option<&str>) -> Result<Option<PathBuf>, &'static str> {
    file_dialog(save, false)
}
#[cfg(windows)]
pub(super) fn pick_invitation() -> Result<Option<PathBuf>, &'static str> {
    file_dialog(None, true)
}
#[cfg(windows)]
fn file_dialog(save: Option<&str>, invitation: bool) -> Result<Option<PathBuf>, &'static str> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::{
        System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED},
        UI::Controls::Dialogs::*,
    };
    let mut buffer = vec![0u16; 32768];
    if let Some(name) = save {
        if !valid_filename(name) {
            return Err("Unsupported name.");
        }
        for (slot, c) in buffer.iter_mut().zip(name.encode_utf16()) {
            *slot = c;
        }
    }
    let filter: Vec<_> = if invitation {
        "AEGIS Hub invitation (*.aegis)\0*.aegis\0\0"
    } else {
        "Supported files (*.txt, *.log, *.png, *.jpg, *.jpeg, *.pdf)\0*.txt;*.log;*.png;*.pdf;*.jpg;*.jpeg\0\0"
    }
    .encode_utf16()
    .collect();
    let title: Vec<_> = if invitation {
        "Open your AEGIS Hub invitation\0"
    } else if save.is_some() {
        "Save a new local copy\0"
    } else {
        "Select a file to offer to the other person\0"
    }
    .encode_utf16()
    .collect();
    let mut request = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: filter.as_ptr(),
        lpstrFile: buffer.as_mut_ptr(),
        nMaxFile: buffer.len() as u32,
        lpstrTitle: title.as_ptr(),
        nFilterIndex: 1,
        Flags: OFN_EXPLORER
            | OFN_HIDEREADONLY
            | OFN_NOCHANGEDIR
            | OFN_PATHMUSTEXIST
            | OFN_NODEREFERENCELINKS
            | OFN_DONTADDTORECENT
            | OFN_NONETWORKBUTTON
            | if save.is_some() {
                OFN_NOTESTFILECREATE
            } else {
                OFN_FILEMUSTEXIST
            },
        ..Default::default()
    };
    // SAFETY: this dedicated thread owns all buffers and COM for the lifetime
    // of the synchronous dialog. The UI continues to process the stop button.
    unsafe {
        if CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) < 0 {
            return Err("Windows file picker unavailable.");
        }
        let ok = if save.is_some() {
            GetSaveFileNameW(&mut request)
        } else {
            GetOpenFileNameW(&mut request)
        };
        let error = if ok == 0 { CommDlgExtendedError() } else { 0 };
        CoUninitialize();
        if ok == 0 {
            return if error == 0 {
                Ok(None)
            } else {
                Err("Windows could not open the file picker.")
            };
        }
    }
    let length = buffer
        .iter()
        .position(|x| *x == 0)
        .ok_or("Path too long.")?;
    Ok(Some(
        std::ffi::OsString::from_wide(&buffer[..length]).into(),
    ))
}
#[cfg(not(windows))]
fn pick(_: Option<&str>) -> Result<Option<PathBuf>, &'static str> {
    Err("The desktop file chooser requires Windows.")
}
impl Files {
    fn begin(&mut self, wire: &Conversation, save: Option<(u64, String)>) {
        let Some(generation) = wire.files().generation() else {
            return;
        };
        if self.worker.is_some() {
            return;
        }
        let wire = wire.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        self.worker = Some(rx);
        self.problem = None;
        if std::thread::Builder::new()
            .name("aegis-file-dialog".into())
            .spawn(move || {
                let action = || -> Task {
                    let Some(path) = pick(save.as_ref().map(|p| p.1.as_str()))? else {
                        return Ok(());
                    };
                    if !wire.supports_tools() || wire.files().generation() != Some(generation) {
                        return Err("That pause ended. No action taken.");
                    }
                    if let Some((id, name)) = save {
                        if wire.exchange()
                            && wire.files().status().progress.is_some_and(|p| {
                                p.id == id && p.phase == Phase::Offered && p.length > FILE_LIMIT
                            })
                        {
                            checked_name(&path)?;
                            return wire.files().accept_to(id, &path);
                        }
                        let data = wire
                            .files()
                            .verified(id)
                            .ok_or("This file is no longer available.")?;
                        save_selected(&path, &name, &data)?;
                        wire.files().saved(id);
                    } else {
                        let chosen = checked_name(&path)?;
                        if wire.exchange()
                            && fs::metadata(&path).is_ok_and(|m| m.len() > FILE_LIMIT as u64)
                        {
                            let file = fs::File::open(&path)
                                .map_err(|_| "Cannot read the selected file.")?;
                            return wire.files().offer_file(generation, chosen.to_owned(), file);
                        }
                        let (name, data) = read_selected(&path)?;
                        wire.files().offer(generation, name, data)?;
                    }
                    Ok(())
                };
                let _ = tx.send(action());
            })
            .is_err()
        {
            self.worker = None;
            self.problem = Some("Could not start the file picker.")
        }
    }
    pub fn incoming(&self, wire: &Conversation) -> bool {
        wire.files()
            .status()
            .progress
            .is_some_and(|x| x.phase == Phase::Offered)
    }
    pub fn tabs(&mut self, ui: &mut egui::Ui, wire: &Conversation, unread: usize) {
        if !wire.supports_tools() {
            self.selected = false;
            return;
        }
        if let Some(rx) = &self.worker {
            match rx.try_recv() {
                Ok(result) => {
                    self.problem = result.err();
                    self.worker = None
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.worker = None;
                    self.problem = Some("File picker closed unexpectedly.")
                }
                _ => {}
            }
        }
        if self.epoch != wire.files().generation() {
            use zeroize::Zeroize;
            self.clip.zeroize();
            self.received = None;
            self.clip_status = None;
            self.epoch = wire.files().generation();
        }
        if let Some(text) = wire.take_clip() {
            self.received = Some(text);
            self.selected = true;
        }
        let status = wire.files().status();
        if let Some(file) = status.progress {
            if self.seen != Some(file.id) {
                self.seen = Some(file.id);
                self.problem = None;
                self.selected = true;
            }
        } else if !status.open {
            self.selected = false;
            self.problem = None;
        }
        let incoming = self.incoming(wire);
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut self.selected,
                false,
                if unread > 0 {
                    format!("Chat ({unread})")
                } else {
                    "Chat".into()
                },
            );
            ui.selectable_value(
                &mut self.selected,
                true,
                if incoming {
                    "File offer"
                } else if wire.exchange() {
                    "Files & clipboard"
                } else {
                    "Files"
                },
            );
        });
        ui.add_space(6.);
    }
    pub fn show(&mut self, ui: &mut egui::Ui, p: Palette, wire: &Conversation) {
        let state = wire.files().status();
        egui::ScrollArea::vertical().id_salt("file_pane").auto_shrink([false,false]).show(ui,|ui|{
            ui.heading("File handoff");
            ui.add_space(6.);
            if !state.open{
                ui.label("The person sharing must pause the screen before either person can send a file. This removes pointer access for the rest of the call.");
                return
            }
            if wire.exchange(){ui.label("Accept expected files only. The other person cannot browse this PC.");}
            else{ui.label(egui::RichText::new("Sharing is paused. Save before resuming. Unsaved files will be discarded.").color(p.muted));}
            ui.add_space(9.);
            if self.worker.is_some(){ui.horizontal_wrapped(|ui|{ui.spinner();ui.label("Choose a file in the Windows dialog.");});}
            if let Some(err)=self.problem{ui.colored_label(p.caution,err);}
            let enabled=self.worker.is_none();
            if let Some(f)=state.progress{
                let id=f.id;
                ui.strong(&f.name);
                ui.small(format!("{} bytes",f.length)).on_hover_text(format!("SHA-256  {}",f.hash));
                ui.separator();
                match f.phase{
                    Phase::Offered=>{
                        ui.label("The other person wants to send this file. Accept only if you expect it.");
                        if f.length>FILE_LIMIT {
                            if visual::action(ui,p,"Accept and choose destination…",enabled).clicked(){self.begin(wire,Some((id,f.name.clone())))}
                        } else if visual::action(ui,p,"Accept into memory",enabled).clicked(){wire.files().accept(id);}
                    }
                    Phase::Offering=>{ui.label("Waiting for the other person to accept…");}
                    Phase::Receiving|Phase::Sending=>{
                        ui.label(if f.phase==Phase::Sending{"Sending…"}else{"Receiving…"});
                        ui.add(egui::ProgressBar::new(f.done as f32/f.length as f32).show_percentage());
                    }
                    Phase::Confirming=>{ui.label("Waiting for checksum confirmation…");}
                    Phase::Ready=>{
                        visual::status(ui,p.positive,"SHA-256 matched");
                        ui.label("Review the sender before saving. Files are never opened automatically.");
                        if visual::action(ui,p,"Save a copy…",enabled).clicked(){self.begin(wire,Some((id,f.name)))}
                    }
                }
                if ui.add_enabled(enabled,egui::Button::new(match f.phase{Phase::Offered=>"Decline",Phase::Ready=>"Discard",_=>"Cancel transfer"})).clicked(){wire.files().discard(id);self.problem=None}
            }else{
                if let Some(notice)=state.notice{ui.strong(notice);ui.add_space(6.);}
                ui.label(if wire.exchange(){"TXT, LOG, PDF, JPEG or PNG up to 5 GB. Choose a destination for large files."}else{"UTF-8 text, logs, PDF, JPEG or PNG up to 16 MiB. Remove private data first."});
                ui.add_space(6.);
                if visual::action(ui,p,"Choose a file to offer…",enabled).clicked(){self.begin(wire,None)}
                ui.small("Only the name, size and checksum are offered. The other person must accept before any contents are sent.");
            }
            if wire.exchange(){
                use zeroize::Zeroize;
                ui.separator();ui.heading("Clipboard");
                ui.small("Plain text up to 20 MB. Review before sending. Never share passwords.");
                let field_id=ui.make_persistent_id("clipboard_message");
                if ui.memory(|m|m.has_focus(field_id)){
                    ui.input_mut(|i|i.events.retain(|ev|{
                        if let egui::Event::Paste(v)=ev{
                            if v.len()>4096 {
                                if v.len()<=20_000_000 {self.clip.zeroize();self.clip.push_str(v);self.clip_status=None;}
                                else {self.clip.zeroize();self.clip_status=Some("Text exceeds 20 MB.");}
                                return false
                            }
                        }
                        true
                    }));
                }
                let large=self.clip.len()>8192;
                let mut preview=if large { self.clip.chars().take(220).collect::<String>() }else{String::new()};
                if large {ui.small(format!("Preview · {} bytes · Send text includes all text",self.clip.len()));}
                let edit=ui.add(egui::TextEdit::multiline(if large{&mut preview}else{&mut self.clip}).id(field_id).interactive(!large).desired_width(f32::INFINITY).desired_rows(3).char_limit(20_000_000).hint_text("Paste or type text"));
                super::forget_secret_history(&edit);preview.zeroize();
                ui.horizontal_wrapped(|ui|{
                    if ui.add_enabled(!large,egui::Button::new("Paste")).clicked(){edit.request_focus();ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);}
                    if ui.add_enabled(!self.clip.is_empty(),egui::Button::new("Send text")).clicked(){
                        match wire.send_clip(&self.clip){Ok(())=>{self.clip.zeroize(); self.clip_status=Some("Text queued");},Err(e)=>self.clip_status=Some(e)}
                    }
                    if ui.button("Clear").clicked(){self.clip.zeroize();self.clip_status=None;}
                });
                if let Some(msg)=self.clip_status{ui.small(msg);}
                if let Some(t)=self.received.as_ref(){
                    ui.strong(format!("From the web client · {} bytes",t.len()));
                    ui.label(t.chars().take(180).collect::<String>());
                    if ui.button("Copy all to this PC").clicked(){ui.ctx().copy_text(t.to_string());self.received=None;self.clip_status=Some("Copied");}
                    if ui.button("Dismiss").clicked(){self.received=None;}
                }
            }
        });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_replace_or_extension_change_and_bounded_read() {
        let dir = std::env::temp_dir().join(format!("aegis-file-{}", aegis_hub::model::fresh_id()));
        fs::create_dir(&dir).unwrap();
        let a = dir.join("note.txt");
        assert!(save_selected(&a, "report.png", b"test").is_err());
        save_selected(&a, "original.txt", b"abc").unwrap();
        assert!(save_selected(&a, "other.txt", b"changed").is_err());
        assert_eq!(read_selected(&a).unwrap().1.as_slice(), b"abc");
        fs::write(&a, vec![0; FILE_LIMIT + 1]).unwrap();
        assert!(read_selected(&a).is_err());
        assert!(checked_name(&dir.join("setup.exe")).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
