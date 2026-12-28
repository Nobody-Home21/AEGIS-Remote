// Large web transfers are opt-in, use one bounded block at a time and never
// interpret the remote filename as a local path.
use super::*;

use aegis_wire::stream::{Format, BLOCK_BYTES, FILE_BYTES, TEXT_BYTES};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
};

pub(super) struct Output {
    file: Option<File>,
    part: PathBuf,
    destination: PathBuf,
    hash: Sha256,
    format: Format,
}
impl Drop for Output {
    fn drop(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.part);
    }
}
#[cfg(target_os = "linux")]
fn available(folder: &Path) -> Option<u64> {
    let stat = rustix::fs::statvfs(folder).ok()?;
    stat.f_bavail.checked_mul(stat.f_frsize)
}
#[cfg(windows)]
fn available(folder: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<_> = folder
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free = 0;
    // SAFETY: the wide buffer is terminated and free is a valid out-parameter.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free)
}
fn enough(path: &Path, n: usize) -> bool {
    #[cfg(any(windows, target_os = "linux"))]
    {
        path.parent()
            .and_then(available)
            .is_some_and(|bytes| bytes >= (n as u64).saturating_add(256 * 1024 * 1024))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (path, n);
        true
    }
}
impl Output {
    fn begin(destination: &Path) -> Result<Self, &'static str> {
        if destination.try_exists().unwrap_or(true) {
            return Err("Choose a new file name. AEGIS never overwrites a file.");
        }
        let part = destination.with_file_name(format!(
            ".aegis-{:032x}.part",
            u128::from(OsRng.next_u64()) << 64 | u128::from(OsRng.next_u64())
        ));
        let mut opt = OpenOptions::new();
        opt.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opt.mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opt.share_mode(0);
        }
        let file = opt
            .open(&part)
            .map_err(|_| "Cannot create a private temporary file in this folder.")?;
        Ok(Self {
            file: Some(file),
            part,
            destination: destination.into(),
            hash: Sha256::new(),
            format: Format::default(),
        })
    }
    fn write(&mut self, info: &Progress, b: &[u8]) -> bool {
        if (info.done / (32 * 1024 * 1024) != (info.done + b.len()) / (32 * 1024 * 1024)
            && !enough(&self.destination, info.length.saturating_sub(info.done)))
            || !self.format.push(&info.name, b)
            || !self.file.as_mut().is_some_and(|f| f.write_all(b).is_ok())
        {
            return false;
        }
        self.hash.update(b);
        if info.done + b.len() != info.length {
            return true;
        }
        if !self.format.finish(&info.name) || hex::encode(self.hash.clone().finalize()) != info.hash
        {
            return false;
        }
        if !self.file.take().is_some_and(|f| f.sync_all().is_ok()) {
            return false;
        }
        // Preserve Windows attachment provenance on NTFS before publishing.
        #[cfg(windows)]
        {
            let mut zone = self.part.as_os_str().to_owned();
            zone.push(":Zone.Identifier");
            if fs::write(zone, b"[ZoneTransfer]\r\nZoneId=3\r\n").is_err() {
                return false;
            }
        }
        // Atomic no-clobber publish. The final path never contains partial data.
        fs::hard_link(&self.part, &self.destination).is_ok()
    }
}
pub(super) enum Flow {
    Memory,
    Clipboard,
    Source(File),
    AwaitPath,
    Destination(Box<Output>),
}

fn checked_dir(dir: &Path) -> bool {
    let Ok(m) = fs::symlink_metadata(dir) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    m.is_dir() && !m.is_symlink()
}

fn inbox_file(home: &Path, name: &str) -> Option<Output> {
    if !valid_filename(name) || !home.is_absolute() || !home.ancestors().all(checked_dir) {
        return None;
    }
    #[cfg(windows)]
    if !matches!(home.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
    {
        return None;
    }
    let mut path = home.to_owned();
    for segment in ["Downloads", "AEGIS Inbox"] {
        path.push(segment);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        #[cfg(not(unix))]
        let _ = &mut builder;
        if let Err(e) = builder.create(&path) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                return None;
            }
        }
        if !checked_dir(&path) {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(&path).ok()?;
            if m.uid() != fs::metadata(home).ok()?.uid() || m.mode() & 0o022 != 0 {
                return None;
            }
        }
    }
    for index in 0..100 {
        let candidate = if index == 0 {
            path.join(name)
        } else {
            path.join(format!("{}-{name}", index + 1))
        };
        if fs::symlink_metadata(&candidate).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return Output::begin(&candidate).ok();
        }
    }
    None
}
impl Transfers {
    pub fn save_verified(&self, id: u64, destination: &Path) -> Result<(), &'static str> {
        let slot = self.0.lock().map_err(|_| "Transfer unavailable.")?;
        let item = slot
            .item
            .as_ref()
            .filter(|item| {
                item.info.id == id
                    && item.info.phase == Phase::Ready
                    && item.bytes.len() == item.info.length
                    && matches!(item.flow, Flow::Memory)
            })
            .ok_or("File is no longer ready.")?;
        let name = destination
            .file_name()
            .and_then(|v| v.to_str())
            .filter(|v| valid_filename(v))
            .ok_or("Choose a portable file name.")?;
        let suffix = |n: &str| {
            Path::new(n)
                .extension()
                .and_then(|s| s.to_str())
                .map(str::to_ascii_lowercase)
        };
        if !destination.is_absolute() || suffix(name) != suffix(&item.info.name) {
            return Err("Keep the original file type.");
        }
        if !enough(destination, item.info.length) {
            return Err("Keep at least 256 MiB free after saving.");
        }
        let mut output = Output::begin(destination)?;
        let mut progress = item.info.clone();
        progress.done = 0;
        if !output.write(&progress, &item.bytes) {
            return Err("Save failed. Check disk space and use a local NTFS folder on Windows.");
        }
        Ok(())
    }
    pub(crate) fn accept_personal_offer(&self) {
        self.receive_inbox(|| {
            std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
        });
    }
    fn receive_inbox(&self, root: impl FnOnce() -> Option<PathBuf>) {
        let Ok(mut s) = self.0.lock() else { return };
        if !s.open || s.sealed || s.control.is_some() {
            return;
        }
        let Some(item) = s.item.as_mut().filter(|f| {
            f.info.phase == Phase::Offered && matches!(f.flow, Flow::Memory | Flow::AwaitPath)
        }) else {
            return;
        };
        let Some(file) = root()
            .and_then(|home| inbox_file(&home, &item.info.name))
            .filter(|out| enough(&out.destination, item.info.length))
        else {
            s.clear(
                "Personal delivery stopped. Check the local Downloads / AEGIS Inbox folder.",
                true,
            );
            return;
        };
        let id = item.info.id;
        item.flow = Flow::Destination(Box::new(file));
        item.info.phase = Phase::Receiving;
        s.personal_receipt = true;
        s.control = Some(Parcel::Accept { id });
    }

    pub fn offer_file(
        &self,
        generation: u64,
        name: String,
        mut source: File,
    ) -> Result<(), &'static str> {
        let error = "File changed, unreadable or unavailable.";
        let meta = source.metadata().map_err(|_| error)?;
        let length = meta.len();
        if !valid_filename(&name)
            || !meta.is_file()
            || !(FILE_LIMIT as u64 + 1..=FILE_BYTES).contains(&length)
        {
            return Err("Choose a supported file up to 5 GB.");
        }
        let mut hash = Sha256::new();
        let mut format = Format::default();
        let mut buf = Bytes::new(vec![0; 1024 * 1024]);
        let mut left = length;
        while left > 0 {
            if self.generation() != Some(generation) {
                return Err("Session ended.");
            }
            let n = left.min(buf.len() as u64) as usize;
            source.read_exact(&mut buf[..n]).map_err(|_| error)?;
            if !format.push(&name, &buf[..n]) {
                return Err("The contents do not match this file type.");
            }
            hash.update(&buf[..n]);
            left -= n as u64;
        }
        if !format.finish(&name) || source.metadata().map_err(|_| error)?.len() != length {
            return Err(error);
        }
        source.rewind().map_err(|_| error)?;
        self.offer_stream(
            generation,
            name,
            length,
            hex::encode(hash.finalize()),
            Flow::Source(source),
            Bytes::default(),
        )
    }
    pub(crate) fn offer_clipboard(&self, text: &str) -> Result<(), &'static str> {
        if text.len() > TEXT_BYTES || !aegis_wire::stream::plain(text) {
            return Err("Choose plain text up to 20 MB.");
        }
        let generation = self.generation().ok_or("Exchange unavailable.")?;
        self.offer_stream(
            generation,
            "clipboard.txt".into(),
            text.len() as u64,
            digest(text.as_bytes()),
            Flow::Clipboard,
            Bytes::new(text.as_bytes().to_vec()),
        )
    }
    fn offer_stream(
        &self,
        generation: u64,
        name: String,
        length: u64,
        hash: String,
        flow: Flow,
        bytes: Bytes,
    ) -> Result<(), &'static str> {
        let mut s = self.0.lock().map_err(|_| "Transfer unavailable.")?;
        if !s.open || s.generation != generation || s.item.is_some() || s.control.is_some() {
            return Err("Wait for a free transfer slot.");
        }
        let clipboard = matches!(flow, Flow::Clipboard);
        let id = (OsRng.next_u64() >> 11).max(1);
        let offer = Parcel::StreamOffer {
            id,
            name: name.clone(),
            length,
            sha256: hash.clone(),
            clipboard,
        };
        if !offer.valid() {
            return Err("Unsupported transfer.");
        }
        let length = usize::try_from(length).map_err(|_| "A 64-bit client is required.")?;
        s.control = Some(offer);
        s.item = Some(Item {
            info: Progress {
                id,
                name,
                length,
                hash,
                done: 0,
                phase: Phase::Offering,
            },
            flow,
            bytes,
        });
        s.notice = None;
        Ok(())
    }
    pub fn accept_to(&self, id: u64, path: &Path) -> Result<(), &'static str> {
        let mut s = self.0.lock().map_err(|_| "Transfer unavailable.")?;
        let item = s
            .item
            .as_mut()
            .filter(|i| {
                i.info.id == id
                    && i.info.phase == Phase::Offered
                    && matches!(i.flow, Flow::AwaitPath)
            })
            .ok_or("Offer expired.")?;
        let chosen = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("Invalid destination.")?;
        let suffix = |name: &str| {
            Path::new(name)
                .extension()
                .and_then(|x| x.to_str())
                .map(str::to_ascii_lowercase)
        };
        if !path.is_absolute()
            || !valid_filename(chosen)
            || suffix(chosen) != suffix(&item.info.name)
        {
            return Err("Choose a local file of the same type.");
        }
        if !enough(path, item.info.length) {
            return Err("Keep at least 256 MiB free after saving.");
        }
        item.flow = Flow::Destination(Box::new(Output::begin(path)?));
        item.info.phase = Phase::Receiving;
        s.control = Some(Parcel::Accept { id });
        Ok(())
    }
    pub(crate) fn take_text(&self) -> Option<Zeroizing<String>> {
        self.0.lock().ok()?.text.take()
    }
}
impl Slot {
    pub(super) fn incoming_stream(
        &mut self,
        id: u64,
        name: String,
        length: u64,
        hash: String,
        clipboard: bool,
    ) {
        if self.item.is_some() || self.control.is_some() || usize::try_from(length).is_err() {
            if self
                .item
                .as_ref()
                .is_some_and(|v| v.info.phase == Phase::Offering)
            {
                self.clear("Simultaneous offers. Please retry.", false);
            }
            if self.control.is_none() {
                self.control = Some(Parcel::Cancel { id });
            }
            return;
        }
        if !clipboard && !self.reserve(id, length) {
            return;
        }
        let (phase, flow) = if clipboard {
            self.control = Some(Parcel::Accept { id });
            (Phase::Receiving, Flow::Clipboard)
        } else {
            (Phase::Offered, Flow::AwaitPath)
        };
        self.item = Some(Item {
            info: Progress {
                id,
                name,
                length: length as usize,
                hash,
                phase,
                done: 0,
            },
            flow,
            bytes: Bytes::default(),
        });
        self.notice = None;
    }
    pub(super) fn next_block(&mut self) -> Option<Parcel> {
        let item = self.item.as_mut()?;
        let start = item.info.done;
        let end = (start
            + if self.fast {
                aegis_wire::stream::FAST_BLOCK_BYTES
            } else {
                BLOCK_BYTES
            })
        .min(item.info.length);
        let data = match &mut item.flow {
            Flow::Source(file) => {
                let mut buf = Bytes::new(vec![0; end - start]);
                if file.read_exact(&mut buf).is_err() {
                    self.clear("Cannot read the selected file.", true);
                    return self.control.take();
                }
                B64.encode(&*buf)
            }
            Flow::Clipboard => B64.encode(&item.bytes[start..end]),
            _ => return None,
        };
        item.info.done = end;
        if end == item.info.length {
            item.info.phase = Phase::Confirming;
        }
        Some(Parcel::Block {
            id: item.info.id,
            offset: start as u64,
            data,
        })
    }
    pub(super) fn block(&mut self, id: u64, offset: u64, data: &str) {
        let Some(item) = self.item.as_mut().filter(|i| i.info.id == id) else {
            return;
        };
        let info = &mut item.info;
        let Ok(bytes) = B64.decode(data).map(Zeroizing::new) else {
            self.clear("Damaged data.", true);
            return;
        };
        if info.phase != Phase::Receiving
            || info.done as u64 != offset
            || bytes.len()
                != (info.length - info.done).min(
                    if self.personal_receipt && info.length <= FILE_LIMIT {
                        CHUNK
                    } else if self.fast {
                        aegis_wire::stream::FAST_BLOCK_BYTES
                    } else {
                        BLOCK_BYTES
                    },
                )
        {
            self.clear("Invalid block sequence. Transfer discarded.", true);
            return;
        }
        match &mut item.flow {
            Flow::Clipboard => item.bytes.extend_from_slice(&bytes),
            Flow::Destination(out) => {
                if !out.write(info, &bytes) {
                    self.clear("Write or verification failed. No copy saved.", true);
                    return;
                }
            }
            _ => {
                self.clear("Transfer was not accepted.", true);
                return;
            }
        }
        info.done += bytes.len();
        if info.done == info.length {
            if matches!(item.flow, Flow::Clipboard) {
                let Ok(text) = std::str::from_utf8(&item.bytes) else {
                    self.clear("Invalid text.", true);
                    return;
                };
                if digest(&item.bytes) != info.hash || !aegis_wire::stream::plain(text) {
                    self.clear("Invalid clipboard content.", true);
                    return;
                }
                self.text = Some(Zeroizing::new(text.to_owned()));
                self.clear("Text received. Review before copying.", false);
            } else {
                let message = if self.personal_receipt {
                    "Received in Downloads / AEGIS Inbox. Scan before opening."
                } else {
                    "Verified and saved to your chosen folder."
                };
                self.clear(message, false);
            }
            self.control = Some(Parcel::Received { id });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aegis-large-test-{:016x}", OsRng.next_u64()));
        fs::create_dir(&dir).unwrap();
        dir
    }
    fn inbound() -> Transfers {
        let t = Transfers::default();
        t.set_open(true);
        t.0.lock().unwrap().ingest(Parcel::StreamOffer {
            id: 45,
            name: "memo.txt".into(),
            length: FILE_BYTES,
            sha256: "b".repeat(64),
            clipboard: false,
        });
        t
    }

    #[test]
    fn approval_destination_and_cancellation() {
        let dir = directory();
        let t = inbound();
        let dst = dir.join("memo.txt");
        t.accept(45);
        assert!(t.accept_to(46, &dst).is_err());
        assert!(t.accept_to(45, &dir.join("different.pdf")).is_err());
        fs::write(&dst, b"existing").unwrap();
        assert!(t.accept_to(45, &dst).is_err());
        assert_eq!(fs::read(&dst).unwrap(), b"existing");
        fs::remove_file(&dst).unwrap();
        t.accept_to(45, &dst).unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        t.close();
        assert!(!dst.exists());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn offsets_above_four_gib_and_invalid_sequence() {
        let dir = directory();
        let t = inbound();
        let dst = dir.join("memo.txt");
        t.accept_to(45, &dst).unwrap();
        let mut slot = t.0.lock().unwrap();
        assert!(matches!(slot.next(), Some(Parcel::Accept { id: 45 })));
        let at = 1_u64 << 32;
        // Exercise the counter boundary without allocating a multi-gigabyte fixture.
        slot.item.as_mut().unwrap().info.done = at as usize;
        let data = B64.encode(vec![b'a'; BLOCK_BYTES]);
        slot.block(45, at, &data);
        assert_eq!(
            slot.item.as_ref().unwrap().info.done as u64,
            at + BLOCK_BYTES as u64
        );
        slot.block(45, at, &data);
        assert!(matches!(slot.next(), Some(Parcel::Cancel { id: 45 })));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn publish_requires_verified_bytes_and_no_existing_destination() {
        let dir = directory();
        let path = dir.join("memo.txt");
        let data = b"example";
        let info = Progress {
            id: 4,
            name: "memo.txt".into(),
            length: data.len(),
            done: 0,
            phase: Phase::Receiving,
            hash: digest(data),
        };
        assert!(!Output::begin(&path).unwrap().write(&info, b"changed"));
        assert!(!path.exists());
        let mut writer = Output::begin(&path).unwrap();
        fs::write(&path, b"original").unwrap();
        assert!(!writer.write(&info, data));
        drop(writer);
        assert_eq!(fs::read(&path).unwrap(), b"original");
        fs::remove_file(&path).unwrap();
        assert!(Output::begin(&path).unwrap().write(&info, data));
        assert_eq!(fs::read(&path).unwrap(), data);
        fs::remove_file(&path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn block_size_is_opt_in_and_stable_during_an_offer() {
        let legacy = inbound();
        legacy.negotiate_fast(false).unwrap();
        assert!(legacy.negotiate_fast(true).is_err());
        assert!(!legacy.fast());
        let session = Transfers::default();
        session.negotiate_fast(true).unwrap();
        assert!(!session.fast());
        session.set_open(true);
        assert!(!session.fast());
        session.negotiate_fast(true).unwrap();
        assert!(session.fast());
        session.0.lock().unwrap().ingest(Parcel::StreamOffer {
            id: 45,
            name: "memo.txt".into(),
            length: FILE_BYTES,
            sha256: "b".repeat(64),
            clipboard: false,
        });
        session.negotiate_fast(true).unwrap();
        assert!(session.negotiate_fast(false).is_err());
        assert!(session.fast());
        session.set_open(false);
        session.set_open(true);
        assert!(!session.fast());
        session.close();
        session.set_open(true);
        session.negotiate_fast(true).unwrap();
        assert!(!session.fast());
    }

    #[test]
    fn personal_delivery_is_private_verified_and_never_replaces() {
        let home = directory();
        let bytes = &[0, 255, 3, 4];
        let name = "a.b.zip";
        let dst = home.join("Downloads").join("AEGIS Inbox");
        let t = Transfers::default();
        t.set_open(true);
        for i in 1..=3 {
            t.ingest(Parcel::Offer {
                id: i,
                name: name.into(),
                length: 4,
                sha256: digest(bytes),
            });
            assert_eq!(t.status().progress.unwrap().phase, Phase::Offered);
            assert!(t.0.lock().unwrap().next().is_none());
            t.receive_inbox(|| Some(home.clone()));
            assert!(matches!(t.0.lock().unwrap().next(),Some(Parcel::Accept{id}) if id==i));
            let data = if i == 3 {
                B64.encode([0, 0, 0, 0])
            } else {
                B64.encode(bytes)
            };
            t.ingest(Parcel::Chunk {
                id: i,
                offset: 0,
                data,
            });
            let answer = t.0.lock().unwrap().next();
            if i == 3 {
                assert!(matches!(answer, Some(Parcel::Cancel { .. })))
            } else {
                assert!(matches!(answer, Some(Parcel::Received { .. })))
            }
        }
        assert_eq!(fs::read(dst.join(name)).unwrap(), bytes);
        assert_eq!(fs::read(dst.join("2-a.b.zip")).unwrap(), bytes);
        assert_eq!(fs::read_dir(&dst).unwrap().count(), 2);
        let large = inbound();
        large.receive_inbox(|| Some(home.clone()));
        assert!(matches!(
            large.0.lock().unwrap().next(),
            Some(Parcel::Accept { id: 45 })
        ));
        large.close();
        assert_eq!(fs::read_dir(&dst).unwrap().count(), 2);
        fs::remove_dir_all(home).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn linked_inbox_is_refused() {
        let dir = directory();
        std::os::unix::fs::symlink(&dir, dir.join("Downloads")).unwrap();
        let t = inbound();
        t.receive_inbox(|| Some(dir.clone()));
        assert!(matches!(
            t.0.lock().unwrap().next(),
            Some(Parcel::Cancel { id: 45 })
        ));
        assert!(!dir.join("AEGIS Inbox").exists());
        fs::remove_dir_all(dir).unwrap();
    }
    /// Same synthetic PDF framing as tools/tests/m67_capacity.py. This standalone
    /// disk test needs a disposable local directory and at least 5 GB free.
    #[test]
    #[ignore = "requires a private temporary directory with 5 GB free"]
    #[cfg(target_pointer_width = "64")]
    fn receive_five_gb_to_disk() {
        let dir = std::env::temp_dir().join(format!("aegis-capacity-{:016x}", OsRng.next_u64()));
        fs::create_dir(&dir).unwrap();
        let dst = dir.join("sample.pdf");
        let transfer = Transfers::default();
        transfer.set_open(true);
        transfer.0.lock().unwrap().ingest(Parcel::StreamOffer {
            id: 86,
            name: "sample.pdf".to_owned(),
            length: FILE_BYTES,
            sha256: "ae4f59336ee3f98cb8f70c0a5c4e2ea460642ca5098acb895184d20f2dc32917".to_owned(),
            clipboard: false,
        });
        transfer.accept_to(86, &dst).unwrap();
        let mut slot = transfer.0.lock().unwrap();
        assert!(matches!(slot.next(), Some(Parcel::Accept { id: 86 })));
        let mut buf = vec![0; BLOCK_BYTES];
        for start in (0..FILE_BYTES as usize).step_by(BLOCK_BYTES) {
            let n = BLOCK_BYTES.min(FILE_BYTES as usize - start);
            if start == 0 {
                buf[..5].copy_from_slice(b"%PDF-");
            }
            if start + n == FILE_BYTES as usize {
                buf[n - 5..n].copy_from_slice(b"%%EOF");
            }
            slot.ingest(Parcel::Block {
                id: 86,
                offset: start as u64,
                data: B64.encode(&buf[..n]),
            });
            if start == 0 {
                buf[..5].fill(0);
            }
            if start + n < FILE_BYTES as usize {
                assert_eq!(slot.item.as_ref().unwrap().info.done, start + n);
            }
        }
        assert!(matches!(slot.next(), Some(Parcel::Received { id: 86 })));
        assert_eq!(fs::metadata(&dst).unwrap().len(), FILE_BYTES);
        fs::remove_file(dst).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}

#[cfg(test)]
mod quota_tests {
    use super::*;
    #[test]
    fn reserve_and_never_wrap() {
        let mut slot = Slot::default();
        assert!(slot.reserve(1, 5_000_000_000));
        assert!(slot.reserve(2, 5_000_000_000));
        assert!(!slot.reserve(3, 1));
        assert!(!slot.reserve(4, u64::MAX));
        let mut slot = Slot::default();
        for id in 1..=256 {
            assert!(slot.reserve(id, 1));
        }
        assert!(!slot.reserve(257, 1));
    }
}
