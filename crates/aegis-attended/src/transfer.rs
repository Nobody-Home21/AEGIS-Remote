//! One bounded file in an authorized session. Personal transfers use the
//! local inbox. Attended transfers require an explicit decision per file.
pub use aegis_wire::{valid_filename, FILE_LIMIT};
use aegis_wire::{Parcel, CHUNK};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use zeroize::Zeroizing;
type Bytes = Zeroizing<Vec<u8>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Offering,
    Sending,
    Confirming,
    Offered,
    Receiving,
    Ready,
}
#[derive(Clone)]
pub struct Progress {
    pub id: u64,
    pub name: String,
    pub length: usize,
    pub hash: String,
    pub phase: Phase,
    pub done: usize,
}
#[derive(Default, Clone)]
pub struct TransferStatus {
    pub open: bool,
    pub progress: Option<Progress>,
    pub notice: Option<&'static str>,
}
#[path = "transfer_stream.rs"]
mod streaming;
use streaming::Flow;
struct Item {
    flow: Flow,
    info: Progress,
    bytes: Bytes,
}
#[derive(Default)]
struct Slot {
    admitted_bytes: u64,
    admitted_count: u32,
    fast: bool,
    personal_receipt: bool,
    text: Option<Zeroizing<String>>,
    sealed: bool,
    open: bool,
    item: Option<Item>,
    control: Option<Parcel>,
    notice: Option<&'static str>,
    generation: u64,
}
impl Slot {
    // Charge before accepting any payload. Canceled reservations are
    // intentionally charged for the lifetime of this exchange.
    fn reserve(&mut self, id: u64, length: u64) -> bool {
        if self.admitted_count >= 256 || length > 10_000_000_000 - self.admitted_bytes {
            self.notice = Some("Incoming transfer quota reached. Start a new support session.");
            self.control = Some(Parcel::Cancel { id });
            return false;
        }
        self.admitted_count += 1;
        self.admitted_bytes += length;
        true
    }
    fn clear(&mut self, notice: &'static str, cancel: bool) {
        if let Some(item) = self.item.take() {
            if cancel {
                self.control = Some(Parcel::Cancel { id: item.info.id });
            }
        }
        self.personal_receipt = false;
        self.notice = Some(notice);
    }
    fn next(&mut self) -> Option<Parcel> {
        if !self.open {
            return None;
        }
        if let Some(p) = self.control.take() {
            return Some(p);
        }
        let item = self.item.as_mut()?;
        if item.info.phase != Phase::Sending {
            return None;
        }
        if !matches!(item.flow, Flow::Memory) {
            return self.next_block();
        }
        let start = item.info.done;
        let end = (start + CHUNK).min(item.info.length);
        let data = B64.encode(&item.bytes[start..end]);
        item.info.done = end;
        if end == item.info.length {
            item.info.phase = Phase::Confirming;
        }
        Some(Parcel::Chunk {
            id: item.info.id,
            offset: start as u32,
            data,
        })
    }
    fn ingest(&mut self, packet: Parcel) {
        if !self.open || !packet.valid() {
            return;
        }
        let id = packet.id();
        match packet {
            Parcel::StreamOffer {
                id,
                name,
                length,
                sha256,
                clipboard,
            } => return self.incoming_stream(id, name, length, sha256, clipboard),
            Parcel::Block { id, offset, data } => return self.block(id, offset, &data),
            Parcel::Chunk {
                id,
                offset,
                ref data,
            } if self.personal_receipt => {
                return self.block(id, u64::from(offset), data);
            }
            _ => {}
        }
        if let Parcel::Offer {
            name,
            length,
            sha256,
            ..
        } = packet
        {
            if let Some(other) = &self.item {
                if other.info.phase == Phase::Offering {
                    self.clear("Both sides offered a file. Try again one at a time.", false);
                }
                if self.control.is_none() {
                    self.control = Some(Parcel::Cancel { id });
                }
                return;
            }
            if self.control.is_some() {
                return;
            }
            if !self.reserve(id, u64::from(length)) {
                return;
            }
            self.notice = None;
            self.item = Some(Item {
                flow: Flow::Memory,
                info: Progress {
                    id,
                    name,
                    length: length as usize,
                    hash: sha256,
                    phase: Phase::Offered,
                    done: 0,
                },
                bytes: Bytes::default(),
            });
            return;
        }
        let Some(item) = self.item.as_mut() else {
            return;
        };
        let info = &mut item.info;
        // An in-flight record can arrive just after a local cancellation.
        if info.id != id {
            return;
        }
        match packet {
            Parcel::Accept { .. } if info.phase == Phase::Offering => info.phase = Phase::Sending,
            Parcel::Cancel { .. } => {
                self.control = None;
                self.clear("The other person declined or canceled.", false);
            }
            Parcel::Received { .. } if info.phase == Phase::Confirming => {
                self.clear("Received and verified on the other PC.", false)
            }
            Parcel::Chunk { offset, data, .. }
                if matches!(item.flow, Flow::Memory)
                    && info.phase == Phase::Receiving
                    && offset as usize == info.done =>
            {
                let expected = (info.length - info.done).min(CHUNK);
                if !matches!(B64.decode_vec(&data, &mut item.bytes), Ok(()))
                    || item.bytes.len() != info.done + expected
                {
                    self.clear("Invalid block. File discarded.", true);
                    return;
                }
                info.done += expected;
                if info.done == info.length {
                    if digest(&item.bytes) != info.hash || !valid_content(&info.name, &item.bytes) {
                        self.clear("File integrity or content check failed.", true);
                        return;
                    }
                    info.phase = Phase::Ready;
                    self.control = Some(Parcel::Received { id });
                }
            }
            _ => self.clear("Unexpected transfer sequence. File discarded.", true),
        }
    }
}
fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn valid_content(name: &str, b: &[u8]) -> bool {
    !b.is_empty() && b.len() <= FILE_LIMIT && valid_filename(name)
}

#[derive(Default)]
pub struct Transfers(Mutex<Slot>);
impl Transfers {
    pub(super) fn negotiate_fast(&self, requested: bool) -> std::io::Result<()> {
        let mut slot = self
            .0
            .lock()
            .map_err(|_| std::io::Error::other("transfer unavailable"))?;
        if slot.fast != requested && slot.item.is_some() {
            return Err(std::io::Error::other(
                "transfer block mode changed mid-session",
            ));
        }
        slot.fast = requested && slot.open && !slot.sealed;
        Ok(())
    }
    pub(super) fn fast(&self) -> bool {
        self.0.lock().is_ok_and(|s| s.open && !s.sealed && s.fast)
    }
    pub(super) fn set_open(&self, open: bool) {
        if let Ok(mut s) = self.0.lock() {
            if !s.sealed && s.open != open {
                let generation = s.generation.wrapping_add(1);
                *s = Slot {
                    open,
                    generation,
                    ..Slot::default()
                };
            }
        }
    }
    // This belongs to one session only. A late refresh must not reopen it
    // after Stop, even if a file chooser retains an Arc to the old session.
    pub(super) fn close(&self) {
        if let Ok(mut s) = self.0.lock() {
            *s = Slot {
                sealed: true,
                ..Slot::default()
            };
        }
    }
    pub fn in_flight(&self) -> bool {
        self.0.lock().is_ok_and(|s| {
            s.open
                && (s.control.is_some()
                    || s.item.as_ref().is_some_and(|x| {
                        matches!(
                            x.info.phase,
                            Phase::Sending | Phase::Receiving | Phase::Confirming
                        )
                    }))
        })
    }
    pub fn status(&self) -> TransferStatus {
        self.0
            .lock()
            .map(|s| TransferStatus {
                open: s.open,
                progress: s.item.as_ref().map(|x| x.info.clone()),
                notice: s.notice,
            })
            .unwrap_or_default()
    }
    /// A picker result from a previous pause cannot start a later transfer.
    pub fn generation(&self) -> Option<u64> {
        self.0
            .lock()
            .ok()
            .and_then(|s| s.open.then_some(s.generation))
    }
    pub fn offer(&self, generation: u64, name: String, bytes: Bytes) -> Result<(), &'static str> {
        if !valid_filename(&name) {
            return Err("Choose a portable file name up to 180 UTF-8 bytes.");
        }
        if !valid_content(&name, &bytes) {
            return Err("Choose a nonempty file up to 16 MiB.");
        }
        let hash = digest(&bytes);
        let mut s = self.0.lock().map_err(|_| "Transfer unavailable")?;
        if !s.open || s.generation != generation {
            return Err("Sharing changed. Pause again and reselect the file.");
        }
        if s.item.is_some() || s.control.is_some() {
            return Err("Wait for the current file to finish.");
        }
        let id = (OsRng.next_u64() >> 11).max(1);
        let length = bytes.len();
        s.control = Some(Parcel::Offer {
            id,
            name: name.clone(),
            length: length as u32,
            sha256: hash.clone(),
        });
        s.item = Some(Item {
            flow: Flow::Memory,
            info: Progress {
                id,
                name,
                length,
                hash,
                phase: Phase::Offering,
                done: 0,
            },
            bytes,
        });
        s.notice = None;
        Ok(())
    }
    pub fn accept(&self, id: u64) {
        if let Ok(mut s) = self.0.lock() {
            if let Some(item) = s.item.as_mut() {
                if matches!(item.flow, Flow::Memory)
                    && item.info.id == id
                    && item.info.phase == Phase::Offered
                {
                    item.info.phase = Phase::Receiving;
                    s.control = Some(Parcel::Accept { id });
                }
            }
        }
    }
    pub fn discard(&self, id: u64) {
        if let Ok(mut s) = self.0.lock() {
            if let Some(item) = s.item.as_ref().filter(|x| x.info.id == id) {
                let done = item.info.phase == Phase::Ready;
                s.clear(
                    if done {
                        "File discarded."
                    } else {
                        "Transfer canceled."
                    },
                    !done,
                );
            }
        }
    }
    /// A local save must request the *same* verified file the user saw.
    pub fn verified(&self, id: u64) -> Option<Bytes> {
        let s = self.0.lock().ok()?;
        let item = s.item.as_ref()?;
        (s.open && item.info.id == id && item.info.phase == Phase::Ready)
            .then(|| item.bytes.clone())
    }
    pub fn saved(&self, id: u64) {
        if let Ok(mut s) = self.0.lock() {
            if s.item
                .as_ref()
                .is_some_and(|x| x.info.id == id && x.info.phase == Phase::Ready)
            {
                s.clear("Saved a verified copy on this PC.", false)
            }
        }
    }
    pub(super) fn next(&self) -> Option<Parcel> {
        self.0.lock().ok()?.next()
    }
    pub(super) fn ingest(&self, packet: Parcel) {
        if let Ok(mut s) = self.0.lock() {
            s.ingest(packet)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pair() -> (Transfers, Transfers, u64) {
        let (a, b) = (Transfers::default(), Transfers::default());
        for t in [&a, &b] {
            t.set_open(true)
        }
        a.offer(
            a.generation().unwrap(),
            "Notes.txt".into(),
            Bytes::new(b"One\nTwo".to_vec()),
        )
        .unwrap();
        let packet = a.next().unwrap();
        let id = packet.id();
        b.ingest(packet);
        (a, b, id)
    }
    #[test]
    fn verified_save_never_overwrites_or_changes_type() {
        let dir = std::env::temp_dir().join(format!("aegis-save-{:016x}", OsRng.next_u64()));
        std::fs::create_dir(&dir).unwrap();
        let t = Transfers::default();
        t.set_open(true);
        let data = b"abc";
        t.ingest(Parcel::Offer {
            id: 1,
            name: "report.txt".into(),
            length: 3,
            sha256: digest(data),
        });
        let dst = dir.join("chosen.txt");
        assert!(t.save_verified(1, &dst).is_err());
        t.accept(1);
        t.ingest(Parcel::Chunk {
            id: 1,
            offset: 0,
            data: B64.encode(data),
        });
        assert!(t.save_verified(1, &dir.join("a.exe")).is_err());
        t.save_verified(1, &dst).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), data);
        assert!(t.save_verified(1, &dst).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn web_ids_and_signatures() {
        for _ in 0..32 {
            assert!(pair().2 < 1 << 53);
        }
        assert!(valid_content("case.pdf", b"%PDF-1.7\n%%EOF"));
        assert!(valid_content("disk.iso", &[0, 255, 1]));
        assert!(valid_content("case.jpg", b"\xff\xd8\xff\xff\xd9"));
        assert!(!valid_content("..", b"test"));
    }
    #[test]
    fn late_packet_after_disconnect_cannot_reopen_a_file() {
        let (a, b, id) = pair();
        b.accept(id);
        a.ingest(b.next().unwrap());
        assert!(a.in_flight());
        let chunk = a.next().unwrap();
        assert!(matches!(chunk, Parcel::Chunk { .. }));
        b.close();
        b.set_open(true);
        b.ingest(chunk);
        assert!(b.verified(id).is_none());
        assert!(b.generation().is_none() && b.status().progress.is_none());
        assert!(!b.in_flight() && b.next().is_none());
    }
    #[test]
    fn approval_precedes_bytes_and_approval_is_bound_to_offer() {
        let (a, b, id) = pair();
        assert_eq!(b.status().progress.unwrap().phase, Phase::Offered);
        assert!(b.verified(id).is_none());
        b.accept(id.wrapping_add(1));
        assert!(b.next().is_none());
        assert!(a.next().is_none());
        b.accept(id);
        a.ingest(b.next().unwrap());
        b.ingest(a.next().unwrap());
        assert_eq!(b.verified(id).unwrap().as_slice(), b"One\nTwo");
        a.ingest(b.next().unwrap());
        assert!(a.status().progress.is_none());
        b.saved(id);
        assert!(b.verified(id).is_none());
    }
    #[test]
    fn damaged_or_out_of_order_chunks_never_become_savable() {
        for (offset, text) in [(0, "Bad\nOne"), (1, "One\nTwo"), (0, "x")] {
            let (_, b, id) = pair();
            b.accept(id);
            b.next();
            b.ingest(Parcel::Chunk {
                id,
                offset,
                data: B64.encode(text),
            });
            assert!(b.verified(id).is_none());
            assert_eq!(b.next(), Some(Parcel::Cancel { id }));
            assert!(b.status().progress.is_none())
        }
    }
    #[test]
    fn size_content_and_paused_generation_are_enforced() {
        let a = Transfers::default();
        a.set_open(true);
        let g = a.generation().unwrap();
        for (name, data) in [
            ("a:b", vec![1, 2, 3]),
            ("PRN.cmd", vec![0]),
            ("x.txt", vec![b'a'; FILE_LIMIT + 1]),
            ("../x.txt", vec![1]),
            ("z.txt", vec![]),
        ] {
            assert!(a.offer(g, name.into(), Bytes::new(data)).is_err())
        }
        a.set_open(false);
        a.set_open(true);
        assert!(a.offer(g, "z.txt".into(), Bytes::new(vec![b'a'])).is_err())
    }
    #[test]
    fn max_file_is_bounded_and_released_on_resume() {
        let (a, b) = (Transfers::default(), Transfers::default());
        a.set_open(true);
        b.set_open(true);
        a.offer(
            a.generation().unwrap(),
            "Limit.log".into(),
            Bytes::new(vec![b'q'; FILE_LIMIT]),
        )
        .unwrap();
        let p = a.next().unwrap();
        let id = p.id();
        b.ingest(p);
        b.accept(id);
        a.ingest(b.next().unwrap());
        for _ in 0..FILE_LIMIT / CHUNK {
            b.ingest(a.next().unwrap())
        }
        assert_eq!(b.verified(id).unwrap().len(), FILE_LIMIT);
        b.set_open(false);
        assert!(b.verified(id).is_none());
        assert!(b.next().is_none());
    }
    #[test]
    fn cancel_discards_pending_bytes_and_simultaneous_offers_recover() {
        let (a, b, id) = pair();
        b.discard(id);
        a.ingest(b.next().unwrap());
        assert!(a.status().progress.is_none());
        assert!(a.next().is_none());
        for x in [&a, &b] {
            x.offer(
                x.generation().unwrap(),
                "a.txt".into(),
                Bytes::new(vec![b'7']),
            )
            .unwrap()
        }
        let (aa, bb) = (a.next().unwrap(), b.next().unwrap());
        a.ingest(bb);
        b.ingest(aa);
        a.ingest(b.next().unwrap());
        b.ingest(a.next().unwrap());
        assert!(a.status().progress.is_none() && b.status().progress.is_none());
    }
}
