//! Ephemeral messages and local sharing controls for a single authenticated call.
//! File handoff uses a fresh session and either a pause or negotiated exchange.
use super::*;
use std::collections::VecDeque;
use std::sync::{atomic::AtomicU64, Mutex, OnceLock};
use zeroize::Zeroizing;

#[derive(Clone, Default)]
pub struct Conversation(Arc<Mailbox>);
#[derive(Default)]
struct Mailbox {
    closed: AtomicBool,
    tools: AtomicBool,
    regions: AtomicBool,
    epoch: AtomicU64,
    local_browser: AtomicBool,
    peer_browser: AtomicBool,
    files: transfer::Transfers,
    exchange: AtomicBool,
    clip_in: Mutex<Option<Zeroizing<String>>>,
    clip_out: Mutex<Option<Zeroizing<String>>>,
    ready: AtomicBool,
    outgoing: Mutex<VecDeque<Zeroizing<String>>>,
    incoming: Mutex<VecDeque<Zeroizing<String>>>,
}
impl Conversation {
    pub fn enabled(&self) -> bool {
        !self.0.closed.load(Ordering::Acquire) && self.0.ready.load(Ordering::Acquire)
    }
    pub fn supports_tools(&self) -> bool {
        self.enabled() && self.0.tools.load(Ordering::Acquire)
    }
    pub fn supports_regions(&self) -> bool {
        self.supports_tools() && self.0.regions.load(Ordering::Acquire)
    }
    pub(super) fn enable_regions(&self) {
        self.0.regions.store(true, Ordering::Release);
    }
    pub(super) fn enable_exchange(&self) {
        self.0.exchange.store(true, Ordering::Release);
    }
    pub(super) fn enable_tools(&self) {
        self.0.tools.store(true, Ordering::Release);
    }
    pub fn files(&self) -> &transfer::Transfers {
        &self.0.files
    }
    pub fn set_browser(&self, on: bool) {
        self.0
            .local_browser
            .store(on && self.supports_tools(), Ordering::Release)
    }
    pub fn local_browser(&self) -> bool {
        self.supports_tools() && self.0.local_browser.load(Ordering::Acquire)
    }
    pub fn peer_browser(&self) -> bool {
        self.supports_tools() && self.0.peer_browser.load(Ordering::Acquire)
    }
    pub fn exchange(&self) -> bool {
        self.supports_tools() && self.0.exchange.load(Ordering::Acquire)
    }
    fn clear_clips(&self) {
        for cell in [&self.0.clip_in, &self.0.clip_out] {
            if let Ok(mut s) = cell.lock() {
                s.take();
            }
        }
    }
    pub fn send_clip(&self, text: &str) -> Result<(), &'static str> {
        let mut slot = self
            .0
            .clip_out
            .lock()
            .map_err(|_| "Clipboard unavailable")?;
        if self.exchange() && text.len() > 4096 {
            if slot.is_some() {
                return Err("Wait for the previous text to send.");
            }
            return self.files().offer_clipboard(text);
        }
        if !self.exchange() || !aegis_wire::valid_clip(text) {
            return Err("Use plain text up to 20 MB during an active exchange.");
        }
        if slot.is_some() {
            return Err("Wait for the previous text to send.");
        }
        *slot = Some(Zeroizing::new(text.to_owned()));
        Ok(())
    }
    pub fn take_clip(&self) -> Option<Zeroizing<String>> {
        self.0
            .clip_in
            .lock()
            .ok()?
            .take()
            .or_else(|| self.files().take_text())
    }
    pub(super) fn next_tools(&self, paused: bool) -> Option<aegis_wire::Tools> {
        let exchange = self.exchange();
        let clipboard = if exchange {
            self.0
                .clip_out
                .lock()
                .ok()?
                .take()
                .map(|mut v| std::mem::take(&mut *v))
        } else {
            None
        };
        self.supports_tools().then(|| aegis_wire::Tools {
            exchange,
            large: exchange,
            fast_blocks: exchange && self.files().fast(),
            epoch: self.0.epoch.load(Ordering::Acquire),
            browser: !paused && self.local_browser(),
            regions: self.supports_regions(),
            parcel: if (paused || exchange) && clipboard.is_none() {
                self.files().next()
            } else {
                None
            },
            clipboard,
        })
    }
    pub(super) fn receive_tools(
        &self,
        tools: Option<aegis_wire::Tools>,
        paused: bool,
        local_revision: Option<u64>,
    ) -> io::Result<()> {
        let Some(tools) = tools else {
            if self.supports_tools() {
                return Err(invalid("missing negotiated session options"));
            }
            return Ok(());
        };
        if !self.supports_tools() {
            return Err(invalid("unnegotiated session options"));
        }
        if tools.regions != self.supports_regions() {
            return Err(invalid("inconsistent region negotiation"));
        }
        // A rapid resume and second pause can happen between two refreshes.
        // Never carry an offer, saved permission or late block into that pause.
        let epoch = local_revision.unwrap_or(tools.epoch);
        let old = self.0.epoch.swap(epoch, Ordering::AcqRel);
        if old != epoch {
            self.clear_clips();
            self.files().set_open(false);
            self.set_browser(false);
        }
        let current = tools.epoch == epoch;
        self.0
            .peer_browser
            .store(current && tools.browser && !paused, Ordering::Release);
        let exchange = self.exchange() && tools.exchange;
        self.files()
            .set_open(exchange || (paused && epoch % 2 == 1));
        if exchange {
            self.files().negotiate_fast(tools.large)?;
        }
        if current && exchange {
            if let Some(clip) = tools.clipboard {
                if let Ok(mut slot) = self.0.clip_in.lock() {
                    if !self.0.closed.load(Ordering::Acquire) {
                        *slot = Some(Zeroizing::new(clip));
                    }
                }
            }
        }
        if paused || exchange {
            self.set_browser(false);
            if let Some(packet) = tools.parcel.filter(|_| current) {
                self.files().ingest(packet)
            }
        }
        Ok(())
    }
    pub fn send(&self, text: &str) -> Result<(), &'static str> {
        if !aegis_wire::valid_note(text) {
            return Err("Use up to 240 plain text characters on one line.");
        }
        let mut out = self.0.outgoing.lock().map_err(|_| "Chat unavailable")?;
        if !self.enabled() {
            return Err("Chat is unavailable for this session.");
        }
        if out.len() >= 8 {
            return Err("Queue full. Wait for the connection to catch up.");
        }
        out.push_back(Zeroizing::new(text.to_owned()));
        Ok(())
    }
    pub fn take(&self) -> Option<Zeroizing<String>> {
        self.0.incoming.lock().ok()?.pop_front()
    }
    pub fn pending(&self) -> usize {
        self.0.outgoing.lock().map_or(0, |q| q.len())
    }
    pub fn close(&self) {
        self.0.closed.store(true, Ordering::Release);
        self.0.ready.store(false, Ordering::Release);
        self.clear_clips();
        self.files().close();
        if let Ok(mut q) = self.0.outgoing.lock() {
            q.clear()
        }
        if let Ok(mut q) = self.0.incoming.lock() {
            q.clear()
        }
    }
    pub(super) fn accept(&self, note: Option<String>) {
        self.0.ready.store(true, Ordering::Release);
        if let Some(text) = note {
            if let Ok(mut q) = self.0.incoming.lock() {
                if self.0.closed.load(Ordering::Acquire) {
                    return;
                }
                if q.len() >= 48 {
                    q.pop_front();
                }
                q.push_back(Zeroizing::new(text));
            }
        }
    }
    pub(super) fn next(&self) -> Option<String> {
        self.0
            .outgoing
            .lock()
            .ok()?
            .pop_front()
            .map(|mut text| std::mem::take(&mut *text))
    }
}

#[derive(Default)]
pub(super) struct LiveSession {
    revision: AtomicU64,
    view_only: AtomicBool,
    pub(super) deadline: OnceLock<Instant>,
    pub(super) started: OnceLock<Instant>,
    pub(super) chat: Conversation,
}

impl StopSignal {
    pub fn conversation(&self) -> Conversation {
        self.live.chat.clone()
    }
    pub fn elapsed(&self) -> Duration {
        self.live
            .started
            .get()
            .map_or(Duration::ZERO, Instant::elapsed)
    }
    pub fn remaining(&self) -> Option<Duration> {
        self.live
            .deadline
            .get()
            .map(|d| d.saturating_duration_since(Instant::now()))
    }
    pub fn pause_sharing(&self) {
        // Removing permission is permanent for this invitation, including after resume.
        self.remove_pointer();
        self.live.chat.set_browser(false);
        let _ = self
            .live
            .revision
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                (v % 2 == 0).then_some(v + 1)
            });
    }
    pub fn resume_view_only(&self) {
        self.live.chat.files().set_open(false);
        let _ = self
            .live
            .revision
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                (v % 2 == 1).then_some(v + 1)
            });
    }
    pub fn is_paused(&self) -> bool {
        self.revision() % 2 == 1
    }
    pub fn remove_pointer(&self) {
        self.live.view_only.store(true, Ordering::Release)
    }
    pub fn pointer_removed(&self) -> bool {
        self.live.view_only.load(Ordering::Acquire)
    }
    pub(super) fn revision(&self) -> u64 {
        self.live.revision.load(Ordering::Acquire)
    }
}

/// One response to a screen refresh, after authenticated decoding.
pub struct Update {
    pub frame: RefreshFrame,
    pub seconds_left: u16,
    pub pointer: bool,
}
pub enum RefreshFrame {
    Regions {
        base: u64,
        index: u64,
        width: u32,
        height: u32,
        parts: Vec<aegis_host_engine::EncodedRegion>,
    },
    Paused,
    Unchanged {
        base: u64,
        index: u64,
    },
    Png {
        base: u64,
        index: u64,
        width: u32,
        height: u32,
        rect: [u32; 4],
        bytes: Vec<u8>,
    },
}
impl AttendedClient {
    /// Probe only after normal authentication and user approval. An older peer
    /// responds with its original ping and keeps sending full frames.
    pub fn negotiate_updates(&mut self) -> io::Result<bool> {
        if self.live.enabled() {
            return Ok(true);
        }
        match self.request(Command::Ping)? {
            Command::Status { state } if state == aegis_wire::TOOLS_CAPABILITY => {
                self.live.enable_tools();
                self.live.accept(None);
                Ok(true)
            }
            Command::Status { state } if state == aegis_wire::UPDATES_CAPABILITY => {
                match self.request(Command::Ping)? {
                    Command::Status { state } if state == aegis_wire::TOOLS_CAPABILITY => {
                        self.live.enable_tools();
                        match self.request(Command::Ping)? {
                            Command::Status { state }
                                if state == aegis_wire::REGIONS_CAPABILITY =>
                            {
                                self.live.enable_regions()
                            }
                            Command::Status { state } if state == aegis_wire::TOOLS_CAPABILITY => {}
                            _ => return Err(invalid("unrecognized region capability response")),
                        }
                    }
                    Command::Status { state } if state == aegis_wire::UPDATES_CAPABILITY => {}
                    _ => return Err(invalid("unrecognized session options")),
                }
                self.live.accept(None);
                Ok(true)
            }
            Command::Status { state } if state == "alive:attended_lab" => Ok(false),
            _ => Err(invalid("unrecognized host capability response")),
        }
    }
    pub fn conversation(&self) -> Conversation {
        self.live.clone()
    }
    /// Ask for a new baseline on the next normal update. This does not
    /// reconnect, unpause the host, alter consent or start a file transfer.
    pub fn request_full_image(&mut self) {
        self.need_full = true;
    }
    pub fn refresh(&mut self) -> io::Result<Update> {
        if !self.live.enabled() {
            return Err(invalid("screen updates were not negotiated"));
        }
        let after = if self.need_full { 0 } else { self.last_frame };
        let note = self.live.next();
        let Command::Report {
            screen,
            note,
            tools,
            pointer,
            seconds_left,
        } = self.request(Command::Refresh {
            after,
            note,
            tools: self.live.next_tools(self.need_full),
        })?
        else {
            return Err(invalid("unexpected screen update response"));
        };
        if pointer && self.mode != Consent::ViewAndControl {
            return Err(invalid("remote permission elevation"));
        }
        let frame = match screen {
            ScreenUpdate::Paused => {
                self.need_full = true;
                RefreshFrame::Paused
            }
            ScreenUpdate::Unchanged { base, index } if base == after && index > self.last_frame => {
                self.last_frame = index;
                RefreshFrame::Unchanged { base, index }
            }
            ScreenUpdate::Regions {
                base,
                index,
                width,
                height,
                parts,
            } if self.live.supports_regions()
                && base == after
                && base != 0
                && index > self.last_frame =>
            {
                let mut decoded = Vec::with_capacity(parts.len());
                let mut remaining = MAX_PNG_BYTES;
                for part in parts {
                    let bytes = B64.decode(part.data_base64).map_err(wrap)?;
                    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                        return Err(invalid("invalid region image"));
                    }
                    remaining = remaining
                        .checked_sub(bytes.len())
                        .ok_or_else(|| invalid("region update exceeds image limit"))?;
                    decoded.push(aegis_host_engine::EncodedRegion {
                        rect: part.rect,
                        bytes,
                    });
                }
                self.last_frame = index;
                RefreshFrame::Regions {
                    base,
                    index,
                    width,
                    height,
                    parts: decoded,
                }
            }
            ScreenUpdate::Image {
                base,
                index,
                width,
                height,
                rect,
                data_base64,
            } if (base == 0 || base == after) && index > self.last_frame => {
                let bytes = B64.decode(data_base64).map_err(wrap)?;
                if bytes.len() > MAX_PNG_BYTES || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                    return Err(invalid("invalid image payload"));
                }
                self.last_frame = index;
                self.need_full = false;
                RefreshFrame::Png {
                    base,
                    index,
                    width,
                    height,
                    rect,
                    bytes,
                }
            }
            _ => return Err(invalid("mismatched or repeated desktop update")),
        };
        if !pointer {
            self.mode = Consent::ViewOnly;
        }
        let announced = self.personal
            && self.live.supports_regions()
            && tools.as_ref().is_some_and(|t| t.exchange);
        let paired = announced && self.live.exchange();
        let paused = matches!(frame, RefreshFrame::Paused);
        self.live.receive_tools(tools, paused, None)?;
        if announced {
            self.live.enable_exchange();
            if paired && !paused {
                self.live.files().accept_personal_offer();
            }
        }
        self.live.accept(note);
        Ok(Update {
            frame,
            pointer,
            seconds_left,
        })
    }
}
impl Drop for AttendedClient {
    fn drop(&mut self) {
        self.live.close();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_second_pause_rejects_messages_from_the_first() {
        let wire = Conversation::default();
        wire.enable_tools();
        wire.accept(None);
        let reply = |epoch| {
            Some(aegis_wire::Tools {
                epoch,
                browser: false,
                regions: false,
                parcel: None,
                exchange: false,
                large: false,
                fast_blocks: false,
                clipboard: None,
            })
        };
        wire.receive_tools(reply(1), true, Some(1)).unwrap();
        let g = wire.files().generation().unwrap();
        wire.files()
            .offer(g, "Test.log".into(), Zeroizing::new(b"Test".to_vec()))
            .unwrap();
        let previous = wire.next_tools(true);
        wire.receive_tools(previous, true, Some(3)).unwrap();
        assert!(wire.files().status().progress.is_none());
        assert!(wire
            .files()
            .offer(g, "Test.log".into(), Zeroizing::new(b"Test".to_vec()))
            .is_err());
        assert!(wire.next_tools(true).unwrap().parcel.is_none());
    }
    #[test]
    fn delayed_chat_delivery_does_not_outlive_disconnect() {
        let wire = Conversation::default();
        wire.accept(Some("first".into()));
        wire.close();
        wire.accept(Some("late".into()));
        assert!(!wire.enabled());
        assert!(wire.take().is_none() && wire.send("stale").is_err());
    }
    #[test]
    fn chat_is_ephemeral_plain_text_and_bounded() {
        let chat = Conversation::default();
        assert!(chat.send("not connected").is_err());
        chat.accept(None);
        assert!(chat.send("hello\r\n").is_err());
        for i in 0..8 {
            chat.send(&format!("Note {i}")).unwrap()
        }
        assert!(chat.send("too much").is_err());
        assert_eq!(chat.next().as_deref(), Some("Note 0"));
        for i in 0..49 {
            chat.accept(Some(format!("Line {i}")))
        }
        assert_eq!(chat.take().unwrap().as_str(), "Line 1");
        chat.close();
        assert!(chat.take().is_none());
        assert!(chat.next().is_none());
        assert!(!chat.enabled());
    }
}
