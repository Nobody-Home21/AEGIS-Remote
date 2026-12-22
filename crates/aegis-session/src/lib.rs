//! Transport-independent **attended session policy gate** for AEGIS Remote.
//!
//! This is NOT a cryptographic protocol, authentication mechanism, remote
//! desktop engine, or network service. The eventual authenticated transport
//! MUST verify every identity and bind the handshake transcript to `Binding`
//! before the host-side broker creates or calls this gate. In particular,
//! `approve` MUST only be called after a local host consent event.
//!
//! The gate intentionally lacks any unattended, secure-desktop, or privilege
//! escalation path. All policy is fail-closed. A revoked gate cannot be revived.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

const MAX_SESSION_LIFETIME: Duration = Duration::from_secs(30 * 60);
const MAX_FRAME_AGE: Duration = Duration::from_millis(1500);
const MAX_FRAME_REFS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub tenant: String,
    pub device: String,
    pub technician: String,
    pub handshake: String,
}

impl Binding {
    pub fn validate(&self) -> Result<(), Denied> {
        for value in [
            &self.tenant,
            &self.device,
            &self.technician,
            &self.handshake,
        ] {
            if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
                return Err(Denied::InvalidBinding);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consent {
    ViewOnly,
    ViewAndControl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Pending,
    Approved(Consent),
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    InvalidBinding,
    BindingMismatch,
    ConsentRequired,
    ControlNotApproved,
    Expired,
    Revoked,
    Replay,
    NoRecentFrame,
    InvalidGeneration,
}

#[derive(Debug, Clone, Copy)]
struct FrameRef {
    index: u64,
    recorded_at: Instant,
}

/// This type is never a substitute for an authenticated network connection.
/// Its methods run in the host's trusted session worker only.
#[derive(Debug)]
pub struct SessionGate {
    binding: Binding,
    expires: Option<Instant>,
    phase: Phase,
    generation: u64,
    last_frame_index: u64,
    last_input_index: u64,
    recent_frames: VecDeque<FrameRef>,
}

impl SessionGate {
    /// Create an attended-only gate after externally verified authentication.
    /// TTL is capped at 30 minutes; a zero TTL yields an immediately expired gate.
    pub fn new(binding: Binding, now: Instant, ttl: Duration) -> Result<Self, Denied> {
        binding.validate()?;
        let bounded = ttl.min(MAX_SESSION_LIFETIME);
        let expires = now.checked_add(bounded).ok_or(Denied::Expired)?;
        Self::with_expiry(binding, Some(expires))
    }

    /// Used only for authenticated foreground connections, after either an
    /// explicit local decision or a host-scoped local preauthorization.
    pub fn with_expiry(binding: Binding, expires: Option<Instant>) -> Result<Self, Denied> {
        binding.validate()?;
        Ok(Self {
            binding,
            expires,
            phase: Phase::Pending,
            generation: 1,
            last_frame_index: 0,
            last_input_index: 0,
            recent_frames: VecDeque::new(),
        })
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn expires_at(&self) -> Option<Instant> {
        self.expires
    }

    fn check(&self, caller: &Binding, now: Instant) -> Result<(), Denied> {
        if &self.binding != caller {
            return Err(Denied::BindingMismatch);
        }
        if self.phase == Phase::Revoked {
            return Err(Denied::Revoked);
        }
        if self.expires.is_some_and(|d| now >= d) {
            return Err(Denied::Expired);
        }
        Ok(())
    }

    /// Host-side only: requires a separately verified, explicit local approval.
    /// Does not accept an approval from an untrusted controller message.
    pub fn approve(
        &mut self,
        caller: &Binding,
        now: Instant,
        consent: Consent,
    ) -> Result<u64, Denied> {
        self.check(caller, now)?;
        if self.phase != Phase::Pending {
            return Err(Denied::Replay);
        }
        self.phase = Phase::Approved(consent);
        Ok(self.generation)
    }

    pub fn authorize_view(&self, caller: &Binding, now: Instant) -> Result<(), Denied> {
        self.check(caller, now)?;
        match self.phase {
            Phase::Approved(_) => Ok(()),
            Phase::Pending => Err(Denied::ConsentRequired),
            Phase::Revoked => Err(Denied::Revoked),
        }
    }

    /// Record a frame reference ONLY after a frame is authenticated and encrypted
    /// by a separately validated media engine. The frame index must increase.
    pub fn record_frame(
        &mut self,
        caller: &Binding,
        now: Instant,
        index: u64,
    ) -> Result<(), Denied> {
        self.authorize_view(caller, now)?;
        if index == 0 || index <= self.last_frame_index {
            return Err(Denied::Replay);
        }
        if self
            .recent_frames
            .back()
            .is_some_and(|frame| now < frame.recorded_at)
        {
            return Err(Denied::NoRecentFrame); // Fail closed on a backward-clock test fixture or inconsistent timestamp.
        }
        self.last_frame_index = index;
        self.recent_frames.push_back(FrameRef {
            index,
            recorded_at: now,
        });
        while self.recent_frames.len() > MAX_FRAME_REFS {
            self.recent_frames.pop_front();
        }
        self.prune_frames(now);
        Ok(())
    }

    fn prune_frames(&mut self, now: Instant) {
        while self
            .recent_frames
            .front()
            .is_some_and(|f| now.saturating_duration_since(f.recorded_at) > MAX_FRAME_AGE)
        {
            self.recent_frames.pop_front();
        }
    }

    /// Requires separate host consent, correct generation and session binding,
    /// a recently authenticated screen frame, and monotonically increasing input.
    pub fn authorize_input(
        &mut self,
        caller: &Binding,
        now: Instant,
        input_index: u64,
        frame_index: u64,
        generation: u64,
    ) -> Result<(), Denied> {
        self.check(caller, now)?;
        if !matches!(self.phase, Phase::Approved(Consent::ViewAndControl)) {
            return Err(match self.phase {
                Phase::Pending => Denied::ConsentRequired,
                _ => Denied::ControlNotApproved,
            });
        }
        if generation != self.generation {
            return Err(Denied::InvalidGeneration);
        }
        if input_index == 0 || input_index <= self.last_input_index {
            return Err(Denied::Replay);
        }
        self.prune_frames(now);
        if !self.recent_frames.iter().any(|f| {
            f.index == frame_index
                && now >= f.recorded_at
                && now.duration_since(f.recorded_at) <= MAX_FRAME_AGE
        }) {
            return Err(Denied::NoRecentFrame);
        }
        self.last_input_index = input_index;
        Ok(())
    }

    /// Any host-side Stop, sign-out, lock, disconnect, or explicit revocation
    /// must call this and tear down media/input keys in the transport.
    pub fn revoke(&mut self) {
        if self.phase == Phase::Revoked {
            return;
        }
        self.phase = Phase::Revoked;
        self.recent_frames.clear();
        self.generation = self.generation.saturating_add(1);
    }
}

#[cfg(test)]
#[test]
fn open_ended_is_still_revocable_and_requires_approval() {
    let b = Binding {
        tenant: "t".into(),
        device: "d".into(),
        technician: "a".into(),
        handshake: "h".into(),
    };
    let now = Instant::now();
    let mut g = SessionGate::with_expiry(b.clone(), None).unwrap();
    assert_eq!(g.authorize_view(&b, now), Err(Denied::ConsentRequired));
    g.approve(&b, now, Consent::ViewOnly).unwrap();
    for secs in [301, 1801, 86400, 86400 * 365] {
        g.authorize_view(&b, now + Duration::from_secs(secs))
            .unwrap();
    }
    g.revoke();
    assert_eq!(
        g.authorize_view(&b, now + Duration::from_secs(86400 * 365 + 1)),
        Err(Denied::Revoked)
    );
}
#[cfg(test)]
mod tests {
    use super::*;
    fn binding() -> Binding {
        Binding {
            tenant: "org".into(),
            device: "endpoint".into(),
            technician: "tech".into(),
            handshake: "verified-handshake".into(),
        }
    }
    fn setup(now: Instant, consent: Consent) -> (SessionGate, Binding) {
        let b = binding();
        let mut gate = SessionGate::new(b.clone(), now, Duration::from_secs(120)).unwrap();
        gate.approve(&b, now, consent).unwrap();
        (gate, b)
    }
    #[test]
    fn requires_host_consent() {
        let now = Instant::now();
        let b = binding();
        let mut gate = SessionGate::new(b.clone(), now, Duration::from_secs(10)).unwrap();
        assert_eq!(gate.authorize_view(&b, now), Err(Denied::ConsentRequired));
        assert_eq!(gate.record_frame(&b, now, 1), Err(Denied::ConsentRequired));
        assert_eq!(
            gate.authorize_input(&b, now, 1, 1, 1),
            Err(Denied::ConsentRequired)
        );
        assert!(gate.approve(&b, now, Consent::ViewOnly).is_ok());
        assert_eq!(
            gate.approve(&b, now, Consent::ViewAndControl),
            Err(Denied::Replay)
        );
    }
    #[test]
    fn view_only_cannot_send_input() {
        let now = Instant::now();
        let (mut gate, b) = setup(now, Consent::ViewOnly);
        gate.record_frame(&b, now, 1).unwrap();
        assert_eq!(
            gate.authorize_input(&b, now, 1, 1, gate.generation()),
            Err(Denied::ControlNotApproved)
        );
    }
    #[test]
    fn control_requires_recent_bound_frame() {
        let now = Instant::now();
        let (mut gate, b) = setup(now, Consent::ViewAndControl);
        let generation = gate.generation();
        assert_eq!(
            gate.authorize_input(&b, now, 1, 1, generation),
            Err(Denied::NoRecentFrame)
        );
        gate.record_frame(&b, now, 5).unwrap();
        gate.authorize_input(&b, now, 1, 5, generation).unwrap();
        assert_eq!(
            gate.authorize_input(&b, now, 1, 5, generation),
            Err(Denied::Replay)
        );
        assert_eq!(
            gate.authorize_input(&b, now, 2, 6, generation),
            Err(Denied::NoRecentFrame)
        );
    }
    #[test]
    fn binds_technician_tenant_device_and_handshake() {
        let now = Instant::now();
        let (mut gate, b) = setup(now, Consent::ViewAndControl);
        let mut wrong = b.clone();
        wrong.tenant = "other".into();
        assert_eq!(
            gate.record_frame(&wrong, now, 1),
            Err(Denied::BindingMismatch)
        );
        wrong = b.clone();
        wrong.handshake = "changed".into();
        assert_eq!(
            gate.authorize_view(&wrong, now),
            Err(Denied::BindingMismatch)
        );
    }
    #[test]
    fn stale_and_duplicate_frames_denied() {
        let now = Instant::now();
        let (mut gate, b) = setup(now, Consent::ViewAndControl);
        gate.record_frame(&b, now, 1).unwrap();
        assert_eq!(gate.record_frame(&b, now, 1), Err(Denied::Replay));
        assert_eq!(
            gate.authorize_input(&b, now + Duration::from_secs(2), 1, 1, 1),
            Err(Denied::NoRecentFrame)
        );
    }
    #[test]
    fn stop_is_terminal_and_invalidates_generation() {
        let now = Instant::now();
        let (mut gate, b) = setup(now, Consent::ViewAndControl);
        gate.record_frame(&b, now, 1).unwrap();
        let old = gate.generation();
        gate.revoke();
        assert!(gate.generation() > old);
        assert_eq!(gate.authorize_view(&b, now), Err(Denied::Revoked));
        assert_eq!(
            gate.authorize_input(&b, now, 1, 1, old),
            Err(Denied::Revoked)
        );
        assert_eq!(
            gate.approve(&b, now, Consent::ViewOnly),
            Err(Denied::Revoked)
        );
    }
    #[test]
    fn expiration_fails_closed_and_ttl_is_bounded() {
        let now = Instant::now();
        let b = binding();
        let gate = SessionGate::new(b.clone(), now, Duration::from_secs(86400)).unwrap();
        assert_eq!(gate.expires_at(), Some(now + Duration::from_secs(1800)));
        assert_eq!(
            gate.authorize_view(&b, now + Duration::from_secs(1800)),
            Err(Denied::Expired)
        );
    }
    #[test]
    fn invalid_bindings_rejected() {
        let now = Instant::now();
        let mut b = binding();
        b.handshake = "\n".into();
        assert!(matches!(
            SessionGate::new(b, now, Duration::from_secs(5)),
            Err(Denied::InvalidBinding)
        ));
    }
    #[test]
    fn recently_authenticated_previous_frame_allowed() {
        let now = Instant::now();
        let (mut gate, b) = setup(now, Consent::ViewAndControl);
        gate.record_frame(&b, now, 1).unwrap();
        gate.record_frame(&b, now + Duration::from_millis(30), 2)
            .unwrap();
        assert!(gate
            .authorize_input(&b, now + Duration::from_millis(40), 1, 1, 1)
            .is_ok());
    }
    #[test]
    fn future_frames_and_backward_timestamps_fail_closed() {
        let now = Instant::now();
        let (mut gate, b) = setup(now, Consent::ViewAndControl);
        gate.record_frame(&b, now + Duration::from_millis(50), 1)
            .unwrap();
        assert_eq!(
            gate.authorize_input(&b, now, 1, 1, 1),
            Err(Denied::NoRecentFrame)
        );
        assert_eq!(gate.record_frame(&b, now, 2), Err(Denied::NoRecentFrame));
    }
    #[test]
    fn repeated_revoke_is_idempotent() {
        let now = Instant::now();
        let (mut gate, _b) = setup(now, Consent::ViewOnly);
        gate.revoke();
        let generation = gate.generation();
        gate.revoke();
        assert_eq!(gate.generation(), generation);
        assert_eq!(gate.phase(), Phase::Revoked);
    }
    #[test]
    fn frame_history_is_bounded() {
        let now = Instant::now();
        let (mut gate, b) = setup(now, Consent::ViewAndControl);
        for i in 1..=12 {
            gate.record_frame(&b, now, i).unwrap();
        }
        assert_eq!(
            gate.authorize_input(&b, now, 1, 1, 1),
            Err(Denied::NoRecentFrame)
        );
        assert!(gate.authorize_input(&b, now, 1, 12, 1).is_ok());
    }
}
