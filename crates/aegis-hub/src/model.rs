use anyhow::{bail, ensure, Result};
use chrono::{DateTime, Utc};
use p384::elliptic_curve::sec1::FromEncodedPoint;
use p384::{EncodedPoint, PublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub const VERSION: u32 = 1;
pub const MAX_PEERS: usize = 16_384;
pub const MAX_REGISTRY: usize = 10_000;
pub const MAX_SESSIONS: usize = 10_000;
pub const MAX_REQUESTS: usize = 100_000;
pub const MAX_AUDIT: usize = 30_000;
pub const PENDING_SECONDS: i64 = 300;
/// Only the unopened transport approval expires. Live rooms require both peers.
pub const APPROVED_SECONDS: i64 = 300;
pub const PRESENCE_SECONDS: i64 = 70;

pub fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn valid_support_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|c| c.is_ascii_digit())
}

pub fn valid_request_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub fn fresh_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

pub fn fingerprint_spki(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

pub fn support_id(spki: &[u8]) -> String {
    let digest = Sha256::digest(spki);
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    format!("{:016}", u64::from_be_bytes(bytes) % 10_000_000_000_000_000)
}

/// Validate P-384 uncompressed SEC1 identity; return the exact old protocol's
/// 80-bit human-readable fingerprint (uppercase hexadecimal).
pub fn attended_fingerprint(public_key: &str) -> Result<String> {
    ensure!(
        public_key.len() == 194 && public_key.starts_with("04"),
        "invalid SEC1 length or prefix"
    );
    ensure!(
        public_key.bytes().all(|b| !b.is_ascii_uppercase()),
        "SEC1 key must be lowercase hex"
    );
    let bytes = hex::decode(public_key)?;
    let point = EncodedPoint::from_bytes(&bytes)?;
    ensure!(
        bool::from(PublicKey::from_encoded_point(&point).is_some()),
        "invalid P-384 point"
    );
    let digest = Sha256::digest(&bytes);
    Ok(hex::encode_upper(&digest[..10]))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub fingerprint: String,
    pub tenant: String,
    pub role: String,
    pub alias: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub support_id: String,
    pub disabled: bool,
    pub enrolled_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionPhase {
    Pending,
    #[serde(rename = "host_approved_transport_only")]
    HostApprovedTransportOnly,
    Denied,
    Revoked,
    Expired,
}

impl SessionPhase {
    pub fn active(&self) -> bool {
        matches!(self, Self::Pending | Self::HostApprovedTransportOnly)
    }
}

/// Short-lived advertisement from the enrolled Windows Host, scoped to one
/// technician and the SHA-256 digest of the owner's local P-384 signing key.
/// Never contains the independently provisioned secret.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AccessRule {
    pub access_id: String,
    pub technician_key: String,
    pub pointer: bool,
}
pub fn valid_pin(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
impl AccessRule {
    pub fn valid(&self) -> bool {
        valid_pin(&self.technician_key) && valid_pin(&self.access_id)
    }
    pub fn permits(&self, tech: &str, id: &str, pointer: bool) -> bool {
        self.valid()
            && self.technician_key == tech
            && self.access_id == id
            && (!pointer || self.pointer)
    }
    pub fn accepts(&self, owner: &Enrollment, s: &Session) -> bool {
        owner.role == "host"
            && !owner.disabled
            && owner.tenant == s.tenant
            && owner.fingerprint == s.host_key
            && owner.support_id == s.support_id
            && s.phase == SessionPhase::Pending
            && s.expires_at > Utc::now()
            && !s.relay_started
            && valid_request_id(&s.id)
            && self.permits(&s.technician_key, &s.access_id, s.requested_control)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub external: bool,
    pub id: String,
    pub request_id: String,
    pub tenant: String,
    pub support_id: String,
    pub host_key: String,
    pub technician_key: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web_client: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub personal: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub access_id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub relay_started: bool,
    pub requested_control: bool,
    pub approved_control: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub attended_public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub attended_fingerprint: String,
    pub phase: SessionPhase,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl Session {
    pub fn open_at(&self, now: DateTime<Utc>) -> bool {
        self.phase.active()
            && (self.expires_at > now
                || (self.relay_started && self.phase == SessionPhase::HostApprovedTransportOnly))
    }
    /// A refresh can change the phase, never the parties or the permission
    /// behind a human's fingerprint confirmation.
    pub fn accepts_refresh(&self, next: &Self) -> bool {
        self.id == next.id
            && self.request_id == next.request_id
            && self.external == next.external
            && self.tenant == next.tenant
            && self.support_id == next.support_id
            && self.host_key == next.host_key
            && self.technician_key == next.technician_key
            && self.created_at == next.created_at
            && self.web_client == next.web_client
            && self.personal == next.personal
            && self.access_id == next.access_id
            && (!self.relay_started || next.relay_started)
            && self.requested_control == next.requested_control
            && (!next.approved_control || self.requested_control)
            && (!next.phase.active() || next.open_at(Utc::now()))
            && (self.phase != SessionPhase::HostApprovedTransportOnly
                || !next.phase.active()
                || (next.phase == self.phase
                    && self.attended_public_key == next.attended_public_key
                    && self.attended_fingerprint == next.attended_fingerprint
                    && self.approved_control == next.approved_control
                    && self.expires_at == next.expires_at))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<AuditScope>,
    pub sequence: u64,
    pub at: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub object: String,
    pub previous_hash: String,
    pub hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditScope {
    pub tenant: String,
    pub user: String,
    pub outcome: String,
    pub correlation: String,
}
pub fn audit_hash(event: &AuditEvent) -> String {
    // Compatible with Go M26's audit hash transcript and RFC3339Nano timestamps.
    let seconds = event.at.format("%Y-%m-%dT%H:%M:%S").to_string();
    let nano = event.at.timestamp_subsec_nanos();
    let at = if nano == 0 {
        format!("{seconds}Z")
    } else {
        format!("{seconds}.{}Z", format!("{nano:09}").trim_end_matches('0'))
    };
    let transcript = format!(
        "AEGIS-AUDIT-1\0{}\0{}\0{}\0{}\0{}\0{}",
        event.sequence, at, event.actor, event.action, event.object, event.previous_hash
    );
    if let Some(scope) = &event.scope {
        let data = serde_json::to_vec(&("AEGIS-SCOPED-1", transcript, scope))
            .expect("serializable strings");
        return hex::encode(Sha256::digest(data));
    }
    hex::encode(Sha256::digest(transcript.as_bytes()))
}

// M43 managed device records live ONLY in an independently locked ledger.
// M26/HF7 state serialization remains byte-compatible while this is empty.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedState {
    pub tokens: BTreeMap<String, ManagedToken>,
    pub devices: BTreeMap<String, ManagedDevice>,
    pub device_nonces: BTreeMap<String, DateTime<Utc>>,
    // New records are versioned and optional. The original ledger and already
    // enrolled M43-M45 devices remain readable without migration or reset.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub connect_requests: BTreeMap<String, ManagedConnectRequest>,
    /// Explicit per-target authorization, administered offline with the managed
    /// ledger stopped. Enrollment and matching tenant IDs never imply access.
    /// Default empty means all managed requests are denied.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub access_grants: BTreeMap<String, ManagedAccessGrant>,
    /// Persistent high-water mark: Quick code generations cannot be reused
    /// after requests are pruned or an endpoint/session is restarted.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub quick_consumed_generations: BTreeMap<String, u64>,
    /// Durable one-use relay join tombstones. These survive request-history
    /// compaction and Hub restarts, preventing a previously paired request
    /// from becoming a new media channel after disconnect or crash.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub consumed_relay_requests: BTreeSet<String>,
}

/// Signaling only. This record can never directly authorize capture/input
/// or the legacy relay. A later encrypted media authorization must verify
/// both endpoint identities, this exact request and independent permission.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedConnectRequest {
    pub id: String,
    pub request_id: String,
    pub tenant: String,
    pub requester_id: String,
    pub target_id: String,
    pub scope: String,
    /// Immutable authentication mode; default preserves M46 unattended-safe
    /// signaling records through a read-only migration.
    #[serde(default)]
    pub access_mode: ManagedAccessMode,
    /// Endpoint-signed assertion after local secret verification. This is
    /// evidence for control-plane auditing, NOT a desktop-relay permit.
    #[serde(default)]
    pub endpoint_password_checked: bool,
    /// Monotonic generation of a portable Quick code; zero for all other modes.
    #[serde(default)]
    pub password_generation: u64,
    pub phase: ManagedConnectPhase,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ManagedAccessMode {
    #[default]
    Attended,
    FullPassword,
    QuickPassword,
}

impl ManagedAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Attended => "attended",
            Self::FullPassword => "full_password",
            Self::QuickPassword => "quick_password",
        }
    }
    pub fn for_target(self, edition: &str) -> bool {
        match self {
            Self::Attended => matches!(edition, "host" | "full"),
            Self::FullPassword => edition == "full",
            Self::QuickPassword => edition == "quick",
        }
    }
}

/// The key is an immutable requester/target/mode tuple. No wildcards,
/// inherited tenant privileges, or authorization via Support ID alone.
pub fn managed_grant_key(requester_id: &str, target_id: &str, mode: ManagedAccessMode) -> String {
    format!("{requester_id}:{target_id}:{}", mode.as_str())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedAccessGrant {
    pub tenant: String,
    pub requester_id: String,
    pub target_id: String,
    pub access_mode: ManagedAccessMode,
    pub max_scope: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ManagedConnectPhase {
    Pending,
    ConsentedTransportOnly,
    Denied,
    Cancelled,
}

impl ManagedConnectPhase {
    pub fn active(&self) -> bool {
        matches!(self, Self::Pending | Self::ConsentedTransportOnly)
    }
}

impl ManagedState {
    /// Always check against the durable ledger during request creation and
    /// again at endpoint consent. This grant does not authorize media/relay.
    pub fn permits_request(
        &self,
        requester: &str,
        target: &str,
        mode: ManagedAccessMode,
        scope: &str,
        now: &DateTime<Utc>,
    ) -> bool {
        let key = managed_grant_key(requester, target, mode);
        self.access_grants.get(&key).is_some_and(|grant| {
            &grant.expires_at > now
                && (scope == "view" || (scope == "pointer" && grant.max_scope == "pointer"))
        })
    }

    /// Retire all authorizations and pending/consented requests for a disabled
    /// device in the SAME ledger transaction. Preserve immutable historical
    /// request IDs and consumed Quick generations as replay tombstones.
    pub fn cancel_for_device(&mut self, device_id: &str) -> usize {
        let mut count = 0;
        for request in self.connect_requests.values_mut() {
            if (request.requester_id == device_id || request.target_id == device_id)
                && request.phase.active()
            {
                request.phase = ManagedConnectPhase::Cancelled;
                count += 1;
            }
        }
        self.access_grants
            .retain(|_, grant| grant.requester_id != device_id && grant.target_id != device_id);
        count
    }

    /// Remove an exact device pair's permission and cancel its live requests.
    /// Mode is part of the grant key; revoking view cannot accidentally
    /// delete an independent password-mode permission (or vice versa).
    pub fn cancel_for_grant(
        &mut self,
        requester: &str,
        target: &str,
        mode: ManagedAccessMode,
    ) -> usize {
        let mut count = 0;
        for request in self.connect_requests.values_mut() {
            if request.requester_id == requester
                && request.target_id == target
                && request.access_mode == mode
                && request.phase.active()
            {
                request.phase = ManagedConnectPhase::Cancelled;
                count += 1;
            }
        }
        count
    }

    /// Read both durable high-water and historical records. This remains
    /// fail-closed after request-history compaction or process restart.
    pub fn quick_generation_fresh(&self, quick_id: &str, generation: u64) -> bool {
        if generation == 0 {
            return false;
        }
        let durable = self
            .quick_consumed_generations
            .get(quick_id)
            .copied()
            .unwrap_or(0);
        let historic = self
            .connect_requests
            .values()
            .filter(|request| {
                request.target_id == quick_id
                    && request.access_mode == ManagedAccessMode::QuickPassword
                    && request.endpoint_password_checked
            })
            .map(|request| request.password_generation)
            .max()
            .unwrap_or(0);
        generation > durable.max(historic)
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
            && self.devices.is_empty()
            && self.device_nonces.is_empty()
            && self.connect_requests.is_empty()
            && self.access_grants.is_empty()
            && self.quick_consumed_generations.is_empty()
            && self.consumed_relay_requests.is_empty()
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.tokens.len() <= 10_000,
            "managed enrollment key capacity exceeded"
        );
        ensure!(
            self.devices.len() <= 100_000,
            "managed device capacity exceeded"
        );
        ensure!(
            self.device_nonces.len() <= 100_000,
            "managed nonce capacity exceeded"
        );
        ensure!(
            self.connect_requests.len() <= 10_000,
            "managed connection queue full"
        );
        ensure!(
            self.access_grants.len() <= 10_000,
            "managed access policy capacity exceeded"
        );
        ensure!(
            self.quick_consumed_generations.len() <= 100_000,
            "Quick generation replay marker capacity exceeded"
        );
        ensure!(
            self.consumed_relay_requests.len() <= 100_000,
            "consumed managed relay markers full"
        );
        for id in &self.consumed_relay_requests {
            ensure!(
                valid_request_id(id),
                "invalid consumed managed relay request ID"
            );
        }
        for (pin, token) in &self.tokens {
            ensure!(
                valid_pin(pin) && valid_name(&token.tenant),
                "invalid managed token key"
            );
            ensure!(
                matches!(token.edition.as_str(), "host" | "full"),
                "invalid key edition"
            );
            ensure!(token.remaining <= 1_000, "unbounded enrollment key");
        }
        for (id, device) in &self.devices {
            ensure!(
                valid_support_id(id) && id == &device.id,
                "invalid managed device ID"
            );
            ensure!(
                valid_name(&device.tenant) && valid_name(&device.alias),
                "invalid managed device identity"
            );
            ensure!(
                matches!(device.edition.as_str(), "host" | "full" | "quick"),
                "invalid managed device edition"
            );
            if device.edition == "quick" {
                ensure!(
                    device.lease_expires.is_some(),
                    "Quick Support must have a finite lease"
                );
                if !device.disabled {
                    ensure!(
                        device
                            .lease_expires
                            .as_ref()
                            .zip(device.last_seen.as_ref())
                            .is_some_and(|(expiry, seen)| expiry >= seen
                                && expiry <= &(*seen + chrono::Duration::seconds(91))),
                        "Quick Support lease exceeds bounded presence window"
                    );
                }
            } else {
                ensure!(
                    device.lease_expires.is_none(),
                    "Host/Full must not use a Quick lease"
                );
            }
            ensure!(
                valid_pin(&device.public_key_hash),
                "invalid managed device key fingerprint"
            );
            ensure!(
                device.public_key_spki.len() <= 512,
                "oversized managed public key"
            );
        }
        for key in self.device_nonces.keys() {
            ensure!(
                key.len() == 81 && key.as_bytes()[16] == b':',
                "invalid managed nonce key"
            );
            ensure!(valid_support_id(&key[..16]), "invalid managed nonce device");
        }
        for (key, grant) in &self.access_grants {
            ensure!(
                key == &managed_grant_key(&grant.requester_id, &grant.target_id, grant.access_mode)
                    && valid_support_id(&grant.requester_id)
                    && valid_support_id(&grant.target_id)
                    && matches!(grant.max_scope.as_str(), "view" | "pointer"),
                "invalid managed access policy key/scope"
            );
            let requester = self
                .devices
                .get(&grant.requester_id)
                .ok_or_else(|| anyhow::anyhow!("access policy requester is absent"))?;
            let target = self
                .devices
                .get(&grant.target_id)
                .ok_or_else(|| anyhow::anyhow!("access policy target is absent"))?;
            ensure!(
                requester.id != target.id
                    && requester.tenant == grant.tenant
                    && target.tenant == grant.tenant
                    && requester.edition == "full"
                    && grant.access_mode.for_target(&target.edition),
                "invalid managed access policy tenant, actor, or target mode"
            );
        }
        for (quick_id, generation) in &self.quick_consumed_generations {
            ensure!(
                valid_support_id(quick_id)
                    && *generation > 0
                    && self
                        .devices
                        .get(quick_id)
                        .is_some_and(|d| d.edition == "quick"),
                "invalid or unbound Quick password generation high-water mark"
            );
        }
        let mut request_keys = HashSet::new();
        for (id, request) in &self.connect_requests {
            ensure!(
                id == &request.id && valid_request_id(id) && valid_request_id(&request.request_id),
                "invalid managed connection identifier"
            );
            ensure!(
                valid_support_id(&request.requester_id) && valid_support_id(&request.target_id),
                "invalid managed connection participants"
            );
            ensure!(
                matches!(request.scope.as_str(), "view" | "pointer"),
                "invalid request scope"
            );
            ensure!(
                request.expires_at >= request.created_at
                    && request.expires_at <= request.created_at + chrono::Duration::seconds(120),
                "managed request has unbounded authorization window"
            );
            let initiator = self
                .devices
                .get(&request.requester_id)
                .ok_or_else(|| anyhow::anyhow!("missing managed requester"))?;
            let target = self
                .devices
                .get(&request.target_id)
                .ok_or_else(|| anyhow::anyhow!("missing managed request target"))?;
            ensure!(
                initiator.tenant == request.tenant
                    && target.tenant == request.tenant
                    && initiator.edition == "full"
                    && ((request.access_mode == ManagedAccessMode::Attended
                        && matches!(target.edition.as_str(), "host" | "full"))
                        || (request.access_mode == ManagedAccessMode::FullPassword
                            && target.edition == "full")
                        || (request.access_mode == ManagedAccessMode::QuickPassword
                            && target.edition == "quick"))
                    && request.requester_id != request.target_id,
                "managed session tenant/edition binding invalid"
            );
            // A revoked/cancelled request retains historical proof metadata
            // only for replay defense; neither that proof nor a stale phase
            // authorizes remote-control frames.
            ensure!(
                !request.endpoint_password_checked
                    || request.access_mode != ManagedAccessMode::Attended,
                "attended consent cannot be upgraded to password-checked"
            );
            ensure!(
                request.access_mode == ManagedAccessMode::QuickPassword
                    || request.password_generation == 0,
                "only Quick password authorization has a generation"
            );
            ensure!(
                !request.endpoint_password_checked
                    || (request.access_mode != ManagedAccessMode::QuickPassword
                        || request.password_generation > 0),
                "Quick authorization must consume a code generation"
            );
            ensure!(
                !request.phase.active() || (!initiator.disabled && !target.disabled),
                "retired device retains active managed request"
            );
            ensure!(
                request_keys.insert((&request.requester_id, &request.request_id)),
                "managed request idempotency collision"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedToken {
    pub tenant: String,
    pub edition: String,
    pub remaining: u32,
    pub expires_at: DateTime<Utc>,
    pub disabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedDevice {
    pub id: String,
    pub tenant: String,
    pub edition: String,
    pub alias: String,
    pub public_key_hash: String,
    pub public_key_spki: String,
    pub disabled: bool,
    pub enrolled_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
    /// Quick Support leases expire if the portable application closes or crashes.
    /// Missing for older M43/M44 Host and Full enrollment records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub version: u32,
    pub registry: BTreeMap<String, Enrollment>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub invitations: BTreeMap<String, crate::join::Pending>,
    #[serde(default, skip_serializing_if = "crate::team::Directory::is_empty")]
    pub team: crate::team::Directory,
    /// Canonical socket address -> fixed UTC expiry in milliseconds.
    /// No connection, cookie, consent or password is restored from this map.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) ip_bans: BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) geo: Option<crate::geo::Policy>,
    pub sessions: BTreeMap<String, Session>,
    pub requests: BTreeMap<String, String>,
    pub audit: Vec<AuditEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<String>,
    // Rebuilt from verified immutable history while opening the writer.
    #[serde(skip)]
    pub(crate) retired: std::sync::Arc<HashSet<[u8; 32]>>,
    #[serde(default, skip_serializing_if = "ManagedState::is_empty")]
    pub managed: ManagedState,
}

impl Default for State {
    fn default() -> Self {
        Self {
            version: VERSION,
            registry: BTreeMap::new(),
            invitations: BTreeMap::new(),
            team: Default::default(),
            ip_bans: BTreeMap::new(),
            geo: None,
            sessions: BTreeMap::new(),
            requests: BTreeMap::new(),
            audit: Vec::new(),
            history: None,
            retired: Default::default(),
            managed: ManagedState::default(),
        }
    }
}

impl State {
    pub(crate) fn can_admit(&self) -> bool {
        self.audit.len() < MAX_AUDIT - 128
            && self.sessions.len() < MAX_SESSIONS
            && self.requests.len() < MAX_REQUESTS
    }
    pub(crate) fn busy_hosts(&self, now: DateTime<Utc>) -> HashSet<&str> {
        self.sessions
            .values()
            .filter(|r| r.open_at(now))
            .map(|r| r.host_key.as_str())
            .collect()
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == VERSION,
            "unrecognized durable state version"
        );
        ensure!(
            self.ip_bans.len() <= MAX_PEERS,
            "IP block capacity exceeded"
        );
        if let Some(p) = &self.geo {
            p.validate()?;
        }
        for (ip, until) in &self.ip_bans {
            ensure!(
                ip.parse::<std::net::IpAddr>()
                    .is_ok_and(|a| a.to_canonical().to_string() == *ip)
                    && *until > 0
                    && DateTime::<Utc>::from_timestamp_millis(*until).is_some(),
                "invalid durable IP block"
            );
        }
        ensure!(self.registry.len() <= MAX_REGISTRY, "registry full");
        ensure!(
            self.sessions.len() <= MAX_SESSIONS,
            "session capacity exceeded"
        );
        ensure!(
            self.requests.len() <= MAX_REQUESTS,
            "replay marker capacity exceeded"
        );
        ensure!(self.audit.len() <= MAX_AUDIT, "audit capacity exceeded");
        self.managed.validate()?;
        crate::join::validate(self)?;
        self.team.validate(self)?;
        let mut support_ids = HashSet::new();
        for (key, v) in &self.registry {
            ensure!(
                key.len() == 64
                    && key
                        .bytes()
                        .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase()),
                "invalid registry fingerprint"
            );
            ensure!(
                key == &v.fingerprint && valid_name(&v.tenant) && valid_name(&v.alias),
                "invalid enrolled identity"
            );
            ensure!(
                matches!(v.role.as_str(), "host" | "technician"),
                "invalid role"
            );
            if v.role == "host" {
                ensure!(valid_support_id(&v.support_id), "invalid host ID");
                if !v.disabled {
                    ensure!(
                        support_ids.insert((&v.tenant, &v.support_id)),
                        "Support ID collision within tenant"
                    );
                }
            } else {
                ensure!(v.support_id.is_empty(), "technician cannot have Support ID");
            }
        }
        for (id, session) in &self.sessions {
            ensure!(
                id == &session.id && valid_request_id(id) && valid_request_id(&session.request_id),
                "invalid session key"
            );
            ensure!(valid_support_id(&session.support_id), "invalid Support ID");
            let host = self
                .registry
                .get(&session.host_key)
                .ok_or_else(|| anyhow::anyhow!("missing Host identity"))?;
            let tech = self
                .registry
                .get(&session.technician_key)
                .ok_or_else(|| anyhow::anyhow!("missing technician"))?;
            ensure!(
                host.role == "host"
                    && if session.external {
                        host.tenant != session.tenant
                            && !session.personal
                            && session.access_id.is_empty()
                            && self.team.machines.contains_key(&session.host_key)
                    } else {
                        host.tenant == session.tenant
                    }
                    && host.support_id == session.support_id,
                "host binding mismatch"
            );
            ensure!(
                tech.role == "technician" && tech.tenant == session.tenant,
                "technician binding mismatch"
            );
            // A disabled certificate cannot remain a live participant in an
            // active session. Historical terminal records are preserved.
            ensure!(
                !session.phase.active() || (!host.disabled && !tech.disabled),
                "disabled identity retains an active session"
            );
            // All approved transport must be bound to the precise attended
            // P-384 Host public key. A replayed/edited ledger cannot grant an
            // authenticated relay without the second identity factor.
            ensure!(
                session.phase != SessionPhase::HostApprovedTransportOnly
                    || !session.attended_public_key.is_empty(),
                "Host-approved session missing attended identity"
            );
            ensure!(
                !(session.approved_control && !session.requested_control),
                "scope escalation"
            );
            ensure!(
                !session.approved_control
                    || session.phase == SessionPhase::HostApprovedTransportOnly,
                "control permission cannot survive a terminal or pending phase"
            );
            ensure!(
                session.expires_at >= session.created_at,
                "invalid session time interval"
            );
            ensure!(
                !session.relay_started
                    || (!session.attended_public_key.is_empty()
                        && session.phase != SessionPhase::Pending
                        && session.phase != SessionPhase::Denied),
                "invalid attached relay marker"
            );
            ensure!(
                !session.personal || (!self.team.is_empty() && session.access_id.is_empty()),
                "invalid personal session mode"
            );
            if !session.access_id.is_empty() {
                ensure!(
                    valid_pin(&session.access_id),
                    "invalid local authorization ID"
                );
                if !session.attended_public_key.is_empty() {
                    ensure!(
                        hex::encode(Sha256::digest(hex::decode(&session.attended_public_key)?))
                            == session.access_id,
                        "approved key differs from local authorization"
                    );
                }
            }
            // Every created session needs a durable idempotency tombstone.
            // Deleting only its replay marker would otherwise permit a
            // previously consumed request ID to mint a second grant.
            let replay_key = format!(
                "{}\0{}\0{}",
                session.tenant, session.technician_key, session.request_id
            );
            ensure!(
                self.requests.get(&replay_key) == Some(id) && !self.is_retired(&replay_key),
                "session missing exact replay marker"
            );
            if !session.attended_public_key.is_empty() {
                ensure!(
                    session.phase != SessionPhase::Pending,
                    "unapproved attended identity"
                );
                ensure!(
                    attended_fingerprint(&session.attended_public_key)?
                        == session.attended_fingerprint,
                    "attended identity mismatch"
                );
            } else {
                ensure!(
                    session.attended_fingerprint.is_empty(),
                    "orphaned attended fingerprint"
                );
            }
        }
        // Replay/idempotency markers are security state, not advisory cache.
        // Their exact tenant + technician key + request ID must refer to the
        // original session; otherwise a forged/mismatched marker could confuse
        // deduplication after restart or migration.
        for (key, target_id) in &self.requests {
            ensure!(valid_request_id(target_id), "invalid replay marker target");
            let session = self
                .sessions
                .get(target_id)
                .ok_or_else(|| anyhow::anyhow!("orphaned replay marker"))?;
            let expected = format!(
                "{}\0{}\0{}",
                session.tenant, session.technician_key, session.request_id
            );
            ensure!(
                key == &expected,
                "replay marker scope or request binding mismatch"
            );
        }
        Self::validate_events(&self.audit, self.history.as_deref())
    }
    pub(crate) fn is_retired(&self, key: &str) -> bool {
        !self.retired.is_empty()
            && self
                .retired
                .contains(&<[u8; 32]>::from(Sha256::digest(key.as_bytes())))
    }
    pub(crate) fn validate_events(events: &[AuditEvent], history: Option<&str>) -> Result<()> {
        if let Some(digest) = history {
            ensure!(
                valid_pin(digest)
                    && events.first().is_some_and(|e| e.actor == "hub"
                        && e.action == "history_checkpoint"
                        && e.object == digest),
                "missing history checkpoint"
            );
        } else {
            ensure!(
                !events
                    .first()
                    .is_some_and(|e| e.action == "history_checkpoint"),
                "detached history checkpoint"
            );
        }
        let mut previous = String::new();
        for (i, item) in events.iter().enumerate() {
            ensure!(
                item.sequence == (i + 1) as u64
                    && item.previous_hash == previous
                    && item.hash == audit_hash(item),
                "audit chain broken"
            );
            previous.clone_from(&item.hash);
        }
        Ok(())
    }

    pub fn record(
        &mut self,
        at: DateTime<Utc>,
        actor: &str,
        action: &str,
        object: &str,
    ) -> Result<()> {
        if self.audit.len() >= MAX_AUDIT {
            bail!("audit capacity full: archive through reviewed process before writing");
        }
        let previous_hash = self.audit.last().map_or(String::new(), |v| v.hash.clone());
        let member = self.team.users.get(actor);
        let incident = self.sessions.get(object);
        let tenant = member
            .map(|v| &v.tenant)
            .or_else(|| self.registry.get(actor).map(|v| &v.tenant))
            .or_else(|| incident.map(|v| &v.tenant));
        let scope = tenant.filter(|_| !self.team.is_empty()).map(|tenant| {
            let subject = incident.map(|v| v.id.as_str()).unwrap_or(object);
            let link = hex::encode(Sha256::digest(format!(
                "AEGIS-ACTIVITY-1/{tenant}/{subject}"
            )));
            AuditScope {
                tenant: tenant.clone(),
                user: member.map(|v| v.user.clone()).unwrap_or_else(|| {
                    if self.registry.contains_key(actor) {
                        "[device]".into()
                    } else {
                        "[hub]".into()
                    }
                }),
                correlation: link[..32].into(),
                outcome: match action {
                    "host_denied" => "declined",
                    "revoke" | "relay_disconnected" | "login_session_closed" => "closed",
                    "host_approved" => "approved",
                    "request_web_session" | "request_session" => "requested",
                    _ => "recorded",
                }
                .into(),
            }
        });
        let mut event = AuditEvent {
            scope,
            sequence: (self.audit.len() + 1) as u64,
            at,
            actor: actor.to_owned(),
            action: action.to_owned(),
            object: object.to_owned(),
            previous_hash,
            hash: String::new(),
        };
        event.hash = audit_hash(&event);
        self.audit.push(event);
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn scoped_rule_refuses_substitution_and_scope_escalation() {
    let rule = AccessRule {
        access_id: "a".repeat(64),
        technician_key: "b".repeat(64),
        pointer: false,
    };
    assert!(rule.permits(&rule.technician_key, &rule.access_id, false));
    assert!(!rule.permits(&rule.technician_key, &rule.access_id, true));
    assert!(!rule.permits(&"c".repeat(64), &rule.access_id, false));
    assert!(!rule.permits(&rule.technician_key, "", false));
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn support_ids_stable_and_fully_numeric() {
        let value = support_id(b"test enrolled public identity");
        assert!(valid_support_id(&value));
        assert_eq!(value, support_id(b"test enrolled public identity"));
    }

    #[test]
    fn denial_of_invalid_roles_and_bad_audit_chain() {
        let mut s = State::default();
        s.record(Utc::now(), "hub", "test", "system/check")
            .expect("record");
        assert!(s.validate().is_ok());
        s.audit[0].object = "tampered".into();
        assert!(s.validate().is_err());
    }

    #[test]
    fn replay_markers_bind_exact_tenant_technician_and_request() {
        let now = Utc::now();
        let host_key = "a".repeat(64);
        let tech_key = "b".repeat(64);
        let id = "2".repeat(32);
        let request_id = "1".repeat(32);
        let mut state = State::default();
        state.registry.insert(
            host_key.clone(),
            Enrollment {
                fingerprint: host_key.clone(),
                tenant: "demo".into(),
                role: "host".into(),
                alias: "machine".into(),
                support_id: "1234567890123456".into(),
                disabled: false,
                enrolled_at: now,
            },
        );
        state.registry.insert(
            tech_key.clone(),
            Enrollment {
                fingerprint: tech_key.clone(),
                tenant: "demo".into(),
                role: "technician".into(),
                alias: "operator".into(),
                support_id: String::new(),
                disabled: false,
                enrolled_at: now,
            },
        );
        state.sessions.insert(
            id.clone(),
            Session {
                external: false,
                id: id.clone(),
                request_id: request_id.clone(),
                tenant: "demo".into(),
                support_id: "1234567890123456".into(),
                host_key,
                technician_key: tech_key.clone(),
                personal: false,
                web_client: false,
                access_id: String::new(),
                relay_started: false,
                requested_control: true,
                approved_control: false,
                attended_public_key: String::new(),
                attended_fingerprint: String::new(),
                phase: SessionPhase::Pending,
                created_at: now,
                expires_at: now + chrono::Duration::seconds(PENDING_SECONDS),
            },
        );
        let original = state.sessions[&id].clone();
        assert!(original.accepts_refresh(&original));
        let mut changed = original.clone();
        changed.technician_key = "c".repeat(64);
        assert!(!original.accepts_refresh(&changed));
        let mut approved = original.clone();
        approved.phase = SessionPhase::HostApprovedTransportOnly;
        approved.attended_public_key = "04".repeat(97);
        assert!(original.accepts_refresh(&approved));
        assert!(!approved.accepts_refresh(&original));
        let mut changed = approved.clone();
        changed.attended_public_key = "05".repeat(97);
        assert!(!approved.accepts_refresh(&changed));
        changed = approved.clone();
        changed.approved_control = true;
        assert!(!approved.accepts_refresh(&changed));
        let correct = format!("demo\0{tech_key}\0{request_id}");
        state.requests.insert(correct.clone(), id.clone());
        assert!(state.validate().is_ok());
        state.requests.clear();
        state
            .requests
            .insert(format!("other\0{tech_key}\0{request_id}"), id.clone());
        assert!(state.validate().is_err());
        state.requests.clear();
        state.requests.insert(correct, "f".repeat(32));
        assert!(state.validate().is_err());
        state.requests.clear();
        assert!(
            state.validate().is_err(),
            "missing marker cannot reset replay protection"
        );
        state
            .requests
            .insert(format!("demo\0{tech_key}\0{request_id}"), id.clone());
        state
            .sessions
            .get_mut(&id)
            .expect("session exists")
            .approved_control = true;
        assert!(
            state.validate().is_err(),
            "pending control must never be approved"
        );
        state
            .sessions
            .get_mut(&id)
            .expect("session exists")
            .approved_control = false;
        state.sessions.get_mut(&id).expect("session exists").phase =
            SessionPhase::HostApprovedTransportOnly;
        assert!(
            state.validate().is_err(),
            "approved transport requires a verified attended Host key"
        );
        state.sessions.get_mut(&id).expect("session exists").phase = SessionPhase::Pending;
        state
            .registry
            .get_mut(&"a".repeat(64))
            .expect("host registered")
            .disabled = true;
        assert!(
            state.validate().is_err(),
            "disabled Host cannot retain an active pending session"
        );
        state
            .registry
            .get_mut(&"a".repeat(64))
            .expect("host registered")
            .disabled = false;
        state
            .registry
            .get_mut(&"b".repeat(64))
            .expect("technician registered")
            .disabled = true;
        assert!(
            state.validate().is_err(),
            "disabled technician cannot retain an active session"
        );
        // Revocation records are historical evidence and may remain in the
        // ledger when one or both enrolled identities have been disabled.
        state.sessions.get_mut(&id).expect("session exists").phase = SessionPhase::Revoked;
        assert!(
            state.validate().is_ok(),
            "terminal session remains auditable after credential disable"
        );
    }

    #[test]
    fn no_unknown_public_identity() {
        assert!(attended_fingerprint(&"04".repeat(97)).is_err());
        assert!(!valid_request_id("ABCDEF01234567890123456789012345"));
    }

    #[test]
    fn m46_managed_consent_ledger_rejects_tenant_mismatch_scope_and_revocation() {
        let mut state = State::default();
        let now = Utc::now();
        let make_device = |id: &str, edition: &str| ManagedDevice {
            id: id.into(),
            tenant: "Pilot".into(),
            edition: edition.into(),
            alias: id.into(),
            public_key_hash: "a".repeat(64),
            public_key_spki: String::new(),
            disabled: false,
            enrolled_at: now,
            last_seen: Some(now),
            lease_expires: None,
        };
        let requester = "1000000000000001";
        let target = "2000000000000002";
        state
            .managed
            .devices
            .insert(requester.into(), make_device(requester, "full"));
        state
            .managed
            .devices
            .insert(target.into(), make_device(target, "host"));
        let id = fresh_id();
        let original = ManagedConnectRequest {
            id: id.clone(),
            request_id: fresh_id(),
            tenant: "Pilot".into(),
            requester_id: requester.into(),
            target_id: target.into(),
            scope: "view".into(),
            access_mode: ManagedAccessMode::Attended,
            endpoint_password_checked: false,
            password_generation: 0,
            phase: ManagedConnectPhase::Pending,
            created_at: now,
            expires_at: now + chrono::Duration::seconds(90),
        };
        state
            .managed
            .connect_requests
            .insert(id.clone(), original.clone());
        assert!(
            state.validate().is_ok(),
            "pending same-tenant consent intent valid"
        );
        state.managed.connect_requests.get_mut(&id).unwrap().scope =
            "screen_control_without_consent".into();
        assert!(
            state.validate().is_err(),
            "unrecognized access scope must be denied"
        );
        state
            .managed
            .connect_requests
            .insert(id.clone(), original.clone());
        state.managed.devices.get_mut(target).unwrap().tenant = "DifferentTenant".into();
        assert!(
            state.validate().is_err(),
            "a device cannot cross tenant boundaries"
        );
        state.managed.devices.get_mut(target).unwrap().tenant = "Pilot".into();
        state
            .managed
            .connect_requests
            .get_mut(&id)
            .unwrap()
            .expires_at = now + chrono::Duration::days(1);
        assert!(
            state.validate().is_err(),
            "consent request may not persist indefinitely"
        );
        state.managed.connect_requests.insert(id.clone(), original);
        state.managed.devices.get_mut(target).unwrap().disabled = true;
        assert!(
            state.validate().is_err(),
            "disabling target invalidates active request"
        );
        state.managed.connect_requests.get_mut(&id).unwrap().phase = ManagedConnectPhase::Cancelled;
        assert!(
            state.validate().is_ok(),
            "auditable cancelled record may survive retirement"
        );
    }
}

#[cfg(test)]
mod m49_managed_policy_tests {
    use super::*;
    use chrono::Duration as ChronoDuration;
    #[test]
    fn default_deny_and_scope_restriction() {
        let mut state = ManagedState::default();
        let requester = "1111111111111111";
        let target = "2222222222222222";
        let now = Utc::now();
        assert!(!state.permits_request(
            requester,
            target,
            ManagedAccessMode::Attended,
            "view",
            &now
        ));
        let key = managed_grant_key(requester, target, ManagedAccessMode::Attended);
        state.access_grants.insert(
            key,
            ManagedAccessGrant {
                tenant: "pilot".into(),
                requester_id: requester.into(),
                target_id: target.into(),
                access_mode: ManagedAccessMode::Attended,
                max_scope: "view".into(),
                expires_at: now + ChronoDuration::minutes(10),
            },
        );
        assert!(state.permits_request(
            requester,
            target,
            ManagedAccessMode::Attended,
            "view",
            &now
        ));
        assert!(!state.permits_request(
            requester,
            target,
            ManagedAccessMode::Attended,
            "pointer",
            &now
        ));
        assert!(!state.permits_request(
            requester,
            target,
            ManagedAccessMode::FullPassword,
            "view",
            &now
        ));
        assert!(!state.permits_request(
            target,
            requester,
            ManagedAccessMode::Attended,
            "view",
            &now
        ));
        assert!(!state.permits_request(
            requester,
            target,
            ManagedAccessMode::Attended,
            "view",
            &(now + ChronoDuration::hours(1))
        ));
    }
    #[test]
    fn durable_quick_generation_survives_request_compaction() {
        let mut state = ManagedState::default();
        let id = "3333333333333333";
        assert!(state.quick_generation_fresh(id, 1));
        assert!(!state.quick_generation_fresh(id, 0));
        state.quick_consumed_generations.insert(id.into(), 4);
        // Even with zero connect_requests after compaction, replay remains blocked.
        assert!(!state.quick_generation_fresh(id, 4));
        assert!(!state.quick_generation_fresh(id, 3));
        assert!(state.quick_generation_fresh(id, 5));
    }
    #[test]
    fn device_retirement_cancels_live_requests_and_preserves_replay_tombstone() {
        let mut state = ManagedState::default();
        let requester = "1111111111111111";
        let target = "3333333333333333";
        let now = Utc::now();
        state.access_grants.insert(
            managed_grant_key(requester, target, ManagedAccessMode::QuickPassword),
            ManagedAccessGrant {
                tenant: "pilot".into(),
                requester_id: requester.into(),
                target_id: target.into(),
                access_mode: ManagedAccessMode::QuickPassword,
                max_scope: "view".into(),
                expires_at: now + ChronoDuration::hours(1),
            },
        );
        let request = ManagedConnectRequest {
            id: fresh_id(),
            request_id: fresh_id(),
            tenant: "pilot".into(),
            requester_id: requester.into(),
            target_id: target.into(),
            scope: "view".into(),
            access_mode: ManagedAccessMode::QuickPassword,
            endpoint_password_checked: true,
            password_generation: 2,
            phase: ManagedConnectPhase::ConsentedTransportOnly,
            created_at: now,
            expires_at: now + ChronoDuration::seconds(90),
        };
        let id = request.id.clone();
        state.connect_requests.insert(id.clone(), request);
        state.quick_consumed_generations.insert(target.into(), 2);
        assert_eq!(state.cancel_for_device(target), 1);
        assert_eq!(
            state.connect_requests[&id].phase,
            ManagedConnectPhase::Cancelled
        );
        assert!(state.access_grants.is_empty());
        assert_eq!(state.quick_consumed_generations[target], 2);
        assert!(!state.quick_generation_fresh(target, 2));
        assert_eq!(state.cancel_for_device(target), 0);
    }
    #[test]
    fn mode_is_edition_bound() {
        assert!(ManagedAccessMode::Attended.for_target("host"));
        assert!(ManagedAccessMode::Attended.for_target("full"));
        assert!(!ManagedAccessMode::Attended.for_target("quick"));
        assert!(ManagedAccessMode::QuickPassword.for_target("quick"));
        assert!(!ManagedAccessMode::FullPassword.for_target("host"));
    }
}

#[cfg(test)]
mod m50_managed_relay_ledger_compatibility {
    use super::*;

    #[test]
    fn old_managed_ledger_omits_the_new_optional_relay_marker() {
        let original = ManagedState::default();
        let json = serde_json::to_value(&original).expect("serialize M49 state");
        assert!(
            json.get("consumed_relay_requests").is_none(),
            "old ledgers must not gain an empty field during canonical serialization"
        );
        let old: ManagedState = serde_json::from_value(json).expect("read old managed ledger");
        assert!(old.consumed_relay_requests.is_empty());
        assert!(old.validate().is_ok());
    }

    #[test]
    fn consumed_relay_id_survives_json_restore_and_request_compaction() {
        let mut state = ManagedState::default();
        let request_id = fresh_id();
        assert!(valid_request_id(&request_id));
        state.consumed_relay_requests.insert(request_id.clone());
        assert!(state.connect_requests.is_empty());
        let persisted = serde_json::to_vec(&state).expect("serialize persistent replay marker");
        let restored: ManagedState =
            serde_json::from_slice(&persisted).expect("restore consumed replay marker");
        assert!(restored.validate().is_ok());
        assert!(
            restored.consumed_relay_requests.contains(&request_id),
            "request-history compaction must not revive a previously paired session"
        );
    }

    #[test]
    fn invalid_relay_tombstone_fails_managed_ledger_validation() {
        let mut state = ManagedState::default();
        state
            .consumed_relay_requests
            .insert("not-a-valid-request-id".into());
        assert!(state.validate().is_err());
        state.consumed_relay_requests.clear();
        state.consumed_relay_requests.insert("A".repeat(32));
        assert!(
            state.validate().is_err(),
            "noncanonical uppercase IDs rejected"
        );
    }
}
