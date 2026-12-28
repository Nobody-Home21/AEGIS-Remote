//! Fail-closed, operator-initialized, single-writer AEGIS Hub ledger.
//! Compatible with the envelope of the M26 Go state file, including its
//! checksum over the *raw* JSON payload bytes. Migrating requires an offline
//! backup and must never silently replace the original.
use crate::model::{SessionPhase, State};
use anyhow::{ensure, Context, Result};
use chrono::Utc;
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

mod history;

pub const MAX_STATE_BYTES: usize = 32 * 1024 * 1024;

/// Require unique JSON keys at every depth, ignoring ASCII case. This refuses
/// ambiguous security parameters even when the target is a map rather than a
/// Rust struct. JSON parser depth/bounds remain enforced by serde_json.
struct UniqueValue;

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = UniqueValue;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON without duplicate object members")
            }
            fn visit_bool<E: serde::de::Error>(
                self,
                _: bool,
            ) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue)
            }
            fn visit_str<E: serde::de::Error>(
                self,
                _: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue)
            }
            fn visit_string<E: serde::de::Error>(
                self,
                _: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue)
            }
            fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue)
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue)
            }
            fn visit_some<D: Deserializer<'de>>(
                self,
                d: D,
            ) -> std::result::Result<Self::Value, D::Error> {
                UniqueValue::deserialize(d)
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                while seq.next_element::<UniqueValue>()?.is_some() {}
                Ok(UniqueValue)
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut names = HashSet::new();
                while let Some(name) = map.next_key::<String>()? {
                    if !names.insert(name.to_ascii_lowercase()) {
                        return Err(serde::de::Error::custom(
                            "duplicate or case-conflicting JSON field",
                        ));
                    }
                    let _: UniqueValue = map.next_value()?;
                }
                Ok(UniqueValue)
            }
        }
        deserializer.deserialize_any(V)
    }
}

pub fn strict_json<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T> {
    let _: UniqueValue = serde_json::from_slice(data).context("duplicate or invalid JSON")?;
    serde_json::from_slice(data).context("unsupported JSON shape")
}

#[cfg(test)]
#[derive(serde::Serialize)]
struct Encoded<'a> {
    format: u8,
    payload: &'a RawValue,
    checksum: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decoded {
    format: u8,
    payload: Box<RawValue>,
    checksum: String,
}

pub fn encode_state(state: &State) -> Result<Vec<u8>> {
    state.validate()?;
    // Emit the established envelope directly. Hash the exact serialized payload
    // without reparsing it or holding a second complete serialization in memory.
    let mut value = Vec::with_capacity(
        state
            .registry
            .len()
            .saturating_mul(560)
            .clamp(1024, MAX_STATE_BYTES),
    );
    value.extend_from_slice(br#"{"format":1,"payload":"#);
    let start = value.len();
    serde_json::to_writer(&mut value, state)?;
    let checksum = hex::encode(Sha256::digest(&value[start..]));
    value.extend_from_slice(br#","checksum":""#);
    value.extend_from_slice(checksum.as_bytes());
    value.extend_from_slice(br#""}"#);
    ensure!(value.len() <= MAX_STATE_BYTES, "ledger too large");
    Ok(value)
}

pub fn decode_state(data: &[u8]) -> Result<State> {
    ensure!(data.len() <= MAX_STATE_BYTES, "oversized ledger");
    let envelope: Decoded = strict_json(data)?;
    ensure!(envelope.format == 1, "unsupported ledger envelope version");
    ensure!(
        hex::encode(Sha256::digest(envelope.payload.get().as_bytes())) == envelope.checksum,
        "ledger checksum mismatch"
    );
    let state: State = strict_json(envelope.payload.get().as_bytes())?;
    state.validate()?;
    Ok(state)
}

/// Verify a cold snapshot including its entire referenced history. Unlike
/// opening a writer this cannot rotate a segment or revoke an active grant.
pub fn inspect_snapshot(path: &Path) -> Result<(State, usize)> {
    absolute_canonical_path(path)?;
    assert_private(path.parent().context("state directory")?, true)?;
    let mut state = decode_state(&private_read(path, MAX_STATE_BYTES)?)?;
    history::load(path, &mut state)?;
    state.validate()?;
    let now = Utc::now().timestamp_millis();
    let active = state.ip_bans.values().filter(|v| **v > now).count();
    ensure!(
        state.ip_bans.values().all(|v| *v <= now + 600_000),
        "Check the host clock and IP block expiry before recovery."
    );
    Ok((state, active))
}

pub fn assert_private(path: &Path, expect_directory: bool) -> Result<()> {
    let m = fs::symlink_metadata(path)
        .with_context(|| format!("missing private path: {}", path.display()))?;
    ensure!(
        !m.file_type().is_symlink(),
        "symbolic links refused for private state"
    );
    if expect_directory {
        ensure!(m.file_type().is_dir(), "private path is not a directory");
    } else {
        ensure!(m.file_type().is_file(), "private path is not a file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            m.permissions().mode() & 0o077 == 0,
            "private path permits group/other access"
        );
    }
    // On Windows deployers MUST restrict NTFS DACLs using the supplied ACL
    // acceptance procedure. Rust's unix mode does not represent Windows DACLs.
    Ok(())
}

pub fn private_read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    assert_private(path, false)?;
    let meta = fs::metadata(path)?;
    ensure!(meta.len() <= limit as u64, "private file too large");
    Ok(fs::read(path)?)
}

fn new_private_file(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("refusing to overwrite {}", path.display()))
}

pub fn write_private_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = new_private_file(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

pub fn create_private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)?;
    }
    Ok(())
}

fn absolute_canonical_path(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "absolute ledger path required");
    // Compare lexical normalization to discourage paths containing traversal.
    ensure!(
        !path
            .components()
            .any(|v| matches!(v, std::path::Component::ParentDir)),
        "parent traversal forbidden"
    );
    Ok(())
}

pub fn initialize(path: &Path) -> Result<()> {
    absolute_canonical_path(path)?;
    assert_private(path.parent().context("ledger parent")?, true)?;
    let bytes = encode_state(&State::default())?;
    write_private_new(path, &bytes)
}

#[cfg(windows)]
fn replace_file(new_path: &Path, target: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;
    let target_wide: Vec<u16> = target
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let new_wide: Vec<u16> = new_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let ok = unsafe {
        ReplaceFileW(
            target_wide.as_ptr(),
            new_wide.as_ptr(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    ensure!(
        ok != 0,
        "ReplaceFileW failed: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}

#[cfg(not(windows))]
fn replace_file(new_path: &Path, target: &Path) -> Result<()> {
    fs::rename(new_path, target)?;
    let directory = File::open(target.parent().context("ledger directory")?)?;
    directory.sync_all()?;
    Ok(())
}

// The temporary file is private and never becomes authoritative before
// publication. Remove it on every failure, including a concurrent fail-stop.
struct Staged(PathBuf);
impl Drop for Staged {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.0);
        }
    }
}
impl Staged {
    fn publish(mut self, path: &Path) -> Result<()> {
        replace_file(&self.0, path)?;
        self.0.clear();
        Ok(())
    }
}
fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    stage_file(path, data)?.publish(path)
}
fn stage_file(path: &Path, data: &[u8]) -> Result<Staged> {
    ensure!(data.len() <= MAX_STATE_BYTES, "ledger size limit exceeded");
    assert_private(path, false)?;
    let tmp = path
        .parent()
        .context("ledger parent")?
        .join(format!(".aegis-{}-commit.tmp", crate::model::fresh_id()));
    let mut staging = new_private_file(&tmp)?;
    let staged = Staged(tmp);
    let result = staging.write_all(data).and_then(|()| staging.sync_all());
    drop(staging);
    result?;
    Ok(staged)
}

struct LockGuard {
    #[cfg(target_os = "linux")]
    _directory: File,
    path: PathBuf,
    file: Option<File>,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        // On Windows close the lock handle before removing the lock file.
        self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}

struct Inner {
    state: Arc<State>,
    failed: bool,
}

pub struct Ledger {
    path: PathBuf,
    writer: Mutex<()>,
    inner: Mutex<Inner>,
    _lock: LockGuard,
}

impl Ledger {
    pub fn open(path: &Path) -> Result<Self> {
        absolute_canonical_path(path)?;
        assert_private(path.parent().context("ledger parent")?, true)?;
        assert_private(path, false)?;
        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        // Lock the stable directory inode across atomic ledger replacements.
        #[cfg(target_os = "linux")]
        let directory = {
            let d = File::open(path.parent().context("ledger parent")?)?;
            d.try_lock()
                .context("ledger directory already has a writer")?;
            if lock_path.try_exists()? {
                ensure!(
                    private_read(&lock_path, 256)?.starts_with(b"aegis-linux-flock-v1 "),
                    "unrecognized or legacy writer lock"
                );
                fs::remove_file(&lock_path)?;
            }
            d
        };
        let mut lock = new_private_file(&lock_path)
            .context("single writer already running, or stale lock requires investigation")?;
        #[cfg(target_os = "linux")]
        lock.write_all(b"aegis-linux-flock-v1 ")?;
        writeln!(
            lock,
            "pid={} opened={}",
            std::process::id(),
            Utc::now().to_rfc3339()
        )?;
        lock.sync_all()?;
        let lock = LockGuard {
            #[cfg(target_os = "linux")]
            _directory: directory,
            path: lock_path,
            file: Some(lock),
        };
        let mut state = decode_state(&private_read(path, MAX_STATE_BYTES)?)?;
        history::load(path, &mut state)?;
        // M62 can reach the hard limit with requests outstanding. Make
        // room before the mandatory restart revocation is recorded.
        if history::due(&state) {
            history::rotate(path, &mut state)?;
            write_atomic(path, &encode_state(&state)?)?;
        }
        let ledger = Self {
            path: path.to_path_buf(),
            writer: Mutex::new(()),
            inner: Mutex::new(Inner {
                state: Arc::new(state),
                failed: false,
            }),
            _lock: lock,
        };
        // Consent and connection state NEVER survive process restart.
        if ledger
            .snapshot()?
            .sessions
            .values()
            .any(|s| s.phase.active())
        {
            ledger.update(|s| {
                for sess in s.sessions.values_mut() {
                    if sess.phase.active() {
                        sess.phase = SessionPhase::Revoked;
                        sess.approved_control = false;
                    }
                }
                s.record(Utc::now(), "hub", "restart_revoked_active_sessions", "all")
            })?;
        }
        Ok(ledger)
    }

    pub(crate) fn audit_window(
        &self,
        state: &State,
        after: &str,
        visit: impl FnMut(&crate::model::AuditEvent) -> bool,
    ) -> Result<bool> {
        history::window(&self.path, state, after, visit)
    }
    pub(crate) fn stop_writes(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.failed = true;
        }
    }
    /// Readers share an immutable revision. Only durable commits publish a replacement.
    pub fn snapshot(&self) -> Result<Arc<State>> {
        ensure!(!self.writer.is_poisoned(), "ledger writer poisoned");
        let guard = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger poisoned"))?;
        ensure!(!guard.failed, "ledger fail-stop: previous commit failed");
        Ok(Arc::clone(&guard.state))
    }

    pub fn update<T>(&self, f: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        if tokio::runtime::Handle::try_current()
            .is_ok_and(|rt| rt.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
        {
            return tokio::task::block_in_place(|| self.commit(f));
        }
        self.commit(f)
    }
    fn commit<T>(&self, f: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        // Serialize mutations without stopping readers while a durable revision is prepared.
        let _writer = self
            .writer
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger writer poisoned"))?;
        let mut next = self.snapshot()?.as_ref().clone();
        let value = f(&mut next)?;
        if let Err(err) = history::rotate(&self.path, &mut next) {
            self.stop_writes();
            return Err(
                err.context("history commit failed. Stop the Hub and check private storage")
            );
        }
        let bytes = encode_state(&next).inspect_err(|_| {
            if serde_json::to_vec(&next).is_ok_and(|data| data.len() + 128 >= MAX_STATE_BYTES) {
                self.stop_writes();
            }
        })?;
        // The writer lock still spans the entire transaction. Readers may use
        // the last published state until staging has finished, including fsync.
        let staged = stage_file(&self.path, &bytes)
            .inspect_err(|_| self.stop_writes())
            .context("fatal durable commit failure; process must stop")?;
        drop(bytes);
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger poisoned"))?;
        ensure!(!guard.failed, "ledger stopped");
        if let Err(err) = staged.publish(&self.path) {
            guard.failed = true;
            return Err(err.context("fatal durable commit failure; process must stop"));
        }
        let previous = std::mem::replace(&mut guard.state, Arc::new(next));
        drop(guard);
        drop(previous);
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_envelope_matches_legacy_serialization() {
        let mut state = State::default();
        state
            .record(Utc::now(), "hub", "rename", "München")
            .unwrap();
        let payload = RawValue::from_string(serde_json::to_string(&state).unwrap()).unwrap();
        let old = serde_json::to_vec(&Encoded {
            format: 1,
            payload: &payload,
            checksum: hex::encode(Sha256::digest(payload.get().as_bytes())),
        })
        .unwrap();
        assert_eq!(old, encode_state(&state).unwrap());
        decode_state(&old).unwrap();
    }

    #[test]
    fn cancelled_stage_leaves_only_previous_revision() {
        let root = std::env::temp_dir().join(format!("aegis-stage-{}", crate::model::fresh_id()));
        create_private_dir(&root).unwrap();
        let path = root.join("team.json");
        initialize(&path).unwrap();
        let old = fs::read(&path).unwrap();
        let stage = stage_file(&path, b"unpublished").unwrap();
        assert_eq!(old, fs::read(&path).unwrap());
        drop(stage);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        assert_eq!(old, fs::read(&path).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_lock_accepts_only_abandoned_current_marker() {
        let root = std::env::temp_dir().join(format!("aegis-test-{}", crate::model::fresh_id()));
        create_private_dir(&root).unwrap();
        let ledger = root.join("ledger.json");
        let marker = root.join("ledger.json.lock");
        initialize(&ledger).unwrap();
        write_private_new(&marker, b"legacy-writer").unwrap();
        assert!(Ledger::open(&ledger).is_err());
        assert_eq!(fs::read(&marker).unwrap(), b"legacy-writer");
        fs::remove_file(&marker).unwrap();
        write_private_new(&marker, b"aegis-linux-flock-v1 abandoned").unwrap();
        let first = Ledger::open(&ledger).unwrap();
        assert!(Ledger::open(&ledger).is_err());
        drop(first);
        assert!(!marker.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn duplicate_json_rejected_everywhere() {
        assert!(
            strict_json::<serde_json::Value>(br#"{"role":"host","Role":"technician"}"#).is_err()
        );
        assert!(strict_json::<serde_json::Value>(br#"{"a":{"b":1,"b":2}}"#).is_err());
        assert!(strict_json::<serde_json::Value>(br#"{"a":[1,2,3]}"#).is_ok());
    }

    #[test]
    fn ledger_corruption_and_unknown_version_fail_closed() {
        let initial = encode_state(&State::default()).expect("encode");
        assert!(decode_state(&initial).is_ok());
        let mut damaged = initial;
        let at = damaged
            .iter()
            .position(|b| *b == b'0')
            .expect("checksum digit");
        damaged[at] = b'9';
        assert!(decode_state(&damaged).is_err());
    }

    /// Construct a complete consentless pending request; replay markers MUST
    /// bind to a real session and a registered host/technician in one tenant.
    fn pending_fixture() -> (State, String, String) {
        use crate::model::{Enrollment, Session, PENDING_SECONDS};
        let at = Utc::now();
        let host_key = "a".repeat(64);
        let tech_key = "b".repeat(64);
        let request_id = "c".repeat(32);
        let session_id = "d".repeat(32);
        let mut state = State::default();
        state.registry.insert(
            host_key.clone(),
            Enrollment {
                fingerprint: host_key.clone(),
                tenant: "tenant".into(),
                role: "host".into(),
                alias: "machine".into(),
                support_id: "1234567890123456".into(),
                disabled: false,
                enrolled_at: at,
            },
        );
        state.registry.insert(
            tech_key.clone(),
            Enrollment {
                fingerprint: tech_key.clone(),
                tenant: "tenant".into(),
                role: "technician".into(),
                alias: "operator".into(),
                support_id: String::new(),
                disabled: false,
                enrolled_at: at,
            },
        );
        state.sessions.insert(
            session_id.clone(),
            Session {
                external: false,
                id: session_id.clone(),
                request_id: request_id.clone(),
                tenant: "tenant".into(),
                support_id: "1234567890123456".into(),
                host_key,
                technician_key: tech_key.clone(),
                personal: false,
                web_client: false,
                access_id: String::new(),
                relay_started: false,
                requested_control: false,
                approved_control: false,
                attended_public_key: String::new(),
                attended_fingerprint: String::new(),
                phase: SessionPhase::Pending,
                created_at: at,
                expires_at: at + chrono::Duration::seconds(PENDING_SECONDS),
            },
        );
        let replay_key = format!("tenant\0{tech_key}\0{request_id}");
        state
            .requests
            .insert(replay_key.clone(), session_id.clone());
        (state, replay_key, session_id)
    }

    #[test]
    fn replay_cannot_be_reset_by_reinitialization() {
        let root = std::env::temp_dir().join(format!("aegis-test-{}", crate::model::fresh_id()));
        create_private_dir(&root).expect("new dir");
        let path = root.join("ledger.json");
        initialize(&path).expect("initial state");
        assert!(
            initialize(&path).is_err(),
            "initializing twice must not reset replay protection"
        );
        let (fixture, replay_key, session_id) = pending_fixture();
        fixture
            .validate()
            .expect("fixture must be structurally valid");
        {
            let first = Ledger::open(&path).expect("first open");
            first
                .update(|state| {
                    *state = fixture.clone();
                    state.record(
                        Utc::now(),
                        "operator",
                        "request_session",
                        "tenant/machine/request",
                    )
                })
                .expect("persist complete bound session and marker");
            assert!(
                Ledger::open(&path).is_err(),
                "concurrent writer must be rejected"
            );
        }
        let second = Ledger::open(&path).expect("reopen");
        let reopened = second.snapshot().expect("snapshot");
        assert_eq!(reopened.requests.get(&replay_key), Some(&session_id));
        assert_eq!(
            reopened.sessions.get(&session_id).expect("session").phase,
            SessionPhase::Revoked,
            "sessions must be revoked after restart, not allowed to resume"
        );
        assert!(
            !reopened
                .sessions
                .get(&session_id)
                .expect("session")
                .approved_control
        );
        assert!(
            initialize(&path).is_err(),
            "a restart must never recreate an initialized ledger"
        );
        drop(second);
        fs::remove_file(path).expect("cleanup file");
        fs::remove_dir(root).expect("cleanup dir");
    }

    #[test]
    fn orphaned_or_cross_scoped_replay_commit_cannot_mutate_state() {
        let root = std::env::temp_dir().join(format!(
            "aegis-replay-negative-{}",
            crate::model::fresh_id()
        ));
        create_private_dir(&root).expect("new dir");
        let path = root.join("ledger.json");
        initialize(&path).expect("initial state");
        let (fixture, key, session_id) = pending_fixture();
        {
            let ledger = Ledger::open(&path).expect("open");
            let baseline = ledger.snapshot().expect("snapshot");
            assert!(Arc::ptr_eq(&baseline, &ledger.snapshot().unwrap()));
            assert!(
                ledger
                    .update(|s| {
                        s.requests.insert(key.clone(), session_id.clone());
                        Ok(())
                    })
                    .is_err(),
                "orphaned replay must be rejected"
            );
            assert_eq!(
                ledger.snapshot().expect("unchanged").requests,
                baseline.requests
            );
            assert!(
                ledger
                    .update(|s| {
                        *s = fixture.clone();
                        s.requests.clear();
                        Ok(())
                    })
                    .is_err(),
                "session without replay tombstone must be rejected"
            );
            assert!(
                ledger
                    .update(|s| {
                        *s = fixture.clone();
                        s.requests.clear();
                        s.requests.insert(format!("other{key}"), session_id.clone());
                        Ok(())
                    })
                    .is_err(),
                "cross-scope marker must be rejected"
            );
            ledger
                .update(|s| {
                    *s = fixture;
                    Ok(())
                })
                .expect("valid fixture commits");
        }
        let reopened = Ledger::open(&path).expect("reopen after rejected commits");
        assert_eq!(
            reopened.snapshot().expect("validated").requests.get(&key),
            Some(&session_id)
        );
        drop(reopened);
        fs::remove_file(path).expect("cleanup file");
        fs::remove_dir(root).expect("cleanup dir");
    }
}
