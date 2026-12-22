//! M16 opt-in persistence for coordinator *pending* lab sessions only.
//!
//! A durable snapshot is NOT an enrollment/authorization database, audit log,
//! tamper-proof ledger or HA store. This operates under the process's file ACL;
//! administrators must provision a dedicated private directory beforehand.
//! A corruption, tenant mismatch or disk failure always blocks mutation.
use crate::{SessionPhase, SupportSession};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const MAX_SNAPSHOT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SESSIONS: usize = 10_000;
const MAX_TTL: u64 = 300;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    schema: u32,
    tenant: String,
    sessions: Vec<SupportSession>,
}

#[derive(Debug)]
pub(crate) struct SessionStore {
    path: PathBuf,
    tenant: String,
    _single_writer_lock: File,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Do not follow symlinks in configuration: replacing the destination with a
/// symlink could make a privileged coordinator overwrite unintended files.
/// The parent must already exist with private permissions/ACLs. This is only
/// a preflight, not a defense against a malicious local privileged actor.
fn check_private_target(path: &Path) -> Result<(), String> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || path.extension().and_then(|x| x.to_str()) != Some("json")
    {
        return Err("Session snapshot needs an absolute .json path without ..".into());
    }
    let parent = path.parent().ok_or("Session store parent is missing")?;
    let info = fs::symlink_metadata(parent).map_err(|e| format!("Session store parent: {e}"))?;
    if !info.is_dir() || info.file_type().is_symlink() {
        return Err("Session snapshot parent must be a real existing directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if info.permissions().mode() & 0o077 != 0 {
            return Err("Session snapshot parent must be private (chmod 700)".into());
        }
    }
    match fs::symlink_metadata(path) {
        Ok(target) if !target.is_file() || target.file_type().is_symlink() => {
            Err("Session snapshot must be a regular file, never a symlink".into())
        }
        Ok(target) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if target.permissions().mode() & 0o077 != 0 {
                    return Err("Session snapshot must be owner-only (chmod 600)".into());
                }
            }
            let _ = target;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Session snapshot metadata failure: {e}")),
    }
}

fn validate_row(row: &SupportSession, tenant: &str, now: u64) -> Result<(), String> {
    if row.tenant != tenant
        || row.technician.trim().is_empty()
        || row.device.trim().is_empty()
        || row.technician.len() > 256
        || row.device.len() > 128
        || row.technician_issuer.len() > 256
        || row.technician_issuer.trim().is_empty()
        || row.technician_issuer.chars().any(char::is_control)
        || row.device_identity_sha384.len() != 96
        || !row
            .device_identity_sha384
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || row.technician.chars().any(char::is_control)
        || row.device.chars().any(char::is_control)
        || row.created_unix > now.saturating_add(30)
        || row.expires_unix < row.created_unix
        || row.expires_unix - row.created_unix > MAX_TTL
        || !matches!(
            row.phase,
            SessionPhase::PendingConsent
                | SessionPhase::GrantIssued
                | SessionPhase::Revoked
                | SessionPhase::Expired
        )
    {
        return Err("Malformed or foreign-tenant stored session".into());
    }
    Ok(())
}
impl SessionStore {
    /// Side-effect-free configuration validation. Do not acquire or create a
    /// lock file while checking settings: only the running coordinator owns it.
    pub(crate) fn validate_path(path: &Path, tenant: &str) -> Result<(), String> {
        check_private_target(path)?;
        if tenant.is_empty() || tenant.len() > 128 {
            return Err("Invalid tenant".into());
        }
        Ok(())
    }

    pub(crate) fn new(path: PathBuf, tenant: String) -> Result<Self, String> {
        Self::validate_path(&path, &tenant)?;
        // Hold a native OS lock for the coordinator's entire lifetime.
        // Reject two processes attempting to write the same snapshot.
        let lock_path = path.with_extension("json.lock");
        match fs::symlink_metadata(&lock_path) {
            Ok(meta) if !meta.is_file() || meta.file_type().is_symlink() => {
                return Err("Unsafe session store lock file".into())
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Session lock metadata: {e}")),
        }
        let mut options = OpenOptions::new();
        // The lock file remains open for the coordinator lifetime and must
        // never be emptied by opening a second process or after a restart.
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(&lock_path)
            .map_err(|e| format!("Session lock open: {e}"))?;
        lock.try_lock()
            .map_err(|_| "Session store already in use or cannot be locked".to_string())?;
        Ok(Self {
            path,
            tenant,
            _single_writer_lock: lock,
        })
    }
    pub(crate) fn load(&self) -> Result<HashMap<Uuid, SupportSession>, String> {
        check_private_target(&self.path)?;
        let mut bytes = Vec::new();
        match File::open(&self.path) {
            Ok(file) => {
                file.take(MAX_SNAPSHOT_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|e| format!("Snapshot read failed: {e}"))?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
            Err(e) => return Err(format!("Snapshot inaccessible: {e}")),
        }
        if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
            return Err("Snapshot exceeds the size limit".into());
        }
        let snapshot: Snapshot = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Invalid snapshot; startup denied: {e}"))?;
        if snapshot.schema != 2
            || snapshot.tenant != self.tenant
            || snapshot.sessions.len() > MAX_SESSIONS
        {
            return Err("Wrong snapshot schema, tenant or size".into());
        }
        let now = now_secs();
        let mut loaded = HashMap::new();
        for row in snapshot.sessions {
            validate_row(&row, &self.tenant, now)?;
            if row.expires_unix > now && loaded.insert(row.id, row).is_some() {
                return Err("Duplicate stored session ID".into());
            }
        }
        Ok(loaded)
    }
    /// Atomic snapshot: a write error must preserve the preceding snapshot.
    /// Caller holds the coordinator's write lock until the disk commit finishes.
    pub(crate) fn persist(&self, sessions: &HashMap<Uuid, SupportSession>) -> Result<(), String> {
        check_private_target(&self.path)?;
        if sessions.len() > MAX_SESSIONS {
            return Err("Session capacity exceeded".into());
        }
        let now = now_secs();
        let mut rows: Vec<SupportSession> = Vec::new();
        for row in sessions.values() {
            validate_row(row, &self.tenant, now)?;
            if row.expires_unix > now {
                rows.push(row.clone());
            }
        }
        rows.sort_by_key(|s| s.id);
        let body = serde_json::to_vec(&Snapshot {
            schema: 2,
            tenant: self.tenant.clone(),
            sessions: rows,
        })
        .map_err(|e| format!("Snapshot serialization failed: {e}"))?;
        if body.len() as u64 > MAX_SNAPSHOT_BYTES {
            return Err("Snapshot full".into());
        }
        let parent = self.path.parent().ok_or("Missing store directory")?;
        let name = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("Invalid store name")?;
        let temporary = parent.join(format!(".{name}.{}.tmp", Uuid::new_v4()));
        let result = (|| -> io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temporary)?;
            file.write_all(&body)?;
            file.sync_all()?;
            drop(file);
            // Recheck immediately before replace. A malicious local privileged
            // actor is not in the threat model; the parent directory must be private.
            check_private_target(&self.path).map_err(io::Error::other)?;
            fs::rename(&temporary, &self.path)?;
            #[cfg(unix)]
            {
                // Directory fsync improves crash durability. The snapshot has
                // already been renamed: never report this best-effort sync as
                // a pre-commit failure and roll back the in-memory state.
                if let Ok(directory) = File::open(parent) {
                    let _ = directory.sync_all();
                }
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result.map_err(|e| format!("Snapshot commit failed: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };
    fn fixture() -> (PathBuf, SessionStore) {
        let base = std::env::temp_dir().join(format!(
            "aegis-m15-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&base).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let store = SessionStore::new(base.join("sessions.json"), "tenant-a".into()).unwrap();
        (base, store)
    }
    fn sample() -> SupportSession {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        SupportSession {
            id: Uuid::new_v4(),
            tenant: "tenant-a".into(),
            technician: "alice".into(),
            device: "host-1".into(),
            device_identity_sha384: "ab".repeat(48),
            technician_issuer: "https://issuer.example".into(),
            requested_control: false,
            phase: SessionPhase::PendingConsent,
            created_unix: now,
            expires_unix: now + 300,
        }
    }
    #[test]
    fn durable_pending_roundtrip_and_revocation() {
        let (base, store) = fixture();
        let row = sample();
        let id = row.id;
        let mut map = HashMap::new();
        map.insert(id, row);
        store.persist(&map).unwrap();
        assert!(matches!(
            store.load().unwrap()[&id].phase,
            SessionPhase::PendingConsent
        ));
        map.get_mut(&id).unwrap().phase = SessionPhase::Revoked;
        store.persist(&map).unwrap();
        assert!(matches!(
            store.load().unwrap()[&id].phase,
            SessionPhase::Revoked
        ));
        drop(store);
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn schema_one_snapshots_cannot_reintroduce_unpinned_devices() {
        let (base, store) = fixture();
        let row = sample();
        let legacy = serde_json::json!({"schema":1,"tenant":"tenant-a","sessions":[row]});
        fs::write(&store.path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&store.path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(store.load().is_err());
        drop(store);
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn corruption_and_tenant_mismatch_fail_closed() {
        let (base, store) = fixture();
        fs::write(&store.path, b"truncated JSON").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&store.path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(store.load().is_err());
        // A valid write by tenant-a must not become readable for tenant-b.
        store.persist(&HashMap::new()).unwrap();
        let path = store.path.clone();
        drop(store);
        let mismatch = SessionStore::new(path, "other-tenant".into()).unwrap();
        assert!(mismatch.load().is_err());
        drop(mismatch);
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn duplicate_ids_and_foreign_tenant_cannot_be_loaded() {
        let (base, store) = fixture();
        let row = sample();
        let snap = Snapshot {
            schema: 2,
            tenant: "tenant-a".into(),
            sessions: vec![row.clone(), row],
        };
        fs::write(&store.path, serde_json::to_vec(&snap).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&store.path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(store.load().is_err());
        drop(store);
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn stale_sessions_do_not_resurrect() {
        let (base, store) = fixture();
        let mut row = sample();
        let now = now_secs();
        row.created_unix = now - 301;
        row.expires_unix = now - 1;
        let snap = Snapshot {
            schema: 2,
            tenant: "tenant-a".into(),
            sessions: vec![row],
        };
        fs::write(&store.path, serde_json::to_vec(&snap).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&store.path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(store.load().unwrap().is_empty());
        drop(store);
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn configuration_preflight_never_creates_or_locks_storage() {
        let (base, store) = fixture();
        let config_only = base.join("preflight.json");
        assert!(SessionStore::validate_path(&config_only, "tenant-a").is_ok());
        assert!(!config_only.exists());
        assert!(!config_only.with_extension("json.lock").exists());
        assert!(SessionStore::validate_path(&config_only, "").is_err());
        drop(store);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn two_coordinators_cannot_write_same_snapshot() {
        let (base, store) = fixture();
        assert!(SessionStore::new(store.path.clone(), "tenant-a".into()).is_err());
        drop(store);
        assert!(SessionStore::new(base.join("sessions.json"), "tenant-a".into()).is_ok());
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn original_snapshot_survives_rejected_invalid_write() {
        let (base, store) = fixture();
        let row = sample();
        let id = row.id;
        let mut map = HashMap::new();
        map.insert(id, row);
        store.persist(&map).unwrap();
        map.get_mut(&id).unwrap().tenant = "intruder".into();
        assert!(store.persist(&map).is_err());
        assert_eq!(store.load().unwrap()[&id].tenant, "tenant-a");
        drop(store);
        fs::remove_dir_all(base).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn symlink_snapshot_and_insecure_directory_are_rejected() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let (base, store) = fixture();
        let real = base.join("actual.json");
        fs::write(&real, b"{}").unwrap();
        symlink(&real, &store.path).unwrap();
        assert!(store.load().is_err());
        fs::remove_file(&store.path).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(SessionStore::new(store.path.clone(), "tenant-a".into()).is_err());
        drop(store);
        fs::remove_dir_all(base).unwrap();
    }
}
