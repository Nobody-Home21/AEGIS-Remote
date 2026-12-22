//! M23 local technician workspace: safe, versioned computer-library backups,
//! conflict-aware imports and a bounded, per-user TCP diagnostic journal.
//!
//! This module handles ONLY non-credential local data. It does not enroll a
//! device, issue pairing secrets, establish trust or enable remote sessions.
use crate::{read_devices, read_json, save_json, store_lock, user_directory, DeviceLibrary};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const BACKUP_SCHEMA: &str = "aegis.local-devices.v1";
const MAX_BACKUP_BYTES: u64 = 1_048_576;
const MAX_JOURNAL_EVENTS: usize = 80;
static EXPORT_SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn ensure_json_regular_file(path: &Path) -> io::Result<fs::Metadata> {
    if path.extension().and_then(|e| e.to_str()) != Some("json") {
        return Err(invalid("Select a .json AEGIS library backup"));
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Symlinks, directories and device files are not backup inputs",
        ));
    }
    if metadata.len() == 0 || metadata.len() > MAX_BACKUP_BYTES {
        return Err(invalid("Device backup is empty or exceeds the 1 MiB limit"));
    }
    Ok(metadata)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LibraryBackup {
    schema: String,
    created_unix_ms: u64,
    devices: DeviceLibrary,
}

/// A fully validated preview. Call `check_unchanged` immediately before a
/// transactional commit, so edits after preview never silently change the data.
#[derive(Clone, Debug)]
pub struct ImportPreview {
    pub merged: DeviceLibrary,
    pub added: usize,
    pub already_present: usize,
    pub skipped_conflicts: usize,
    source_bytes: Vec<u8>,
}
impl ImportPreview {
    pub fn check_unchanged(&self, path: &Path) -> io::Result<()> {
        ensure_json_regular_file(path)?;
        if fs::read(path)? != self.source_bytes {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Backup file changed since preview. Preview it again before import.",
            ));
        }
        Ok(())
    }
}

fn preview_bytes(bytes: Vec<u8>, current: &DeviceLibrary) -> io::Result<ImportPreview> {
    current.validate()?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_BACKUP_BYTES {
        return Err(invalid("Backup is empty or exceeds 1 MiB"));
    }
    let backup: LibraryBackup = serde_json::from_slice(&bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if backup.schema != BACKUP_SCHEMA {
        return Err(invalid("Unknown AEGIS backup version; no data imported"));
    }
    if backup.created_unix_ms == 0 {
        return Err(invalid("Backup has no valid creation timestamp"));
    }
    backup.devices.validate()?;
    let mut merged = current.clone();
    let mut seen_ids: HashSet<String> = merged.0.iter().map(|d| d.id.clone()).collect();
    let mut seen_addresses: HashSet<String> = merged.0.iter().map(|d| d.endpoint.clone()).collect();
    let (mut added, mut already_present, mut skipped_conflicts) = (0, 0, 0);
    for incoming in backup.devices.0 {
        if let Some(existing) = merged.0.iter().find(|d| d.id == incoming.id) {
            if existing == &incoming {
                already_present += 1;
            } else {
                skipped_conflicts += 1; // Never overwrite an existing ID.
            }
        } else if seen_ids.contains(&incoming.id) || seen_addresses.contains(&incoming.endpoint) {
            skipped_conflicts += 1; // Never silently duplicate an address.
        } else {
            seen_ids.insert(incoming.id.clone());
            seen_addresses.insert(incoming.endpoint.clone());
            merged.0.push(incoming);
            added += 1;
        }
    }
    merged.validate()?;
    Ok(ImportPreview {
        merged,
        added,
        already_present,
        skipped_conflicts,
        source_bytes: bytes,
    })
}

pub fn preview_device_import(path: &Path, current: &DeviceLibrary) -> io::Result<ImportPreview> {
    ensure_json_regular_file(path)?;
    preview_bytes(fs::read(path)?, current)
}

/// Export the latest *committed* library, not a possibly stale UI copy. Files
/// are created exactly once in the current user's app-data export directory.
/// These files contain LAN addresses and notes; users should protect them.
pub fn export_device_backup() -> io::Result<(PathBuf, usize)> {
    let library = read_devices()?;
    let count = library.0.len();
    let dir = user_directory()?.join("Exports");
    fs::create_dir_all(&dir)?;
    let export_dir_meta = fs::symlink_metadata(&dir)?;
    if export_dir_meta.file_type().is_symlink() || !export_dir_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Device export directory must be a regular directory, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let data = serde_json::to_vec_pretty(&LibraryBackup {
        schema: BACKUP_SCHEMA.to_owned(),
        created_unix_ms: now_ms(),
        devices: library,
    })
    .map_err(io::Error::other)?;
    if data.len() as u64 > MAX_BACKUP_BYTES {
        return Err(invalid("Backup would exceed 1 MiB; nothing written"));
    }
    for _ in 0..5 {
        let path = dir.join(format!(
            "aegis-computers-{}-{}-{}.json",
            now_ms(),
            std::process::id(),
            EXPORT_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path);
        match file {
            Ok(mut f) => {
                use std::io::Write;
                if let Err(err) = f.write_all(&data).and_then(|_| f.sync_all()) {
                    drop(f);
                    let _ = fs::remove_file(&path);
                    return Err(err);
                }
                return Ok((path, count));
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "Could not allocate a unique backup name",
    ))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticEvent {
    pub when_unix_ms: u64,
    pub result: String,
    pub successful: bool,
}
impl DiagnosticEvent {
    fn validate(&self) -> io::Result<()> {
        if self.when_unix_ms == 0
            || self.result.is_empty()
            || self.result.len() > 320
            || self.result.chars().any(|c| c.is_control() && c != '\t')
        {
            return Err(invalid("Invalid local diagnostic event"));
        }
        Ok(())
    }
    pub fn age_label(&self, now_unix_ms: u64) -> String {
        let elapsed = now_unix_ms.saturating_sub(self.when_unix_ms) / 1000;
        if elapsed < 60 {
            "Just now".to_owned()
        } else if elapsed < 3600 {
            format!("{} min ago", elapsed / 60)
        } else if elapsed < 86400 {
            format!("{} h ago", elapsed / 3600)
        } else {
            format!("{} d ago", elapsed / 86400)
        }
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiagnosticJournal {
    pub events: Vec<DiagnosticEvent>,
}
impl DiagnosticJournal {
    fn validate(&self) -> io::Result<()> {
        if self.events.len() > MAX_JOURNAL_EVENTS {
            return Err(invalid("Diagnostic journal exceeds retention limit"));
        }
        for event in &self.events {
            event.validate()?;
        }
        Ok(())
    }
}
fn journal_path() -> io::Result<PathBuf> {
    Ok(user_directory()?.join("local-checks.json"))
}
pub fn read_local_checks() -> io::Result<DiagnosticJournal> {
    let journal: DiagnosticJournal = read_json(journal_path()?)?;
    journal.validate()?;
    Ok(journal)
}
pub fn append_local_check(result: &str, successful: bool) -> io::Result<DiagnosticJournal> {
    // Only the UI's internal TCP diagnostic result should call this; never log
    // pairing codes, JWTs, credentials or session plaintext.
    let event = DiagnosticEvent {
        when_unix_ms: now_ms(),
        result: result.to_owned(),
        successful,
    };
    event.validate()?;
    let path = journal_path()?;
    let _guard = store_lock(&path)?;
    let mut journal: DiagnosticJournal = read_json(path.clone())?;
    journal.validate()?;
    journal.events.insert(0, event);
    journal.events.truncate(MAX_JOURNAL_EVENTS);
    save_json(path, &journal)?;
    Ok(journal)
}
pub fn clear_local_checks(expected: &DiagnosticJournal) -> io::Result<()> {
    expected.validate()?;
    let path = journal_path()?;
    let _guard = store_lock(&path)?;
    let actual: DiagnosticJournal = read_json(path.clone())?;
    actual.validate()?;
    if &actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Local checks changed; refresh first",
        ));
    }
    save_json(path, &DiagnosticJournal::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Device;
    fn device(id: &str, address: &str) -> Device {
        Device {
            id: id.to_owned(),
            name: format!("Computer {id}"),
            endpoint: address.into(),
            group: "Labs".into(),
            favorite: false,
            notes: String::new(),
        }
    }
    fn backup(list: Vec<Device>) -> Vec<u8> {
        serde_json::to_vec(&LibraryBackup {
            schema: BACKUP_SCHEMA.into(),
            created_unix_ms: 123456,
            devices: DeviceLibrary(list),
        })
        .unwrap()
    }
    #[test]
    fn import_merges_only_nonconflicting_ids_and_endpoints() {
        let a = device("a", "10.0.0.1:34918");
        let current = DeviceLibrary(vec![a.clone()]);
        let mut conflict = a.clone();
        conflict.name = "Changed".into();
        let preview = preview_bytes(
            backup(vec![
                a,
                conflict_device("b", "10.0.0.1:34918"),
                device("c", "10.0.0.3:34918"),
            ]),
            &current,
        )
        .unwrap();
        assert_eq!(
            (
                preview.added,
                preview.already_present,
                preview.skipped_conflicts
            ),
            (1, 1, 1)
        );
        assert_eq!(preview.merged.0.len(), 2);
        let conflict = preview_bytes(backup(vec![conflict]), &current).unwrap();
        assert_eq!(conflict.skipped_conflicts, 1);
        assert_eq!(conflict.merged, current);
    }
    fn conflict_device(id: &str, addr: &str) -> Device {
        device(id, addr)
    }
    #[test]
    fn invalid_backup_rejected_before_any_merge() {
        let current = DeviceLibrary::default();
        assert!(preview_bytes(b"not json".to_vec(), &current).is_err());
        assert!(preview_bytes(b"[]".to_vec(), &current).is_err());
        assert!(preview_bytes(vec![b'a'; 1_048_577], &current).is_err());
        let mut bad = backup(vec![device("a", "8.8.8.8:443")]);
        assert!(preview_bytes(bad.clone(), &current).is_err());
        bad.extend_from_slice(b"garbage");
        assert!(preview_bytes(bad, &current).is_err());
        let other = backup(vec![
            device("one", "10.0.0.1:34918"),
            device("one", "10.0.0.2:34918"),
        ]);
        assert!(preview_bytes(other, &current).is_err());
    }
    #[test]
    fn backup_preview_rejects_changed_source_between_preview_and_commit() {
        let dir = std::env::temp_dir().join(format!(
            "aegis-m23-import-{}-{}",
            std::process::id(),
            EXPORT_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("devices.json");
        fs::write(&file, backup(vec![device("a", "10.0.0.1:34918")])).unwrap();
        let preview = preview_device_import(&file, &DeviceLibrary::default()).unwrap();
        assert_eq!(preview.added, 1);
        preview.check_unchanged(&file).unwrap();
        fs::write(&file, backup(vec![device("b", "10.0.0.2:34918")])).unwrap();
        assert_eq!(
            preview.check_unchanged(&file).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn unknown_version_and_unknown_fields_are_rejected() {
        let mut parsed: serde_json::Value = serde_json::from_slice(&backup(vec![])).unwrap();
        parsed["schema"] = serde_json::Value::String("aegis.local-devices.v99".into());
        assert!(preview_bytes(
            serde_json::to_vec(&parsed).unwrap(),
            &DeviceLibrary::default()
        )
        .is_err());
        parsed["schema"] = serde_json::Value::String(BACKUP_SCHEMA.into());
        parsed["secret"] = serde_json::Value::Bool(true);
        assert!(preview_bytes(
            serde_json::to_vec(&parsed).unwrap(),
            &DeviceLibrary::default()
        )
        .is_err());
    }
    #[cfg(unix)]
    #[test]
    fn symlinked_import_is_rejected() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!(
            "aegis-m23-symlink-{}-{}",
            std::process::id(),
            EXPORT_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.json");
        let link = dir.join("linked.json");
        fs::write(&real, backup(vec![])).unwrap();
        symlink(&real, &link).unwrap();
        assert_eq!(
            preview_device_import(&link, &DeviceLibrary::default())
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn journal_has_bounded_retention_and_readable_ages() {
        let mut journal = DiagnosticJournal::default();
        for i in 0..150 {
            journal.events.insert(
                0,
                DiagnosticEvent {
                    when_unix_ms: i + 1,
                    successful: true,
                    result: "TCP diagnostic test".into(),
                },
            );
            journal.events.truncate(MAX_JOURNAL_EVENTS);
        }
        assert_eq!(journal.events.len(), 80);
        journal.validate().unwrap();
        assert_eq!(journal.events[0].age_label(150000), "2 min ago");
        assert_eq!(
            DiagnosticEvent {
                when_unix_ms: 200000,
                successful: false,
                result: "x".into()
            }
            .age_label(100000),
            "Just now"
        );
    }
}
