//! Host-edition *local user display metadata*, not device enrollment.
//!
//! Neither this profile nor its saved labels grant remote access. It is kept
//! separate from the Full client's device library and Quick Support runtime.
//! Stale writes are rejected under the same per-user inter-process file lock
//! used by the other AEGIS JSON preferences.
use serde::{Deserialize, Serialize};
use std::{io, path::PathBuf};

pub const HOST_PROFILE_SCHEMA: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostProfile {
    pub schema_version: u32,
    pub display_name: String,
    pub site_label: String,
    pub administrator_note: String,
}

impl Default for HostProfile {
    fn default() -> Self {
        Self {
            schema_version: HOST_PROFILE_SCHEMA,
            display_name: String::new(),
            site_label: String::new(),
            administrator_note: String::new(),
        }
    }
}

impl HostProfile {
    pub fn validate(&self) -> io::Result<()> {
        fn check(value: &str, max_len: usize, multiline: bool) -> bool {
            value.len() <= max_len
                && value
                    .chars()
                    .all(|ch| !ch.is_control() || (multiline && (ch == '\n' || ch == '\t')))
        }
        if self.schema_version != HOST_PROFILE_SCHEMA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unsupported host profile schema",
            ));
        }
        if !check(&self.display_name, 80, false)
            || !check(&self.site_label, 80, false)
            || !check(&self.administrator_note, 512, true)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Host label exceeds limits or contains control characters",
            ));
        }
        Ok(())
    }
}

pub fn host_profile_path() -> io::Result<PathBuf> {
    Ok(super::user_directory()?.join("host-profile.json"))
}

pub fn read_host_profile() -> io::Result<HostProfile> {
    let profile: HostProfile = super::read_json(host_profile_path()?)?;
    profile.validate()?;
    Ok(profile)
}

pub fn write_host_profile_checked(previous: &HostProfile, next: &HostProfile) -> io::Result<()> {
    previous.validate()?;
    next.validate()?;
    super::save_if_unchanged(host_profile_path()?, previous, next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_labels_are_local_metadata_and_do_not_have_access_fields() {
        let p = HostProfile::default();
        p.validate().unwrap();
        let value = serde_json::to_string(&p).unwrap();
        for forbidden in ["password", "token", "remote_enabled", "unattended", "grant"] {
            assert!(!value.contains(forbidden));
        }
    }

    #[test]
    fn invalid_host_profile_fails_closed() {
        // Deliberately invalid starting schema: initialize it directly so
        // strict Clippy does not reject field reassignment after Default.
        let mut p = HostProfile {
            schema_version: 2,
            ..HostProfile::default()
        };
        assert!(p.validate().is_err());
        p.schema_version = HOST_PROFILE_SCHEMA;
        p.display_name = "bad\rdevice".into();
        assert!(p.validate().is_err());
        p.display_name = "x".repeat(81);
        assert!(p.validate().is_err());
        p.display_name.clear();
        p.site_label = "y".repeat(81);
        assert!(p.validate().is_err());
        p.site_label.clear();
        p.administrator_note = "hello\nworld".into();
        assert!(p.validate().is_ok());
    }

    #[test]
    fn concurrent_host_label_update_rejects_stale_write() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "aegis-host-profile-{}-{nonce}.json",
            std::process::id()
        ));
        let initial = HostProfile::default();
        let mut first = initial.clone();
        first.display_name = "Reception 1".into();
        super::super::save_if_unchanged(path.clone(), &initial, &first).unwrap();
        let mut conflicting = initial.clone();
        conflicting.display_name = "Reception 2".into();
        let failure = super::super::save_if_unchanged(path.clone(), &initial, &conflicting)
            .expect_err("stale profile must not overwrite another writer");
        assert_eq!(failure.kind(), io::ErrorKind::AlreadyExists);
        let after: HostProfile = super::super::read_json(path.clone()).unwrap();
        assert_eq!(after, first);
        let _ = std::fs::remove_file(&path);
        let lock_name = format!("{}.lock", path.file_name().unwrap().to_string_lossy());
        let _ = std::fs::remove_file(path.with_file_name(lock_name));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let serialized = r#"{"schema_version":1,"display_name":"","site_label":"","administrator_note":"","password":"not-allowed"}"#;
        assert!(serde_json::from_str::<HostProfile>(serialized).is_err());
    }
}
