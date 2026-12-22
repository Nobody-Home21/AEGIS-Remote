//! M44 managed Host identity supervisor, executed by the Windows Service
//! Control Manager under LocalService. Does not capture/input/control the PC.
//! First enrollment and signed presence use the native Rust Hub, not Python.
use super::{ManagedPublicStatus, SharedManagedStatus};
use aegis_hub::managed_client::{self, ManagedClientConfig};
use aegis_hub::model::{valid_name, valid_support_id};
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostDeployment {
    schema: String,
    server_url: String,
    alias: String,
}

fn root() -> Option<PathBuf> {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .map(|path| path.join("AEGISRemote").join("ManagedHost"))
}

fn private_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
}
fn read_deployment(path: &Path) -> anyhow::Result<HostDeployment> {
    let config_path = path.join("deployment.json");
    let data = aegis_hub::ledger::private_read(&config_path, 4096)?;
    let cfg: HostDeployment = aegis_hub::ledger::strict_json(&data)?;
    anyhow::ensure!(
        cfg.schema == "aegis.managed.host.v1",
        "invalid deployment schema"
    );
    anyhow::ensure!(valid_name(&cfg.alias), "invalid Host alias");
    anyhow::ensure!(
        cfg.server_url == "https://aegis.securegatewaylabs.com",
        "invalid Hub origin"
    );
    anyhow::ensure!(
        private_directory(path) && private_directory(&path.join("identity")),
        "managed Host identity path unavailable"
    );
    for file in ["ca.pem", "deployment.json"] {
        let m = std::fs::symlink_metadata(path.join(file))?;
        anyhow::ensure!(
            m.is_file() && !m.file_type().is_symlink(),
            "unsafe deployment file"
        );
    }
    Ok(cfg)
}

fn set_status(state: &SharedManagedStatus, id: &str, enrolled: bool, online: bool, message: &str) {
    if let Ok(mut status) = state.lock() {
        *status = ManagedPublicStatus {
            enrolled,
            online,
            support_id: id.to_owned(),
            edition: "host".into(),
            status: message.into(),
        };
    }
}

fn pause(stop: &AtomicBool, seconds: u64) {
    for _ in 0..(seconds * 2) {
        if stop.load(Ordering::Acquire) {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
}

pub(super) fn start(stop: Arc<AtomicBool>, status: SharedManagedStatus) {
    let Some(base) = root() else {
        return;
    };
    // No configuration means an ordinary HF7-compatible diagnostics service.
    if !base.join("deployment.json").exists() {
        return;
    }
    if thread::Builder::new()
        .name("aegis-managed-host".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(value) => value,
                Err(_) => {
                    set_status(&status, "", false, false, "Managed runtime unavailable");
                    return;
                }
            };
            let mut backoff = 5_u64;
            while !stop.load(Ordering::Acquire) {
                // Re-read configuration only for initial bootstrap; never replace
                // an enrolled ID or key because a deployment file changed.
                let config = match read_deployment(&base) {
                    Ok(value) => value,
                    Err(_) => {
                        set_status(
                            &status,
                            "",
                            false,
                            false,
                            "Host deployment configuration invalid",
                        );
                        pause(&stop, 60);
                        continue;
                    }
                };
                let identity_dir = base.join("identity");
                let receipt_file = identity_dir.join("managed-client.json");
                if !receipt_file.exists() {
                    set_status(&status, "", false, false, "Enrolling managed Host");
                    let result = runtime.block_on(managed_client::enroll(
                        &config.server_url,
                        &base.join("ca.pem"),
                        &identity_dir,
                        &base.join("enrollment.token"),
                        "host",
                        &config.alias,
                    ));
                    if result.is_err() {
                        set_status(
                            &status,
                            "",
                            false,
                            false,
                            "Enrollment declined; retrying securely",
                        );
                        pause(&stop, backoff);
                        backoff = (backoff * 2).min(120);
                        continue;
                    }
                }
                let enrolled: ManagedClientConfig =
                    match aegis_hub::ledger::private_read(&receipt_file, 8192)
                        .and_then(|data| aegis_hub::ledger::strict_json(&data))
                    {
                        Ok(value) => value,
                        Err(_) => {
                            set_status(&status, "", false, false, "Enrolled Host identity invalid");
                            pause(&stop, 60);
                            continue;
                        }
                    };
                // Fail closed on changed deployment origin/alias/role; preserve ID.
                if enrolled.edition != "host"
                    || enrolled.server_url != config.server_url
                    || enrolled.alias != config.alias
                    || !valid_support_id(&enrolled.device_id)
                    || enrolled.key_file != identity_dir.join("managed-device-key.dat")
                    || enrolled.ca_file != base.join("ca.pem")
                {
                    set_status(
                        &status,
                        "",
                        false,
                        false,
                        "Managed Host enrollment binding mismatch",
                    );
                    pause(&stop, 60);
                    continue;
                }
                let id = &enrolled.device_id;
                // A dropped post-enrollment response or interrupted token cleanup
                // must never leave a reusable bootstrap secret on this Host.
                let bootstrap = base.join("enrollment.token");
                if bootstrap.exists() && std::fs::remove_file(&bootstrap).is_err() {
                    set_status(
                        &status,
                        id,
                        true,
                        false,
                        "Bootstrap credential cleanup failed",
                    );
                    pause(&stop, 60);
                    continue;
                }
                match runtime.block_on(managed_client::heartbeat(&receipt_file)) {
                    Ok(_) => {
                        set_status(&status, id, true, true, "Connected to managed Hub");
                        backoff = 5;
                        pause(&stop, 25);
                    }
                    Err(_) => {
                        set_status(
                            &status,
                            id,
                            true,
                            false,
                            "Hub unreachable or enrollment revoked",
                        );
                        pause(&stop, backoff);
                        backoff = (backoff * 2).min(120);
                    }
                }
            }
            set_status(&status, "", false, false, "Managed Host stopped");
        })
        .is_err()
    {
        eprintln!("AEGIS managed identity supervisor could not start");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_alias_and_unknown_config_fields_are_rejected() {
        let bad = r#"{"schema":"aegis.managed.host.v1","server_url":"https://aegis.securegatewaylabs.com","alias":"Host 01"}"#;
        let valid: HostDeployment = serde_json::from_str(bad).unwrap();
        assert!(!valid_name(&valid.alias));
        assert!(serde_json::from_str::<HostDeployment>(r#"{"schema":"aegis.managed.host.v1","server_url":"https://aegis.securegatewaylabs.com","alias":"Host01","password":"bad"}"#).is_err());
    }
}
