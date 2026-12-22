//! Optional native Full identity enrollment. Enrollment admission must be
//! provided by a managed tenant administrator; this is not a login system or
//! a grant to the remote-control relay. No shell, child process or Python API.
use aegis_hub::managed_client::{self, ManagedClientConfig};
use aegis_hub::model::{valid_name, valid_support_id};
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver},
    thread,
    time::Duration,
};

#[derive(Clone)]
pub(super) struct FullStatus {
    pub id: String,
    pub online: bool,
    pub status: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FullDeployment {
    schema: String,
    alias: String,
    server_url: String,
}

fn config_root() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|v| v.join("AEGISRemote").join("ManagedFull"))
}
fn valid_private_path(path: &Path, directory: bool) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| {
        !m.file_type().is_symlink() && if directory { m.is_dir() } else { m.is_file() }
    })
}
fn deployment(root: &Path) -> anyhow::Result<FullDeployment> {
    anyhow::ensure!(
        valid_private_path(root, true) && valid_private_path(&root.join("identity"), true),
        "Managed Full identity directory missing"
    );
    let path = root.join("deployment.json");
    let file = aegis_hub::ledger::private_read(&path, 4096)?;
    let data: FullDeployment = aegis_hub::ledger::strict_json(&file)?;
    anyhow::ensure!(
        data.schema == "aegis.managed.full.v1" && valid_name(&data.alias),
        "Invalid Full managed profile"
    );
    anyhow::ensure!(
        data.server_url == "https://aegis.securegatewaylabs.com",
        "Invalid managed Hub"
    );
    anyhow::ensure!(
        valid_private_path(&root.join("ca.pem"), false),
        "Untrusted CA file"
    );
    Ok(data)
}

pub(super) fn start() -> Receiver<FullStatus> {
    let (tx, rx) = mpsc::channel();
    let Some(root) = config_root() else {
        return rx;
    };
    if !root.join("deployment.json").exists() {
        return rx;
    }
    let _ = thread::Builder::new()
        .name("aegis-full-managed".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(value) => value,
                Err(_) => {
                    let _ = tx.send(FullStatus {
                        id: String::new(),
                        online: false,
                        status: "Full enrollment runtime unavailable".into(),
                    });
                    return;
                }
            };
            let mut delay = 5_u64;
            loop {
                let entry = match deployment(&root) {
                    Ok(value) => value,
                    Err(_) => {
                        if tx
                            .send(FullStatus {
                                id: String::new(),
                                online: false,
                                status: "Full enrollment config invalid".into(),
                            })
                            .is_err()
                        {
                            break;
                        }
                        thread::sleep(Duration::from_secs(60));
                        continue;
                    }
                };
                let identity_dir = root.join("identity");
                let config = identity_dir.join("managed-client.json");
                if !config.exists() {
                    let outcome = runtime.block_on(managed_client::enroll(
                        &entry.server_url,
                        &root.join("ca.pem"),
                        &identity_dir,
                        &root.join("enrollment.token"),
                        "full",
                        &entry.alias,
                    ));
                    if outcome.is_err() {
                        if tx
                            .send(FullStatus {
                                id: String::new(),
                                online: false,
                                status: "Full registration failed; retrying".into(),
                            })
                            .is_err()
                        {
                            break;
                        }
                        thread::sleep(Duration::from_secs(delay));
                        delay = (delay * 2).min(120);
                        continue;
                    }
                }
                let saved: ManagedClientConfig =
                    match aegis_hub::ledger::private_read(&config, 8192)
                        .and_then(|d| aegis_hub::ledger::strict_json(&d))
                    {
                        Ok(item) => item,
                        Err(_) => {
                            if tx
                                .send(FullStatus {
                                    id: String::new(),
                                    online: false,
                                    status: "Full identity is invalid".into(),
                                })
                                .is_err()
                            {
                                break;
                            }
                            thread::sleep(Duration::from_secs(60));
                            continue;
                        }
                    };
                if saved.edition != "full"
                    || saved.alias != entry.alias
                    || saved.server_url != entry.server_url
                    || !valid_support_id(&saved.device_id)
                    || saved.key_file != identity_dir.join("managed-device-key.dat")
                    || saved.ca_file != root.join("ca.pem")
                {
                    if tx
                        .send(FullStatus {
                            id: String::new(),
                            online: false,
                            status: "Full enrollment binding mismatch".into(),
                        })
                        .is_err()
                    {
                        break;
                    }
                    thread::sleep(Duration::from_secs(60));
                    continue;
                }
                // A saved receipt with a leftover bootstrap token is not a clean
                // enrollment. Remove the token or fail closed until remediated.
                let bootstrap = root.join("enrollment.token");
                if bootstrap.exists() && std::fs::remove_file(&bootstrap).is_err() {
                    if tx
                        .send(FullStatus {
                            id: saved.device_id,
                            online: false,
                            status: "Bootstrap credential cleanup failed".into(),
                        })
                        .is_err()
                    {
                        break;
                    }
                    thread::sleep(Duration::from_secs(60));
                    continue;
                }
                let online = runtime.block_on(managed_client::heartbeat(&config)).is_ok();
                let status = FullStatus {
                    id: saved.device_id,
                    online,
                    status: if online {
                        "Managed Hub connected".into()
                    } else {
                        "Managed Hub unavailable or credential revoked".into()
                    },
                };
                if tx.send(status).is_err() {
                    break;
                }
                if online {
                    delay = 5;
                    thread::sleep(Duration::from_secs(25));
                } else {
                    thread::sleep(Duration::from_secs(delay));
                    delay = (delay * 2).min(120);
                }
            }
        });
    rx
}
