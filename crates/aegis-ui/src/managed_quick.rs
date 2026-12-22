//! Portable M45 Quick identity supervisor. The signer and displayed password
//! exist only in process memory and vanish on exit. A Quick Hub ID does not
//! authorize a desktop session; existing attended sharing still needs consent.
use aegis_hub::quick_client::QuickCodeGate;
use aegis_hub::{model::fresh_id, quick_client::QuickIdentity};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    sync::mpsc::{self, Receiver, Sender, TryRecvError},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
pub(super) struct QuickStatus {
    pub id: String,
    pub online: bool,
    pub password: String,
    pub message: String,
}

pub(super) enum Command {
    Rotate,
    Stop,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuickConfig {
    schema: String,
    server_url: String,
    ca_sha256: String,
}

fn public_ca() -> anyhow::Result<(String, std::path::PathBuf)> {
    let executable = std::env::current_exe()?;
    let base = executable
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing Quick executable directory"))?;
    let conf = base.join("aegis-quick.json");
    let cert = base.join("aegis-quick-ca.pem");
    for path in [&conf, &cert] {
        let meta = std::fs::symlink_metadata(path)?;
        anyhow::ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "unsafe Quick configuration file"
        );
    }
    let config_bytes = std::fs::read(&conf)?;
    anyhow::ensure!(config_bytes.len() <= 4096, "Quick config oversized");
    let cfg: QuickConfig = serde_json::from_slice(&config_bytes)?;
    anyhow::ensure!(cfg.schema == "aegis.quick.v1", "unrecognized Quick config");
    anyhow::ensure!(
        cfg.server_url == "https://aegis.securegatewaylabs.com",
        "Quick Hub origin mismatch"
    );
    let ca = std::fs::read(&cert)?;
    anyhow::ensure!(
        !ca.is_empty() && ca.len() <= 65_536,
        "Quick CA bundle invalid"
    );
    anyhow::ensure!(
        cfg.ca_sha256 == hex::encode(Sha256::digest(&ca)),
        "Quick CA digest mismatch"
    );
    Ok((cfg.server_url, cert))
}

// 20 uniformly random symbols from an alphabet of exactly 32 characters:
// 100 bits of entropy, without modulo bias. Display only until an authorized
// end-to-end password proof is wired to the Rust relay.
fn new_password() -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut random = [0_u8; 20];
    OsRng.fill_bytes(&mut random);
    random
        .iter()
        .map(|byte| char::from(ALPHABET[(*byte & 31) as usize]))
        .collect()
}

pub(super) fn start() -> (Receiver<QuickStatus>, Sender<Command>) {
    let (status_tx, status_rx) = mpsc::sync_channel(4);
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let _=thread::Builder::new().name("aegis-quick-managed".into()).spawn(move || {
        let mut status=QuickStatus {id:String::new(),online:false,password:String::new(),
            message:"Verifying Quick Hub configuration".into()};
        if status_tx.send(status.clone()).is_err() {return;}
        let (origin,ca)=match public_ca() {
            Ok(value)=>value,
            Err(_)=>{
                status.message="Quick Hub enrollment requires verified aegis-quick.json and aegis-quick-ca.pem beside the executable".into();
                let _=status_tx.send(status);
                return;
            }
        };
        let runtime=match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(value)=>value,
            Err(_)=>{
                status.message="Quick Hub networking runtime unavailable".into();
                let _=status_tx.send(status);
                return;
            }
        };
        let alias=format!("Quick-{}",&fresh_id()[..8]);
        let mut backoff=5_u64;
        let mut identity=None;
        let mut code_gate:Option<QuickCodeGate>=None;
        let mut last_heartbeat=Instant::now()-Duration::from_secs(30);
        loop {
            match cmd_rx.try_recv() {
                Ok(Command::Rotate)=>{
                    if identity.is_some() {
                        if let Some(gate)=code_gate.as_mut() {
                            if gate.reset_manual(new_password()).is_ok() {
                                status.password=gate.display().unwrap_or("").to_owned();
                            }
                        }
                    }
                }
                Ok(Command::Stop)|Err(TryRecvError::Disconnected)=>break,
                Err(TryRecvError::Empty)=>{}
            }
            if identity.is_none() {
                match runtime.block_on(QuickIdentity::register(&origin,&ca,&alias)) {
                    Ok(quick)=>{
                        status.id=quick.device_id.clone();
                        let gate=QuickCodeGate::new(new_password())
                            .expect("generated Quick code must match approved alphabet");
                        status.password=gate.display().unwrap_or("").to_owned();
                        code_gate=Some(gate);
                        status.online=true;
                        status.message="Quick ID leased by Hub; remote-control password proof NOT enabled".into();
                        identity=Some(quick);
                        backoff=5;
                        last_heartbeat=Instant::now();
                    }
                    Err(_)=>{
                        status.id.clear();
                        status.password.clear();
                        code_gate=None;
                        status.online=false;
                        status.message="Quick Hub guest admission unavailable; retrying".into();
                        if status_tx.send(status.clone()).is_err(){break;}
                        let until=Instant::now()+Duration::from_secs(backoff);
                        backoff=(backoff*2).min(60);
                        while Instant::now()<until {
                            if matches!(cmd_rx.try_recv(),Ok(Command::Stop)|Err(TryRecvError::Disconnected)) {return;}
                            thread::sleep(Duration::from_millis(250));
                        }
                        continue;
                    }
                }
            }
            if last_heartbeat.elapsed()>=Duration::from_secs(25) {
                if let Some(quick)=identity.as_ref() {
                    status.online=runtime.block_on(quick.heartbeat()).is_ok();
                    if status.online {
                        if status.password.is_empty() {
                            if let Some(gate)=code_gate.as_ref() {
                                status.password=gate.display().unwrap_or("").to_owned();
                            }
                        }
                        status.message="Quick Hub lease active; native remote-control authorization NOT enabled".into();
                        backoff=5;
                    } else {
                        status.message="Quick Hub lease expired or connection unavailable; restart Quick Support if lease has expired".into();
                        status.password.clear();
                    }
                }
                last_heartbeat=Instant::now();
            }
            if status_tx.try_send(status.clone()).is_err() {
                // Full bounded status channel is not a reason to lose a valid
                // portable lease. A disconnected receiver eventually exits.
            }
            thread::sleep(Duration::from_millis(750));
        }
        if let Some(quick)=identity {
            let _=runtime.block_on(quick.close());
        }
        let mut password=Zeroizing::new(status.password);
        password.clear();
    });
    (status_rx, cmd_tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_has_100_bits_and_changes() {
        let a = new_password();
        let b = new_password();
        assert_eq!(a.len(), 20);
        assert!(a
            .bytes()
            .all(|c| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(&c)));
        assert_ne!(a, b);
    }
}
