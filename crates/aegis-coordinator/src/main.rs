//! M17 coordinator: loopback-only laboratory API and opt-in offline key file.
//! Windows laboratory tests use opt-in, process-ephemeral signing keys.
//! Raw signing-key file import on Windows is refused pending a CNG/ACL design.
//! This is not a production key-management or rotation facility.
use aegis_authorization::GrantIssuer;
use aegis_coordinator::{router, AppState, Config};
use p384::ecdsa::SigningKey;
use rand_core::OsRng;
use std::{env, fs, path::Path};
#[cfg(unix)]
use zeroize::Zeroizing;

#[cfg(windows)]
fn load_lab_signer(_path: &Path, _kid: String) -> Result<GrantIssuer, String> {
    Err("Windows grant signing requires reviewed CNG key handling; raw key files refused".into())
}

#[cfg(unix)]
fn load_lab_signer(path: &Path, kid: String) -> Result<GrantIssuer, String> {
    if !path.is_absolute() {
        return Err("Grant key file path must be absolute".into());
    }
    let metadata = fs::symlink_metadata(path).map_err(|e| format!("Signing key metadata: {e}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != 48 {
        return Err("Signing key must be a regular 48-byte P-384 scalar file".into());
    }
    use std::os::unix::fs::PermissionsExt;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err("Signing key must have owner-only 0600 permissions".into());
    }
    let parent = path.parent().ok_or("Missing signing key directory")?;
    let meta = fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
    if !meta.is_dir() || meta.file_type().is_symlink() || meta.permissions().mode() & 0o077 != 0 {
        return Err("Signing key directory must be private (0700)".into());
    }
    let data = Zeroizing::new(fs::read(path).map_err(|e| format!("Signing key read: {e}"))?);
    if data.len() != 48 {
        return Err("Signing key length changed during read".into());
    }
    let key = SigningKey::from_slice(&data).map_err(|_| "Invalid P-384 signing key")?;
    GrantIssuer::new(kid, key).map_err(|e| format!("Invalid coordinator key id: {e:?}"))
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let (config_path, signer) = match args.as_slice() {
        [_, flag, config] if flag == "--config" => (config, None),
        [_, flag, config, mode, kid] if flag == "--config" && mode == "--lab-ephemeral-key-id" => {
            let signer = GrantIssuer::new(kid.clone(), SigningKey::random(&mut OsRng))
                .expect("Invalid ephemeral signing key ID");
            eprintln!("M17 ephemeral LAB signing key generated; key is LOST on process exit");
            (config, Some(signer))
        }
        [_, flag, config, mode, file, id_flag, kid]
            if flag == "--config"
                && mode == "--lab-signing-key-file"
                && id_flag == "--lab-signing-key-id" =>
        {
            let signer = load_lab_signer(Path::new(file), kid.clone())
                .expect("Unsafe/invalid lab signing key file");
            (config, Some(signer))
        }
        _ => {
            eprintln!("Usage: aegis-coordinator --config <coordinator.json> [--lab-ephemeral-key-id <kid> | --lab-signing-key-file /private/issuer-key.bin --lab-signing-key-id <kid>]");
            std::process::exit(2);
        }
    };
    let content = fs::read_to_string(config_path).expect("Cannot read coordinator config");
    let config: Config = serde_json::from_str(&content).expect("Invalid config JSON");
    let bind = config.bind;
    let mut state = AppState::new(config).expect("Unsafe/invalid coordinator configuration");
    if let Some(signer) = signer {
        eprintln!("M17 LAB: coordinator key ID: {}", signer.key_id());
        eprintln!(
            "M17 LAB: pin this public P-384 SEC1 key on the HOST (hex): {}",
            hex::encode(signer.public_sec1())
        );
        state = state
            .with_lab_grant_issuer(signer)
            .expect("Grant signing requires durable private snapshot store");
    }
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .expect("Cannot bind coordinator");
    println!("AEGIS coordinator LAB listening on {bind}; remote_ready=false, not production-ready");
    axum::serve(listener, router(state))
        .await
        .expect("Coordinator server failed");
}
