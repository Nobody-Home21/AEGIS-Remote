//! Native Rust Host/Full managed enrollment client (M43 opt-in).
//! Device ID and signed presence only. No desktop-capture or relay grant.
use crate::ledger::{assert_private, private_read, write_private_new};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use p384::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    pkcs8::EncodePublicKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio_rustls::rustls;
use url::Url;
use zeroize::Zeroizing;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedClientConfig {
    pub server_url: String,
    pub ca_file: PathBuf,
    pub key_file: PathBuf,
    pub edition: String,
    pub alias: String,
    pub device_id: String,
    pub tenant_id: String,
}

pub(crate) fn verified_origin(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw)?;
    ensure!(
        parsed.scheme() == "https" && parsed.host_str().is_some(),
        "HTTPS Hub URL required"
    );
    ensure!(
        parsed.port_or_known_default() == Some(443),
        "managed Hub must use TCP 443"
    );
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "URL userinfo forbidden"
    );
    ensure!(
        parsed.path() == "/" && parsed.query().is_none() && parsed.fragment().is_none(),
        "Hub origin, not route, required"
    );
    Ok(raw.trim_end_matches('/').to_owned())
}

fn configure_pq_provider() -> Result<()> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider
            .kx_groups
            .retain(|v| v.name() == rustls::NamedGroup::X25519MLKEM768);
        ensure!(
            provider.kx_groups.len() == 1,
            "required hybrid TLS group unavailable"
        );
        let _ = provider.install_default();
    }
    let active =
        rustls::crypto::CryptoProvider::get_default().context("TLS provider unavailable")?;
    ensure!(
        active.kx_groups.len() == 1
            && active.kx_groups[0].name() == rustls::NamedGroup::X25519MLKEM768,
        "hybrid TLS only; classical downgrade forbidden"
    );
    Ok(())
}

pub(crate) fn http_client(ca_file: &Path) -> Result<reqwest::Client> {
    configure_pq_provider()?;
    let ca = private_read(ca_file, 65_536)?;
    let root = reqwest::Certificate::from_pem(&ca)?;
    Ok(reqwest::Client::builder()
        .use_rustls_tls()
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .tls_built_in_root_certs(false)
        .add_root_certificate(root)
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(12))
        .build()?)
}

#[cfg(not(windows))]
fn seal(bytes: &[u8]) -> Result<Vec<u8>> {
    Ok(bytes.to_vec())
}
#[cfg(not(windows))]
fn unseal(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(bytes.to_vec()))
}

// CurrentUser DPAPI protects each enrolled private key on Windows. The
// interactive user must perform both enrollment and later presence reports.
#[cfg(windows)]
pub(crate) mod dpapi {
    use super::*;
    use std::{ffi::c_void, ptr};
    #[repr(C)]
    struct Blob {
        cb: u32,
        pb: *mut u8,
    }
    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            input: *const Blob,
            description: *const u16,
            entropy: *const Blob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            output: *mut Blob,
        ) -> i32;
        fn CryptUnprotectData(
            input: *const Blob,
            description: *mut *mut u16,
            entropy: *const Blob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            output: *mut Blob,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(buffer: *mut c_void) -> *mut c_void;
    }
    const ENTROPY: &[u8] = b"AEGIS-M43-MANAGED-DEVICE-KEY-V1";
    pub(super) fn operate(bytes: &[u8], decrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
        let result = protect(bytes, decrypt, ENTROPY)?;
        if decrypt {
            ensure!(result.len() == 48, "invalid unprotected P-384 key length");
        }
        Ok(result)
    }
    pub(crate) fn protect(
        bytes: &[u8],
        decrypt: bool,
        purpose: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= 16384,
            "invalid managed key envelope"
        );
        let input = Blob {
            cb: u32::try_from(bytes.len())?,
            pb: bytes.as_ptr().cast_mut(),
        };
        let entropy = Blob {
            cb: u32::try_from(purpose.len())?,
            pb: purpose.as_ptr().cast_mut(),
        };
        let mut output = Blob {
            cb: 0,
            pb: ptr::null_mut(),
        };
        let rc = unsafe {
            if decrypt {
                CryptUnprotectData(
                    &input,
                    ptr::null_mut(),
                    &entropy,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    1,
                    &mut output,
                )
            } else {
                CryptProtectData(
                    &input,
                    ptr::null(),
                    &entropy,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    1,
                    &mut output,
                )
            }
        };
        ensure!(rc != 0, "Windows DPAPI key protection failed");
        ensure!(
            !output.pb.is_null() && output.cb <= 16384,
            "invalid DPAPI output"
        );
        let result = Zeroizing::new(unsafe {
            std::slice::from_raw_parts(output.pb, output.cb as usize).to_vec()
        });
        for i in 0..output.cb as usize {
            unsafe {
                ptr::write_volatile(output.pb.add(i), 0);
            }
        }
        unsafe {
            LocalFree(output.pb.cast());
        }
        Ok(result)
    }
}
#[cfg(windows)]
fn seal(bytes: &[u8]) -> Result<Vec<u8>> {
    Ok(dpapi::operate(bytes, false)?.to_vec())
}
#[cfg(windows)]
fn unseal(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    dpapi::operate(bytes, true)
}

pub(crate) fn load_key(path: &Path) -> Result<SigningKey> {
    let protected = private_read(path, 16_384)?;
    let material = unseal(&protected)?;
    ensure!(material.len() == 48, "invalid stored P-384 key");
    Ok(SigningKey::from_slice(&material)?)
}

fn new_key(path: &Path) -> Result<SigningKey> {
    let signing = SigningKey::random(&mut p384::elliptic_curve::rand_core::OsRng);
    let material = Zeroizing::new(signing.to_bytes().to_vec());
    let protected = seal(&material)?;
    write_private_new(path, &protected)?;
    Ok(signing)
}

async fn api(
    client: &reqwest::Client,
    endpoint: &str,
    path: &str,
    token: &str,
    payload: Value,
) -> Result<Value> {
    let response = client
        .post(format!("{endpoint}{path}"))
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
        .json(&payload)
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "managed Hub refused request: {}",
        response.status()
    );
    let data = response.bytes().await?;
    ensure!(data.len() <= 4096, "oversized enrollment response");
    Ok(serde_json::from_slice(&data)?)
}

pub(crate) async fn recover_by_private_key(
    http: &reqwest::Client,
    endpoint: &str,
    key: &SigningKey,
) -> Result<Option<Value>> {
    let public_key = p384::PublicKey::from(key.verifying_key());
    let public = public_key.to_public_key_der()?;
    let spki = URL_SAFE_NO_PAD.encode(public.as_bytes());
    let timestamp = Utc::now().timestamp();
    let nonce = format!("{}{}", crate::model::fresh_id(), crate::model::fresh_id());
    let hash = hex::encode(Sha256::digest(public.as_bytes()));
    let transcript = format!("AEGIS-M43-RECOVER-V1\n{timestamp}\n{nonce}\n{hash}\n");
    let sig: Signature = key.sign(transcript.as_bytes());
    let response = http
        .post(format!("{endpoint}/api/v2/enroll/recover"))
        .json(
            &json!({"public_key_spki":spki,"timestamp":timestamp,"nonce":nonce,
            "signature":URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes())}),
        )
        .send()
        .await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    ensure!(
        response.status().is_success(),
        "Hub rejected signed enrollment recovery: {}",
        response.status()
    );
    let body = response.bytes().await?;
    ensure!(body.len() <= 4096, "oversized recovery response");
    Ok(Some(serde_json::from_slice(&body)?))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Keep each required enrollment path explicit"
)]
fn save_receipt(
    root: &Path,
    endpoint: &str,
    ca_file: &Path,
    key_file: &Path,
    edition: &str,
    alias: &str,
    receipt: &Value,
    token_file: &Path,
) -> Result<String> {
    let id = receipt["device_id"]
        .as_str()
        .context("Support ID missing")?;
    let tenant = receipt["tenant_id"].as_str().context("tenant ID missing")?;
    ensure!(
        crate::model::valid_support_id(id)
            && receipt["edition"].as_str() == Some(edition)
            && receipt["alias"].as_str() == Some(alias),
        "mismatched enrollment or recovery receipt"
    );
    let cfg = ManagedClientConfig {
        server_url: endpoint.into(),
        ca_file: ca_file.into(),
        key_file: key_file.into(),
        edition: edition.into(),
        alias: alias.into(),
        device_id: id.into(),
        tenant_id: tenant.into(),
    };
    write_private_new(
        &root.join("managed-client.json"),
        &serde_json::to_vec_pretty(&cfg)?,
    )?;
    if token_file.exists() {
        std::fs::remove_file(token_file)
            .context("device enrolled; remove bootstrap token file manually if deletion failed")?;
    }
    Ok(id.to_owned())
}

/// An enrolled Windows identity persists across launches and never gets
/// replaced silently. The source token file is deleted only on success.
pub async fn enroll(
    server_url: &str,
    ca_file: &Path,
    root: &Path,
    token_file: &Path,
    edition: &str,
    alias: &str,
) -> Result<String> {
    ensure!(
        matches!(edition, "host" | "full") && crate::model::valid_name(alias),
        "invalid edition or alias"
    );
    let endpoint = verified_origin(server_url)?;
    assert_private(root, true)?;
    let config_file = root.join("managed-client.json");
    ensure!(
        !config_file.exists(),
        "existing Support ID must never be overwritten"
    );
    let key_file = root.join("managed-device-key.dat");
    let key = if key_file.exists() {
        load_key(&key_file)?
    } else {
        new_key(&key_file)?
    };
    let http = http_client(ca_file)?;
    // If the network dropped the successful completion response, recover the
    // already assigned Support ID using the locally persisted device key.
    // This does not consume another enrollment token or create another ID.
    if let Some(receipt) = recover_by_private_key(&http, &endpoint, &key).await? {
        return save_receipt(
            root, &endpoint, ca_file, &key_file, edition, alias, &receipt, token_file,
        );
    }
    let token = Zeroizing::new(
        String::from_utf8(private_read(token_file, 256)?)?
            .trim()
            .to_owned(),
    );
    ensure!(
        token.starts_with("ae1.") && token.len() < 160,
        "invalid token file"
    );
    let public_key = p384::PublicKey::from(key.verifying_key());
    let public = public_key.to_public_key_der()?;
    let spki = URL_SAFE_NO_PAD.encode(public.as_bytes());
    let challenge = api(
        &http,
        &endpoint,
        "/api/v2/enroll/challenges",
        &token,
        json!({"edition":edition,"alias":alias,"public_key_spki":spki}),
    )
    .await?;
    let cid = challenge["challenge_id"]
        .as_str()
        .context("challenge ID missing")?;
    let nonce = challenge["nonce"]
        .as_str()
        .context("challenge nonce missing")?;
    let tenant = challenge["tenant_id"].as_str().context("tenant missing")?;
    ensure!(
        challenge["edition"].as_str() == Some(edition),
        "Hub issued incorrect edition"
    );
    let transcript = format!("AEGIS-M39-ENROLL-V1\n{cid}\n{nonce}\n{tenant}\n{edition}\n{alias}\n");
    let signature: Signature = key.sign(transcript.as_bytes());
    let completion=api(&http,&endpoint,"/api/v2/enroll/complete",&token,json!({"challenge_id":cid,"public_key_spki":spki,"signature":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())})).await;
    let receipt = match completion {
        Ok(receipt) => receipt,
        Err(primary) => recover_by_private_key(&http, &endpoint, &key)
            .await?
            .ok_or(primary)?,
    };
    ensure!(
        receipt["tenant_id"].as_str() == Some(tenant),
        "Hub returned an unexpected tenant"
    );
    save_receipt(
        root, &endpoint, ca_file, &key_file, edition, alias, &receipt, token_file,
    )
}

pub async fn heartbeat(config_path: &Path) -> Result<i64> {
    let cfg: ManagedClientConfig = crate::ledger::strict_json(&private_read(config_path, 8192)?)?;
    ensure!(
        crate::model::valid_support_id(&cfg.device_id),
        "invalid managed Support ID"
    );
    let endpoint = verified_origin(&cfg.server_url)?;
    let key = load_key(&cfg.key_file)?;
    let timestamp = Utc::now().timestamp();
    let nonce = format!("{}{}", crate::model::fresh_id(), crate::model::fresh_id());
    let route = format!("/api/v2/devices/{}/heartbeat", cfg.device_id);
    let hash = hex::encode(Sha256::digest(b"{}"));
    let transcript = format!(
        "AEGIS-M40-DEVICE-V1\n{}\n{timestamp}\n{nonce}\nPOST\n{route}\n{hash}\n",
        cfg.device_id
    );
    let signature: Signature = key.sign(transcript.as_bytes());
    let http = http_client(&cfg.ca_file)?;
    let response = http
        .post(format!("{endpoint}{route}"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("x-aegis-timestamp", timestamp.to_string())
        .header("x-aegis-nonce", nonce)
        .header(
            "x-aegis-signature",
            URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
        )
        .body("{}")
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "managed heartbeat rejected: {}",
        response.status()
    );
    let body = response.bytes().await?;
    ensure!(body.len() <= 2048, "oversized presence response");
    let result: Value = serde_json::from_slice(&body)?;
    ensure!(
        result["device_id"].as_str() == Some(&cfg.device_id),
        "wrong heartbeat identity"
    );
    result["lease_expires"]
        .as_i64()
        .context("missing presence lease")
}

// M46 managed attended signaling. Proofs use the same already-enrolled P-384
// device identity as signed heartbeats and bind method, exact path, body,
// timestamp and one-time nonce. No cached API token or password is sent.
async fn signed_action(
    config_path: &Path,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value> {
    ensure!(
        path.starts_with("/api/v2/sessions")
            && path.len() < 128
            && !path.contains('?')
            && !path.contains('#'),
        "invalid managed session route"
    );
    let cfg: ManagedClientConfig = crate::ledger::strict_json(&private_read(config_path, 8192)?)?;
    ensure!(
        crate::model::valid_support_id(&cfg.device_id)
            && matches!(cfg.edition.as_str(), "host" | "full"),
        "enrolled managed device required"
    );
    let endpoint = verified_origin(&cfg.server_url)?;
    let key = load_key(&cfg.key_file)?;
    let timestamp = Utc::now().timestamp();
    let nonce = format!("{}{}", crate::model::fresh_id(), crate::model::fresh_id());
    let payload = if let Some(value) = body {
        serde_json::to_vec(&value)?
    } else {
        Vec::new()
    };
    ensure!(payload.len() <= 8192, "signed intent too large");
    let digest = hex::encode(Sha256::digest(&payload));
    let transcript = format!(
        "AEGIS-M40-DEVICE-V1\n{}\n{timestamp}\n{nonce}\n{}\n{path}\n{digest}\n",
        cfg.device_id,
        method.as_str()
    );
    let signature: Signature = key.sign(transcript.as_bytes());
    let http = http_client(&cfg.ca_file)?;
    let mut request = http
        .request(method.clone(), format!("{endpoint}{path}"))
        .header("x-aegis-device-id", &cfg.device_id)
        .header("x-aegis-timestamp", timestamp.to_string())
        .header("x-aegis-nonce", nonce)
        .header(
            "x-aegis-signature",
            URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
        );
    if method == reqwest::Method::POST {
        request = request.header(reqwest::header::CONTENT_TYPE, "application/json");
    }
    let response = request.body(payload).send().await?;
    ensure!(
        response.status().is_success(),
        "managed Hub denied signed action: {}",
        response.status()
    );
    let bytes = response.bytes().await?;
    ensure!(bytes.len() <= 16_384, "oversized managed session response");
    let value: Value = serde_json::from_slice(&bytes)?;
    ensure!(
        !value["remote_control_authorized"]
            .as_bool()
            .unwrap_or(false),
        "unexpected remote-control authorization in signaling response"
    );
    Ok(value)
}

pub async fn request_attended(config_path: &Path, target_id: &str, pointer: bool) -> Result<Value> {
    ensure!(
        crate::model::valid_support_id(target_id),
        "invalid remote Support ID"
    );
    signed_action(
        config_path,
        reqwest::Method::POST,
        "/api/v2/sessions",
        Some(
            json!({"target_id":target_id,"scope":if pointer{"pointer"}else{"view"},
        "request_id":crate::model::fresh_id()}),
        ),
    )
    .await
}

/// Create an explicit password-required intent. The password is never an
/// argument or JSON field: it must be sealed to the target's ephemeral key in
/// the final native E2EE workflow. These receipts do NOT authorize a relay.
pub async fn request_password(
    config_path: &Path,
    target_id: &str,
    quick: bool,
    pointer: bool,
) -> Result<Value> {
    ensure!(
        crate::model::valid_support_id(target_id),
        "invalid remote Support ID"
    );
    signed_action(
        config_path,
        reqwest::Method::POST,
        "/api/v2/sessions",
        Some(
            json!({"target_id":target_id,"scope":if pointer{"pointer"}else{"view"},
            "request_id":crate::model::fresh_id(),
            "access_mode":if quick{"quick_password"}else{"full_password"}}),
        ),
    )
    .await
}

/// Called ONLY by the trusted endpoint password-verification worker after
/// local verification. A forged/corrupt source cannot use this as a relay
/// grant: the Hub still reports remote_control_authorized=false.
pub async fn password_decision(
    config_path: &Path,
    id: &str,
    valid: bool,
    generation: u64,
) -> Result<Value> {
    ensure!(
        crate::model::valid_request_id(id),
        "invalid password request ID"
    );
    signed_action(
        config_path,
        reqwest::Method::POST,
        &format!("/api/v2/sessions/{id}/password-decision"),
        Some(json!({"valid":valid,"generation":generation})),
    )
    .await
}

pub async fn pending_attended(config_path: &Path) -> Result<Value> {
    signed_action(
        config_path,
        reqwest::Method::GET,
        "/api/v2/sessions/pending",
        None,
    )
    .await
}

pub async fn attended_status(config_path: &Path, id: &str) -> Result<Value> {
    ensure!(
        crate::model::valid_request_id(id),
        "invalid connection request ID"
    );
    signed_action(
        config_path,
        reqwest::Method::GET,
        &format!("/api/v2/sessions/{id}"),
        None,
    )
    .await
}

pub async fn decide_attended(config_path: &Path, id: &str, approve: bool) -> Result<Value> {
    ensure!(
        crate::model::valid_request_id(id),
        "invalid connection request ID"
    );
    signed_action(
        config_path,
        reqwest::Method::POST,
        &format!("/api/v2/sessions/{id}/decision"),
        Some(json!({"approve":approve})),
    )
    .await
}

pub async fn cancel_attended(config_path: &Path, id: &str) -> Result<Value> {
    ensure!(
        crate::model::valid_request_id(id),
        "invalid connection request ID"
    );
    signed_action(
        config_path,
        reqwest::Method::POST,
        &format!("/api/v2/sessions/{id}/cancel"),
        Some(json!({})),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_server_origin() {
        assert!(verified_origin("https://aegis.securegatewaylabs.com").is_ok());
        assert!(verified_origin("http://127.0.0.1").is_err());
        assert!(verified_origin("https://aegis.securegatewaylabs.com/admin").is_err());
        assert!(verified_origin("https://aegis.securegatewaylabs.com:8443").is_err());
        assert!(verified_origin("https://name:pass@host.invalid/").is_err());
    }
}
