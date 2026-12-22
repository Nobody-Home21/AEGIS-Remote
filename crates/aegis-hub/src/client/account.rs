//! Account mode uses the system roots and a protected, expiring device credential.
use super::*;
use crate::ledger::{assert_private, create_private_dir, strict_json, write_private_new};
use crate::model::{valid_name, valid_pin};
use crate::team;
use std::path::PathBuf;
use zeroize::Zeroize;

const PURPOSE: &[u8] = b"AEGIS-Account-device-1";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    #[serde(default)]
    tenant: String,
    token: String,
    device: String,
    support_id: String,
    expires: chrono::DateTime<chrono::Utc>,
    name: String,
}
impl Drop for Binding {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    origin: String,
    tenant: String,
    user: String,
    edition: String,
    binding: Binding,
}
pub(super) struct Auth {
    profile: Profile,
    tls: rustls::ClientConfig,
    host: bool,
}
impl Auth {
    pub(super) fn headers(&self) -> Result<reqwest::header::HeaderMap> {
        let mut headers = reqwest::header::HeaderMap::new();
        let mut bearer = reqwest::header::HeaderValue::from_str(&format!(
            "Bearer {}",
            self.profile.binding.token
        ))?;
        bearer.set_sensitive(true);
        headers.insert(reqwest::header::AUTHORIZATION, bearer);
        headers.insert("x-aegis-device", self.profile.binding.device.parse()?);
        headers.insert(
            "x-aegis-side",
            if self.host { "host" } else { "technician" }.parse()?,
        );
        Ok(headers)
    }
    pub(super) fn tls(&self) -> rustls::ClientConfig {
        self.tls.clone()
    }
}
#[cfg(windows)]
fn roots() -> Result<RootCertStore> {
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertOpenSystemStoreW,
    };
    let mut roots = RootCertStore::empty();
    // Each enumeration frees the previous context. Copy the DER before advancing.
    unsafe {
        let name: Vec<u16> = "ROOT\0".encode_utf16().collect();
        let store = CertOpenSystemStoreW(0, name.as_ptr());
        ensure!(!store.is_null(), "Cannot open Windows trusted root store");
        let mut c = CertEnumCertificatesInStore(store, std::ptr::null());
        while !c.is_null() {
            if !(*c).pbCertEncoded.is_null() && (*c).cbCertEncoded > 0 {
                let der =
                    std::slice::from_raw_parts((*c).pbCertEncoded, (*c).cbCertEncoded as usize);
                let _ = roots.add(rustls::pki_types::CertificateDer::from(der.to_vec()));
            }
            c = CertEnumCertificatesInStore(store, c);
        }
        CertCloseStore(store, 0);
    }
    Ok(roots)
}
#[cfg(not(windows))]
fn roots() -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let path = std::env::var_os("SSL_CERT_FILE")
        .map(PathBuf::from)
        .or_else(|| {
            [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/cert.pem",
            ]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
        })
        .context("Install ca-certificates")?;
    let mut reader = std::io::BufReader::new(std::fs::File::open(path)?);
    for cert in rustls_pemfile::certs(&mut reader) {
        let _ = roots.add(cert?);
    }
    Ok(roots)
}
fn transport() -> Result<(reqwest::Client, rustls::ClientConfig)> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups
        .retain(|g| g.name() == rustls::NamedGroup::X25519MLKEM768);
    ensure!(p.kx_groups.len() == 1, "Hybrid TLS unavailable");
    let roots = roots()?;
    ensure!(!roots.is_empty(), "System trust store is empty");
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let http = reqwest::Client::builder()
        .use_preconfigured_tls(tls.clone())
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    Ok((http, tls))
}
fn read(path: &Path) -> Result<Profile> {
    assert_private(path.parent().context("Missing directory")?, true)?;
    let bytes = Zeroizing::new(private_read(path, 16384)?);
    let p: Profile = strict_json(&crate::join::protect(&bytes, true, PURPOSE)?)?;
    ensure!(
        crate::pki::validate_origin(&p.origin)?
            .origin()
            .ascii_serialization()
            == p.origin
            && valid_name(&p.tenant)
            && valid_name(&p.user)
            && matches!(p.edition.as_str(), "host" | "full")
            && valid_pin(&p.binding.token)
            && valid_pin(&p.binding.device)
            && valid_support_id(&p.binding.support_id),
        "Invalid device profile"
    );
    Ok(p)
}
impl Client {
    /// Check this server's actual listener locally, preserving the public name for TLS.
    pub async fn team_health(server: &str) -> Result<()> {
        let url = crate::pki::validate_origin(server)?;
        let host = url.host_str().context("Missing Hub hostname")?;
        let (_, tls) = transport()?;
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .https_only(true)
            .no_proxy()
            .resolve(
                host,
                SocketAddr::from((
                    [127, 0, 0, 1],
                    url.port_or_known_default().context("Missing port")?,
                )),
            )
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?;
        let res = http.get(url.join("/healthz")?).send().await?;
        ensure!(
            res.status() == StatusCode::OK
                && res.content_length() == Some(2)
                && res.text().await? == "ok",
            "Unexpected health response"
        );
        Ok(())
    }
    pub fn team_info(path: &Path) -> Result<(String, String, String, String, String)> {
        let p = read(path)?;
        Ok((
            p.origin,
            p.tenant,
            p.user,
            p.edition,
            p.binding.support_id.clone(),
        ))
    }
    pub fn from_team(path: &Path, receiver: bool) -> Result<Self> {
        let p = read(path)?;
        let (http, tls) = transport()?;
        Ok(Self::bound(p, http, tls, receiver))
    }
    fn bound(
        profile: Profile,
        http: reqwest::Client,
        tls: rustls::ClientConfig,
        receiver: bool,
    ) -> Self {
        let host = receiver || profile.edition == "host";
        let cfg = ClientConfig {
            server_url: profile.origin.clone(),
            cert: PathBuf::new(),
            key: PathBuf::new(),
            ca: PathBuf::new(),
        };
        Self {
            cfg,
            http,
            account: Some(Arc::new(Auth { profile, tls, host })),
        }
    }
    pub async fn team_login(
        dir: &Path,
        server: &str,
        tenant: &str,
        user: &str,
        edition: &str,
        name: &str,
        password: &str,
    ) -> Result<String> {
        let origin = crate::pki::validate_origin(server)?
            .origin()
            .ascii_serialization();
        let (user, tenant) = if tenant.is_empty() {
            if let Some((u, t)) = user.split_once('@') {
                ensure!(valid_name(t), "Invalid username");
                (u, t)
            } else {
                (user, tenant)
            }
        } else {
            (user, tenant)
        };
        ensure!(
            dir.is_absolute()
                && (tenant.is_empty() || valid_name(tenant))
                && valid_name(user)
                && valid_name(name)
                && matches!(edition, "host" | "full"),
            "Enter a valid tenant, username and computer name."
        );
        ensure!(
            !password.is_empty() && password.chars().count() <= 256,
            "Enter the account password"
        );
        if !dir.try_exists()? {
            create_private_dir(dir)?;
        }
        assert_private(dir, true)?;
        let path = dir.join("team.device");
        ensure!(
            !path.try_exists()?,
            "Sign out of the current account first."
        );
        let seedfile = dir.join("team.id");
        if !seedfile.try_exists()? {
            let secret = team::random()?;
            write_private_new(
                &seedfile,
                &crate::join::protect(secret.as_bytes(), false, b"AEGIS-Account-id-1")?,
            )?;
        }
        let secret = crate::join::protect(
            &Zeroizing::new(private_read(&seedfile, 4096)?),
            true,
            b"AEGIS-Account-id-1",
        )?;
        let secret = std::str::from_utf8(&secret)?;
        ensure!(valid_pin(secret), "Invalid profile identity");
        let seed = team::hash(&format!("{origin}/{secret}"));
        let (http, tls) = transport()?;
        let mut response=http.post(format!("{origin}/team/bind")).header("x-aegis-team","1").json(&serde_json::json!({"tenant":tenant,"user":user,"edition":edition,"name":name,"password":password,"seed":seed})).send().await.context("Cannot reach the Hub. Check its HTTPS address and trusted server certificate.")?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED => bail!(
                "Check the username and password. For duplicate accounts, use username@company."
            ),
            StatusCode::FORBIDDEN => bail!("This account cannot link this edition."),
            StatusCode::TOO_MANY_REQUESTS => {
                let secs = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                    .unwrap_or(60)
                    .clamp(1, 600);
                bail!(
                    "Too many attempts. Try again in {} minute(s).",
                    secs.div_ceil(60)
                )
            }
            _ => bail!(
                "Hub sign-in failed ({}). Check the account server address.",
                response.status()
            ),
        }
        let mut data = Zeroizing::new(vec![]);
        while let Some(bytes) = response.chunk().await? {
            ensure!(data.len() + bytes.len() <= 4096, "Invalid Hub response");
            data.extend_from_slice(&bytes);
        }
        let binding: Binding = strict_json(&data)?;
        ensure!(
            valid_pin(&binding.device)
                && valid_pin(&binding.token)
                && valid_support_id(&binding.support_id)
                && binding.expires > chrono::Utc::now(),
            "Hub returned an invalid or expired binding"
        );
        ensure!(
            binding.tenant.is_empty() || tenant.is_empty() || binding.tenant == tenant,
            "Hub returned a different tenant"
        );
        let tenant = if binding.tenant.is_empty() {
            tenant.to_owned()
        } else {
            binding.tenant.clone()
        };
        ensure!(valid_name(&tenant), "Missing tenant on login response");
        let support = binding.support_id.clone();
        let p = Profile {
            origin,
            tenant: tenant.clone(),
            user: user.into(),
            edition: edition.into(),
            binding,
        };
        let blob = crate::join::protect(&Zeroizing::new(serde_json::to_vec(&p)?), false, PURPOSE)?;
        let client = Self::bound(p, http, tls, true);
        let identity = client.identity().await?;
        ensure!(
            identity.tenant == tenant && identity.role == "host" && identity.support_id == support,
            "Hub returned an unexpected identity"
        );
        write_private_new(&path, &blob)?;
        Ok(support)
    }
    pub fn forget_team(path: &Path) -> Result<()> {
        let dir = path.parent().context("Missing profile")?;
        ensure!(
            path.is_absolute() && path.file_name().is_some_and(|n| n == "team.device"),
            "Select a local team profile"
        );
        assert_private(dir, true)?;
        // Remove the credential only. Preserve the separate PC identity.
        let meta = std::fs::symlink_metadata(path)?;
        ensure!(
            meta.file_type().is_file(),
            "Select a regular device credential"
        );
        std::fs::remove_file(path)?;
        Ok(())
    }
    pub async fn team_logout(path: &Path) -> Result<()> {
        let client = Self::from_team(path, false)?;
        let a = client.account.context("No account")?;
        let reply = client
            .http
            .post(format!("{}/v1/team/unlink", a.profile.origin))
            .headers(a.headers()?)
            .send()
            .await?;
        ensure!(
            matches!(
                reply.status(),
                StatusCode::NO_CONTENT | StatusCode::UNAUTHORIZED
            ),
            "Unlink failed. Check the connection or contact your administrator."
        );
        std::fs::remove_file(path)?;
        Ok(())
    }
    pub async fn team_pulse(&self) -> Result<()> {
        if self.account.is_some() {
            self.send::<Value>(Method::GET, "/v1/team/pulse", None)
                .await?;
        }
        Ok(())
    }
}
