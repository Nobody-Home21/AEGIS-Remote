//! Offline, certificate-bound bootstrap. The listener redeems pre-issued invitations only.
use crate::ledger::{
    assert_private, create_private_dir, initialize, private_read, strict_json, write_private_new,
    Ledger,
};
use crate::model::{
    fingerprint_spki, support_id, valid_name, Enrollment, SessionPhase, MAX_REGISTRY,
};
use anyhow::{ensure, Context, Result};
use chrono::Utc;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use time::{Duration, OffsetDateTime};
use url::Url;
use x509_parser::prelude::FromDer;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: String,
    pub public_url: String,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    pub client_ca: PathBuf,
    pub state_file: PathBuf,
    /// Optional v2 managed enrollment store; never reuse the old M26 ledger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_state_file: Option<PathBuf>,
    /// Explicitly enable temporary, anonymous Quick Support ID registration
    /// into ONE server-controlled tenant. No remote-control permission follows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_guest_tenant: Option<String>,
    /// Deliberate second opt-in for experimental, attended-only managed
    /// transport. A normal binary cannot activate it; never infer it from
    /// having a managed enrollment database.
    #[serde(default, skip_serializing_if = "is_false")]
    pub experimental_managed_relay: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub server_url: String,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
}

pub(crate) fn validate_origin(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    ensure!(
        url.scheme() == "https" && url.host_str().is_some(),
        "HTTPS origin required"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "userinfo forbidden"
    );
    ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "query or fragment forbidden"
    );
    ensure!(url.path() == "/", "configured origin cannot include a path");
    Ok(url)
}

impl ServerConfig {
    pub fn validate(&self) -> Result<()> {
        let _: std::net::SocketAddr = self
            .listen
            .parse()
            .context("explicit IP:port listener required")?;
        validate_origin(&self.public_url)?;
        if let Some(managed) = &self.managed_state_file {
            ensure!(managed.is_absolute(), "managed state path must be absolute");
            ensure!(
                managed != &self.state_file,
                "managed state cannot replace legacy ledger"
            );
        }
        if let Some(tenant) = &self.quick_guest_tenant {
            ensure!(valid_name(tenant), "invalid Quick Support guest tenant");
            ensure!(
                self.managed_state_file.is_some(),
                "Quick Support requires managed ledger"
            );
        }
        if self.experimental_managed_relay {
            ensure!(
                cfg!(feature = "experimental-managed-relay"),
                "experimental relay requires a deliberately enabled build feature"
            );
            ensure!(
                self.managed_state_file.is_some(),
                "experimental relay requires independently locked managed state"
            );
            ensure!(
                self.quick_guest_tenant.is_none(),
                "experimental relay must not coexist with anonymous Quick admission"
            );
            ensure!(
                self.public_url == "https://aegis.securegatewaylabs.com/",
                "experimental relay Hub origin must match approved DNS/TLS identity"
            );
            ensure!(
                self.listen.parse::<std::net::SocketAddr>()?.port() == 443,
                "experimental relay must use the approved Hub TCP 443 port"
            );
        }
        for p in [
            &self.tls_cert,
            &self.tls_key,
            &self.client_ca,
            &self.state_file,
        ] {
            ensure!(p.is_absolute(), "absolute server TLS/state path required");
        }
        Ok(())
    }
}

impl ClientConfig {
    pub fn validate(&self) -> Result<()> {
        validate_origin(&self.server_url)?;
        for p in [&self.cert, &self.key, &self.ca] {
            ensure!(p.is_absolute(), "absolute client credential paths required");
        }
        Ok(())
    }
}

pub fn load_server(path: &Path) -> Result<ServerConfig> {
    let config: ServerConfig = strict_json(&private_read(path, 65_536)?)?;
    config.validate()?;
    Ok(config)
}

pub fn load_client(path: &Path) -> Result<ClientConfig> {
    let config: ClientConfig = strict_json(&private_read(path, 65_536)?)?;
    config.validate()?;
    Ok(config)
}

fn write_json_new<T: Serialize>(path: &Path, item: &T) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(item)?;
    bytes.push(b'\n');
    write_private_new(path, &bytes)
}

pub(crate) fn new_key() -> Result<KeyPair> {
    Ok(KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?)
}

fn date_params(mut params: CertificateParams, days: i64) -> CertificateParams {
    params.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
    params.not_after = OffsetDateTime::now_utc() + Duration::days(days);
    params
}

fn ca_params() -> Result<CertificateParams> {
    let mut params = date_params(CertificateParams::new(Vec::<String>::new())?, 1825);
    params
        .distinguished_name
        .push(DnType::CommonName, "AEGIS Offline Enrollment CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    Ok(params)
}

fn server_params(server_name: &str) -> Result<CertificateParams> {
    let mut params = date_params(CertificateParams::new(vec![server_name.to_owned()])?, 365);
    params
        .distinguished_name
        .push(DnType::CommonName, server_name);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    Ok(params)
}

pub(crate) fn client_params(tenant: &str, role: &str, alias: &str) -> Result<CertificateParams> {
    let mut params = date_params(CertificateParams::new(Vec::<String>::new())?, 90);
    params
        .distinguished_name
        .push(DnType::CommonName, format!("{role}-{alias}"));
    params
        .distinguished_name
        .push(DnType::OrganizationName, tenant);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    Ok(params)
}

pub fn certificate_spki(der: &[u8]) -> Result<Vec<u8>> {
    let (_, parsed) = x509_parser::certificate::X509Certificate::from_der(der)
        .map_err(|_| anyhow::anyhow!("invalid issued X509 certificate"))?;
    Ok(parsed.public_key().raw.to_vec())
}

pub(crate) fn offline_ca(root: &Path) -> Result<(Certificate, KeyPair)> {
    let ca_pem = String::from_utf8(private_read(&root.join("pki/ca-cert.pem"), 16_384)?)?;
    let key_pem = String::from_utf8(private_read(&root.join("pki/ca-key.pem"), 16_384)?)?;
    let key = KeyPair::from_pem(&key_pem)?;
    ensure!(
        key.is_compatible(&PKCS_ECDSA_P384_SHA384),
        "offline CA algorithm mismatch"
    );
    let params = CertificateParams::from_ca_cert_pem(&ca_pem)?;
    ensure!(
        matches!(params.is_ca, IsCa::Ca(_)),
        "offline issuer is not a CA"
    );
    let reconstructed = params.self_signed(&key)?;
    let expected = {
        let mut reader = std::io::Cursor::new(ca_pem.as_bytes());
        let der = rustls_pemfile::certs(&mut reader)
            .next()
            .context("empty offline CA")??;
        certificate_spki(der.as_ref())?
    };
    ensure!(
        certificate_spki(reconstructed.der().as_ref())? == expected,
        "offline CA private key does not match CA certificate"
    );
    Ok((reconstructed, key))
}

fn verify_server_name(name: &str) -> Result<()> {
    if name.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    ensure!(
        !name.is_empty() && name.len() <= 253,
        "invalid server hostname length"
    );
    ensure!(
        name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        }),
        "invalid DNS hostname: ASCII DNS labels or IP address required"
    );
    Ok(())
}

pub fn bootstrap(root: &Path, server_name: &str, tenant: &str) -> Result<()> {
    ensure!(root.is_absolute(), "absolute new deployment root required");
    ensure!(valid_name(tenant), "invalid tenant");
    verify_server_name(server_name)?;
    create_private_dir(root).context("new, empty deployment root required")?;
    for name in ["pki", "server", "clients", "server/state"] {
        create_private_dir(&root.join(name))?;
    }
    let ca_key = new_key()?;
    let ca = ca_params()?.self_signed(&ca_key)?;
    write_private_new(&root.join("pki/ca-cert.pem"), ca.pem().as_bytes())?;
    write_private_new(
        &root.join("pki/ca-key.pem"),
        ca_key.serialize_pem().as_bytes(),
    )?;
    let server_key = new_key()?;
    let server_cert = server_params(server_name)?.signed_by(&server_key, &ca, &ca_key)?;
    for (path, content) in [
        ("server/server-cert.pem", server_cert.pem()),
        ("server/server-key.pem", server_key.serialize_pem()),
        ("server/client-ca.pem", ca.pem()),
    ] {
        write_private_new(&root.join(path), content.as_bytes())?;
    }
    let state_file = root.join("server/state/ledger.json");
    initialize(&state_file)?;
    let cfg = ServerConfig {
        listen: "127.0.0.1:8443".into(),
        public_url: if server_name.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("https://[{server_name}]:8443")
        } else {
            format!("https://{server_name}:8443")
        },
        tls_cert: root.join("server/server-cert.pem"),
        tls_key: root.join("server/server-key.pem"),
        client_ca: root.join("server/client-ca.pem"),
        state_file,
        managed_state_file: None,
        quick_guest_tenant: None,
        experimental_managed_relay: false,
    };
    write_json_new(&root.join("server/server.json"), &cfg)?;
    write_private_new(
        &root.join("pki/KEEP_CA_KEY_OFFLINE.txt"),
        b"Keep the CA signing key offline. Remove it from the network server.\n",
    )?;
    Ok(())
}

fn write_client_bundle(
    root: &Path,
    dest: &Path,
    cert: &Certificate,
    key: &KeyPair,
    config: &ServerConfig,
) -> Result<()> {
    create_private_dir(dest)?;
    let ca = private_read(&root.join("pki/ca-cert.pem"), 16_384)?;
    write_private_new(&dest.join("client-cert.pem"), cert.pem().as_bytes())?;
    write_private_new(&dest.join("client-key.pem"), key.serialize_pem().as_bytes())?;
    write_private_new(&dest.join("ca.pem"), &ca)?;
    let cfg = ClientConfig {
        server_url: config.public_url.clone(),
        cert: dest.join("client-cert.pem"),
        key: dest.join("client-key.pem"),
        ca: dest.join("ca.pem"),
    };
    write_json_new(&dest.join("client.json"), &cfg)
}

pub fn enroll(root: &Path, tenant: &str, role: &str, alias: &str) -> Result<Enrollment> {
    ensure!(
        valid_name(tenant) && valid_name(alias),
        "invalid tenant or alias"
    );
    ensure!(
        matches!(role, "host" | "technician"),
        "unknown enrollment role"
    );
    assert_private(root, true)?;
    let cfg = load_server(&root.join("server/server.json"))?;
    let (ca, ca_key) = offline_ca(root)?;
    let key = new_key()?;
    let cert = client_params(tenant, role, alias)?.signed_by(&key, &ca, &ca_key)?;
    let spki = certificate_spki(cert.der().as_ref())?;
    let fingerprint = fingerprint_spki(&spki);
    let item = Enrollment {
        fingerprint: fingerprint.clone(),
        tenant: tenant.into(),
        role: role.into(),
        alias: alias.into(),
        support_id: if role == "host" {
            support_id(&spki)
        } else {
            String::new()
        },
        disabled: false,
        enrolled_at: Utc::now(),
    };
    let directory = root
        .join("clients")
        .join(format!("{tenant}-{role}-{alias}"));
    ensure!(
        !directory.exists(),
        "enrolled client directory already exists"
    );
    let ledger = Ledger::open(&cfg.state_file)?;
    let snap = ledger.snapshot()?;
    ensure!(
        !snap.registry.contains_key(&fingerprint),
        "duplicate certificate fingerprint"
    );
    for existing in snap.registry.values() {
        ensure!(
            existing.disabled
                || existing.tenant != tenant
                || existing.role != role
                || existing.alias != alias,
            "active enrollment alias exists; rotate instead"
        );
        ensure!(
            role != "host" || existing.support_id != item.support_id,
            "Support ID collision"
        );
    }
    // Credential files and durable enrollment must commit as one logical
    // operation. If the ledger rejects a registration, do not leave valid
    // private keys in an unregistered bundle under clients/.
    let issued = (|| -> Result<()> {
        write_client_bundle(root, &directory, &cert, &key, &cfg)?;
        ledger.update(|s| {
            ensure!(s.registry.len() < MAX_REGISTRY, "enrollment registry full");
            s.registry.insert(fingerprint, item.clone());
            s.record(
                Utc::now(),
                "offline-enrollment",
                "enroll",
                &format!("{tenant}/{role}/{alias}"),
            )
        })
    })();
    if let Err(err) = issued {
        if directory.exists() {
            std::fs::remove_dir_all(&directory)
                .with_context(|| format!("enrollment failed: {err}; credential cleanup failed"))?;
        }
        return Err(err);
    }
    Ok(item)
}

pub fn rotate_host(root: &Path, tenant: &str, alias: &str) -> Result<Enrollment> {
    ensure!(
        valid_name(tenant) && valid_name(alias),
        "invalid tenant or alias"
    );
    let cfg = load_server(&root.join("server/server.json"))?;
    let (ca, ca_key) = offline_ca(root)?;
    let ledger = Ledger::open(&cfg.state_file)?;
    let old: Vec<Enrollment> = ledger
        .snapshot()?
        .registry
        .values()
        .filter(|e| !e.disabled && e.role == "host" && e.tenant == tenant && e.alias == alias)
        .cloned()
        .collect();
    ensure!(
        old.len() == 1,
        "exactly one active enrolled Host alias required"
    );
    let old = &old[0];
    let key = new_key()?;
    let cert = client_params(tenant, "host", alias)?.signed_by(&key, &ca, &ca_key)?;
    let spki = certificate_spki(cert.der().as_ref())?;
    let fingerprint = fingerprint_spki(&spki);
    ensure!(
        !ledger.snapshot()?.registry.contains_key(&fingerprint),
        "new key fingerprint collision"
    );
    let item = Enrollment {
        fingerprint: fingerprint.clone(),
        tenant: tenant.into(),
        role: "host".into(),
        alias: alias.into(),
        support_id: old.support_id.clone(),
        disabled: false,
        enrolled_at: Utc::now(),
    };
    let directory = root
        .join("clients")
        .join(format!("{tenant}-host-{alias}-rot-{}", &fingerprint[..10]));
    let issued = (|| -> Result<()> {
        write_client_bundle(root, &directory, &cert, &key, &cfg)?;
        ledger.update(|s| {
            let previous = s
                .registry
                .get_mut(&old.fingerprint)
                .context("old identity vanished")?;
            ensure!(!previous.disabled, "identity already disabled");
            previous.disabled = true;
            crate::join::revoke(s, &old.fingerprint);
            s.registry.insert(fingerprint, item.clone());
            for session in s.sessions.values_mut() {
                if session.host_key == old.fingerprint && session.phase.active() {
                    session.phase = SessionPhase::Revoked;
                    session.approved_control = false;
                }
            }
            s.record(
                Utc::now(),
                "offline-admin",
                "rotate_host_identity",
                &format!("{tenant}/{alias}"),
            )
        })
    })();
    if let Err(err) = issued {
        if directory.exists() {
            std::fs::remove_dir_all(&directory)
                .with_context(|| format!("rotation failed: {err}; credential cleanup failed"))?;
        }
        return Err(err);
    }
    Ok(item)
}

/// Disable an exact enrolled certificate identity. It remains in the durable
/// registry so old private keys cannot ever be mistaken for new enrollments.
/// This command requires offline ledger/CA administrator access; it is never
/// reachable from the public Hub API.
pub fn disable(root: &Path, fingerprint: &str) -> Result<Enrollment> {
    ensure!(
        fingerprint.len() == 64
            && fingerprint
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "exact lowercase 64-hex enrolled certificate pin required"
    );
    let config = load_server(&root.join("server/server.json"))?;
    let ledger = Ledger::open(&config.state_file)?;
    ledger.update(|state| {
        let entry = state
            .registry
            .get_mut(fingerprint)
            .context("certificate fingerprint not enrolled")?;
        ensure!(!entry.disabled, "identity already disabled");
        entry.disabled = true;
        let result = entry.clone();
        crate::join::revoke(state, fingerprint);
        for session in state.sessions.values_mut() {
            if (session.host_key == fingerprint || session.technician_key == fingerprint)
                && session.phase.active()
            {
                session.phase = SessionPhase::Revoked;
                session.approved_control = false;
            }
        }
        state.record(
            Utc::now(),
            "offline-admin",
            "disable_identity",
            &format!("{}/{}/{}", result.tenant, result.role, result.alias),
        )?;
        Ok(result)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_credential_urls_or_embedded_passwords() {
        assert!(validate_origin("https://127.0.0.1:8443").is_ok());
        assert!(validate_origin("https://admin:secret@example.test").is_err());
        assert!(validate_origin("http://127.0.0.1:8443").is_err());
        assert!(validate_origin("https://example.test/admin").is_err());
    }

    #[test]
    fn bootstrap_hostname_must_be_a_valid_san_and_https_origin() {
        for name in [
            "127.0.0.1",
            "::1",
            "hub.example.com",
            "localhost",
            "a-b.example",
        ] {
            assert!(verify_server_name(name).is_ok(), "valid hostname: {name}");
        }
        for name in [
            "",
            "bad hostname",
            "-bad.example",
            "bad-.example",
            "bad..example",
            "https://evil.example",
            "admin@evil.example",
            "a/b",
        ] {
            assert!(
                verify_server_name(name).is_err(),
                "invalid hostname: {name}"
            );
        }
        assert!(verify_server_name(&"a".repeat(64)).is_err());
        assert!(validate_origin("https://[::1]:8443").is_ok());
    }
}

#[cfg(test)]
mod m50_experimental_transport_defaults {
    use super::*;

    fn legacy_config() -> ServerConfig {
        // Use an absolute path on BOTH Windows and Linux native builders.
        // Nothing in this test accesses the filesystem or binds to a port.
        let test_dir = std::env::temp_dir().join("aegis-m50-config-compat");
        ServerConfig {
            listen: "127.0.0.1:443".into(),
            public_url: "https://aegis.securegatewaylabs.com/".into(),
            tls_cert: test_dir.join("server-cert.pem"),
            tls_key: test_dir.join("server-key.pem"),
            client_ca: test_dir.join("client-ca.pem"),
            state_file: test_dir.join("legacy-ledger.json"),
            managed_state_file: None,
            quick_guest_tenant: None,
            experimental_managed_relay: false,
        }
    }

    #[test]
    fn legacy_config_defaults_managed_relay_off() {
        let original = legacy_config();
        let json = serde_json::to_value(&original).expect("encode legacy Hub config");
        assert!(
            json.get("experimental_managed_relay").is_none(),
            "default false must not change legacy config encoding"
        );
        let config: ServerConfig =
            serde_json::from_value(json).expect("M49-style config without M50 optional field");
        assert!(!config.experimental_managed_relay);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn managed_relay_cannot_activate_without_opt_in_build_or_managed_store() {
        let mut config = legacy_config();
        config.experimental_managed_relay = true;
        assert!(
            config.validate().is_err(),
            "opt-in alone cannot expose a relay without a separate managed state ledger"
        );
        config.managed_state_file = Some(
            std::env::temp_dir()
                .join("aegis-m50-config-compat")
                .join("managed-ledger.json"),
        );
        config.quick_guest_tenant = Some("LabQuick".into());
        assert!(
            config.validate().is_err(),
            "anonymous Quick admission and attended experimental relay must not coexist"
        );
    }
}
