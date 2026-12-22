//! Offline-issued, device-scoped invitations. The temporary certificate has
//! no registry privileges. Only the final identity can confirm installation.
use crate::{
    client::Client,
    ledger::{
        assert_private, create_private_dir, private_read, strict_json, write_private_new, Ledger,
    },
    model::{fingerprint_spki, support_id, valid_name, valid_pin, Enrollment, State, MAX_REGISTRY},
    pki::{self, ClientConfig},
};
use anyhow::{ensure, Context, Result};
use aws_lc_rs::{aead, pbkdf2, rand};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, num::NonZeroU32, path::Path};
use zeroize::{Zeroize, Zeroizing};

const LABEL: &[u8] = b"AEGIS native join v1";
const SYMBOLS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const RECOVERY: &[u8] = b"AEGIS-JOIN-RETRY-V1";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    target: String,
    sealed: String,
    expires: DateTime<Utc>,
    owner: Option<String>,
}
impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}
pub(crate) fn revoke(s: &mut State, target: &str) {
    s.invitations.retain(|_, item| item.target != target);
}

fn prune(s: &mut State, now: DateTime<Utc>) {
    // A redemption may have succeeded just before a lost confirmation.
    // Only an expired identity that has NEVER been claimed can be retired.
    s.invitations.retain(|_, entry| {
        if entry.expires > now {
            return true;
        }
        if entry.owner.is_none() {
            if let Some(identity) = s.registry.get_mut(&entry.target) {
                identity.disabled = true;
            }
        }
        false
    });
}

pub(crate) fn validate(s: &State) -> Result<()> {
    ensure!(s.invitations.len() <= 4096, "too many invitations");
    let mut targets = std::collections::HashSet::new();
    for (pin, pending) in &s.invitations {
        ensure!(
            valid_pin(pin)
                && !s.registry.contains_key(pin)
                && s.registry.contains_key(&pending.target)
                && targets.insert(&pending.target)
                && pending.owner.as_deref().is_none_or(valid_pin)
                && (64..=8192).contains(&pending.sealed.len())
                && pending.sealed.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid activation record"
        );
    }
    Ok(())
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Claim {
    retry: String,
}
impl Drop for Claim {
    fn drop(&mut self) {
        self.retry.zeroize()
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Delivery {
    sealed: String,
}

pub(crate) fn claim(
    ledger: &Ledger,
    pin: &str,
    request: Claim,
    now: DateTime<Utc>,
) -> Result<Delivery> {
    ensure!(
        valid_pin(&request.retry) && valid_pin(pin),
        "invalid activation"
    );
    let owner = hex::encode(Sha256::digest(request.retry.as_bytes()));
    let check = |s: &State| -> Result<()> {
        let entry = s.invitations.get(pin).context("unknown invitation")?;
        ensure!(
            entry.expires > now
                && entry.owner.as_ref().is_none_or(|o| o == &owner)
                && s.registry.get(&entry.target).is_some_and(|e| !e.disabled),
            "invitation unavailable"
        );
        Ok(())
    };
    let snapshot = ledger.snapshot()?;
    check(&snapshot)?;
    if let Some(item) = snapshot.invitations.get(pin).filter(|e| e.owner.is_some()) {
        return Ok(Delivery {
            sealed: item.sealed.clone(),
        });
    }
    ledger.update(|s| {
        check(s)?;
        let entry = s
            .invitations
            .get_mut(pin)
            .context("invitation unavailable")?;
        let first = entry.owner.is_none();
        entry.owner = Some(owner.clone());
        let delivery = Delivery {
            sealed: entry.sealed.clone(),
        };
        if first {
            s.record(now, pin, "invite_claimed", "native")?;
        }
        Ok(delivery)
    })
}
pub(crate) fn finish(ledger: &Ledger, target: &str) -> Result<()> {
    ledger.update(|s| {
        ensure!(
            s.registry.get(target).is_some_and(|e| !e.disabled),
            "inactive identity"
        );
        ensure!(
            s.invitations
                .values()
                .any(|i| i.target == target && i.owner.is_some()),
            "no pending activation"
        );
        revoke(s, target);
        s.record(Utc::now(), target, "invite_confirmed", "native")
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u8,
    salt: String,
    ciphertext: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Card {
    origin: String,
    ca: String,
    temporary_cert: String,
    temporary_key: String,
    wrapping_key: String,
    cert: String,
    enrollment: Enrollment,
    expires: DateTime<Utc>,
}
impl Drop for Card {
    fn drop(&mut self) {
        self.temporary_key.zeroize();
        self.wrapping_key.zeroize()
    }
}
fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0u8; N]);
    rand::fill(&mut *out)
        .map_err(|_| anyhow::anyhow!("operating system random source unavailable"))?;
    Ok(out)
}
pub fn derive_key(password: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        salt,
        password.as_bytes(),
        &mut *out,
    );
    out
}
fn aes(key: &[u8]) -> Result<aead::LessSafeKey> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, key)
            .map_err(|_| anyhow::anyhow!("invalid activation key"))?,
    ))
}
fn encrypt(key: &[u8], data: &[u8], context: &[u8]) -> Result<String> {
    let iv = random::<12>()?;
    let mut secret = Zeroizing::new(data.to_vec());
    aes(key)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(*iv),
            aead::Aad::from(context),
            &mut *secret,
        )
        .map_err(|_| anyhow::anyhow!("activation protection failed"))?;
    Ok(format!(
        "{}{}",
        hex::encode(iv.as_slice()),
        hex::encode(&*secret)
    ))
}
fn decrypt(key: &[u8], encoded: &str, context: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut body = Zeroizing::new(hex::decode(encoded)?);
    ensure!(body.len() >= 28, "short activation message");
    let (nonce, cipher) = body.split_at_mut(12);
    let plain = aes(key)?
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce.try_into().unwrap()),
            aead::Aad::from(context),
            cipher,
        )
        .map_err(|_| anyhow::anyhow!("Check the invitation and the separate activation code."))?;
    Ok(Zeroizing::new(plain.to_vec()))
}

fn activation_code() -> Result<Zeroizing<String>> {
    let bytes = random::<16>()?;
    let mut out = Zeroizing::new(String::new());
    for (i, c) in bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-')
        }
        out.push(SYMBOLS[usize::from(c & 31)] as char);
    }
    Ok(out)
}
fn code_input(value: &str) -> Result<Zeroizing<String>> {
    let text = Zeroizing::new(
        value
            .trim()
            .bytes()
            .filter(|b| !matches!(b, b'-' | b' '))
            .map(|b| char::from(b.to_ascii_uppercase()))
            .collect::<String>(),
    );
    ensure!(
        text.len() == 16 && text.bytes().all(|b| SYMBOLS.contains(&b)),
        "Enter the 16 characters from your administrator."
    );
    Ok(text)
}

pub fn issue(
    root: &Path,
    tenant: &str,
    role: &str,
    alias: &str,
    output: &Path,
    code_file: &Path,
) -> Result<Enrollment> {
    ensure!(
        valid_name(tenant) && valid_name(alias) && matches!(role, "host" | "technician"),
        "invalid device profile"
    );
    ensure!(
        output.is_absolute()
            && code_file.is_absolute()
            && output != code_file
            && !output.try_exists()?
            && !code_file.try_exists()?
            && output.extension().is_some_and(|e| e == "aegis"),
        "Choose a new .aegis file and a separate new code file"
    );
    assert_private(root, true)?;
    let cfg = pki::load_server(&root.join("server/server.json"))?;
    let origin = pki::validate_origin(&cfg.public_url)?
        .origin()
        .ascii_serialization();
    let ledger = Ledger::open(&cfg.state_file)?;
    let (ca, signer) = pki::offline_ca(root)?;
    let key = pki::new_key()?;
    let cert = pki::client_params(tenant, role, alias)?.signed_by(&key, &ca, &signer)?;
    let spki = pki::certificate_spki(cert.der().as_ref())?;
    let now = Utc::now();
    let user = Enrollment {
        fingerprint: fingerprint_spki(&spki),
        tenant: tenant.into(),
        role: role.into(),
        alias: alias.into(),
        support_id: if role == "host" {
            support_id(&spki)
        } else {
            String::new()
        },
        disabled: false,
        enrolled_at: now,
    };
    let bootstrap = pki::new_key()?;
    let mut params = pki::client_params(tenant, "bootstrap", alias)?;
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::hours(24);
    let temp = params.signed_by(&bootstrap, &ca, &signer)?;
    let pin = fingerprint_spki(&pki::certificate_spki(temp.der().as_ref())?);
    let wrapping = random::<32>()?;
    let expires = now + chrono::Duration::hours(24);
    let pem = Zeroizing::new(key.serialize_pem());
    let pending = Pending {
        target: user.fingerprint.clone(),
        expires,
        owner: None,
        sealed: encrypt(&*wrapping, pem.as_bytes(), user.fingerprint.as_bytes())?,
    };
    let card = Card {
        origin,
        ca: String::from_utf8(private_read(&root.join("pki/ca-cert.pem"), 16384)?)?,
        temporary_cert: temp.pem(),
        temporary_key: bootstrap.serialize_pem(),
        wrapping_key: hex::encode(wrapping.as_slice()),
        cert: cert.pem(),
        enrollment: user.clone(),
        expires,
    };
    let salt = random::<16>()?;
    let code = activation_code()?;
    let unlock = derive_key(&code_input(&code)?, &*salt);
    let serialized = Zeroizing::new(serde_json::to_vec(&card)?);
    let envelope = Envelope {
        version: 1,
        salt: hex::encode(salt.as_slice()),
        ciphertext: encrypt(&*unlock, &serialized, LABEL)?,
    };
    write_private_new(output, &serde_json::to_vec(&envelope)?)?;
    if let Err(err) = write_private_new(code_file, code.as_bytes()) {
        let _ = fs::remove_file(output);
        return Err(err);
    }
    let result = ledger.update(|s| {
        prune(s, now);
        ensure!(
            s.registry.len() < MAX_REGISTRY
                && !s.registry.contains_key(&user.fingerprint)
                && !s.invitations.contains_key(&pin),
            "registry full or duplicate identity"
        );
        ensure!(
            !s.registry
                .values()
                .any(|d| !d.disabled && d.tenant == tenant && d.role == role && d.alias == alias),
            "Active alias exists. Revoke the previous identity before reissuing."
        );
        s.registry.insert(user.fingerprint.clone(), user.clone());
        s.invitations.insert(pin, pending);
        s.record(
            now,
            "offline-enrollment",
            "invite_created",
            &user.fingerprint,
        )
    });
    if let Err(e) = result {
        let _ = fs::remove_file(code_file);
        let _ = fs::remove_file(output);
        return Err(e);
    }
    Ok(user)
}

pub fn unlock(path: &Path, code: &str, role: &str) -> Result<Card> {
    use std::io::Read;
    ensure!(
        path.is_absolute() && matches!(role, "host" | "technician"),
        "Choose a Host or Full invitation"
    );
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && meta.len() <= 65536,
        "Choose a local invitation file"
    );
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(65537).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65536, "Invitation too large");
    let envelope: Envelope = strict_json(&bytes)?;
    let salt = hex::decode(&envelope.salt)?;
    ensure!(
        envelope.version == 1 && salt.len() == 16,
        "Unsupported invitation"
    );
    let key = derive_key(&code_input(code)?, &salt);
    let raw = decrypt(&*key, &envelope.ciphertext, LABEL)?;
    let card: Card = strict_json(&raw)?;
    ensure!(
        card.expires > Utc::now(),
        "Invitation expired. Request a new invitation."
    );
    ensure!(
        card.enrollment.role == role && !card.enrollment.disabled,
        "This invitation belongs to a different edition."
    );
    ensure!(
        valid_name(&card.enrollment.tenant)
            && valid_name(&card.enrollment.alias)
            && valid_pin(&card.enrollment.fingerprint)
            && valid_pin(&card.wrapping_key),
        "Invalid enrollment"
    );
    let origin = pki::validate_origin(&card.origin)?;
    ensure!(
        origin.origin().ascii_serialization() == card.origin,
        "Use the canonical Hub address."
    );
    Ok(card)
}

// Windows keys stay bound to the signed-in user. Unix clients use mode 0600
// beneath an owner-only directory, as with existing native CLI identities.
#[cfg(windows)]
pub fn protect(bytes: &[u8], decrypt: bool, purpose: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    crate::managed_client::dpapi::protect(bytes, decrypt, purpose)
}
#[cfg(not(windows))]
pub fn protect(bytes: &[u8], _: bool, _: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(bytes.to_vec()))
}
fn store_pem(path: &Path, key: &[u8]) -> Result<()> {
    #[cfg(windows)]
    {
        let sealed = protect(key, false, b"AEGIS-CLIENT-KEY-DPAPI-v1")?;
        let mut bytes = crate::client_key::DPAPI_MAGIC.to_vec();
        bytes.extend_from_slice(&sealed);
        write_private_new(path, &bytes)
    }
    #[cfg(not(windows))]
    write_private_new(path, key)
}
fn configuration(base: &Path, origin: &str) -> ClientConfig {
    ClientConfig {
        server_url: origin.to_owned(),
        cert: base.join("client-cert.pem"),
        key: base.join("client-key.dat"),
        ca: base.join("ca.pem"),
    }
}

impl Card {
    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn identity(&self) -> &Enrollment {
        &self.enrollment
    }
    pub async fn install(&self, dest: &Path) -> Result<Enrollment> {
        let parent = dest.parent().context("Choose an identity folder")?;
        ensure!(
            dest.is_absolute() && !dest.try_exists()? && dest.file_name().is_some(),
            "An identity already exists. Nothing was overwritten."
        );
        assert_private(parent, true)?;
        ensure!(self.expires > Utc::now(), "Invitation expired");
        // Two independent destinations must never reuse the same retry token,
        // even if they have the same parent directory. Keep the token stable
        // only across retries of this exact identity and destination.
        let retry_id = Sha256::new()
            .chain_update(self.enrollment.fingerprint.as_bytes())
            .chain_update(dest.as_os_str().as_encoded_bytes())
            .finalize();
        let local = parent.join(format!(".join-{}", hex::encode(retry_id)));
        if !local.try_exists()? {
            create_private_dir(&local)?;
        }
        assert_private(&local, true)?;
        let recovery = local.join("device.dat");
        if !recovery.try_exists()? {
            let seed = random::<32>()?;
            write_private_new(&recovery, &protect(&*seed, false, RECOVERY)?)?;
        }
        assert_private(&recovery, false)?;
        let recovery_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&recovery)?;
        recovery_file
            .try_lock()
            .context("Enrollment already in progress. Wait for it to finish.")?;
        ensure!(
            !dest.try_exists()?,
            "An identity already exists. Nothing was overwritten."
        );
        let mut token = Zeroizing::new(Vec::new());
        use std::io::Read;
        (&recovery_file).take(16385).read_to_end(&mut token)?;
        ensure!(token.len() <= 16384, "Invalid recovery record");
        let seed = protect(&token, true, RECOVERY)?;
        ensure!(seed.len() == 32, "invalid local recovery token");
        let http = Client::transport(
            self.temporary_cert.as_bytes(),
            self.temporary_key.as_bytes(),
            self.ca.as_bytes(),
        )?;
        let request = Claim {
            retry: hex::encode(&*seed),
        };
        let mut response = http
            .post(format!("{}/v1/invitations/claim", self.origin))
            .json(&request)
            .send()
            .await
            .context(
                "Cannot reach the verified Hub. Check your network and retry from this profile.",
            )?;
        ensure!(
            response.status().is_success(),
            "Invitation already claimed, expired or revoked"
        );
        let mut body = Vec::new();
        while let Some(part) = response.chunk().await? {
            ensure!(
                body.len() + part.len() <= 16384,
                "oversized activation response"
            );
            body.extend_from_slice(&part);
        }
        let delivery: Delivery = strict_json(&body)?;
        let wrap = Zeroizing::new(hex::decode(&self.wrapping_key)?);
        let key = decrypt(
            &wrap,
            &delivery.sealed,
            self.enrollment.fingerprint.as_bytes(),
        )?;
        let stage = local.join(crate::model::fresh_id());
        create_private_dir(&stage)?;
        let outcome = async {
            let cfg = configuration(&stage, &self.origin);
            store_pem(&cfg.key, &key)?;
            write_private_new(&cfg.cert, self.cert.as_bytes())?;
            write_private_new(&cfg.ca, self.ca.as_bytes())?;
            let client = Client::new(cfg)?;
            let actual = client.identity().await?;
            ensure!(
                actual == self.enrollment,
                "Hub returned an unexpected device identity"
            );
            write_private_new(
                &stage.join("client.json"),
                &serde_json::to_vec_pretty(&configuration(dest, &self.origin))?,
            )?;
            ensure!(!dest.try_exists()?, "identity already installed");
            fs::rename(&stage, dest)?;
            // The server bound the claim before delivering any key bytes.
            // Confirmation only drops the already device-bound retry record.
            let _ = client
                .send::<serde_json::Value>(reqwest::Method::POST, "/v1/invitations/confirm", None)
                .await;
            Ok(actual)
        }
        .await;
        drop(recovery_file);
        if outcome.is_err() {
            let _ = fs::remove_dir_all(&stage);
        } else {
            let _ = fs::remove_file(&recovery);
            let _ = fs::remove_dir(&local);
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::fresh_id;

    struct PrivateDir(std::path::PathBuf);
    impl Drop for PrivateDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn expiry_replay_and_completion_require_the_right_claim() -> Result<()> {
        let tmp = PrivateDir(std::env::temp_dir().join(format!("aegis-enroll-{}", fresh_id())));
        create_private_dir(&tmp.0)?;
        let root = tmp.0.join("issuer");
        pki::bootstrap(&root, "127.0.0.1", "Lab")?;
        let path = tmp.0.join("test.aegis");
        let code = tmp.0.join("test.code");
        let identity = issue(&root, "Lab", "technician", "A1", &path, &code)?;
        let secret = Zeroizing::new(fs::read_to_string(&code)?);
        let card = unlock(
            &path,
            &secret.to_ascii_lowercase().replace('-', " "),
            "technician",
        )?;
        let ledger = Ledger::open(&root.join("server/state/ledger.json"))?;
        let pin = ledger
            .snapshot()?
            .invitations
            .keys()
            .next()
            .unwrap()
            .clone();
        let target = &identity.fingerprint;
        let req = || Claim {
            retry: "ab".repeat(32),
        };
        let before = card.expires - chrono::Duration::seconds(1);
        assert!(finish(&ledger, target).is_err());
        assert!(claim(&ledger, &pin, req(), card.expires).is_err());
        assert!(claim(&ledger, target, req(), before).is_err());
        let mut expired = (*ledger.snapshot()?).clone();
        prune(&mut expired, card.expires);
        assert!(expired.registry[target].disabled && expired.invitations.is_empty());
        let first = claim(&ledger, &pin, req(), before)?;
        assert!(claim(
            &ledger,
            &pin,
            Claim {
                retry: "de".repeat(32)
            },
            before
        )
        .is_err());
        let retry = claim(&ledger, &pin, req(), before)?;
        assert!(first.sealed == retry.sealed);
        assert!(claim(&ledger, &pin, req(), card.expires).is_err());
        let mut claimed = (*ledger.snapshot()?).clone();
        prune(&mut claimed, card.expires);
        assert!(!claimed.registry[target].disabled && claimed.invitations.is_empty());
        finish(&ledger, target)?;
        assert!(claim(&ledger, &pin, req(), before).is_err());
        assert!(finish(&ledger, target).is_err());
        Ok(())
    }
}
