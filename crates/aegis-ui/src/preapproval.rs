//! Locally issued preauthorization. The owner retains this object in memory only.
//! A fresh signing key makes even a reissued rule for the same technician distinct.
use aegis_hub::{
    model::{valid_pin, AccessRule},
    Enrollment, Session,
};
use p384::ecdsa::SigningKey;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub struct Preapproval {
    pub rule: AccessRule,
    pub identity: SigningKey,
    pub support: String,
    host_key: String,
    tenant: String,
    capability: Zeroizing<String>,
}
impl Preapproval {
    pub fn issue(host: &Enrollment, technician: &str, pointer: bool) -> Result<Self, &'static str> {
        if host.disabled
            || host.role != "host"
            || !valid_pin(technician)
            || host.fingerprint == technician
            || !aegis_hub::model::valid_support_id(&host.support_id)
        {
            return Err(
                "Use a different enrolled technician's 64-character certificate key fingerprint.",
            );
        }
        let identity = SigningKey::random(&mut OsRng);
        let pin = identity.verifying_key().to_encoded_point(false);
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut seed[..])
            .map_err(|_| "Randomness unavailable")?;
        let capability = aegis_pairing::access_key(&host.support_id, pin.as_bytes(), &seed);
        let rule = AccessRule {
            access_id: hex::encode(Sha256::digest(pin.as_bytes())),
            technician_key: technician.into(),
            pointer,
        };
        Ok(Self {
            identity,
            rule,
            support: host.support_id.clone(),
            host_key: host.fingerprint.clone(),
            tenant: host.tenant.clone(),
            capability,
        })
    }
    pub fn provision(&self) -> &str {
        &self.capability
    }
    pub fn same_owner(&self, host: &Enrollment) -> bool {
        !host.disabled
            && host.role == "host"
            && host.fingerprint == self.host_key
            && host.tenant == self.tenant
            && host.support_id == self.support
    }
    pub fn authorize(&self, host: &Enrollment, r: &Session) -> Result<String, &'static str> {
        if !self.same_owner(host) || !self.rule.accepts(host, r) {
            return Err("Enrollment or authorization changed.");
        }
        let point = self.identity.verifying_key().to_encoded_point(false);
        aegis_pairing::preapproved_secret(
            self.provision(),
            &self.support,
            point.as_bytes(),
            &r.technician_key,
            &r.id,
            r.web_client,
            r.requested_control,
        )
        .map_err(|_| "Invalid preauthorization")
    }
}

/// Shared by the native viewer and the localhost end-to-end test.
pub fn viewer_options(
    port: u16,
    host_identity_sec1: Vec<u8>,
    credential: &str,
    r: &Session,
) -> Result<aegis_attended::ClientOptions, String> {
    use aegis_attended::{pairing_verifier, ClientOptions};
    use aegis_crypto::Context;
    if port == 0
        || r.web_client
        || r.phase != aegis_hub::model::SessionPhase::HostApprovedTransportOnly
        || r.access_id != hex::encode(Sha256::digest(&host_identity_sec1))
        || r.requested_control != r.approved_control
    {
        return Err("Host authorization changed".into());
    }
    let secret = aegis_pairing::preapproved_secret(
        credential,
        &r.support_id,
        &host_identity_sec1,
        &r.technician_key,
        &r.id,
        false,
        r.approved_control,
    )
    .map_err(|_| "Invalid access key for this host".to_owned())?;
    let options = ClientOptions {
        address: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
        host_identity_sec1,
        context: Context {
            tenant: "lab".into(),
            endpoint: "attended-host".into(),
            technician: format!("managed:{}:{}", r.id, r.technician_key),
            grant_id: pairing_verifier(&secret),
        },
        pairing_secret: secret,
    };
    Ok(options)
}
