//! Optional operator federation. Fixed issuer, TLS anchor and signing keys.
//! No token, email, device label or client-supplied header selects a tenant.
use super::*;
use crate::{
    model::{valid_name, valid_pin},
    team,
};
use anyhow::ensure;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Serialize;
use std::{collections::BTreeMap, path::Path as FsPath};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    client_id: String,
    required_acr: String,
    tls_ca_pem: String,
    keys: BTreeMap<String, RsaKey>,
    memberships: Vec<Membership>,
    sites: BTreeMap<String, Vec<String>>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RsaKey {
    n: String,
    e: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Membership {
    sub: String,
    tenant: String,
    user: String,
    sites: Vec<String>,
    devices: Vec<String>,
    until: i64,
}
impl Policy {
    fn validate(&self, dir: &team::Directory, install: bool) -> Result<()> {
        for raw in [
            &self.issuer,
            &self.authorization_endpoint,
            &self.token_endpoint,
        ] {
            let u = url::Url::parse(raw)?;
            ensure!(
                u.scheme() == "https"
                    && u.host_str().is_some()
                    && u.username().is_empty()
                    && u.password().is_none()
                    && u.query().is_none()
                    && u.fragment().is_none(),
                "Expected fixed HTTPS endpoints"
            );
        }
        ensure!(
            !self.client_id.trim().is_empty()
                && !self.required_acr.trim().is_empty()
                && !self.keys.is_empty()
                && !self.memberships.is_empty(),
            "Missing identity policy"
        );
        for (kid, key) in &self.keys {
            ensure!(
                !kid.is_empty()
                    && (256..=512).contains(&B64.decode(&key.n)?.len())
                    && key.e == "AQAB",
                "Provide a public RSA signing key"
            );
            DecodingKey::from_rsa_components(&key.n, &key.e)?;
        }
        for (site, ids) in &self.sites {
            ensure!(
                valid_name(site) && ids.iter().all(|s| valid_support_id(s)),
                "Invalid site"
            );
        }
        let mut admin = false;
        let mut accounts = std::collections::HashSet::new();
        let mut subjects = std::collections::HashSet::new();
        for g in &self.memberships {
            let key = team::id(&g.tenant, &g.user);
            let m = dir.users.get(&key).context("Unknown principal")?;
            ensure!(
                !g.sub.trim().is_empty()
                    && subjects.insert(&g.sub)
                    && accounts.insert(key)
                    && m.tenant == g.tenant
                    && m.role != "host"
                    && g.sites.iter().all(|s| self.sites.contains_key(s))
                    && g.devices.iter().all(|s| valid_support_id(s)),
                "Invalid identity grant"
            );
            if g.until > Utc::now().timestamp()
                && !m.disabled
                && !m.removed
                && m.role == "admin"
                && !dir.clients.contains_key(&m.tenant)
            {
                admin = true;
            }
        }
        ensure!(
            !install || admin,
            "Keep at least one active federated administrator"
        );
        if install {
            self.require_recovery(dir)?;
        }
        Ok(())
    }
    fn coverage_dates(&self, d: &team::Directory, tenant: &str) -> Vec<i64> {
        let mut dates: Vec<_> = self
            .memberships
            .iter()
            .filter(|g| {
                g.tenant == tenant
                    && d.users
                        .get(&team::id(tenant, &g.user))
                        .is_some_and(|u| !u.disabled && !u.removed && u.role == "admin")
            })
            .map(|g| g.until)
            .collect();
        dates.sort_unstable_by(|a, b| b.cmp(a));
        dates
    }
    pub(super) fn coverage(&self, d: &team::Directory, tenant: &str) -> serde_json::Value {
        let dates = self.coverage_dates(d, tenant);
        let now = Utc::now().timestamp();
        serde_json::json!({"warning": dates.get(1).is_none_or(|t|*t<=now+14*86400),"count":dates.iter().filter(|v|**v>now).count(),"renew":dates.get(1)})
    }
    pub(super) fn require_recovery(&self, d: &team::Directory) -> Result<()> {
        let roots: std::collections::HashSet<_> = d
            .users
            .values()
            .filter(|u| !u.removed && !d.clients.contains_key(&u.tenant))
            .map(|u| &u.tenant)
            .collect();
        for tenant in roots {
            ensure!(self.coverage_dates(d,tenant).get(1).is_some_and(|t|*t>Utc::now().timestamp()+86400),"Each independent company needs two administrators with more than 24 hours remaining");
        }
        Ok(())
    }
    pub(crate) fn grants<'a>(&'a self, actor: &str) -> std::collections::HashSet<&'a str> {
        let mut ids = std::collections::HashSet::new();
        if let Some(g) = self
            .memberships
            .iter()
            .find(|g| g.until > Utc::now().timestamp() && team::id(&g.tenant, &g.user) == actor)
        {
            ids.extend(g.devices.iter().map(String::as_str));
            for site in &g.sites {
                if let Some(devices) = self.sites.get(site) {
                    ids.extend(devices.iter().map(String::as_str));
                }
            }
        }
        ids
    }
    pub(crate) fn visible(&self, actor: &str, id: &str) -> bool {
        self.memberships.iter().any(|g| {
            g.until > Utc::now().timestamp()
                && team::id(&g.tenant, &g.user) == actor
                && (g.devices.iter().any(|v| v == id)
                    || g.sites.iter().any(|s| {
                        self.sites
                            .get(s)
                            .is_some_and(|ids| ids.iter().any(|v| v == id))
                    }))
        })
    }
    pub(super) fn has(&self, actor: &str) -> bool {
        self.memberships
            .iter()
            .any(|g| g.until > Utc::now().timestamp() && team::id(&g.tenant, &g.user) == actor)
    }
}

pub fn check_file(path: &FsPath, input: &FsPath) -> Result<()> {
    let policy: Policy = crate::ledger::strict_json(&private_read(input, 1024 * 1024)?)?;
    let (mut state, _) = crate::ledger::inspect_snapshot(path)?;
    policy.validate(&state.team, true)?;
    ensure!(
        state.geo.as_ref().is_none_or(|p| policy.has(&p.owner)),
        "Include the designated country operator"
    );
    state.team.federation = Some(policy);
    Provider::load(&state.team)?;
    Ok(())
}
pub fn configure(path: &FsPath, input: &FsPath) -> Result<()> {
    let policy: Policy = crate::ledger::strict_json(&private_read(input, 1024 * 1024)?)?;
    let ledger = Ledger::open(path)?;
    ledger.update(|s| {
        policy.validate(&s.team, true)?;
        ensure!(
            s.geo.as_ref().is_none_or(|p| policy.has(&p.owner)),
            "Include the designated country operator"
        );
        let digest = hex::encode(Sha256::digest(serde_json::to_vec(&policy)?));
        s.team.federation = Some(policy);
        Provider::load(&s.team)?;
        s.record(Utc::now(), "offline", "identity_policy_set", &digest)
    })
}
pub(super) struct Provider {
    config: Policy,
    client: reqwest::Client,
    pending: Mutex<HashMap<String, Attempt>>,
}
struct Attempt {
    until: Instant,
    nonce: String,
    verifier: Zeroizing<String>,
    binding: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Callback {
    pub start: bool,
    #[serde(default)]
    state: String,
    #[serde(default)]
    code: String,
}
#[derive(Deserialize)]
struct Claims {
    sub: String,
    nonce: String,
    acr: String,
    exp: i64,
    iat: i64,
    auth_time: i64,
    aud: String,
    azp: Option<String>,
    iss: String,
}
impl Provider {
    pub(super) fn load(dir: &team::Directory) -> Result<Option<Self>> {
        let Some(policy) = dir.federation.clone() else {
            return Ok(None);
        };
        policy.validate(dir, false)?;
        let ca = reqwest::Certificate::from_pem(policy.tls_ca_pem.as_bytes())?;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .no_proxy()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca)
            .build()?;
        Ok(Some(Self {
            config: policy,
            client,
            pending: Default::default(),
        }))
    }
    pub(super) async fn start(&self, origin: &str) -> ApiResult<Response> {
        let mut list = self.pending.lock().await;
        list.retain(|_, s| s.until > Instant::now());
        if list.len() >= 512 {
            return Err(ApiError::too_many_requests());
        }
        let state = fresh_id();
        let nonce = fresh_id();
        let verifier = team::random().map_err(|_| ApiError::unavailable())?;
        let binding = team::random().map_err(|_| ApiError::unavailable())?;
        let mut to = url::Url::parse(&self.config.authorization_endpoint)
            .map_err(|_| ApiError::unavailable())?;
        to.query_pairs_mut()
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &format!("{origin}/"))
            .append_pair("response_type", "code")
            .append_pair("scope", "openid")
            .append_pair("response_mode", "fragment")
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("acr_values", &self.config.required_acr)
            .append_pair("max_age", "300")
            .append_pair("code_challenge_method", "S256")
            .append_pair(
                "code_challenge",
                &B64.encode(Sha256::digest(verifier.as_bytes())),
            );
        list.insert(
            state,
            Attempt {
                nonce,
                verifier,
                binding: team::hash(&binding),
                until: Instant::now() + Duration::from_secs(180),
            },
        );
        let mut result = Json(json!({"url":to.as_str()})).into_response();
        result.headers_mut().insert(
            header::SET_COOKIE,
            format!(
                "__Host-aegis-auth={}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=180",
                binding.as_str()
            )
            .parse()
            .map_err(|_| ApiError::unavailable())?,
        );
        Ok(result)
    }
    pub(super) async fn finish(
        &self,
        c: Callback,
        origin: &str,
        h: &HeaderMap,
    ) -> ApiResult<(String, u64)> {
        let err = || ApiError(StatusCode::UNAUTHORIZED, "Identity verification failed");
        let Some(v) = h.get("cookie").and_then(|s| s.to_str().ok()).and_then(|s| {
            s.split(';')
                .find_map(|k| k.trim().strip_prefix("__Host-aegis-auth="))
        }) else {
            return Err(err());
        };
        if !valid_pin(v) || c.code.is_empty() || c.code.len() > 3500 {
            return Err(err());
        }
        let a = self
            .pending
            .lock()
            .await
            .remove(&c.state)
            .filter(|a| a.until > Instant::now() && a.binding == team::hash(v))
            .ok_or_else(err)?;
        let cfg = &self.config;
        let params = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &c.code)
            .append_pair("client_id", &cfg.client_id)
            .append_pair("redirect_uri", &format!("{origin}/"))
            .append_pair("code_verifier", &a.verifier)
            .finish();
        let mut response = self
            .client
            .post(&cfg.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(params)
            .send()
            .await
            .map_err(|_| err())?;
        if !response.status().is_success() {
            return Err(err());
        }
        let mut raw = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| err())? {
            if raw.len() + chunk.len() > 65536 {
                return Err(err());
            }
            raw.extend_from_slice(&chunk);
        }
        #[derive(Deserialize)]
        struct Tokens {
            id_token: String,
        }
        let tokens: Tokens = serde_json::from_slice(&raw).map_err(|_| err())?;
        let jwt = Zeroizing::new(tokens.id_token);
        let header = decode_header(&jwt).map_err(|_| err())?;
        let jwk = cfg.keys.get(&header.kid.ok_or_else(err)?).ok_or_else(err)?;
        let key = DecodingKey::from_rsa_components(&jwk.n, &jwk.e).map_err(|_| err())?;
        let mut opts = Validation::new(Algorithm::RS256);
        opts.set_audience(&[&cfg.client_id]);
        opts.set_issuer(&[&cfg.issuer]);
        opts.leeway = 10;
        opts.validate_nbf = true;
        let claims = decode::<Claims>(&jwt, &key, &opts)
            .map_err(|_| err())?
            .claims;
        let now = Utc::now().timestamp();
        if claims.iss != cfg.issuer
            || claims.aud != cfg.client_id
            || claims.azp.is_some_and(|a| a != cfg.client_id)
            || claims.acr != cfg.required_acr
            || claims.nonce != a.nonce
            || !(now - 180..=now + 10).contains(&claims.iat)
            || !(now - 480..=now + 10).contains(&claims.auth_time)
            || claims.exp <= now
        {
            return Err(err());
        }
        let m = cfg
            .memberships
            .iter()
            .find(|m| m.sub == claims.sub && m.until > now)
            .ok_or_else(err)?;
        Ok((
            team::id(&m.tenant, &m.user),
            (claims.exp.min(m.until) - now).min(28800) as u64,
        ))
    }
}
