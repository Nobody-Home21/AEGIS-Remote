//! Durable tenant membership and device bindings for the separate account listener.
use crate::model::{fresh_id, support_id, valid_name, valid_pin, Enrollment, SessionPhase, State};
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io::IsTerminal, num::NonZeroU32};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Directory {
    // The enforced identity policy travels with durable state and backups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) federation: Option<crate::server::identity::Policy>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub revisions: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub clients: BTreeMap<String, ClientTenant>,
    pub users: BTreeMap<String, Member>,
    pub machines: BTreeMap<String, Machine>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientTenant {
    pub parent: String,
    pub suspended: bool,
    pub removed: bool,
    // Only accounts that were enabled when the tenant was paused may resume.
    pub resume: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub removed: bool,
    pub tenant: String,
    pub user: String,
    pub role: String,
    pub salt: String,
    pub verifier: String,
    pub disabled: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Machine {
    pub owner: String,
    pub edition: String,
    pub operator: Option<String>,
    pub digest: String,
    pub expires: DateTime<Utc>,
    pub linked: DateTime<Utc>,
    pub revoked: bool,
}
pub fn hash(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}
pub fn id(tenant: &str, user: &str) -> String {
    hash(&format!("account/{tenant}/{}", user.to_ascii_lowercase()))
}
pub fn random() -> Result<Zeroizing<String>> {
    let mut b = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(&mut *b).map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
    Ok(Zeroizing::new(hex::encode(b.as_slice())))
}
pub fn password_input() -> Result<Zeroizing<String>> {
    let input = std::io::stdin();
    ensure!(
        !input.is_terminal(),
        "Supply the password through a private pipe or use the setup wizard."
    );
    let mut line = Zeroizing::new(String::new());
    input.read_line(&mut line)?;
    while line.ends_with(['\r', '\n']) {
        line.pop();
    }
    Ok(line)
}
impl Member {
    pub fn new(tenant: &str, user: &str, role: &str, password: &str) -> Result<Self> {
        ensure!(
            valid_name(tenant)
                && valid_name(user)
                && matches!(role, "admin" | "technician" | "host"),
            "Invalid tenant, username or role"
        );
        ensure!(
            (14..=256).contains(&password.chars().count())
                && password.trim().chars().count() >= 14
                && !password.chars().any(char::is_control)
                && !password.eq_ignore_ascii_case(user),
            "Choose a password of 14–256 characters."
        );
        let salt = fresh_id();
        let verifier = hex::encode(crate::join::derive_key(password, salt.as_bytes()).as_slice());
        Ok(Self {
            tenant: tenant.into(),
            user: user.into(),
            role: role.into(),
            salt,
            verifier,
            disabled: false,
            removed: false,
        })
    }
    pub fn check(member: Option<&Self>, password: &str) -> bool {
        use aws_lc_rs::pbkdf2::{verify, PBKDF2_HMAC_SHA256};
        let salt = member.map_or("00000000000000000000000000000000", |m| &m.salt);
        let digest = member
            .and_then(|m| hex::decode(&m.verifier).ok())
            .unwrap_or_else(|| vec![0; 32]);
        verify(
            PBKDF2_HMAC_SHA256,
            NonZeroU32::new(600_000).unwrap(),
            salt.as_bytes(),
            password.as_bytes(),
            &digest,
        )
        .is_ok()
            && member.is_some_and(|m| !m.disabled)
    }
    pub fn add(self, s: &mut State, actor: &str) -> Result<()> {
        let key = id(&self.tenant, &self.user);
        ensure!(!s.team.users.contains_key(&key), "User already exists");
        if self.role != "host" {
            register(s, &key, &self.tenant, &self.user, "technician")?;
        }
        s.team.users.insert(key.clone(), self);
        s.record(Utc::now(), actor, "account_created", &key)
    }
}
fn register(s: &mut State, key: &str, tenant: &str, alias: &str, role: &str) -> Result<()> {
    ensure!(!s.registry.contains_key(key), "identity already exists");
    s.registry.insert(
        key.into(),
        Enrollment {
            fingerprint: key.into(),
            tenant: tenant.into(),
            role: role.into(),
            alias: alias.into(),
            support_id: if role == "host" {
                support_id(key.as_bytes())
            } else {
                String::new()
            },
            disabled: false,
            enrolled_at: Utc::now(),
        },
    );
    Ok(())
}
pub fn create_tenant(
    config: &crate::pki::ServerConfig,
    tenant: &str,
    user: &str,
    password: &str,
) -> Result<()> {
    let admin = Member::new(tenant, user, "admin", password)?;
    if !config.state_file.exists() {
        crate::ledger::initialize(&config.state_file)?;
    }
    crate::ledger::Ledger::open(&config.state_file)?.update(|s| {
        ensure!(
            !s.team
                .users
                .values()
                .any(|v| v.tenant.eq_ignore_ascii_case(tenant)),
            "Tenant already exists"
        );
        ensure!(
            s.registry.is_empty() || !s.team.is_empty(),
            "Use a dedicated account database"
        );
        admin.add(s, "setup")
    })
}
impl Directory {
    pub(crate) fn device_visible(&self, actor: &str, support: &str) -> bool {
        self.federation
            .as_ref()
            .is_none_or(|p| p.visible(actor, support))
    }
    pub fn revision(&self, tenant: &str) -> u64 {
        self.revisions.get(tenant).copied().unwrap_or_default()
    }
    // A parent administers its own members and its dependent companies.
    pub fn advance(&mut self, tenant: &str) -> Result<()> {
        let bump = |v: &mut u64| -> Result<()> {
            *v = v.checked_add(1).context("revision exhausted")?;
            Ok(())
        };
        bump(self.revisions.entry(tenant.to_string()).or_default())?;
        if let Some(parent) = self.clients.get(tenant) {
            bump(self.revisions.entry(parent.parent.clone()).or_default())?;
        }
        Ok(())
    }
    pub fn owns(&self, parent: &str, client: &str) -> bool {
        self.clients
            .get(client)
            .is_some_and(|v| v.parent == parent && !v.removed)
    }
    pub fn active(&self, tenant: &str) -> bool {
        self.clients
            .get(tenant)
            .is_none_or(|v| !v.removed && !v.suspended)
    }
    pub fn is_empty(&self) -> bool {
        self.users.is_empty() && self.machines.is_empty() && self.clients.is_empty()
    }
    pub fn validate(&self, s: &State) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        ensure!(
            self.users.len() <= crate::model::MAX_REGISTRY
                && s.invitations.is_empty()
                && s.managed.is_empty(),
            "Invalid account database"
        );
        let companies: std::collections::HashSet<_> = self
            .users
            .values()
            .filter(|u| u.role == "admin" && !u.removed)
            .map(|u| u.tenant.as_str())
            .collect();
        for (name, c) in &self.clients {
            ensure!(
                valid_name(name)
                    && !self.clients.contains_key(&c.parent)
                    && companies.contains(c.parent.as_str())
                    && (c.removed || companies.contains(name.as_str()))
                    && (!c.removed || (c.suspended && c.resume.is_empty()))
                    && (c.suspended || c.resume.is_empty())
                    && c.resume.iter().all(|id| self
                        .users
                        .get(id)
                        .is_some_and(|u| u.tenant == *name && !u.removed && u.disabled)),
                "invalid client tenant"
            );
        }
        let mut count = 0;
        for (key, m) in &self.users {
            ensure!(
                (m.disabled || (!m.removed && self.active(&m.tenant)))
                    && valid_name(&m.tenant)
                    && valid_name(&m.user)
                    && key == &id(&m.tenant, &m.user)
                    && matches!(m.role.as_str(), "admin" | "technician" | "host")
                    && valid_pin(&m.verifier)
                    && crate::model::valid_request_id(&m.salt),
                "invalid user"
            );
            if m.role != "host" {
                ensure!(
                    s.registry.get(key).is_some_and(|r| r.tenant == m.tenant
                        && r.alias == m.user
                        && r.role == "technician"
                        && m.disabled == r.disabled),
                    "invalid web membership"
                );
                count += 1;
            }
        }
        for (key, d) in &self.machines {
            let m = self.users.get(&d.owner).context("missing device owner")?;
            let r = s.registry.get(key).context("missing device")?;
            ensure!(
                matches!(d.edition.as_str(), "full" | "host")
                    && (d.edition == "full") == d.operator.is_some()
                    && r.tenant == m.tenant
                    && r.role == "host"
                    && valid_pin(&d.digest)
                    && r.disabled == d.revoked
                    && (!m.disabled || d.revoked)
                    && d.linked < d.expires,
                "invalid account binding"
            );
            count += 1;
            if let Some(op) = &d.operator {
                ensure!(
                    m.role != "host"
                        && op == &hash(&format!("operator/{key}"))
                        && s.registry.get(op).is_some_and(|v| v.tenant == m.tenant
                            && v.role == "technician"
                            && v.disabled == r.disabled),
                    "invalid full membership"
                );
                count += 1;
            }
        }
        ensure!(
            count == s.registry.len(),
            "mixed identity stores prohibited"
        );
        Ok(())
    }
}
pub fn retire(m: &mut Member) -> Result<()> {
    m.disabled = true;
    m.removed = true;
    m.verifier = hash(&random()?);
    m.salt = fresh_id();
    Ok(())
}
/// Revoke account sessions and both sides of each attached workstation.
pub fn disconnect_users(s: &mut State, users: &[String]) -> Result<(Vec<String>, Vec<String>)> {
    let affected: std::collections::HashSet<_> = users.iter().collect();
    let machines: Vec<_> = s
        .team
        .machines
        .iter()
        .filter(|(_, d)| !d.revoked && affected.contains(&d.owner))
        .map(|(k, _)| k.clone())
        .collect();
    let mut principals = users.to_vec();
    for key in &machines {
        let d = s.team.machines.get_mut(key).context("missing machine")?;
        d.revoked = true;
        for k in std::iter::once(key).chain(d.operator.iter()) {
            s.registry
                .get_mut(k)
                .context("missing membership")?
                .disabled = true;
            principals.push(k.clone());
        }
    }
    Ok((end_sessions(s, &principals), machines))
}

pub fn end_sessions(s: &mut State, keys: &[String]) -> Vec<String> {
    let mut ids = vec![];
    let keys: std::collections::HashSet<_> = keys.iter().collect();
    for v in s.sessions.values_mut() {
        if v.phase.active() && (keys.contains(&v.host_key) || keys.contains(&v.technician_key)) {
            v.phase = SessionPhase::Revoked;
            v.approved_control = false;
            ids.push(v.id.clone());
        }
    }
    ids
}
pub fn revoke(s: &mut State, key: &str) -> Result<Vec<String>> {
    let d = s.team.machines.get_mut(key).context("unknown machine")?;
    d.revoked = true;
    let mut keys = vec![key.to_owned()];
    keys.extend(d.operator.clone());
    for k in &keys {
        s.registry.get_mut(k).context("missing identity")?.disabled = true;
    }
    Ok(end_sessions(s, &keys))
}
pub fn bind(
    s: &mut State,
    owner: &str,
    edition: &str,
    alias: &str,
    seed: &str,
    digest: String,
) -> Result<(String, Vec<String>)> {
    let m = s.team.users.get(owner).context("unknown member")?;
    ensure!(
        !m.disabled
            && valid_name(alias)
            && valid_pin(seed)
            && (edition == "host" || (edition == "full" && m.role != "host")),
        "invalid binding"
    );
    let tenant = m.tenant.clone();
    let user = m.user.clone();
    let key = hash(&format!("machine/{owner}/{edition}/{seed}"));
    let operator = (edition == "full").then(|| hash(&format!("operator/{key}")));
    let now = Utc::now();
    let mut closed = vec![];
    if let Some(prev) = s.team.machines.get(&key) {
        ensure!(
            prev.owner == owner && prev.edition == edition,
            "different machine"
        );
        closed = revoke(s, &key)?;
        s.registry.get_mut(&key).context("missing device")?.alias = alias.to_owned();
        for k in std::iter::once(&key).chain(operator.iter()) {
            s.registry.get_mut(k).context("missing identity")?.disabled = false;
        }
    } else {
        register(s, &key, &tenant, alias, "host")?;
        if let Some(k) = &operator {
            register(s, k, &tenant, &user, "technician")?;
        }
    }
    s.team.machines.insert(
        key.clone(),
        Machine {
            owner: owner.into(),
            edition: edition.into(),
            operator,
            digest,
            linked: now,
            expires: now + chrono::Duration::days(30),
            revoked: false,
        },
    );
    s.team.advance(&tenant)?;
    s.record(now, owner, "computer_linked", &key)?;
    Ok((key, closed))
}

/// Offline, local administrator recovery. Ledger::open requires the service to be stopped.
pub fn reset_admin(
    config: &crate::pki::ServerConfig,
    tenant: &str,
    user: &str,
    password: &str,
) -> Result<()> {
    let replacement = Member::new(tenant, user, "admin", password)?;
    let actor = id(tenant, user);
    crate::ledger::Ledger::open(&config.state_file)?.update(|s| {
        let entry = s
            .team
            .users
            .get_mut(&actor)
            .context("Unknown tenant or administrator")?;
        ensure!(
            entry.tenant == tenant && entry.role == "admin" && !entry.disabled,
            "Only an enabled administrator can be recovered"
        );
        entry.salt = replacement.salt;
        entry.verifier = replacement.verifier;
        let devices: Vec<_> = s
            .team
            .machines
            .iter()
            .filter(|(_, d)| d.owner == actor && !d.revoked)
            .map(|(k, _)| k.clone())
            .collect();
        end_sessions(s, std::slice::from_ref(&actor));
        for k in devices {
            revoke(s, &k)?;
        }
        s.record(Utc::now(), "setup", "account_recovered", &actor)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn directory_checks_identity_and_tenant() {
        let mut state = State::default();
        let actor = id("One", "admin");
        let password = random().unwrap();
        Member::new("One", "Admin", "admin", &password)
            .unwrap()
            .add(&mut state, "setup")
            .unwrap();
        let (k, _) = bind(
            &mut state,
            &actor,
            "full",
            "PC",
            &random().unwrap(),
            hash("disposable"),
        )
        .unwrap();
        state.validate().unwrap();
        let mut corrupt = state.clone();
        corrupt.registry.get_mut(&k).unwrap().tenant = "Two".into();
        assert!(corrupt.validate().is_err());
        corrupt = state.clone();
        corrupt.team.machines.get_mut(&k).unwrap().operator = None;
        assert!(corrupt.validate().is_err());
        revoke(&mut state, &k).unwrap();
        state.validate().unwrap();
        assert!(state.registry[&k].disabled);
        assert!(state.registry[state.team.machines[&k].operator.as_ref().unwrap()].disabled);
    }
    #[test]
    fn independent_password_salts_and_host_only_scope() {
        let secret = random().unwrap();
        let m = Member::new("Branch", "host", "host", &secret).unwrap();
        let other = Member::new("Branch", "host", "host", &secret).unwrap();
        assert_ne!(m.salt, other.salt);
        assert_ne!(m.verifier, other.verifier);
        assert!(Member::check(Some(&m), &secret));
        assert!(!Member::check(Some(&m), "incorrect"));
        let mut state = State::default();
        m.add(&mut state, "setup").unwrap();
        let k = id("Branch", "HOST");
        assert!(!state.registry.contains_key(&k));
        assert!(bind(
            &mut state,
            &k,
            "full",
            "PC",
            &random().unwrap(),
            hash("empty")
        )
        .is_err());
        assert!(Member::new("Branch", "host", "admin", "short").is_err());
    }
}
