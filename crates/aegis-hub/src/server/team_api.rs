//! Dedicated HTTPS account endpoint. Legacy certificate listeners never consult these credentials.
use super::*;
use crate::{
    model::{valid_name, valid_pin},
    team::{self, hash, Member},
};
use anyhow::ensure;
use std::net::IpAddr;

type Shared = Arc<Team>;
#[derive(Clone)]
struct Browser {
    context: String,
    key: String,
    salt: String,
    until: Instant,
}
struct Team {
    firewall: Arc<shield::Shield>,
    hub: Arc<Hub>,
    origin: String,
    browsers: Mutex<HashMap<String, Browser>>,
    throttle: Mutex<HashMap<String, VecDeque<Instant>>>,
    slots: Arc<Semaphore>,
}
fn unauth() -> ApiError {
    ApiError(
        StatusCode::UNAUTHORIZED,
        "Sign in again or check your tenant, username and password.",
    )
}
fn invalid() -> ApiError {
    ApiError(
        StatusCode::BAD_REQUEST,
        "Check the name, role and password requirements.",
    )
}
fn one<'a>(h: &'a HeaderMap, k: &str) -> Option<&'a str> {
    let mut items = h.get_all(k).iter();
    let v = items.next()?.to_str().ok()?;
    items.next().is_none().then_some(v)
}
fn cookie(h: &HeaderMap) -> Option<String> {
    let mut it = one(h, "cookie")?
        .split(';')
        .filter_map(|s| s.trim().strip_prefix("__Host-aegis="));
    let v = it.next()?;
    (valid_pin(v) && it.next().is_none()).then(|| hash(v))
}
impl Team {
    fn snapshot(&self) -> ApiResult<Arc<crate::model::State>> {
        self.hub
            .ledger
            .snapshot()
            .map_err(|_| ApiError::unavailable())
    }
    async fn browser(&self, h: &HeaderMap) -> ApiResult<(String, Member, String)> {
        let digest = cookie(h).ok_or_else(unauth)?;
        let b = self
            .browsers
            .lock()
            .await
            .get(&digest)
            .cloned()
            .ok_or_else(unauth)?;
        let s = self.snapshot()?;
        let m = s
            .team
            .users
            .get(&b.key)
            .filter(|m| {
                !m.disabled && m.salt == b.salt && m.role != "host" && b.until > Instant::now()
            })
            .ok_or_else(unauth)?;
        Ok((b.key, m.clone(), b.context))
    }
    async fn close(&self, ids: Vec<String>, machines: &[String]) {
        for id in ids {
            self.hub.close_relay(&id).await;
        }
        let mut online = self.hub.linked_activity.lock().await;
        let mut presence = self.hub.presence.lock().await;
        for k in machines {
            online.remove(k);
            presence.remove(k);
        }
    }
    async fn admit(&self, ip: IpAddr, key: &str) -> ApiResult<()> {
        let mut counters = self.throttle.lock().await;
        counters.retain(|_, list| {
            while list
                .front()
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(60))
            {
                list.pop_front();
            }
            !list.is_empty()
        });
        if counters.len() > 8190 {
            return Err(ApiError::too_many_requests());
        }
        for (id, limit) in [
            (format!("ip:{}", ip.to_canonical()), 40),
            (format!("user:{key}"), 8),
        ] {
            let list = counters.entry(id).or_default();
            if list.len() >= limit {
                return Err(ApiError::too_many_requests());
            }
            list.push_back(Instant::now());
        }
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    #[serde(default)]
    tenant: String,
    user: String,
    password: String,
    #[serde(default)]
    edition: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    seed: String,
}
async fn sign_in(
    State(t): State<Shared>,
    Extension(ip): Extension<IpAddr>,
    req: axum::extract::OriginalUri,
    h: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let native = req.path() == "/team/bind";
    let mut l: Login = strict_request_body(&h, &body)?;
    let pw = Zeroizing::new(std::mem::take(&mut l.password));
    // A bare username is resolved only after its password verifies for
    // exactly one account. A qualified username is an explicit choice.
    if l.tenant.is_empty() {
        if let Some((user, tenant)) = l.user.split_once('@') {
            if !valid_name(tenant) {
                return Err(unauth());
            }
            l.tenant = tenant.to_owned();
            l.user = user.to_owned();
        }
    }
    if !valid_name(&l.user) || (!l.tenant.is_empty() && !valid_name(&l.tenant)) {
        return Err(unauth());
    }
    t.admit(ip, &team::id("", &l.user)).await?;
    let snapshot = t.snapshot()?;
    let candidates: Vec<_> = snapshot
        .team
        .users
        .values()
        .filter(|u| {
            !u.removed
                && u.user.eq_ignore_ascii_case(&l.user)
                && (l.tenant.is_empty() || l.tenant == u.tenant)
        })
        .take(9)
        .cloned()
        .collect();
    let slot = t
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests())?;
    let m = tokio::task::spawn_blocking(move || {
        let _guard = slot;
        if candidates.is_empty() || candidates.len() > 8 {
            Member::check(None, &pw);
            return None;
        }
        let mut matches: Vec<_> = candidates
            .into_iter()
            .filter(|u| Member::check(Some(u), &pw))
            .collect();
        if matches.len() == 1 {
            matches.pop()
        } else {
            None
        }
    })
    .await
    .map_err(|_| ApiError::unavailable())?
    .ok_or_else(unauth)?;
    let key = team::id(&m.tenant, &m.user);
    if m.role == "host" && (!native || l.edition != "host") {
        return Err(ApiError::forbidden());
    }
    let token = team::random().map_err(|_| ApiError::unavailable())?;
    let digest = hash(&token);
    if native {
        if !valid_name(&l.name)
            || !valid_pin(&l.seed)
            || !matches!(l.edition.as_str(), "host" | "full")
        {
            return Err(invalid());
        }
        let (device, ids) = t
            .hub
            .ledger
            .update(|s| {
                ensure!(
                    s.team
                        .users
                        .get(&key)
                        .is_some_and(|u| !u.disabled && u.salt == m.salt),
                    "expired account"
                );
                team::bind(s, &key, &l.edition, &l.name, &l.seed, digest)
            })
            .map_err(|_| ApiError::conflict())?;
        t.close(ids, std::slice::from_ref(&device)).await;
        let s = t.snapshot()?;
        let pc = &s.team.machines[&device];
        let r = &s.registry[&device];
        Ok(Json(json!({"tenant":m.tenant,"token":token.as_str(),"device":device,"support_id":r.support_id,"expires":pc.expires,"name":r.alias})).into_response())
    } else {
        let mut sessions = t.browsers.lock().await;
        sessions.retain(|_, s| s.until > Instant::now());
        if sessions.len() >= 4096 {
            return Err(ApiError::too_many_requests());
        }
        t.hub
            .ledger
            .update(|s| {
                ensure!(
                    s.team
                        .users
                        .get(&key)
                        .is_some_and(|u| !u.disabled && u.salt == m.salt),
                    "disabled"
                );
                s.record(Utc::now(), &key, "console_sign_in", &key)
            })
            .map_err(|_| ApiError::unavailable())?;
        if let Some(old) = cookie(&h) {
            sessions.remove(&old);
        }
        sessions.insert(
            digest,
            Browser {
                context: fresh_id(),
                key,
                salt: m.salt,
                until: Instant::now() + Duration::from_secs(28800),
            },
        );
        let mut res = StatusCode::NO_CONTENT.into_response();
        res.headers_mut().insert(
            header::SET_COOKIE,
            format!(
                "__Host-aegis={}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800",
                token.as_str()
            )
            .parse()
            .map_err(|_| ApiError::unavailable())?,
        );
        Ok(res)
    }
}
async fn logout(State(t): State<Shared>, h: HeaderMap) -> Response {
    let mut status = StatusCode::NO_CONTENT;
    if let Some(c) = cookie(&h) {
        let b = t.browsers.lock().await.remove(&c);
        if let Some(b) = b {
            if let Ok(ids) = t.hub.ledger.update(|state| {
                let ids = team::end_sessions(state, std::slice::from_ref(&b.key));
                state.record(Utc::now(), &b.key, "console_sign_out", &b.key)?;
                Ok(ids)
            }) {
                t.close(ids, &[]).await;
            } else {
                // Never let a storage failure keep a relay alive. A failed
                // writer cannot grant new work. Startup revokes pending state.
                t.hub.ledger.stop_writes();
                t.hub.close_all().await;
                status = StatusCode::SERVICE_UNAVAILABLE;
            }
        }
    }
    (
        status,
        [(
            header::SET_COOKIE,
            "__Host-aegis=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
        )],
    )
        .into_response()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GeoChange {
    context: String,
    revision: u64,
    countries: Vec<String>,
    enforce: bool,
    allow_only: bool,
    address: Option<IpAddr>,
    preview: bool,
    #[serde(default)]
    current: String,
}

async fn geo_change(
    State(t): State<Shared>,
    Extension(ip): Extension<IpAddr>,
    h: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let (actor, me, context) = t.browser(&h).await?;
    let state = t.snapshot()?;
    let mut p = state
        .geo
        .as_ref()
        .filter(|p| p.authorized(&state, &actor))
        .cloned()
        .ok_or_else(ApiError::forbidden)?;
    let mut c: GeoChange = strict_request_body(&h, &body)?;
    let stale = || {
        ApiError(
            StatusCode::CONFLICT,
            "Policy changed. Refresh and try again.",
        )
    };
    if c.context != context || c.revision != p.revision {
        return Err(stale());
    }
    let password = Zeroizing::new(std::mem::take(&mut c.current));
    c.countries.sort_unstable();
    p.countries = c.countries;
    p.allow_only = c.allow_only;
    p.enforce = c.enforce;
    p.revision = p
        .revision
        .checked_add(1)
        .ok_or_else(ApiError::unavailable)?;
    p.validate().map_err(|_| invalid())?;
    let db = &t.firewall.database;
    if !p.countries.iter().all(|cc| db.codes.contains(cc)) {
        return Err(invalid());
    }
    let peer = db.lookup(ip);
    let current_ok = p.permitted(peer);
    if c.preview {
        let test = db.lookup(c.address.unwrap_or(ip));
        return Ok(Json(
            json!({"country":test,"allowed":p.permitted(test),"peer_allowed":current_ok,"peer_country":peer}),
        ));
    }
    if p.enforce && !current_ok {
        return Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Policy would block the current connection.",
        ));
    }
    t.admit(ip, &actor).await?;
    let slot = t
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests())?;
    let account = me.clone();
    if !tokio::task::spawn_blocking(move || {
        let _guard = slot;
        Member::check(Some(&account), &password)
    })
    .await
    .map_err(|_| ApiError::unavailable())?
    {
        return Err(unauth());
    }
    let sessions = t.browsers.lock().await;
    if !sessions
        .get(&cookie(&h).ok_or_else(unauth)?)
        .is_some_and(|b| b.context == context && b.key == actor && b.until > Instant::now())
    {
        return Err(stale());
    }
    t.hub
        .ledger
        .update(|s| {
            ensure!(
                s.geo
                    .as_ref()
                    .is_some_and(|x| x.revision == c.revision && x.authorized(s, &actor))
                    && s.team.users.get(&actor).is_some_and(|u| u.salt == me.salt),
                "operator changed"
            );
            p.record(
                s,
                &actor,
                if p.enforce {
                    "geo_enforce"
                } else {
                    "geo_monitor"
                },
            )
        })
        .map_err(|_| stale())?;
    Ok(Json(json!({"revision":p.revision})))
}

async fn directory(
    State(t): State<Shared>,
    Extension(ip): Extension<IpAddr>,
    h: HeaderMap,
) -> ApiResult<Json<Value>> {
    let (actor, m, context) = t.browser(&h).await?;
    let mut policy = t.firewall.policy(ip).await;
    let state = t.snapshot()?;
    if let Some(p) = &state.geo {
        let db = &t.firewall.database;
        let country = db.lookup(ip);
        policy["geo"] =
            json!({"enforce":p.enforce,"country":country,"allowed":p.permitted(country)});
        if p.authorized(&state, &actor) {
            policy["geo"]["admin"] = json!({
                "available":db.codes,"countries":p.countries,"allow_only":p.allow_only,
                "revision":p.revision,"imported":p.imported,"ipv4":db.ipv4,"ipv6":db.count()-db.ipv4,
                "digest":p.database,"counts":t.firewall.counts()
            });
        }
    }
    let pulse = t.hub.linked_activity.lock().await;
    let presence = t.hub.presence.lock().await;
    let now = Utc::now();
    let busy = state.busy_hosts(now);
    let mut pcs = vec![];
    for (k, d) in &state.team.machines {
        let r = &state.registry[k];
        if r.tenant != m.tenant || d.revoked {
            continue;
        }
        let live = presence
            .get(k)
            .filter(|p| p.until > now && p.rule.is_none() && d.expires > now);
        let occupied = busy.contains(k.as_str());
        pcs.push(json!({"id":k,"name":r.alias,"user":state.team.users[&d.owner].user,"edition":d.edition,"support":r.support_id,"busy":occupied,"personal":live.is_some_and(|p|p.personal),"ready":!occupied && live.is_some_and(|p|p.web),"online":live.is_some()||pulse.get(k).is_some_and(|i|i.elapsed().as_secs()<65&&d.expires>now),"expires":d.expires,"expired":d.expires<=now}));
    }
    let members = |tenant: &str| {
        state
            .team
            .users
            .values()
            .filter(|u| u.tenant == tenant && !u.removed)
            .map(|u| json!({"user":u.user,"role":u.role,"disabled":u.disabled}))
            .collect::<Vec<_>>()
    };
    let mut users = vec![];
    let mut clients = vec![];
    let company = m.role == "admin" && !state.team.clients.contains_key(&m.tenant);
    if m.role == "admin" {
        users = members(&m.tenant);
    }
    if company {
        for (name, c) in &state.team.clients {
            if c.parent == m.tenant && !c.removed {
                clients.push(json!({"tenant":name,"suspended":c.suspended,"users":members(name)}));
            }
        }
    }
    Ok(Json(
        json!({"security":policy,"context":context,"tenant":m.tenant,"user":m.user,"role":m.role,"machines":pcs,"users":users,"company":company,"clients":clients}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    #[serde(default)]
    client: String,
    context: String,
    tenant: String,
    action: String,
    target: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    current: String,
}
async fn manage(
    State(t): State<Shared>,
    Extension(ip): Extension<IpAddr>,
    h: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let (actor, me, context) = t.browser(&h).await?;
    let mut c: Change = strict_request_body(&h, &body)?;
    let stale = || {
        ApiError(
            StatusCode::PRECONDITION_FAILED,
            "Sign-in changed. Review this operation again.",
        )
    };
    if c.tenant != me.tenant || c.context != context {
        return Err(stale());
    }
    let pw = Zeroizing::new(std::mem::take(&mut c.password));
    let old = Zeroizing::new(std::mem::take(&mut c.current));
    let target_tenant = if c.client.is_empty() {
        me.tenant.clone()
    } else {
        c.client.clone()
    };
    let org_action = matches!(
        c.action.as_str(),
        "create_tenant" | "suspend_tenant" | "resume_tenant" | "remove_tenant"
    );
    let allowed = |dir: &team::Directory| {
        if org_action {
            return c.client.is_empty()
                && me.role == "admin"
                && !dir.clients.contains_key(&me.tenant)
                && valid_name(&c.target)
                && (c.action == "create_tenant" || dir.owns(&me.tenant, &c.target));
        }
        c.client.is_empty()
            || (me.role == "admin"
                && dir.owns(&me.tenant, &c.client)
                && dir.active(&c.client)
                && matches!(
                    c.action.as_str(),
                    "add" | "disable" | "enable" | "remove" | "reset"
                ))
    };
    if !allowed(&t.snapshot()?.team) {
        return Err(ApiError::forbidden());
    }
    let userkey = team::id(&target_tenant, &c.target);
    let own = c.action == "change" && userkey == actor;
    if !own && me.role != "admin" {
        return Err(ApiError::forbidden());
    }
    if own {
        t.admit(ip, &actor).await?;
    }
    let mut replacement = None;
    if matches!(
        c.action.as_str(),
        "create_tenant" | "add" | "reset" | "change"
    ) {
        if !valid_name(&c.target) {
            return Err(invalid());
        }
        let slot = t
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::too_many_requests())?;
        let (tenant, user) = if c.action == "create_tenant" {
            (c.target.clone(), c.name.clone())
        } else {
            (target_tenant.clone(), c.target.clone())
        };
        let account = me.clone();
        let role = if c.action == "create_tenant" {
            String::from("admin")
        } else if c.action == "add" {
            c.role.clone()
        } else {
            t.snapshot()?
                .team
                .users
                .get(&userkey)
                .ok_or_else(ApiError::not_found)?
                .role
                .clone()
        };
        replacement = Some(
            tokio::task::spawn_blocking(move || {
                let _guard = slot;
                if own && !Member::check(Some(&account), &old) {
                    return Err(unauth());
                }
                Member::new(&tenant, &user, &role, &pw).map_err(|_| invalid())
            })
            .await
            .map_err(|_| ApiError::unavailable())??,
        );
    }
    // A password derivation above can outlive the browser session. Serialize
    // the final context check and durable commit with logout and login.
    let mut browsers = t.browsers.lock().await;
    if !browsers
        .get(&cookie(&h).ok_or_else(unauth)?)
        .is_some_and(|b| b.context == context && b.key == actor && b.until > Instant::now())
    {
        return Err(stale());
    }
    let (ids, keys, accounts) = t
        .hub
        .ledger
        .update(|s| {
            ensure!(
                s.team
                    .users
                    .get(&actor)
                    .is_some_and(|u| !u.disabled && u.salt == me.salt),
                "expired session"
            );
            ensure!(allowed(&s.team), "scope changed");
            let mut accounts = vec![];
            let mut ids = vec![];
            let mut keys = vec![];
            match c.action.as_str() {
                "create_tenant" => {
                    ensure!(
                        !s.team
                            .users
                            .values()
                            .any(|u| u.tenant.eq_ignore_ascii_case(&c.target)),
                        "tenant exists"
                    );
                    s.team.clients.insert(
                        c.target.clone(),
                        team::ClientTenant {
                            parent: me.tenant.clone(),
                            suspended: false,
                            removed: false,
                            resume: vec![],
                        },
                    );
                    replacement.context("missing admin")?.add(s, &actor)?;
                    s.record(Utc::now(), &actor, "tenant_created", &c.target)?;
                }
                "suspend_tenant" | "resume_tenant" | "remove_tenant" => {
                    let client = s
                        .team
                        .clients
                        .get_mut(&c.target)
                        .context("unknown client")?;
                    let resume = c.action == "resume_tenant";
                    let remove = c.action == "remove_tenant";
                    ensure!(remove || client.suspended == resume, "already applied");
                    for (id, u) in &mut s.team.users {
                        if u.tenant != c.target || u.removed {
                            continue;
                        }
                        if remove {
                            team::retire(u)?;
                        } else if resume {
                            u.disabled = !client.resume.contains(id);
                        } else if !u.disabled {
                            client.resume.push(id.clone());
                            u.disabled = true;
                        }
                        if let Some(r) = s.registry.get_mut(id) {
                            r.disabled = u.disabled;
                        }
                        accounts.push(id.clone());
                    }
                    if resume || remove {
                        client.resume.clear();
                    }
                    client.removed = remove;
                    client.suspended = !resume;
                    (ids, keys) = team::disconnect_users(s, &accounts)?;
                    s.record(Utc::now(), &actor, &c.action, &c.target)?;
                }
                "add" => replacement.context("missing user")?.add(s, &actor)?,
                "rename" | "revoke" => {
                    let key = &c.target;
                    let r = s.registry.get_mut(key).context("unknown machine")?;
                    ensure!(
                        r.tenant == me.tenant && s.team.machines.contains_key(key) && !r.disabled,
                        "denied"
                    );
                    if c.action == "rename" {
                        ensure!(valid_name(&c.name), "invalid name");
                        r.alias = c.name;
                    } else {
                        ids = team::revoke(s, key)?;
                        keys.push(key.clone());
                    }
                    s.record(Utc::now(), &actor, &format!("computer_{}", c.action), key)?;
                }
                "reset" | "disable" | "enable" | "remove" | "change" => {
                    if matches!(c.action.as_str(), "disable" | "remove") {
                        ensure!(
                            s.team.users.iter().any(|(id, u)| id != &userkey
                                && u.tenant == target_tenant
                                && !u.disabled
                                && u.role == "admin"),
                            "keep at least one administrator"
                        );
                    }
                    let u = s.team.users.get_mut(&userkey).context("unknown account")?;
                    ensure!(
                        u.tenant == target_tenant
                            && !u.removed
                            && (if c.action == "change" {
                                own
                            } else {
                                actor != userkey
                            }),
                        "denied"
                    );
                    if c.action == "remove" {
                        team::retire(u)?;
                    } else if let Some(n) = replacement {
                        u.verifier = n.verifier;
                        u.salt = n.salt;
                    } else {
                        u.disabled = c.action == "disable";
                    }
                    if let Some(r) = s.registry.get_mut(&userkey) {
                        r.disabled = u.disabled;
                    }
                    accounts.push(userkey.clone());
                    (ids, keys) = team::disconnect_users(s, &accounts)?;
                    s.record(
                        Utc::now(),
                        &actor,
                        &format!("account_{}", c.action),
                        &userkey,
                    )?;
                }
                _ => anyhow::bail!("unknown action"),
            }
            Ok((ids, keys, accounts))
        })
        .map_err(|_| ApiError::conflict())?;
    browsers.retain(|_, b| !accounts.contains(&b.key));
    drop(browsers);
    t.close(ids, &keys).await;
    Ok(StatusCode::NO_CONTENT)
}
async fn native(
    State(t): State<Shared>,
    mut req: Request<Body>,
    next: Next,
) -> ApiResult<Response> {
    let h = req.headers();
    if h.contains_key(header::ORIGIN)
        || h.contains_key(header::COOKIE)
        || h.contains_key("sec-fetch-site")
        || req.uri().query().is_some()
    {
        return Err(ApiError::forbidden());
    }
    let token = one(h, "authorization")
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|v| valid_pin(v))
        .ok_or_else(unauth)?;
    let key = one(h, "x-aegis-device").ok_or_else(unauth)?.to_owned();
    let s = t.snapshot()?;
    let d = s
        .team
        .machines
        .get(&key)
        .filter(|d| !d.revoked && d.expires > Utc::now() && d.digest == hash(token))
        .ok_or_else(unauth)?;
    let pin = match one(h, "x-aegis-side") {
        Some("host") => key.clone(),
        Some("technician") => d.operator.clone().ok_or_else(ApiError::forbidden)?,
        _ => return Err(unauth()),
    };
    if req.uri().path() == "/v1/team/unlink" && req.method() == axum::http::Method::POST {
        let ids = t
            .hub
            .ledger
            .update(|s| {
                ensure!(
                    s.team
                        .machines
                        .get(&key)
                        .is_some_and(|v| v.digest == d.digest),
                    "already changed"
                );
                let ids = team::revoke(s, &key)?;
                s.record(Utc::now(), &d.owner, "computer_unlinked", &key)?;
                Ok(ids)
            })
            .map_err(|_| ApiError::conflict())?;
        t.close(ids, &[key]).await;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    t.hub
        .linked_activity
        .lock()
        .await
        .insert(key, Instant::now());
    req.extensions_mut().insert(ClientFingerprint(pin));
    Ok(next.run(req).await)
}
async fn web_identity(
    State(t): State<Shared>,
    mut req: Request<Body>,
    next: Next,
) -> ApiResult<Response> {
    let (key, _, _) = t.browser(req.headers()).await?;
    req.extensions_mut().insert(ClientFingerprint(key));
    Ok(next.run(req).await)
}
async fn guard(State(t): State<Shared>, req: Request<Body>, next: Next) -> Response {
    let h = req.headers();
    let url = req.uri().path();
    let native = url == "/team/bind";
    let write = req.method() == axum::http::Method::POST;
    if req.uri().query().is_some()
        || one(h, "host") != t.origin.strip_prefix("https://")
        || (native
            && (h.contains_key("origin")
                || h.contains_key("sec-fetch-site")
                || h.contains_key("cookie")))
        || (!native && write && one(h, "origin") != Some(&t.origin))
        || (url.starts_with("/team/") && one(h, "x-aegis-team") != Some("1"))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut res = next.run(req).await;
    for (k,v) in [("cache-control","no-store"),("x-frame-options","DENY"),("x-content-type-options","nosniff"),("referrer-policy","no-referrer"),("strict-transport-security","max-age=31536000"),("cross-origin-resource-policy","same-origin"),("content-security-policy","default-src 'none'; style-src 'self'; font-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")]{res.headers_mut().insert(k,HeaderValue::from_static(v));}
    res
}
async fn readiness(State(t): State<Shared>) -> ApiResult<&'static str> {
    let s = t.snapshot()?;
    if !s.can_admit() {
        return Err(ApiError::unavailable());
    }
    Ok("ok")
}
pub async fn serve_team(config: ServerConfig, dir: &std::path::Path) -> Result<()> {
    assert_offline_ca_not_deployed(&config)?;
    ensure!(
        config.managed_state_file.is_none()
            && config.quick_guest_tenant.is_none()
            && !config.experimental_managed_relay,
        "Dedicated tenant database required"
    );
    let mut assets = web::Web::load(&config, dir)?;
    Arc::get_mut(&mut assets).context("shared startup")?.team = true;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|g| g.name() == rustls::NamedGroup::X25519MLKEM768);
    ensure!(provider.kx_groups.len() == 1, "Hybrid TLS unavailable");
    let key = Zeroizing::new(private_read(&config.tls_key, 32768)?);
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            load_certificates(&config.tls_cert)?,
            rustls_pemfile::private_key(&mut Cursor::new(key.as_slice()))?
                .context("TLS key missing")?,
        )?;
    let mut hub = Hub::new(Ledger::open(&config.state_file)?);
    ensure!(
        !hub.ledger.snapshot()?.team.users.is_empty(),
        "Create the first tenant with team-create"
    );
    Arc::get_mut(&mut hub)
        .context("shared startup")?
        .web_enabled = true;
    let mut shield = shield::Shield::open(hub.ledger.clone())?;
    shield.database =
        crate::geo::Database::open(&config.state_file, hub.ledger.snapshot()?.geo.as_ref())?;
    let firewall = Arc::new(shield);
    let t = Arc::new(Team {
        firewall: firewall.clone(),
        hub: hub.clone(),
        origin: crate::pki::validate_origin(&config.public_url)?
            .origin()
            .ascii_serialization(),
        browsers: Default::default(),
        throttle: Default::default(),
        slots: Arc::new(Semaphore::new(4)),
    });
    let desk = web::router(hub.clone(), assets)
        .layer(middleware::from_fn_with_state(t.clone(), web_identity));
    let api = broker_routes()
        .route("/v1/hosts/heartbeat/personal", put(heartbeat_personal))
        .route(
            "/v1/team/pulse",
            get(|| async { Json(json!({"online":true})) }),
        )
        .route("/v1/team/unlink", post(|| async { StatusCode::NO_CONTENT }))
        .layer(DefaultBodyLimit::max(2048))
        .layer(middleware::from_fn(headers))
        .layer(middleware::from_fn_with_state(t.clone(), native))
        .with_state(hub.clone());
    let app = Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../../../../web/team/team.html")) }),
        )
        .route(
            "/team.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css")],
                    include_str!("../../../../web/team/team.css"),
                )
            }),
        )
        .route(
            "/team.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript")],
                    include_str!("../../../../web/team/team.js"),
                )
            }),
        )
        .route(
            "/team-400.woff",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "font/woff")],
                    include_bytes!("../../../aegis-web/inter-400.woff").as_slice(),
                )
            }),
        )
        .route(
            "/team-700.woff",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "font/woff")],
                    include_bytes!("../../../aegis-web/inter-700.woff").as_slice(),
                )
            }),
        )
        .route("/livez", get(|| async { "ok" }))
        .route("/healthz", get(readiness))
        .route("/readyz", get(readiness))
        .route("/team/login", post(sign_in))
        .route("/team/bind", post(sign_in))
        .route("/team/logout", post(logout))
        .route("/team/directory", get(directory))
        .route("/team/manage", post(manage))
        .route("/team/geo", post(geo_change))
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn_with_state(t.clone(), guard))
        .with_state(t)
        .merge(api)
        .merge(desk)
        .layer(middleware::from_fn_with_state(firewall, shield::inspect));
    drive(config, hub, app, TlsAcceptor::from(Arc::new(tls))).await
}
