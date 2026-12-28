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
    owned: std::collections::HashSet<String>,
    context: String,
    key: String,
    salt: String,
    until: Instant,
}
pub(super) struct Team {
    edge_enabled: bool,
    federation: Option<identity::Provider>,
    firewall: Arc<shield::Shield>,
    hub: Arc<Hub>,
    origin: String,
    browsers: tokio::sync::RwLock<HashMap<String, Browser>>,
    exports: Arc<tokio::sync::Semaphore>,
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
            .read()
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
    // A qualified identity always uses its own tenant budget. When the
    // bare name resolves uniquely, share that budget across both spellings.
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
    let realm = if !l.tenant.is_empty() {
        l.tenant.as_str()
    } else if candidates.len() == 1 {
        &candidates[0].tenant
    } else {
        ""
    };
    t.admit(ip, &team::id(realm, &l.user)).await?;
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
    // Federated hubs accept password-only enrollment for receiver-only
    // identities. A local password must never issue a technician credential.
    if t.federation.is_some() && !(native && l.edition == "host" && m.role == "host") {
        return Err(ApiError::forbidden());
    }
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
        let pc = s
            .team
            .machines
            .get(&device)
            .filter(|d| !d.revoked && d.digest == hash(&token))
            .ok_or_else(unauth)?;
        let r = &s.registry[&device];
        Ok(Json(json!({"tenant":m.tenant,"token":token.as_str(),"device":device,"support_id":r.support_id,"expires":pc.expires,"name":r.alias})).into_response())
    } else {
        issue(&t, &h, m, key, token, 28800).await
    }
}

fn revoke_owned(s: &mut crate::model::State, b: &Browser, action: &str) -> Result<Vec<String>> {
    let mut ids = Vec::new();
    for id in &b.owned {
        if let Some(v) = s.sessions.get_mut(id) {
            if v.phase.active() && v.web_client && v.technician_key == b.key {
                v.phase = SessionPhase::Revoked;
                v.approved_control = false;
                ids.push(id.clone());
            }
        }
    }
    s.record(Utc::now(), &b.key, action, &b.key)?;
    Ok(ids)
}
async fn issue(
    t: &Team,
    h: &HeaderMap,
    m: Member,
    key: String,
    token: Zeroizing<String>,
    lifetime: u64,
) -> ApiResult<Response> {
    let mut sessions = t.browsers.write().await;
    if sessions.len() >= 4096 {
        return Err(ApiError::too_many_requests());
    }
    let old = cookie(h);
    let ids = t
        .hub
        .ledger
        .update(|s| {
            ensure!(
                s.team
                    .users
                    .get(&key)
                    .is_some_and(|u| !u.disabled && u.salt == m.salt),
                "disabled"
            );
            let ids = if let Some(b) = old.as_ref().and_then(|i| sessions.get(i)) {
                revoke_owned(s, b, "console_replaced")?
            } else {
                vec![]
            };
            s.record(Utc::now(), &key, "console_sign_in", &key)?;
            Ok(ids)
        })
        .map_err(|_| ApiError::unavailable())?;
    if let Some(old) = old {
        sessions.remove(&old);
    }
    sessions.insert(
        hash(&token),
        Browser {
            owned: Default::default(),
            context: fresh_id(),
            key,
            salt: m.salt,
            until: Instant::now() + Duration::from_secs(lifetime),
        },
    );
    drop(sessions);
    t.close(ids, &[]).await;
    let mut res = StatusCode::NO_CONTENT.into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        format!(
            "__Host-aegis={}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={lifetime}",
            token.as_str()
        )
        .parse()
        .map_err(|_| ApiError::unavailable())?,
    );
    Ok(res)
}
// Keep the browser lock through the commit. Logout either sees a committed
// request or prevents it. Never transfer ownership on an idempotent retry.
pub(super) async fn create(
    t: Shared,
    peer: ClientFingerprint,
    h: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Session>)> {
    let mut logins = t.browsers.write().await;
    let b = logins
        .get_mut(&cookie(&h).ok_or_else(unauth)?)
        .filter(|b| b.key == peer.0 && b.until > Instant::now())
        .ok_or_else(unauth)?;
    let (status, session) = create_scoped_session(t.hub.clone(), peer, h, body, true).await?;
    if status == StatusCode::CREATED {
        let snap = t.snapshot()?;
        b.owned.retain(|id| snap.sessions.contains_key(id));
        b.owned.insert(session.id.clone());
    } else if !b.owned.contains(&session.id) {
        return Err(ApiError::not_found());
    }
    Ok((status, session))
}
async fn expire(t: std::sync::Weak<Team>) {
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let Some(t) = t.upgrade() else { return };
        let mut logins = t.browsers.write().await;
        let mut expired = Vec::new();
        logins.retain(|_, b| {
            if b.until <= Instant::now() {
                expired.push(b.clone());
                false
            } else {
                true
            }
        });
        if expired.is_empty() {
            continue;
        }
        let outcome = t.hub.ledger.update(|s| {
            let mut ids = vec![];
            for b in &expired {
                ids.extend(revoke_owned(s, b, "console_expired")?);
            }
            Ok(ids)
        });
        drop(logins);
        match outcome {
            Ok(ids) => t.close(ids, &[]).await,
            Err(_) => {
                t.hub.ledger.stop_writes();
                t.hub.close_all().await;
            }
        }
    }
}
async fn logout(State(t): State<Shared>, h: HeaderMap) -> Response {
    let mut status = StatusCode::NO_CONTENT;
    let all = one(&h, "x-aegis-signout") == Some("all");
    if let Some(c) = cookie(&h) {
        let mut logins = t.browsers.write().await;
        if let Some(b) = logins.remove(&c) {
            let global = all && b.until > Instant::now();
            let outcome = t.hub.ledger.update(|s| {
                if global {
                    let ids = team::end_sessions(s, std::slice::from_ref(&b.key));
                    s.record(Utc::now(), &b.key, "console_sign_out_all", &b.key)?;
                    Ok(ids)
                } else {
                    revoke_owned(s, &b, "console_sign_out")
                }
            });
            if global {
                logins.retain(|_, x| x.key != b.key);
            }
            drop(logins);
            match outcome {
                Ok(ids) => t.close(ids, &[]).await,
                Err(_) => {
                    t.hub.ledger.stop_writes();
                    t.hub.close_all().await;
                    status = StatusCode::SERVICE_UNAVAILABLE;
                }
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
fn version(context: &str, team: &team::Directory, tenant: &str) -> String {
    format!("{}:{}", context, team.revision(tenant))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GeoChange {
    delegate: Option<String>,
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
    if c.context != version(&context, &state.team, &me.tenant) || c.revision != p.revision {
        return Err(stale());
    }
    let password = Zeroizing::new(std::mem::take(&mut c.current));
    c.countries.sort_unstable();
    if let Some(user) = &c.delegate {
        if c.preview
            || !valid_name(user)
            || c.countries != p.countries
            || c.allow_only != p.allow_only
            || c.enforce != p.enforce
        {
            return Err(invalid());
        }
        let id = team::id(&me.tenant, user);
        if id == actor {
            return Err(invalid());
        }
        p.owner = id;
    }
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
    let current_ok = p.permits_ip(ip, peer) && !edge::ambiguous(t.edge_enabled, ip, &h);
    if c.preview {
        let test = db.lookup(c.address.unwrap_or(ip));
        return Ok(Json(
            json!({"country":test,"exempt":crate::geo::internal(c.address.unwrap_or(ip)),"allowed":p.permits_ip(c.address.unwrap_or(ip),test),"peer_exempt":crate::geo::internal(ip)&&current_ok,"peer_allowed":current_ok,"peer_country":peer}),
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
    let sessions = t.browsers.read().await;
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
            if c.delegate.is_some() {
                ensure!(
                    version(&context, &s.team, &me.tenant) == c.context
                        && p.authorized(s, &p.owner)
                        && s.team.federation.as_ref().is_none_or(|f| f.has(&p.owner)),
                    "invalid successor"
                );
                s.record(Utc::now(), &actor, "geo_transfer", &p.owner)?;
                return p.record(s, &actor, "geo_owner_changed");
            }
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

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Page {
    page: usize,
    query: String,
    filter: String,
    saved: Vec<String>,
    admin: bool,
    etag: String,
    cursor: String,
}
async fn directory(
    State(t): State<Shared>,
    Extension(ip): Extension<IpAddr>,
    h: HeaderMap,
) -> ApiResult<Response> {
    listing(t, ip, h, None).await
}
async fn page(
    State(t): State<Shared>,
    Extension(ip): Extension<IpAddr>,
    h: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let p: Page = strict_request_body(&h, &body)?;
    if p.cursor.len() > 64
        || p.etag.len() > 64
        || p.query.len() > 320
        || p.saved.len() > 80
        || p.page > 10000
        || !matches!(
            p.filter.as_str(),
            "" | "Online" | "Ready" | "Offline" | "Expired" | "Busy" | "Saved"
        )
    {
        return Err(invalid());
    }
    listing(t, ip, h, Some(p)).await
}
async fn listing(
    t: Shared,
    ip: IpAddr,
    h: HeaderMap,
    request: Option<Page>,
) -> ApiResult<Response> {
    use sha2::{Digest, Sha256};
    let timer = Instant::now();
    let paged = request.is_some();
    let p = request.unwrap_or_default();
    let (actor, m, context) = t.browser(&h).await?;
    let auth = timer.elapsed();
    let mut policy = t.firewall.policy(ip).await;
    policy["connection"] = json!({"peer":ip.to_canonical(),"internal":crate::geo::internal(ip),"forwarded":shield::has_proxy_headers(&h) || edge::ambiguous(t.edge_enabled,ip,&h),"verified_edge":t.edge_enabled && !crate::geo::internal(ip),"edge_mode":t.edge_enabled});
    let state = t.snapshot()?;
    if m.role == "admin" && !state.team.clients.contains_key(&m.tenant) {
        if let Some(f) = &state.team.federation {
            policy["recovery"] = f.coverage(&state.team, &m.tenant);
        }
    }
    if let Some(p) = &state.geo {
        let db = &t.firewall.database;
        let country = db.lookup(ip);
        policy["geo"] = json!({"enforce":p.enforce,"country":country,"exempt":crate::geo::internal(ip)&&!edge::ambiguous(t.edge_enabled,ip,&h),"allowed":p.permits_ip(ip,country) && !edge::ambiguous(t.edge_enabled,ip,&h)});
        if p.authorized(&state, &actor) {
            policy["geo"]["admin"] = json!({
                "available":db.codes,"countries":p.countries,"allow_only":p.allow_only,
                "revision":p.revision,"imported":p.imported,"ipv4":db.ipv4,"ipv6":db.count()-db.ipv4,
                "digest":p.database,"counts":t.firewall.counts()
            });
        }
    }
    let pulse = t.hub.linked_activity.lock().await.clone();
    let presence = t.hub.presence.lock().await.clone();
    let setup = timer.elapsed();
    let now = Utc::now();
    let busy = state.busy_hosts(now);
    let query = p.query.trim().to_ascii_lowercase();
    let digits: String = query
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    let number = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    let grants = state.team.federation.as_ref().map(|f| f.grants(&actor));
    let saved: std::collections::HashSet<_> = p.saved.iter().map(String::as_str).collect();
    let mut rows = Vec::new();
    let (mut total, mut online_count, mut ready_count, mut busy_count, mut offline_count) =
        (0, 0, 0, 0, 0);
    for (k, d) in &state.team.machines {
        let r = &state.registry[k];
        if r.tenant != m.tenant
            || d.revoked
            || grants
                .as_ref()
                .is_some_and(|ids| !ids.contains(r.support_id.as_str()))
        {
            continue;
        }
        let live = presence
            .get(k)
            .filter(|v| v.until > now && v.rule.is_none() && d.expires > now);
        let occupied = busy.contains(k.as_str());
        let ready = !occupied && live.is_some_and(|v| v.web);
        let online = live.is_some()
            || pulse
                .get(k)
                .is_some_and(|i| i.elapsed().as_secs() < 65 && d.expires > now);
        let rank = if d.expires <= now {
            4
        } else if occupied {
            1
        } else if ready {
            0
        } else if online {
            2
        } else {
            3
        };
        total += 1;
        online_count += i32::from(online);
        ready_count += i32::from(ready);
        busy_count += i32::from(rank == 1);
        offline_count += i32::from(rank == 3);
        if !(match p.filter.as_str() {
            "Online" => online,
            "Saved" => saved.contains(r.support_id.as_str()),
            "" => true,
            f => f == ["Ready", "Busy", "Online", "Offline", "Expired"][rank],
        }) {
            continue;
        }
        let user = &state.team.users[&d.owner].user;
        if !query.is_empty()
            && !(r.alias.to_ascii_lowercase().contains(&query)
                || user.to_ascii_lowercase().contains(&query)
                || (number && r.support_id.contains(&digits)))
        {
            continue;
        }
        rows.push((
            rank,
            r,
            k,
            d,
            user,
            occupied,
            live.is_some_and(|v| v.personal),
            ready,
            online,
        ));
    }
    let scan = timer.elapsed();
    rows.sort_unstable_by(|a, b| {
        (a.0, &a.1.alias, &a.1.support_id).cmp(&(b.0, &b.1.alias, &b.1.support_id))
    });
    let mut stamp = Sha256::new();
    stamp.update(context.as_bytes());
    stamp.update(state.team.revision(&m.tenant).to_be_bytes());
    stamp.update(
        serde_json::to_vec(&(&p.query, &p.filter, &p.saved))
            .map_err(|_| ApiError::unavailable())?,
    );
    for r in &rows {
        stamp.update([r.0 as u8]);
        stamp.update(r.1.support_id.as_bytes());
    }
    let cursor = hex::encode(stamp.finalize());
    let reset = !p.cursor.is_empty() && cursor != p.cursor;
    let sort = timer.elapsed();
    let matches = rows.len();
    let index = if reset {
        0
    } else {
        p.page.min(matches.saturating_sub(1) / 50)
    };
    let pcs:Vec<_>=rows.into_iter().skip(index*50).take(50).map(|(_,r,k,d,user,occupied,personal,ready,online)|
        json!({"id":k,"name":r.alias,"user":user,"edition":d.edition,"support":r.support_id,"busy":occupied,"personal":personal,"ready":ready,"online":online,"expires":d.expires,"expired":d.expires<=now})).collect();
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
    if m.role == "admin" && (!paged || p.admin) {
        users = members(&m.tenant);
    }
    if company && (!paged || p.admin) {
        for (name, c) in &state.team.clients {
            if c.parent == m.tenant && !c.removed {
                clients.push(json!({"tenant":name,"suspended":c.suspended,"users":members(name)}));
            }
        }
    }
    let mut result = json!({"cursor":cursor,"reset":reset,"security":policy,"login":context,"context":version(&context,&state.team,&m.tenant),"tenant":m.tenant,"user":m.user,"role":m.role,"machines":pcs,"users":users,"company":company,"clients":clients,"stats":{"page":index,"total":total,"online":online_count,"ready":ready_count,"busy":busy_count,"offline":offline_count,"matches":matches}});
    if paged {
        let etag = hash(&result.to_string());
        if etag == p.etag {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        result["etag"] = json!(etag);
    }
    let mut response = Json(result).into_response();
    let timings=format!("authorization;dur={:.2}, setup;dur={:.2}, scan;dur={:.2}, sort;dur={:.2}, encode;dur={:.2}",auth.as_secs_f64()*1000.,(setup-auth).as_secs_f64()*1000.,(scan-setup).as_secs_f64()*1000.,(sort-scan).as_secs_f64()*1000.,(timer.elapsed()-sort).as_secs_f64()*1000.);
    if let Ok(v) = HeaderValue::from_str(&timings) {
        response.headers_mut().insert("server-timing", v);
    }
    Ok(response)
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
) -> ApiResult<Response> {
    let (actor, me, context) = t.browser(&h).await?;
    let mut c: Change = strict_request_body(&h, &body)?;
    let stale = || {
        ApiError(
            StatusCode::PRECONDITION_FAILED,
            "Sign-in changed. Review this operation again.",
        )
    };
    if c.tenant != me.tenant || c.context.split_once(':').map(|v| v.0) != Some(context.as_str()) {
        return Err(stale());
    }
    let conflict = || {
        ApiError(
            StatusCode::CONFLICT,
            "Directory changed. Refresh before saving.",
        )
    };
    if c.context != version(&context, &t.snapshot()?.team, &me.tenant) {
        return Err(conflict());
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
    // Renames share the browser map with readers, while excluding logout and all permission changes.
    let mut exclusive = None;
    let mut shared = None;
    let browsers = if c.action == "rename" {
        &**shared.insert(t.browsers.read().await)
    } else {
        &**exclusive.insert(t.browsers.write().await)
    };
    let checked = Instant::now();
    let expires = browsers
        .get(&cookie(&h).ok_or_else(unauth)?)
        .filter(|b| b.context == context && b.key == actor && b.until > Instant::now())
        .map(|b| b.until)
        .ok_or_else(stale)?;
    let (ids, keys, accounts) = t
        .hub
        .ledger
        .update(|s| {
            // A contended writer queue may outlive the initiating session.
            ensure!(Instant::now() < expires, "expired session");
            ensure!(
                s.team
                    .users
                    .get(&actor)
                    .is_some_and(|u| !u.disabled && u.salt == me.salt),
                "expired session"
            );
            ensure!(
                allowed(&s.team) && c.context == version(&context, &s.team, &me.tenant),
                "scope or revision changed"
            );
            if let Some(policy) = &s.geo {
                if matches!(c.action.as_str(), "disable" | "remove" | "reset") {
                    ensure!(policy.owner != userkey, "transfer country policy first");
                }
            }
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
                        r.tenant == me.tenant
                            && s.team.machines.contains_key(key)
                            && !r.disabled
                            && s.team.device_visible(&actor, &r.support_id),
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
            s.team.advance(if org_action {
                &c.target
            } else {
                &target_tenant
            })?;
            if let Some(policy) = &s.team.federation {
                ensure!(
                    s.team.users.iter().any(|(k, u)| u.role == "admin"
                        && !u.disabled
                        && !u.removed
                        && !s.team.clients.contains_key(&u.tenant)
                        && policy.has(k)),
                    "keep a federated administrator"
                );
            }
            if let Some(policy) = &s.team.federation {
                policy.require_recovery(&s.team)?;
            }
            Ok((ids, keys, accounts))
        })
        .map_err(|_| ApiError::conflict())?;
    let elapsed = checked.elapsed();
    if let Some(mut writer) = exclusive {
        writer.retain(|_, b| !accounts.contains(&b.key));
    } else {
        debug_assert!(accounts.is_empty());
    }
    drop(shared);
    t.close(ids, &keys).await;
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(value) =
        HeaderValue::from_str(&format!("commit;dur={:.2}", elapsed.as_secs_f64() * 1000.))
    {
        response.headers_mut().insert("server-timing", value);
    }
    Ok(response)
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
        Some("technician") if t.federation.is_none() => {
            d.operator.clone().ok_or_else(ApiError::forbidden)?
        }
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
                let tenant = s.registry[&key].tenant.clone();
                s.team.advance(&tenant)?;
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
// Only the account desk needs the login-specific controls. Certificate
// listeners retain their existing identity and ownership semantics.
#[derive(Clone)]
pub(super) struct DeskLogin {
    pub(super) context: String,
    pub(super) owned: std::collections::HashSet<String>,
}
async fn web_identity(
    State(t): State<Shared>,
    mut req: Request<Body>,
    next: Next,
) -> ApiResult<Response> {
    let (key, _, context) = t.browser(req.headers()).await?;
    if req.uri().path() == "/web/api/desk" {
        let digest = cookie(req.headers()).ok_or_else(unauth)?;
        let owned = t
            .browsers
            .read()
            .await
            .get(&digest)
            .filter(|b| b.context == context && b.key == key && b.until > Instant::now())
            .ok_or_else(unauth)?
            .owned
            .clone();
        req.extensions_mut().insert(DeskLogin { context, owned });
    }
    if let Some(suffix) = req.uri().path().strip_prefix("/web/api/sessions/") {
        let id = suffix.split('/').next().unwrap_or_default();
        let digest = cookie(req.headers()).ok_or_else(unauth)?;
        if !t
            .browsers
            .read()
            .await
            .get(&digest)
            .is_some_and(|b| b.owned.contains(id))
        {
            return Err(ApiError::not_found());
        }
    }
    req.extensions_mut().insert(t);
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
async fn provider_info(State(t): State<Shared>) -> Json<Value> {
    Json(json!({"federated": t.federation.is_some()}))
}
async fn sso(State(t): State<Shared>, h: HeaderMap, body: Bytes) -> ApiResult<Response> {
    let idp = t.federation.as_ref().ok_or_else(ApiError::forbidden)?;
    let request: identity::Callback = strict_request_body(&h, &body)?;
    if request.start {
        return idp.start(&t.origin).await;
    }
    let permit = t
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests())?;
    let (actor, ttl) = idp.finish(request, &t.origin, &h).await?;
    drop(permit);
    let state = t.snapshot()?;
    let m = state
        .team
        .users
        .get(&actor)
        .filter(|m| !m.disabled && !m.removed && m.role != "host" && state.team.active(&m.tenant))
        .ok_or_else(unauth)?;
    issue(
        &t,
        &h,
        m.clone(),
        actor,
        team::random().map_err(|_| ApiError::unavailable())?,
        ttl,
    )
    .await
}
async fn identity_check(State(t): State<Shared>, h: HeaderMap) -> ApiResult<Json<Value>> {
    let (_, _, login) = t.browser(&h).await?;
    Ok(Json(json!({"login":login})))
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ActivityFilter {
    after: String,
    from: Option<chrono::DateTime<Utc>>,
    until: Option<chrono::DateTime<Utc>>,
}
async fn audit_page(
    State(t): State<Shared>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let req: ActivityFilter = strict_request_body(&headers, &body)?;
    if !(req.after.is_empty() || valid_pin(&req.after))
        || matches!((req.from,req.until),(Some(a),Some(b))if a>=b)
    {
        return Err(invalid());
    }
    let (actor, user, login) = t.browser(&headers).await?;
    let permit = t
        .exports
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "export busy"))?;
    let state = t.snapshot()?;
    let ledger = t.hub.ledger.clone();
    let tenant = user.tenant.clone();
    let (events,next,found)=tokio::task::spawn_blocking(move||{
        let _permit=permit;
        let mut events=vec![];
        let mut next=None;
        let mut last=String::new();
        let found=ledger.audit_window(&state,&req.after,|e|{
            if req.from.is_some_and(|start|e.at<start)||req.until.is_some_and(|end|e.at>=end){return true}
            if user.role!="admin"&&actor!=e.actor{return true}
            let (who,correlation,outcome)=if let Some(scope)=&e.scope {
                if scope.tenant!=user.tenant{return true}
                (scope.user.as_str(),scope.correlation.as_str(),scope.outcome.as_str())
            }else{
                let Some(m)=state.team.users.get(&e.actor).filter(|m|m.tenant==user.tenant) else{return true};
                (m.user.as_str(),&e.hash[..16],"legacy")
            };
            if events.len()==100{next=Some(last.clone());return false}
            last.clone_from(&e.hash);
            events.push(json!({"id":e.hash,"tenant":user.tenant,"at":e.at,"action":e.action,"user":who,"outcome":outcome,"correlation":correlation}));
            true
        })?;
        Ok::<_,anyhow::Error>((events,next,found))
    }).await.map_err(|_|ApiError::unavailable())?.map_err(|_|ApiError::unavailable())?;
    if !found {
        return Err(ApiError::conflict());
    }
    if t.browser(&headers).await?.2 != login {
        return Err(unauth());
    }
    Ok(Json(
        json!({"login":login,"tenant":tenant,"events":events,"next":next}),
    ))
}
async fn activity(State(t): State<Shared>, h: HeaderMap) -> ApiResult<Json<Value>> {
    let (actor, m, login) = t.browser(&h).await?;
    let state = t.snapshot()?;
    let events:Vec<_>=state.audit.iter().rev().filter_map(|e|{
        let who=state.team.users.get(&e.actor)?;
        if who.tenant!=m.tenant || (actor!=e.actor && m.role!="admin"){return None;}
        Some(json!({"at":e.at,"user":who.user,"action":e.action,"id":e.sequence,"correlation":&e.hash.get(..16)}))
    }).take(100).collect();
    Ok(Json(
        json!({"login":login,"tenant":m.tenant,"events":events}),
    ))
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
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            load_certificates(&config.tls_cert)?,
            rustls_pemfile::private_key(&mut Cursor::new(key.as_slice()))?
                .context("TLS key missing")?,
        )?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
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
    let edge = Arc::new(edge::Edge::load()?);
    shield.edge_enabled = edge.enabled();
    let firewall = Arc::new(shield);
    let federation = identity::Provider::load(&hub.ledger.snapshot()?.team)?;

    let t = Arc::new(Team {
        edge_enabled: edge.enabled(),
        federation,
        firewall: firewall.clone(),
        hub: hub.clone(),
        origin: crate::pki::validate_origin(&config.public_url)?
            .origin()
            .ascii_serialization(),
        browsers: Default::default(),
        exports: Arc::new(tokio::sync::Semaphore::new(2)),
        throttle: Default::default(),
        slots: Arc::new(Semaphore::new(4)),
    });
    tokio::spawn(expire(Arc::downgrade(&t)));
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
        .route("/robots.txt", get(|| async { traffic::ROBOTS }))
        .route("/livez", get(|| async { "ok" }))
        .route("/healthz", get(readiness))
        .route("/readyz", get(readiness))
        .route("/team/login", post(sign_in))
        .route("/team/provider", get(provider_info))
        .route("/team/sso", post(sso))
        .route("/team/identity", get(identity_check))
        .route("/team/activity", get(activity).post(audit_page))
        .route("/team/bind", post(sign_in))
        .route("/team/logout", post(logout))
        .route("/team/directory", get(directory).post(page))
        .route("/team/manage", post(manage))
        .route("/team/geo", post(geo_change))
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn_with_state(t.clone(), guard))
        .with_state(t)
        .merge(api)
        .merge(desk)
        // Unmatched paths must not disappear into a nested authentication
        // fallback. Count them consistently in the account firewall.
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(middleware::from_fn_with_state(
            firewall.clone(),
            shield::inspect,
        ))
        .layer(middleware::from_fn_with_state(
            (edge, firewall),
            traffic::observe,
        ));
    drive(config, hub, app, TlsAcceptor::from(Arc::new(tls))).await
}
