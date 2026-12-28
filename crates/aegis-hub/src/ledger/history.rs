//! Immutable, content-addressed history for the single-writer account Hub.
//! The archive is durable before the main ledger can reference it. A crash
//! before publication leaves an unreferenced file, never a partial segment.
use super::*;
use crate::model::{valid_pin, valid_request_id, AuditEvent, Session, MAX_AUDIT, MAX_SESSIONS};
use std::collections::BTreeMap;

const AUDIT_WATERMARK: usize = MAX_AUDIT * 4 / 5;
const SESSION_WATERMARK: usize = MAX_SESSIONS * 9 / 10;
const RETAIN_RECENT: usize = 256;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Segment {
    previous: Option<String>,
    audit: Vec<AuditEvent>,
    sessions: BTreeMap<String, Session>,
}

fn name(path: &Path, digest: &str) -> Result<PathBuf> {
    ensure!(valid_pin(digest), "invalid history identifier");
    Ok(path.with_file_name(format!("aegis-history-{digest}.json")))
}

fn store(path: &Path, data: &[u8]) -> Result<String> {
    ensure!(data.len() <= MAX_STATE_BYTES, "archive exceeds size limit");
    let digest = hex::encode(Sha256::digest(data));
    let dest = name(path, &digest)?;
    if !dest.try_exists()? {
        let tmp = path.with_file_name(format!(".history-{}.tmp", crate::model::fresh_id()));
        write_private_new(&tmp, data)?;
        let linked = fs::hard_link(&tmp, &dest);
        let _ = fs::remove_file(&tmp);
        linked.context("cannot commit private history segment")?;
    }
    ensure!(
        private_read(&dest, MAX_STATE_BYTES)? == data,
        "history content mismatch"
    );
    #[cfg(unix)]
    File::open(path.parent().context("ledger directory")?)?.sync_all()?;
    Ok(digest)
}

fn key(s: &Session) -> String {
    format!("{}\0{}\0{}", s.tenant, s.technician_key, s.request_id)
}

pub(super) fn load(path: &Path, state: &mut State) -> Result<()> {
    let mut next = state.history.clone();
    let mut seen = HashSet::new();
    let retired = Arc::make_mut(&mut state.retired);
    while let Some(digest) = next {
        ensure!(seen.insert(digest.clone()), "cyclic history");
        let bytes = private_read(&name(path, &digest)?, MAX_STATE_BYTES)
            .context("missing history segment. Restore the matching ledger and history together")?;
        ensure!(
            hex::encode(Sha256::digest(&bytes)) == digest,
            "history checksum mismatch"
        );
        let seg: Segment = strict_json(&bytes)?;
        State::validate_events(&seg.audit, seg.previous.as_deref())?;
        for (id, s) in seg.sessions {
            ensure!(
                id == s.id
                    && valid_request_id(&s.request_id)
                    && valid_request_id(&id)
                    && !s.phase.active()
                    && !s.approved_control,
                "invalid archived session"
            );
            let replay = key(&s);
            ensure!(
                !state.requests.contains_key(&replay)
                    && retired.insert(Sha256::digest(replay.as_bytes()).into()),
                "duplicate retired request"
            );
        }
        next = seg.previous;
    }
    Ok(())
}

pub(super) fn due(s: &State) -> bool {
    !s.team.is_empty()
        && (s.audit.len() >= AUDIT_WATERMARK || s.sessions.len() >= SESSION_WATERMARK)
}

pub(super) fn rotate(path: &Path, s: &mut State) -> Result<()> {
    if !due(s) {
        return Ok(());
    }
    // Preserve the complete request-rate window and every open grant.
    let cutoff = Utc::now() - chrono::Duration::minutes(1);
    let mut closed: Vec<_> = s
        .sessions
        .values()
        .filter(|v| !v.phase.active())
        .map(|v| (v.created_at, v.id.clone()))
        .collect();
    closed.sort_unstable();
    closed.truncate(closed.len().saturating_sub(RETAIN_RECENT));
    closed.retain(|(at, _)| *at < cutoff);
    if s.audit.len() < AUDIT_WATERMARK && closed.is_empty() {
        return Ok(());
    }
    s.validate()?;
    let mut segment = Segment {
        previous: s.history.take(),
        audit: std::mem::take(&mut s.audit),
        sessions: BTreeMap::new(),
    };
    let retired = Arc::make_mut(&mut s.retired);
    for (_, id) in closed {
        let session = s.sessions.remove(&id).context("missing retired session")?;
        let replay = key(&session);
        ensure!(
            s.requests.remove(&replay).as_ref() == Some(&id)
                && retired.insert(Sha256::digest(replay.as_bytes()).into()),
            "invalid retirement"
        );
        segment.sessions.insert(id, session);
    }
    let digest = store(path, &serde_json::to_vec(&segment)?)?;
    s.history = Some(digest.clone());
    s.record(Utc::now(), "hub", "history_checkpoint", &digest)?;
    eprintln!(
        "AEGIS archived {} audit records and {} completed sessions in {digest}",
        segment.audit.len(),
        segment.sessions.len()
    );
    Ok(())
}

pub(super) fn window(
    path: &Path,
    state: &State,
    after: &str,
    mut visit: impl FnMut(&AuditEvent) -> bool,
) -> Result<bool> {
    let mut started = after.is_empty();
    let mut page = |events: &[AuditEvent]| {
        for e in events.iter().rev() {
            if !started {
                started = e.hash == after;
                continue;
            }
            if !visit(e) {
                return true;
            }
        }
        false
    };
    if page(&state.audit) {
        return Ok(true);
    }
    let mut next = state.history.clone();
    let mut seen = std::collections::HashSet::new();
    while let Some(key) = next {
        ensure!(seen.insert(key.clone()), "audit cycle");
        let bytes = private_read(&name(path, &key)?, MAX_STATE_BYTES)?;
        ensure!(
            hex::encode(Sha256::digest(&bytes)) == key,
            "archive digest mismatch"
        );
        let seg: Segment = strict_json(&bytes)?;
        State::validate_events(&seg.audit, seg.previous.as_deref())?;
        if page(&seg.audit) {
            return Ok(true);
        }
        next = seg.previous;
    }
    Ok(started)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        model::{fresh_id, SessionPhase},
        team,
    };

    fn fixture() -> (PathBuf, State, String, String) {
        let dir = std::env::temp_dir().join(format!("aegis-history-test-{}", fresh_id()));
        create_private_dir(&dir).unwrap();
        let mut s = State::default();
        let op = team::id("Demo", "operator");
        team::Member::new("Demo", "operator", "admin", &fresh_id())
            .unwrap()
            .add(&mut s, "fixture")
            .unwrap();
        let (pc, _) = team::bind(
            &mut s,
            &op,
            "host",
            "Fixture",
            &"f".repeat(64),
            "a".repeat(64),
        )
        .unwrap();
        (dir.join("team.json"), s, pc, op)
    }
    fn request(s: &mut State, host: &str, op: &str, n: usize, phase: SessionPhase) -> String {
        let id = format!("{n:032x}");
        let at = Utc::now() - chrono::Duration::minutes(3);
        let entry = Session {
            external: false,
            id: id.clone(),
            request_id: id.clone(),
            tenant: "Demo".into(),
            support_id: s.registry[host].support_id.clone(),
            host_key: host.into(),
            technician_key: op.into(),
            personal: false,
            web_client: true,
            access_id: String::new(),
            relay_started: false,
            requested_control: false,
            approved_control: false,
            attended_public_key: String::new(),
            attended_fingerprint: String::new(),
            phase,
            created_at: at,
            expires_at: at + chrono::Duration::minutes(5),
        };
        let k = key(&entry);
        s.sessions.insert(id.clone(), entry);
        s.requests.insert(k.clone(), id);
        k
    }
    #[test]
    fn full_m62_audit_restart_then_second_rotation_and_restore() {
        let (path, mut s, pc, op) = fixture();
        request(&mut s, &pc, &op, 1, SessionPhase::Pending);
        let now = Utc::now();
        while s.audit.len() < MAX_AUDIT {
            s.record(now, "fixture", "past", "synthetic").unwrap();
        }
        assert!(!s.can_admit());
        write_private_new(&path, &encode_state(&s).unwrap()).unwrap();
        drop(s);
        let first;
        {
            let l = Ledger::open(&path).unwrap();
            let state = l.snapshot().unwrap();
            assert!(state.can_admit());
            assert!(state
                .sessions
                .values()
                .all(|r| r.phase == SessionPhase::Revoked));
            first = name(&path, state.history.as_ref().unwrap()).unwrap();
            l.update(|s| {
                while s.audit.len() < AUDIT_WATERMARK {
                    s.record(now, "fixture", "past2", "synthetic")?;
                }
                Ok(())
            })
            .unwrap();
            assert_ne!(state.history, l.snapshot().unwrap().history);
        }
        let before = fs::read(&path).unwrap();
        let (checked, blocks) = inspect_snapshot(&path).unwrap();
        assert!(checked.history.is_some());
        assert_eq!(blocks, 0);
        assert_eq!(fs::read(&path).unwrap(), before);
        let bytes = fs::read(&first).unwrap();
        let backup = path.with_extension("backup");
        fs::rename(&first, &backup).unwrap();
        assert!(inspect_snapshot(&path).is_err());
        assert!(Ledger::open(&path).is_err());
        write_private_new(&first, b"broken").unwrap();
        assert!(inspect_snapshot(&path).is_err());
        assert!(Ledger::open(&path).is_err());
        fs::remove_file(&first).unwrap();
        fs::rename(&backup, &first).unwrap();
        assert_eq!(fs::read(&first).unwrap(), bytes);
        assert!(Ledger::open(&path).unwrap().snapshot().unwrap().can_admit());
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn full_session_history_preserves_active_sessions_and_retired_ids() {
        let (path, mut s, pc, op) = fixture();
        let oldest = request(&mut s, &pc, &op, 0, SessionPhase::Denied);
        for n in 1..MAX_SESSIONS - 1 {
            request(&mut s, &pc, &op, n, SessionPhase::Revoked);
        }
        let pending = request(&mut s, &pc, &op, MAX_SESSIONS, SessionPhase::Pending);
        rotate(&path, &mut s).unwrap();
        assert_eq!(s.sessions.len(), RETAIN_RECENT + 1);
        assert!(s.sessions[&s.requests[&pending]].phase.active());
        assert!(s.is_retired(&oldest));
        write_private_new(&path, &encode_state(&s).unwrap()).unwrap();
        {
            let l = Ledger::open(&path).unwrap();
            assert!(l.snapshot().unwrap().is_retired(&oldest));
            assert!(l
                .update(|s| {
                    request(s, &pc, &op, 0, SessionPhase::Pending);
                    Ok(())
                })
                .is_err());
            assert!(l.snapshot().unwrap().can_admit());
        }
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn durable_failure_makes_snapshot_unavailable() {
        let (path, s, _, _) = fixture();
        write_private_new(&path, &encode_state(&s).unwrap()).unwrap();
        {
            let l = Ledger::open(&path).unwrap();
            fs::rename(&path, path.with_extension("saved")).unwrap();
            assert!(l
                .update(|s| s.record(Utc::now(), "fixture", "attempt", "save"))
                .is_err());
            assert!(l.snapshot().is_err());
            assert!(l.update(|_| Ok(())).is_err());
        }
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
