"""Single-writer registry of session events and an operator's saved device details."""

import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Journal:
    def __init__(self, folder=None):
        self.persisted = folder is not None
        name = ":memory:"
        if self.persisted:
            name = Path(folder) / "assist-reports.db"
            if name.is_symlink():
                raise ValueError("A real report database is required.")
            if not name.exists():
                os.close(os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
            if not name.is_file() or name.stat().st_nlink != 1:
                raise ValueError("A private report database is required.")
            if os.name != "nt" and (
                name.stat().st_uid != os.getuid() or name.stat().st_mode & 0o077
            ):
                raise ValueError("Report database must be private to the hub account.")
        self.db = sqlite3.connect(name, timeout=0.25)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA synchronous=FULL")
            if self.persisted:
                self.db.execute("PRAGMA locking_mode=EXCLUSIVE")
            self.db.executescript("""
                BEGIN EXCLUSIVE;
                CREATE TABLE IF NOT EXISTS history (
                  id TEXT PRIMARY KEY, tenant TEXT NOT NULL, host TEXT NOT NULL, tech TEXT NOT NULL,
                  support_id TEXT NOT NULL, requested_control INTEGER NOT NULL, created_at TEXT NOT NULL,
                  approved_at TEXT, connected_at TEXT, ended_at TEXT, status TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS hist_host ON history(tenant,host,created_at DESC);
                CREATE INDEX IF NOT EXISTS hist_tech ON history(tenant,tech,created_at DESC);
                CREATE TABLE IF NOT EXISTS worklog (
                  session_id TEXT PRIMARY KEY REFERENCES history(id) ON DELETE CASCADE,
                  ticket TEXT NOT NULL, summary TEXT NOT NULL, revision INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS contacts (
                  tenant TEXT NOT NULL, owner TEXT NOT NULL, target TEXT NOT NULL, label TEXT NOT NULL,
                  team TEXT NOT NULL, memo TEXT NOT NULL, revision INTEGER NOT NULL,
                  PRIMARY KEY (tenant,owner,target)
                );
                CREATE TABLE IF NOT EXISTS tenant_policy(
                  tenant TEXT PRIMARY KEY, allow_control INTEGER NOT NULL CHECK(allow_control IN(0,1)),
                  max_tabs INTEGER NOT NULL CHECK(max_tabs BETWEEN 1 AND 4),
                  max_minutes INTEGER NOT NULL CHECK(max_minutes BETWEEN 5 AND 480), revision INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS holds(tenant TEXT NOT NULL,subject TEXT NOT NULL,suspended INTEGER NOT NULL,
                  revision INTEGER NOT NULL, PRIMARY KEY(tenant,subject));
                CREATE TABLE IF NOT EXISTS admin_events(id INTEGER PRIMARY KEY,tenant TEXT NOT NULL,actor TEXT NOT NULL,
                  action TEXT NOT NULL,subject TEXT NOT NULL,at TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS events_tenant ON admin_events(tenant,id);
                COMMIT;
            """)
            with self.db:
                # Prior sessions never resume after restart. Exclude unknown durations from totals.
                self.db.execute(
                    "UPDATE history SET status='interrupted' WHERE ended_at IS NULL AND status!='interrupted'"
                )
            self.prune()
        except Exception:
            self.db.close()
            raise

    def record(self, s, event):
        with self.db:
            if event == "requested":
                self.db.execute(
                    "INSERT INTO history(id,tenant,host,tech,support_id,requested_control,created_at,status) VALUES(?,?,?,?,?,?,?,?)",
                    (
                        s["id"],
                        s["tenant"],
                        s["host_key"],
                        s["technician_key"],
                        s["support_id"],
                        int(s["requested_control"]),
                        s["created_at"],
                        event,
                    ),
                )
                return
            col = {"approved": "approved_at", "paired": "connected_at"}.get(
                event, "ended_at"
            )
            result = self.db.execute(
                "UPDATE history SET status=?, "
                + col
                + "=? WHERE id=? AND tenant=? AND ended_at IS NULL",
                (event, utc(), s["id"], s["tenant"]),
            )
            if result.rowcount != 1:
                raise sqlite3.IntegrityError("Session history update failed")

    def prune(self):
        cutoff = (
            datetime.now(timezone.utc) - timedelta(days=90 if self.persisted else 1)
        ).isoformat()
        with self.db:
            self.db.execute("DELETE FROM admin_events WHERE at<?", (cutoff,))
            self.db.execute(
                "DELETE FROM history WHERE created_at<? AND (ended_at IS NOT NULL OR status='interrupted')",
                (cutoff,),
            )

    def contacts(self, p):
        out = {}
        for row in self.db.execute(
            "SELECT target,label,team,memo,revision FROM contacts WHERE tenant=? AND owner=?",
            (p["tenant"], p["fingerprint"]),
        ):
            item = dict(row)
            out[item.pop("target")] = item
        return out

    def update(self, p, target, doc):
        args = (p["tenant"], p["fingerprint"], target)
        with self.db:
            old = self.db.execute(
                "SELECT revision FROM contacts WHERE tenant=? AND owner=? AND target=?",
                args,
            ).fetchone()
            rev = old["revision"] if old else 0
            if rev != doc["revision"]:
                return False
            self.db.execute(
                "INSERT OR REPLACE INTO contacts VALUES(?,?,?,?,?,?,?)",
                (*args, doc["label"], doc["team"], doc["memo"], rev + 1),
            )
        return True

    def save_work(self, p, sid, doc):
        # The helper that created a request owns the note. No other principal may read or update it.
        with self.db:
            row = self.db.execute(
                """SELECT COALESCE(w.revision,0) AS revision FROM history h
             LEFT JOIN worklog w ON w.session_id=h.id
             WHERE h.id=? AND h.tenant=? AND h.tech=?
             AND (h.ended_at IS NOT NULL OR h.status='interrupted')""",
                (sid, p["tenant"], p["fingerprint"]),
            ).fetchone()
            if row is None:
                return None
            if row["revision"] != doc["revision"]:
                return False
            self.db.execute(
                "INSERT OR REPLACE INTO worklog VALUES(?,?,?,?)",
                (sid, doc["ticket"], doc["summary"], row["revision"] + 1),
            )
        return True

    def report(self, p, people):
        who = p["fingerprint"]
        results = []
        for row in self.db.execute(
            """SELECT h.*,w.ticket,w.summary,w.revision FROM history h
              LEFT JOIN worklog w ON h.id=w.session_id AND h.tech=?
              WHERE h.tenant=? AND (h.host=? OR h.tech=?)
              ORDER BY h.created_at DESC,h.rowid DESC LIMIT 501""",
            (who, p["tenant"], who, who),
        ):
            data = dict(row)
            host = data.pop("host")
            tech = data.pop("tech")
            partner = tech if who == host else host
            other = people.get(partner, {})
            data["peer"] = (
                other.get("alias", "Former device")
                if p["tenant"] == other.get("tenant")
                else "Former device"
            )
            data["role"] = "Host" if who == host else "Helper"
            if who != tech or (
                not data["ended_at"] and data["status"] != "interrupted"
            ):
                for field in ("ticket", "summary", "revision"):
                    data.pop(field)
            else:
                for field in ("ticket", "summary"):
                    data[field] = data[field] or ""
                data["revision"] = data["revision"] or 0
            data["seconds"] = None
            if data["connected_at"] and data["ended_at"]:
                elapsed = datetime.fromisoformat(
                    data["ended_at"]
                ) - datetime.fromisoformat(data["connected_at"])
                data["seconds"] = max(0, int(elapsed.total_seconds()))
            results.append(data)
        return {
            "records": results[:500],
            "limited": len(results) > 500,
            "persistent": self.persisted,
        }

    def close(self):
        self.db.close()

    def policy(self, tenant):
        row = self.db.execute(
            "SELECT allow_control,max_tabs,max_minutes,revision FROM tenant_policy WHERE tenant=?",
            (tenant,),
        ).fetchone()
        if row is None:
            return dict(allow_control=True, max_tabs=4, max_minutes=240, revision=0)
        return {**row, "allow_control": bool(row["allow_control"])}

    def admin_event(self, p, action, subject):
        self.db.execute(
            "INSERT INTO admin_events(tenant,actor,action,subject,at) VALUES(?,?,?,?,?)",
            (p["tenant"], p["fingerprint"], action, subject, utc()),
        )

    def set_policy(self, p, data):
        with self.db:
            revision = self.policy(p["tenant"])["revision"]
            if revision != data["revision"]:
                return False
            self.db.execute(
                "INSERT OR REPLACE INTO tenant_policy VALUES(?,?,?,?,?)",
                (
                    p["tenant"],
                    data["allow_control"],
                    data["max_tabs"],
                    data["max_minutes"],
                    revision + 1,
                ),
            )
            scope = "Click requests allowed" if data["allow_control"] else "View only"
            self.admin_event(
                p,
                "Policy updated",
                f"{scope} · {data['max_tabs']} tabs · {data['max_minutes']} min",
            )
        return True

    def apply_holds(self, registry):
        for tenant, key, held, revision in self.db.execute(
            "SELECT tenant,subject,suspended,revision FROM holds"
        ):
            rec = registry.get(key)
            if rec and tenant == rec["tenant"]:
                rec.update(
                    suspended=bool(held),
                    revision=revision,
                    disabled=bool(held or rec["disabled"]),
                )

    def set_hold(self, p, subject, data):
        with self.db:
            key = (p["tenant"], subject)
            row = self.db.execute(
                "SELECT revision FROM holds WHERE tenant=? AND subject=?", key
            ).fetchone()
            if (row[0] if row else 0) != data["revision"]:
                return False
            self.db.execute(
                "INSERT OR REPLACE INTO holds VALUES(?,?,?,?)",
                (*key, data["suspended"], data["revision"] + 1),
            )
            self.admin_event(
                p, "Suspended" if data["suspended"] else "Restored", subject
            )
        return True

    def overview(self, tenant):
        history = self.db.execute(
            "SELECT host,tech,requested_control,created_at,status FROM history WHERE tenant=? ORDER BY created_at DESC LIMIT 100",
            (tenant,),
        )
        events = self.db.execute(
            "SELECT actor,action,subject,at FROM admin_events WHERE tenant=? ORDER BY id DESC LIMIT 100",
            (tenant,),
        )
        return dict(
            history=[dict(row) for row in history], events=[dict(row) for row in events]
        )
