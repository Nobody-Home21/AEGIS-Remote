"""AEGIS Assist reference hub. Ephemeral sessions. Local-only unless configured for mutual TLS."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import ipaddress
import json
import logging
import re
import secrets
import sqlite3
import ssl
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from aiohttp import WSMsgType, web
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from journal import Journal

ROOT = Path(__file__).resolve().parent / "web"
ACTOR = web.RequestKey("actor", dict) if hasattr(web, "RequestKey") else "actor"
PENDING = "pending"
APPROVED = "host_approved_transport_only"
OPEN = (PENDING, APPROVED)
MAX_PACKET = 256 * 1024
LOG = logging.getLogger("assist")
ASSETS = {
    "bulk.mjs": "text/javascript",
    "print.mjs": "text/javascript",
    "input.mjs": "text/javascript",
    "pdf.min.mjs": "text/javascript",
    "pdf.worker.min.mjs": "text/javascript",
    "app-180.png": "image/png",
    "app-192.png": "image/png",
    "app-512.png": "image/png",
    "admin.html": "text/html",
    "admin.css": "text/css",
    "admin.mjs": "text/javascript",
    "index.html": "text/html",
    "desk.css": "text/css",
    "app.mjs": "text/javascript",
    "room.mjs": "text/javascript",
    "sound.mjs": "text/javascript",
    "library.mjs": "text/javascript",
    "channel.mjs": "text/javascript",
    "inter-400.woff": "font/woff",
    "inter-700.woff": "font/woff",
    "mark.svg": "image/svg+xml",
    "workspace.svg": "image/svg+xml",
    "app.webmanifest": "application/manifest+json",
}
SECURITY = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(self), microphone=(self), geolocation=(), display-capture=(self)",
}


def now():
    return time.monotonic()


def stamp(after=0):
    return datetime.fromtimestamp(time.time() + after, timezone.utc).isoformat(
        timespec="milliseconds"
    )


def check(condition, error=web.HTTPBadRequest):
    if not condition:
        raise error()


def sha(value):
    return hashlib.sha256(value).hexdigest()


def pin(cert):
    return sha(
        cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


def namesafe(s):
    return isinstance(s, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", s)


def one(req, key, default=None):
    values = req.headers.getall(key, [])
    check(len(values) < 2, web.HTTPForbidden)
    return values[0] if values else default


def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate key")
        result[k] = v
    return result


async def body(req, fields):
    check(one(req, "Content-Type") == "application/json", web.HTTPUnsupportedMediaType)
    try:
        data = json.loads((await req.read()).decode(), object_pairs_hook=unique)
    except (ValueError, UnicodeError, RecursionError):
        raise web.HTTPBadRequest() from None
    check(
        type(data) is dict
        and data.keys() == fields.keys()
        and all(type(data[k]) is t for k, t in fields.items())
    )
    return data


class Hub:
    def __init__(self, origin, registry=None):
        self.origin, self.registry = origin, registry
        self.identities, self.last, self.presence, self.sessions, self.rates = (
            {},
            {},
            {},
            {},
            {},
        )
        self.tickets, self.rooms, self.expiry = {}, {}, {}
        self.closed = {}
        self.journal = Journal(self.registry.parent if self.registry else None)
        self.failed = False
        self.blocked = False

    def registered(self):
        if self.registry is None:
            return self.identities
        try:
            registry = json.loads(
                self.registry.read_text("utf8"), object_pairs_hook=unique
            )
            if type(registry) is not dict or len(registry) > 10000:
                raise ValueError()
            ids = set()
            for key, p in registry.items():
                if (
                    not re.fullmatch("[a-f0-9]{64}", key)
                    or type(p) is not dict
                    or set(p) != {"role", "tenant", "alias", "support_id", "disabled"}
                    or p["role"] not in ("host", "technician", "administrator")
                    or type(p["disabled"]) is not bool
                    or not namesafe(p["alias"])
                    or not namesafe(p["tenant"])
                ):
                    raise ValueError()
                if p["role"] == "host":
                    marker = (p["tenant"], p["support_id"])
                    if not re.fullmatch("[0-9]{16}", p["support_id"]) or marker in ids:
                        raise ValueError()
                    ids.add(marker)
                elif p["support_id"] != "":
                    raise ValueError()
                p.update(
                    fingerprint=key,
                    local=False,
                    registry_disabled=p["disabled"],
                    suspended=False,
                    revision=0,
                )
            self.journal.apply_holds(registry)
            self.identities = registry
            self.blocked = False
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            self.blocked = True
            self.identities = {}
        return self.identities

    def actor(self, req):
        if self.registry:
            tls = req.transport.get_extra_info("ssl_object")
            cert = tls and tls.getpeercert(binary_form=True)
            check(cert, web.HTTPUnauthorized)
            leaf = x509.load_der_x509_certificate(cert)
            check(
                leaf.not_valid_before_utc
                <= datetime.now(timezone.utc)
                < leaf.not_valid_after_utc,
                web.HTTPForbidden,
            )
            f = pin(leaf)
            p = self.registered().get(f)
            check(p and not p["disabled"], web.HTTPForbidden)
            return {**p, "cert_expires": leaf.not_valid_after_utc.timestamp()}
        # This identity exists only on the loopback practice listener. It is never a network login.
        key = one(req, "X-Aegis-Local", "")
        check(re.fullmatch("[0-9a-f]{64}", key), web.HTTPUnauthorized)
        f = sha(bytes.fromhex(key))
        if f not in self.identities:
            check(len(self.identities) < 128, web.HTTPServiceUnavailable)
            self.identities[f] = dict(
                fingerprint=f,
                local=True,
                tenant="Local",
                role="both",
                alias="Desk-" + f[:4].upper(),
                support_id=f"{int(f[:16], 16) % 10**16:016d}",
                disabled=False,
            )
        self.last[f] = now()
        return self.identities[f]

    def active(self, s):
        if self.failed:
            return False
        for k, role in [("host_key", "host"), ("technician_key", "technician")]:
            p = self.identities.get(s[k])
            if (
                not p
                or p["disabled"]
                or p["role"] not in (role, "both")
                or p["tenant"] != s["tenant"]
            ):
                return False
            if role == "host" and p["support_id"] != s["support_id"]:
                return False
        return (
            s["phase"] in OPEN
            and self.expiry[s["id"]] > now()
            and all(
                t > time.time()
                for t in self.rooms.get(s["id"], {}).get("certs", {}).values()
            )
        )

    def audit(self, s, event):
        if self.failed:
            return
        try:
            self.journal.record(s, event)
        except sqlite3.Error:
            self.failed = True
            LOG.error("History storage unavailable. Closing relay sessions.")
            for current in self.sessions.values():
                if current["phase"] in OPEN or current["id"] in self.rooms:
                    self.terminate(current)
            return
        LOG.info(
            "%s tenant=%s session=%s host=%s technician=%s scope=%s",
            event,
            s["tenant"],
            s["id"],
            s["host_key"][:12],
            s["technician_key"][:12],
            "click" if s["requested_control"] else "view",
        )

    def terminate(self, s, phase="revoked"):
        if s["phase"] in OPEN:
            s.update(phase=phase, approved_control=False)
            self.closed[s["id"]] = now()
            self.audit(s, phase)
        for f in [s["host_key"], s["technician_key"]]:
            self.tickets.pop((s["id"], f), None)
        room = self.rooms.pop(s["id"], None)
        if room:
            room["paired"].set()
            for peer in room["peers"].values():
                asyncio.create_task(peer.close(code=1000))

    async def sweep(self):
        next_prune = now() + 3600
        while True:
            await asyncio.sleep(1)
            try:
                self.registered()
            except sqlite3.Error:
                self.failed = True
            if now() >= next_prune:
                try:
                    self.journal.prune()
                except sqlite3.Error:
                    self.failed = True
                    LOG.error("History database unavailable.")
                next_prune = now() + 3600
            for s in list(self.sessions.values()):
                if s["phase"] in OPEN and not self.active(s):
                    self.terminate(
                        s, "expired" if self.expiry[s["id"]] <= now() else "revoked"
                    )
            for i, t in list(self.closed.items()):
                if now() - t > 24 * 3600:
                    self.sessions.pop(i, None)
                    self.closed.pop(i, None)
                    self.expiry.pop(i, None)
            for k, (_, ttl) in list(self.tickets.items()):
                if ttl <= now():
                    self.tickets.pop(k, None)
            for k in list(self.presence):
                if self.presence[k] <= now():
                    self.presence.pop(k, None)
            if not self.registry:
                for f, last in list(self.last.items()):
                    if last < now() - 3600 and not any(
                        f in (s["host_key"], s["technician_key"]) and s["phase"] in OPEN
                        for s in self.sessions.values()
                    ):
                        self.identities.pop(f, None)
                        self.rates.pop(f, None)
                        self.last.pop(f, None)

    async def reports(self, req):
        return web.json_response(self.journal.report(req[ACTOR], self.identities))

    async def worklog(self, req):
        data = await body(req, dict(ticket=str, summary=str, revision=int))
        p = self.actor(req)
        check(p["role"] != "host", web.HTTPForbidden)
        sid = req.match_info["sid"]
        check(re.fullmatch("[0-9a-f]{32}", sid))
        check(0 <= data["revision"] < 2**31)
        for key, limit in [("ticket", 60), ("summary", 400)]:
            value = data[key].strip()
            check(
                len(value) <= limit
                and not re.search(
                    r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u202a-\u202e\u2066-\u2069]",
                    value,
                )
            )
            data[key] = value
        saved = self.journal.save_work(p, sid, data)
        check(saved is not None, web.HTTPNotFound)
        check(saved, web.HTTPConflict)
        return web.json_response({"revision": data["revision"] + 1})

    async def contact(self, req):
        data = await body(req, dict(label=str, team=str, memo=str, revision=int))
        p = self.actor(req)
        check(p["role"] != "host", web.HTTPForbidden)
        check(0 <= data["revision"] < 2**31)
        for name, limit in [("label", 55), ("team", 45), ("memo", 300)]:
            value = data[name].strip()
            check(
                len(value) <= limit
                and not re.search(
                    r"[\x00-\x1f\x7f\ud800-\udfff\u202a-\u202e\u2066-\u2069]", value
                )
            )
            data[name] = value
        sid = req.match_info["support"]
        target = next(
            (
                k
                for k, v in self.identities.items()
                if v["tenant"] == p["tenant"]
                and v["role"] in ("host", "both")
                and v["support_id"] == sid
                and k != p["fingerprint"]
                and not v["disabled"]
            ),
            None,
        )
        check(target and re.fullmatch("[0-9]{16}", sid), web.HTTPNotFound)
        check(self.journal.update(p, target, data), web.HTTPConflict)
        return web.json_response({"revision": data["revision"] + 1})

    async def profile(self, req):
        p = req[ACTOR]
        f = p["fingerprint"]
        devices = []
        if p["role"] != "host":
            tags = self.journal.contacts(p)
            for other in self.identities.values():
                k = other["fingerprint"]
                if (
                    k != f
                    and other["tenant"] == p["tenant"]
                    and other["role"] in ("host", "both")
                    and not other["disabled"]
                ):
                    devices.append(
                        dict(
                            alias=other["alias"],
                            support_id=other["support_id"],
                            online=self.presence.get(k, 0) > now(),
                            **tags.get(k, {}),
                        )
                    )
        records = []
        for s in reversed(self.sessions.values()):
            if s["tenant"] != p["tenant"] or f not in (
                s["technician_key"],
                s["host_key"],
            ):
                continue
            key = s["technician_key"] if f == s["host_key"] else s["host_key"]
            records.append(
                {
                    **s,
                    "peer": self.identities.get(key, {}).get("alias", "Former device"),
                }
            )
            if len(records) >= 60:
                break
        return web.json_response(
            dict(
                me=p,
                policy=self.journal.policy(p["tenant"]),
                devices=devices,
                recent=records,
                reporting=True,
                persistent=self.journal.persisted,
            )
        )

    async def online(self, req):
        p = req[ACTOR]
        check(p["role"] != "technician", web.HTTPForbidden)
        check(not await req.read())
        self.presence[p["fingerprint"]] = now() + 45
        return web.json_response({"online": True})

    async def offline(self, req):
        p = req[ACTOR]
        check(p["role"] != "technician", web.HTTPForbidden)
        check(not await req.read())
        self.presence.pop(p["fingerprint"], None)
        for s in self.sessions.values():
            if s["host_key"] == p["fingerprint"]:
                self.terminate(s)
        return web.json_response({"online": False})

    async def create(self, req):
        p = req[ACTOR]
        f = p["fingerprint"]
        check(p["role"] != "host", web.HTTPForbidden)
        data = await body(req, dict(request_id=str, support_id=str, allow_control=bool))
        check(
            re.fullmatch("[0-9a-f]{32}", data["request_id"])
            and re.fullmatch("[0-9]{16}", data["support_id"])
        )
        policy = self.journal.policy(p["tenant"])
        check(not data["allow_control"] or policy["allow_control"], web.HTTPForbidden)
        hits = self.rates.setdefault(f, deque())
        while hits and hits[0] < now() - 60:
            hits.popleft()
        check(len(hits) < 16, web.HTTPTooManyRequests)
        hits.append(now())
        host = next(
            (
                v
                for v in self.identities.values()
                if v["tenant"] == p["tenant"]
                and v["support_id"] == data["support_id"]
                and v["role"] in ("host", "both")
                and v["fingerprint"] != f
                and not v["disabled"]
            ),
            None,
        )
        check(host, web.HTTPNotFound)
        for s in self.sessions.values():
            if s["technician_key"] == f and s["request_id"] == data["request_id"]:
                check(
                    s["support_id"] == data["support_id"]
                    and s["requested_control"] == data["allow_control"],
                    web.HTTPConflict,
                )
                return web.json_response(s)
        h = host["fingerprint"]
        check(self.presence.get(h, 0) > now(), web.HTTPConflict)
        # An enrolled technician may open independent tabs for up to four distinct hosts.
        active = [s for s in self.sessions.values() if s["phase"] in OPEN]
        check(
            not any(h in (s["host_key"], s["technician_key"]) for s in active),
            web.HTTPConflict,
        )
        check(not any(f == s["host_key"] for s in active), web.HTTPConflict)
        check(
            sum(f == s["technician_key"] for s in active)
            < (policy["max_tabs"] if p["role"] == "technician" else 1),
            web.HTTPConflict,
        )
        check(len(self.sessions) < 10000, web.HTTPServiceUnavailable)
        i = secrets.token_hex(16)
        s = dict(
            id=i,
            request_id=data["request_id"],
            tenant=p["tenant"],
            support_id=data["support_id"],
            host_key=h,
            technician_key=f,
            web_client=True,
            relay_started=False,
            requested_control=data["allow_control"],
            approved_control=False,
            phase=PENDING,
            created_at=stamp(),
            expires_at=stamp(90),
        )
        self.expiry[i] = now() + 90
        self.sessions[i] = s
        self.audit(s, "requested")
        return web.json_response(s, status=201)

    def scoped(self, req):
        s = self.sessions.get(req.match_info["sid"])
        p = req[ACTOR]
        check(
            s
            and s["tenant"] == p["tenant"]
            and p["fingerprint"] in (s["host_key"], s["technician_key"]),
            web.HTTPNotFound,
        )
        if s["phase"] in OPEN and not self.active(s):
            self.terminate(s, "expired")
        return s

    async def session(self, req):
        s = self.scoped(req)
        if req.method == "DELETE":
            self.terminate(s)
        return web.json_response(s)

    async def decide(self, req):
        d = await body(
            req, dict(approve=bool, allow_control=bool, host_identity_sec1=str)
        )
        s = self.scoped(req)
        check(req[ACTOR]["fingerprint"] == s["host_key"], web.HTTPForbidden)
        check(s["phase"] == PENDING, web.HTTPConflict)
        k = d["host_identity_sec1"]
        if not d["approve"]:
            check(not k and not d["allow_control"])
            self.terminate(s, "denied")
        else:
            check(
                d["allow_control"] == s["requested_control"]
                and self.presence.get(s["host_key"], 0) > now(),
                web.HTTPConflict,
            )
            check(re.fullmatch("04[0-9a-f]{192}", k))
            try:
                ec.EllipticCurvePublicKey.from_encoded_point(
                    ec.SECP384R1(), bytes.fromhex(k)
                )
            except ValueError:
                raise web.HTTPBadRequest() from None
            s.update(
                phase=APPROVED,
                approved_control=d["allow_control"],
                attended_public_key=k,
                attended_fingerprint=sha(bytes.fromhex(k))[:20].upper(),
                expires_at=stamp(90),
            )
            self.expiry[s["id"]] = now() + 90
            self.audit(s, "approved")
        return web.json_response(s)

    async def ticket(self, req):
        s = self.scoped(req)
        f = req[ACTOR]["fingerprint"]
        key = (s["id"], f)
        check(
            s["phase"] == APPROVED and not s["relay_started"] and self.active(s),
            web.HTTPForbidden,
        )
        check(
            key not in self.tickets
            and f not in self.rooms.get(s["id"], {}).get("peers", {}),
            web.HTTPConflict,
        )
        check(len(self.tickets) < 256, web.HTTPServiceUnavailable)
        secret = secrets.token_hex(32)
        self.tickets[key] = (secret, now() + 12)
        return web.json_response({"ticket": secret})

    async def stream(self, req):
        sid = req.match_info["sid"]
        s = self.sessions.get(sid)
        check(
            s and s["phase"] == APPROVED and not s["relay_started"] and self.active(s),
            web.HTTPForbidden,
        )
        parts = [
            part.strip() for part in one(req, "Sec-WebSocket-Protocol", "").split(",")
        ]
        check(
            len(parts) == 2
            and parts[0] == "aegis.v58"
            and re.fullmatch("[0-9a-f]{64}", parts[1]),
            web.HTTPForbidden,
        )
        if self.registry:
            f = self.actor(req)["fingerprint"]
        else:
            f = next(
                (
                    k
                    for k in (s["host_key"], s["technician_key"])
                    if secrets.compare_digest(
                        self.tickets.get((sid, k), ("", 0))[0], parts[1]
                    )
                ),
                None,
            )
        key = (sid, f)
        token, deadline = self.tickets.get(key, ("", 0))
        check(
            deadline > now() and secrets.compare_digest(token, parts[1]),
            web.HTTPForbidden,
        )
        self.tickets.pop(key)
        check(sid in self.rooms or len(self.rooms) < 64, web.HTTPServiceUnavailable)
        room = self.rooms.setdefault(sid, dict(peers={}, paired=asyncio.Event()))
        check(f not in room["peers"], web.HTTPForbidden)
        ws = web.WebSocketResponse(
            protocols=("aegis.v58",),
            max_msg_size=MAX_PACKET + 1,
            compress=False,
            timeout=2,
        )
        counted = False
        try:
            await ws.prepare(req)
            if (
                self.rooms.get(sid) is not room
                or not self.active(s)
                or f in room["peers"]
                or s["relay_started"]
            ):
                return ws
            if self.registry:
                room.setdefault("certs", {})[f] = req[ACTOR]["cert_expires"]
            room["peers"][f] = ws
            counted = True
            if len(room["peers"]) == 2:
                room["started"] = now()
                seconds = self.journal.policy(s["tenant"])["max_minutes"] * 60
                self.expiry[sid] = room["started"] + seconds
                s["expires_at"] = stamp(seconds)
                s["relay_started"] = True
                self.audit(s, "paired")
                room["paired"].set()
            await asyncio.wait_for(room["paired"].wait(), 45)
            if not self.active(s) or len(room["peers"]) != 2:
                return ws
            other = room["peers"][
                s["technician_key"] if f == s["host_key"] else s["host_key"]
            ]
            while self.active(s):
                msg = await ws.receive(timeout=45)
                if (
                    msg.type != WSMsgType.BINARY
                    or not msg.data
                    or len(msg.data) > MAX_PACKET
                    or not self.active(s)
                ):
                    break
                await asyncio.wait_for(other.send_bytes(msg.data), 5)
        except (TimeoutError, ConnectionError, RuntimeError):
            pass
        finally:
            if self.rooms.get(sid) is room and (counted or not room["peers"]):
                self.terminate(s)
            await ws.close()
        return ws

    async def overview(self, req):
        actor = req[ACTOR]
        tenant = actor["tenant"]
        devices = [
            dict(
                key=k,
                alias=v["alias"],
                role=v["role"],
                suspended=v["suspended"],
                disabled=v["registry_disabled"],
                revision=v["revision"],
                online=not v["disabled"] and self.presence.get(k, 0) > now(),
            )
            for k, v in self.identities.items()
            if v["tenant"] == tenant
        ]
        active = [
            dict(
                id=s["id"],
                host=s["host_key"],
                tech=s["technician_key"],
                phase=s["phase"],
                requested_control=s["requested_control"],
                paired=s["relay_started"],
                expires=s["expires_at"],
            )
            for s in self.sessions.values()
            if s["tenant"] == tenant and self.active(s)
        ]
        return web.json_response(
            dict(
                tenant=tenant,
                operator=actor["alias"],
                devices=devices,
                active=active,
                policy=self.journal.policy(tenant),
                **self.journal.overview(tenant),
            )
        )

    async def policy(self, req):
        data = await body(
            req, dict(allow_control=bool, max_tabs=int, max_minutes=int, revision=int)
        )
        check(
            1 <= data["max_tabs"] <= 4
            and 5 <= data["max_minutes"] <= 480
            and 0 <= data["revision"] < 2**31
        )
        actor = req[ACTOR]
        check(self.journal.set_policy(actor, data), web.HTTPConflict)
        counts = {}
        for s in self.sessions.values():
            if s["tenant"] != actor["tenant"] or s["phase"] not in OPEN:
                continue
            key = s["technician_key"]
            if (s["requested_control"] and not data["allow_control"]) or counts.get(
                key, 0
            ) >= data["max_tabs"]:
                self.terminate(s)
                continue
            if s["relay_started"]:
                sid = s["id"]
                cutoff = self.rooms[sid]["started"] + data["max_minutes"] * 60
                if cutoff < self.expiry[sid]:
                    self.expiry[sid] = cutoff
                    s["expires_at"] = stamp(cutoff - now())
            if not self.active(s):
                self.terminate(s, "expired")
            else:
                counts[key] = counts.get(key, 0) + 1
        return web.json_response(self.journal.policy(actor["tenant"]))

    async def hold(self, req):
        data = await body(req, dict(suspended=bool, revision=int))
        actor = req[ACTOR]
        key = req.match_info["key"]
        target = self.identities.get(key)
        check(target and target["tenant"] == actor["tenant"], web.HTTPNotFound)
        check(
            target["role"] != "administrator" and not target["registry_disabled"],
            web.HTTPForbidden,
        )
        check(0 <= data["revision"] < 2**31)
        check(self.journal.set_hold(actor, key, data), web.HTTPConflict)
        self.registered()
        if data["suspended"]:
            self.presence.pop(key, None)
            for s in self.sessions.values():
                if s["tenant"] == actor["tenant"] and key in (
                    s["host_key"],
                    s["technician_key"],
                ):
                    self.terminate(s)
        return web.json_response({"revision": data["revision"] + 1})

    async def end_session(self, req):
        actor = req[ACTOR]
        s = self.sessions.get(req.match_info["sid"])
        check(
            s and s["tenant"] == actor["tenant"] and s["phase"] in OPEN,
            web.HTTPNotFound,
        )
        with self.journal.db:
            self.journal.admin_event(actor, "Ended session", s["id"])
        self.terminate(s)
        return web.json_response({"ended": True})

    async def asset(self, req):
        name = req.match_info.get("name") or "index.html"
        admin = req.get(ACTOR, {}).get("role") == "administrator"
        if admin and name == "index.html":
            name = "admin.html"
        check(
            name in ASSETS and (admin or not name.startswith("admin.")),
            web.HTTPNotFound,
        )
        return web.Response(body=(ROOT / name).read_bytes(), content_type=ASSETS[name])

    def app(self):
        @web.middleware
        async def guard(req, handler):
            check(
                one(req, "Host") == urlsplit(self.origin).netloc
                and not req.query_string,
                web.HTTPForbidden,
            )
            api = req.path.startswith("/assist/api/")
            ws = req.path.endswith("/stream")
            check(
                one(
                    req,
                    "Origin",
                    self.origin if req.method in ("GET", "HEAD") and not ws else "",
                )
                == self.origin,
                web.HTTPForbidden,
            )
            check(
                one(req, "Sec-Fetch-Site", "same-origin")
                in (("same-origin",) if api else ("same-origin", "none")),
                web.HTTPForbidden,
            )
            check(not self.failed, web.HTTPServiceUnavailable)
            try:
                if api and not ws:
                    check(one(req, "X-Aegis-Web") == "58", web.HTTPForbidden)
                    if req.can_read_body:
                        await asyncio.wait_for(req.read(), 10)
                    req[ACTOR] = self.actor(req)
                elif self.registry:
                    req[ACTOR] = self.actor(req)
                if api:
                    admin = req.get(ACTOR, {}).get("role") == "administrator"
                    check(
                        admin == req.path.startswith("/assist/api/admin/"),
                        web.HTTPForbidden,
                    )
                reply = await handler(req)
            except asyncio.TimeoutError:
                raise web.HTTPRequestTimeout() from None
            except sqlite3.Error:
                self.failed = True
                for s in self.sessions.values():
                    self.terminate(s)
                raise web.HTTPServiceUnavailable() from None
            if not ws:
                check(not self.failed, web.HTTPServiceUnavailable)
            if not ws:
                reply.headers.update(SECURITY)
                socket_origin = self.origin.replace("http", "ws", 1)
                reply.headers["Content-Security-Policy"] = (
                    f"default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; media-src 'self' blob:; worker-src 'self'; font-src 'self'; connect-src 'self' {socket_origin}; manifest-src 'self'; form-action 'none'; object-src 'none'"
                )
            return reply

        async def lifetime(app):
            task = asyncio.create_task(self.sweep())
            try:
                yield
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                self.journal.close()

        async def stop(app):
            for s in self.sessions.values():
                self.terminate(s)

        app = web.Application(middlewares=[guard], client_max_size=2048)
        app.cleanup_ctx.append(lifetime)
        app.on_shutdown.append(stop)
        base = "/assist/api/"
        sessions = base + "sessions/{sid}"
        app.add_routes(
            [
                web.get("/assist/", self.asset),
                web.get("/assist/{name}", self.asset),
                web.get(base + "admin/overview", self.overview),
                web.put(base + "admin/policy", self.policy),
                web.put(base + "admin/devices/{key}", self.hold),
                web.delete(base + "admin/sessions/{sid}", self.end_session),
                web.get(base + "reports", self.reports),
                web.put(base + "reports/{sid}/work", self.worklog),
                web.put(base + "contacts/{support}", self.contact),
                web.get(base + "desk", self.profile),
                web.put(base + "online", self.online),
                web.put(base + "offline", self.offline),
                web.post(base + "sessions", self.create),
                web.get(sessions, self.session),
                web.delete(sessions, self.session),
                web.post(sessions + "/decision", self.decide),
                web.post(sessions + "/ticket", self.ticket),
                web.get(sessions + "/stream", self.stream),
            ]
        )
        return app


def configuration(args):
    if args.server is None:
        if not 1 <= args.port <= 65535:
            raise ValueError("Choose a port in the range 1 to 65535.")
        return Hub(f"http://127.0.0.1:{args.port}"), "127.0.0.1", args.port, None
    folder = Path(args.server).resolve(strict=True)
    cfg = json.loads((folder / "config.json").read_text(), object_pairs_hook=unique)
    origin = cfg["origin"]
    u = urlsplit(origin)
    if (
        u.scheme != "https"
        or not u.hostname
        or u.username
        or u.password
        or u.path
        or u.query
        or u.fragment
        or origin != "https://" + u.netloc
    ):
        raise ValueError("Set an HTTPS origin with no trailing slash")
    bind = str(ipaddress.ip_address(cfg["bind"]))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(folder / "server.pem", folder / "server-key.pem")
    context.load_verify_locations(cafile=str(folder / "ca.pem"))
    hub = Hub(origin, folder / "devices.json")
    if not hub.registered():
        hub.journal.close()
        raise ValueError("A valid device registry is required")
    return hub, bind, u.port or 443, context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--port", type=int, default=8765, help="Practice port on 127.0.0.1"
    )
    parser.add_argument("--server", help="Isolated mTLS server directory")
    parser.add_argument(
        "--open", action="store_true", help="Open the practice workspace"
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    hub, address, port, tls = configuration(args)
    print(
        f"AEGIS Assist   {hub.origin}/assist/   {'Client certificates required' if tls else 'Local practice only'}",
        flush=True,
    )
    app = hub.app()
    if args.open and not tls:
        import webbrowser

        async def ready(app):
            asyncio.get_running_loop().call_later(
                1, webbrowser.open, hub.origin + "/assist/"
            )

        app.on_startup.append(ready)
    web.run_app(
        app, host=address, port=port, ssl_context=tls, access_log=None, print=None
    )


if __name__ == "__main__":
    main()
