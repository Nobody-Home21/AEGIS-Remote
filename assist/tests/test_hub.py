import asyncio
import json
import os
import secrets
import ssl
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from aiohttp import ClientSession, WSServerHandshakeError, web
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    pkcs12,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import desktop
import hub
import provision


class TestHub(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "new"
        self.ca = secrets.token_bytes(32).hex().encode()
        self.pwd = secrets.token_bytes(32).hex().encode()
        import socket

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.origin = provision.init(
            self.root, "127.0.0.1", "127.0.0.1", self.port, self.ca
        )
        self.base = self.origin + "/assist/api/"
        self.actors = {}
        for alias, role, tenant in [
            ("Host", "host", "lab"),
            ("Tech", "technician", "lab"),
            ("Other", "technician", "lab"),
            ("Outside", "technician", "separate"),
            ("Manager", "administrator", "lab"),
            ("Alt", "administrator", "separate"),
        ]:
            folder, f = provision.issue(
                self.root, tenant, role, alias, self.ca, self.pwd
            )
            context = ssl.create_default_context(cafile=str(folder / "ca.pem"))
            key, cert, _ = pkcs12.load_key_and_certificates(
                (folder / "identity.pfx").read_bytes(), self.pwd
            )
            cert_path = Path(self.tmp.name) / "cert.pem"
            key_path = Path(self.tmp.name) / "key.pem"
            cert_path.write_bytes(cert.public_bytes(Encoding.PEM))
            key_path.write_bytes(
                key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
            )
            context.load_cert_chain(cert_path, key_path)
            self.actors[alias] = (f, context)
        self.server = self.root / "server"
        self.h, ip, port, tls = hub.configuration(SimpleNamespace(server=self.server))
        self.runner = web.AppRunner(self.h.app())
        await self.runner.setup()
        self.addAsyncCleanup(self.runner.cleanup)
        await web.TCPSite(self.runner, ip, port, ssl_context=tls).start()
        self.client = ClientSession()
        self.addAsyncCleanup(self.client.close)
        self.id = self.h.identities[self.actors["Host"][0]]["support_id"]
        self.data = {
            "support_id": self.id,
            "allow_control": False,
            "request_id": secrets.token_hex(16),
        }
        await self.api("Host", "online", "PUT")

    async def api(self, alias, path, method="GET", status=200, headers=None, **kwargs):
        h = {"Origin": self.origin, "X-Aegis-Web": "58", **(headers or {})}
        async with self.client.request(
            method, self.base + path, headers=h, ssl=self.actors[alias][1], **kwargs
        ) as r:
            self.assertEqual(r.status, status, (alias, path, await r.text()))
            if status < 300:
                return await r.json()

    async def request_pair(self):
        s = await self.api("Tech", "sessions", "POST", 201, json=self.data)
        path = "sessions/" + s["id"]
        approved = await self.api(
            "Host",
            path + "/decision",
            "POST",
            json=dict(
                approve=True,
                allow_control=False,
                host_identity_sec1=desktop.Keys().public,
            ),
        )
        self.assertEqual(approved["phase"], hub.APPROVED)
        return path

    async def ws(self, alias, path, ticket, origin=None):
        return await self.client.ws_connect(
            self.base + path + "/stream",
            ssl=self.actors[alias][1],
            origin=origin or self.origin,
            protocols=["aegis.v58", ticket],
        )

    async def test_tenant_and_origin(self):
        self.assertEqual(len((await self.api("Tech", "desk"))["devices"]), 1)
        self.assertEqual(len((await self.api("Outside", "desk"))["devices"]), 0)
        await self.api("Outside", "sessions", "POST", 404, json=self.data)
        await self.api(
            "Tech",
            "sessions",
            "POST",
            403,
            json=self.data,
            headers={"Origin": "https://example.invalid"},
        )
        await self.api("Tech", "online", "PUT", 403)
        await self.api("Host", "sessions", "POST", 403, json=self.data)
        await self.api(
            "Tech",
            "sessions",
            "POST",
            400,
            data='{"a":true,"a":false}',
            headers={"Content-Type": "application/json"},
        )
        await self.api("Tech", "desk", status=403, headers={"Host": "attacker.invalid"})

    async def test_mtls_required(self):
        context = ssl.create_default_context(cafile=str(self.server / "ca.pem"))
        loop = asyncio.get_running_loop()
        old = loop.get_exception_handler()

        def expected_error(event_loop, details):
            exc = details.get("exception")
            if isinstance(
                exc, ssl.SSLError
            ) and "PEER_DID_NOT_RETURN_A_CERTIFICATE" in str(exc):
                return
            event_loop.default_exception_handler(details)

        loop.set_exception_handler(expected_error)
        try:
            with self.assertRaises(
                (OSError, asyncio.TimeoutError, desktop.aiohttp.ClientError)
            ):
                async with self.client.get(self.base + "desk", ssl=context, timeout=3):
                    pass
        finally:
            loop.set_exception_handler(old)

    async def test_revocation_and_tickets(self):
        path = await self.request_pair()
        await self.api("Other", path, status=404)
        await self.api("Other", path + "/ticket", "POST", 404)
        ht = (await self.api("Host", path + "/ticket", "POST"))["ticket"]
        tt = (await self.api("Tech", path + "/ticket", "POST"))["ticket"]
        with self.assertRaises(WSServerHandshakeError):
            await self.ws("Tech", path, ht)
        with self.assertRaises(WSServerHandshakeError):
            await self.ws("Host", path, ht, origin="https://evil.invalid")
        a = await self.ws("Host", path, ht)
        with self.assertRaises(WSServerHandshakeError):
            await self.ws("Host", path, ht)
        b = await self.ws("Tech", path, tt)
        try:
            await a.send_bytes(b"opaque")
            self.assertEqual(await b.receive_bytes(timeout=2), b"opaque")
            provision.disable(self.server / "devices.json", self.actors["Tech"][0])
            self.assertIn(
                (await a.receive(timeout=4)).type,
                (desktop.aiohttp.WSMsgType.CLOSE, desktop.aiohttp.WSMsgType.CLOSED),
            )
            await self.api("Tech", "desk", status=403)
            self.assertEqual((await self.api("Host", path))["phase"], "revoked")
        finally:
            await a.close()
            await b.close()

    async def test_expiry_and_bad_registry(self):
        path = await self.request_pair()
        self.h.expiry[path.split("/")[-1]] = hub.now() - 1
        await self.api("Tech", path + "/ticket", "POST", 403)
        self.assertEqual((await self.api("Host", path))["phase"], "expired")
        (self.server / "devices.json").write_text("{}oops")
        await self.api("Host", "desk", status=403)
        self.assertTrue(self.h.blocked)

    async def test_host_client_contract(self):
        client = desktop.Client(self.origin, self.root / "clients" / "lab-host-Host")
        await client.start()
        try:
            self.assertEqual((await client.call("desk"))["me"]["support_id"], self.id)
        finally:
            await client.http.close()

    async def test_report_and_contact_permissions(self):
        data = dict(label="South desk", team="Florida", memo="Lobby device", revision=0)
        target = "contacts/" + self.id
        await self.api("Tech", target, "PUT", json=data)
        await self.api("Tech", target, "PUT", 409, json=data)
        await self.api("Other", target, "PUT", 400, json=dict(data, memo="a\x01b"))
        await self.api("Outside", target, "PUT", 404, json=data)
        await self.api("Host", target, "PUT", 403, json=data)
        self.assertEqual(
            (await self.api("Tech", "desk"))["devices"][0]["label"], "South desk"
        )
        self.assertNotIn("label", (await self.api("Other", "desk"))["devices"][0])
        path = await self.request_pair()
        await self.api("Tech", path, "DELETE")
        for alias in ["Tech", "Host"]:
            report = await self.api(alias, "reports")
            self.assertTrue(report["persistent"])
            self.assertEqual(report["records"][0]["status"], "revoked")
        for alias in ["Other", "Outside"]:
            self.assertEqual((await self.api(alias, "reports"))["records"], [])

    async def test_work_note_scoping_and_conflict(self):
        path = await self.request_pair()
        target = "reports/" + path.split("/")[-1] + "/work"
        doc = dict(ticket="IT-106", summary="Checked the display", revision=0)
        await self.api("Tech", target, "PUT", 404, json=doc)
        await self.api("Tech", path, "DELETE")
        await self.api("Tech", target, "PUT", 400, json=dict(doc, revision=False))
        await self.api("Tech", target, "PUT", 400, json=dict(doc, summary="a\x00b"))
        await self.api("Tech", target, "PUT", 400, json=dict(doc, summary="x" * 401))
        await self.api("Tech", target, "PUT", json=doc)
        await self.api("Tech", target, "PUT", 409, json=doc)
        await self.api("Host", target, "PUT", 403, json=doc)
        for alias in ("Other", "Outside"):
            await self.api(alias, target, "PUT", 404, json=doc)
        self.assertFalse(
            {"summary", "ticket", "revision"}
            & (await self.api("Host", "reports"))["records"][0].keys()
        )
        row = (await self.api("Tech", "reports"))["records"][0]
        self.assertEqual(
            (row["ticket"], row["summary"], row["revision"]),
            ("IT-106", "Checked the display", 1),
        )
        await self.api(
            "Tech", target, "PUT", json=dict(ticket="", summary="", revision=1)
        )
        self.assertEqual(
            (await self.api("Tech", "reports"))["records"][0]["summary"], ""
        )

    async def test_audit_write_failure_disarms_transports(self):
        import sqlite3

        path = await self.request_pair()
        with patch.object(
            self.h.journal,
            "record",
            side_effect=sqlite3.OperationalError("test storage unavailable"),
        ):
            with self.assertLogs("assist", level="ERROR"):
                await self.api("Tech", path, "DELETE", 503)
        self.assertTrue(self.h.failed)
        self.assertFalse(self.h.active(self.h.sessions[path.split("/")[-1]]))
        await self.api("Host", "desk", status=503)

    async def test_multiple_enrolled_hosts(self):
        # Each host owns one active request. A technician may have four different hosts open.
        peers = [self.id]
        for num in range(4):
            alias = "Host" + str(num)
            folder, f = provision.issue(
                self.root, "lab", "host", alias, self.ca, self.pwd
            )
            ctx = ssl.create_default_context(cafile=str(folder / "ca.pem"))
            ctx.load_cert_chain(folder / "client-cert.pem", folder / "client-key.pem")
            self.actors[alias] = (f, ctx)
            await self.api(alias, "online", "PUT")
            peers.append(self.h.identities[f]["support_id"])
        sessions = []
        for support in peers[:4]:
            params = dict(
                self.data, support_id=support, request_id=secrets.token_hex(16)
            )
            sessions.append(
                await self.api("Tech", "sessions", "POST", 201, json=params)
            )
        await self.api("Other", "sessions", "POST", 409, json=self.data)
        fifth = dict(self.data, support_id=peers[-1])
        await self.api("Tech", "sessions", "POST", 409, json=fifth)
        await self.api("Tech", "sessions/" + sessions[0]["id"], "DELETE")
        await self.api("Tech", "sessions", "POST", 201, json=fifth)
        self.assertEqual(len((await self.api("Tech", "reports"))["records"]), 5)

    async def test_admin_scope_and_nonparticipation(self):
        await self.api("Host", "admin/overview", status=403)
        await self.api("Tech", "admin/overview", status=403)
        await self.api("Manager", "desk", status=403)
        await self.api("Manager", "reports", status=403)
        await self.api("Manager", "sessions", "POST", 403, json=self.data)
        path = await self.request_pair()
        await self.api("Manager", path + "/ticket", "POST", 403)
        await self.api("Alt", "admin/" + path, "DELETE", 404)
        snap = await self.api("Manager", "admin/overview")
        self.assertEqual(len(snap["active"]), 1)
        self.assertNotIn("attended_public_key", snap["active"][0])
        self.assertNotIn(self.actors["Outside"][0], json.dumps(snap))
        await self.api("Manager", "admin/" + path, "DELETE")
        self.assertEqual(
            (await self.api("Manager", "admin/overview"))["events"][0]["action"],
            "Ended session",
        )

    async def test_holds_and_registry_precedence(self):
        path = await self.request_pair()
        key = self.actors["Host"][0]
        route = "admin/devices/" + key
        hold = dict(suspended=True, revision=0)
        await self.api("Alt", route, "PUT", 404, json=hold)
        await self.api(
            "Manager",
            "admin/devices/" + self.actors["Manager"][0],
            "PUT",
            403,
            json=hold,
        )
        await self.api("Manager", route, "PUT", json=hold)
        await self.api("Host", "desk", status=403)
        self.assertEqual((await self.api("Tech", path))["phase"], "revoked")
        await self.api("Manager", route, "PUT", 409, json=hold)
        await self.api("Manager", route, "PUT", json=dict(suspended=False, revision=1))
        await self.api("Host", "desk")
        provision.disable(self.server / "devices.json", key)
        await self.api(
            "Manager", route, "PUT", 403, json=dict(suspended=False, revision=2)
        )
        await self.api("Host", "desk", status=403)

    async def test_tenant_policy_and_conflicts(self):
        doc = dict(allow_control=False, revision=0, max_tabs=2, max_minutes=15)
        for bad in (
            dict(max_tabs=True),
            dict(max_minutes=481),
            dict(allow_control=1),
            dict(max_tabs=5),
        ):
            await self.api("Manager", "admin/policy", "PUT", 400, json={**doc, **bad})
        await self.api("Manager", "admin/policy", "PUT", json=doc)
        await self.api("Manager", "admin/policy", "PUT", 409, json=doc)
        self.assertTrue(
            (await self.api("Alt", "admin/overview"))["policy"]["allow_control"]
        )
        await self.api(
            "Tech", "sessions", "POST", 403, json=dict(self.data, allow_control=True)
        )

    async def test_live_timeout_and_disconnect(self):
        path = await self.request_pair()

        async def join(actor):
            ticket = (await self.api(actor, path + "/ticket", "POST"))["ticket"]
            return await self.ws(actor, path, ticket)

        a = await join("Host")
        b = await join("Tech")
        try:
            await a.send_bytes(b"sample")
            self.assertEqual(await b.receive_bytes(timeout=3), b"sample")
            sid = path.split("/")[1]
            self.h.rooms[sid]["started"] -= 301
            await self.api(
                "Manager",
                "admin/policy",
                "PUT",
                json=dict(max_tabs=3, max_minutes=5, allow_control=True, revision=0),
            )
            self.assertEqual((await self.api("Host", path))["phase"], "expired")
            self.assertNotIn(sid, self.h.rooms)
            self.assertIn(
                (await b.receive(timeout=4)).type,
                (desktop.aiohttp.WSMsgType.CLOSE, desktop.aiohttp.WSMsgType.CLOSED),
            )
        finally:
            await a.close()
            await b.close()

    async def test_tighter_policy_closes_extra_request(self):
        await self.request_pair()
        folder, f = provision.issue(
            self.root, "lab", "host", "Extra", self.ca, self.pwd
        )
        ctx = ssl.create_default_context(cafile=str(folder / "ca.pem"))
        ctx.load_cert_chain(folder / "client-cert.pem", folder / "client-key.pem")
        self.actors["Extra"] = (f, ctx)
        await self.api("Extra", "online", "PUT")
        data = dict(
            self.data,
            support_id=self.h.identities[f]["support_id"],
            request_id=secrets.token_hex(16),
        )
        s = await self.api("Tech", "sessions", "POST", 201, json=data)
        await self.api(
            "Manager",
            "admin/policy",
            "PUT",
            json=dict(max_tabs=1, max_minutes=30, allow_control=True, revision=0),
        )
        self.assertEqual(
            (await self.api("Extra", "sessions/" + s["id"]))["phase"], "revoked"
        )


class GuardTests(unittest.TestCase):
    def test_outside_origins(self):
        for origin in [
            "http://192.168.0.1:80",
            "http://127.0.0.1:8765/path",
            "https://hub.test",
        ]:
            with self.assertRaises(ValueError):
                desktop.Client(origin)

    def test_click_constraints(self):
        d = dict(seq=1, x=0.8, y=0.6, button="left")

        def target(age=0.7, **changes):
            return desktop.position(
                dict(d, **changes), 1, age, (1000, 800), (4, 4, 300, 200)
            )

        self.assertEqual(target(), (800, 480, "left"))
        for changes in [
            dict(x=1),
            dict(x=-0.1),
            dict(y=float("nan")),
            dict(button="middle"),
            dict(x=0.15, y=0.1),
            dict(seq=2),
            dict(seq=True),
            dict(x=True),
            dict(age=1.2),
        ]:
            self.assertIsNone(target(**changes))

    def test_linux_lock_state(self):
        d = object.__new__(desktop.Desktop)
        d.windows = False
        d.session = "self"
        with patch.dict(os.environ, {"DISPLAY": ":0"}):
            with patch.object(desktop.subprocess, "run", side_effect=OSError):
                self.assertFalse(d.unlocked())
            for locked in ["yes", "no"]:
                answer = f"LockedHint={locked}\nActive=yes\nType=x11\nUser={os.getuid() if hasattr(os, 'getuid') else 0}\nRemote=no\nDisplay=:0"
                with (
                    patch.object(
                        desktop.subprocess,
                        "run",
                        return_value=SimpleNamespace(stdout=answer),
                    ),
                    patch.object(
                        os,
                        "getuid",
                        return_value=os.getuid() if hasattr(os, "getuid") else 0,
                        create=True,
                    ),
                ):
                    self.assertEqual(d.unlocked(), locked == "no")


if __name__ == "__main__":
    unittest.main()
