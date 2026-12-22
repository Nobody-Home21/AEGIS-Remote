"""Persistence, operator isolation, session recovery and monitor mapping."""

import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import desktop
from displays import parse_xrandr
from journal import Journal, utc
from PIL import Image


class Records(unittest.TestCase):
    def test_admin_persistence_and_transaction_rollback(self):
        import sqlite3

        actor = dict(tenant="lab", fingerprint="a")
        with tempfile.TemporaryDirectory() as tmp:
            j = Journal(tmp)
            try:
                self.assertTrue(
                    j.set_policy(
                        actor,
                        dict(
                            allow_control=False, max_tabs=2, max_minutes=28, revision=0
                        ),
                    )
                )
                self.assertTrue(
                    j.set_hold(actor, "guest", dict(suspended=True, revision=0))
                )
            finally:
                j.close()
            j = Journal(tmp)
            try:
                self.assertFalse(j.policy("lab")["allow_control"])
                self.assertTrue(j.policy("other")["allow_control"])
                people = {"guest": dict(tenant="lab", disabled=False)}
                j.apply_holds(people)
                self.assertTrue(people["guest"]["disabled"])
                with patch.object(
                    j, "admin_event", side_effect=sqlite3.OperationalError("No writes")
                ):
                    with self.assertRaises(sqlite3.OperationalError):
                        j.set_policy(
                            actor,
                            dict(
                                allow_control=True,
                                max_tabs=4,
                                max_minutes=200,
                                revision=1,
                            ),
                        )
                self.assertEqual(j.policy("lab")["max_minutes"], 28)
            finally:
                j.close()

    def test_persistence_and_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            tech = dict(fingerprint="tech", tenant="lab")
            host = dict(fingerprint="host", tenant="lab")
            people = {
                "host": dict(alias="Reception", tenant="lab"),
                "tech": dict(alias="IT", tenant="lab"),
            }
            s = dict(
                id="1",
                host_key="host",
                technician_key="tech",
                tenant="lab",
                support_id="0" * 16,
                requested_control=False,
                created_at=utc(),
            )
            record = dict(
                label="Workstation", team="East", memo="Printer queue", revision=0
            )
            j = Journal(tmp)
            try:
                for step in ("requested", "approved", "paired", "revoked"):
                    j.record(s, step)
                j.record(dict(s, id="2"), "requested")
                self.assertTrue(
                    j.save_work(
                        tech,
                        "1",
                        dict(
                            ticket="HD-801", summary="Printer reconnected", revision=0
                        ),
                    )
                )
                self.assertTrue(j.update(tech, "host", record))
                self.assertFalse(j.update(tech, "host", record))
                self.assertEqual(j.contacts(host), {})
                self.assertEqual(
                    j.report(dict(tech, tenant="outside"), people)["records"], []
                )
                self.assertEqual(
                    j.report(dict(tech, fingerprint="other"), people)["records"], []
                )
                if os.name != "nt":
                    with self.assertRaises(Exception) as cm:
                        Journal(tmp)
                    self.assertIn("locked", str(cm.exception))
            finally:
                j.close()
            k = Journal(tmp)
            try:
                rows = k.report(tech, people)["records"]
                self.assertEqual(rows[0]["status"], "interrupted")
                self.assertIsNone(rows[0]["seconds"])
                self.assertEqual(rows[1]["peer"], "Reception")
                self.assertIsNotNone(rows[1]["seconds"])
                self.assertEqual(k.report(host, people)["records"][1]["peer"], "IT")
                self.assertEqual(k.contacts(tech)["host"]["team"], "East")
                self.assertEqual(rows[1]["ticket"], "HD-801")
                with k.db:
                    k.db.execute(
                        "UPDATE history SET created_at='2020-01-01' WHERE id='1'"
                    )
                k.prune()
                self.assertEqual(
                    k.db.execute("SELECT count(*) FROM worklog").fetchone()[0], 0
                )
            finally:
                k.close()

    def test_display_regions_and_coordinate_offset(self):
        regions = parse_xrandr(
            "Monitors: 2\n 0: +*Main 1920/500x1080/240+0+0  Main\n 1: +Left 1440/380x900/200-1440+0  Left"
        )
        self.assertEqual(regions[0].bbox, (0, 0, 1920, 1080))
        self.assertEqual(regions[1].bbox, (-1440, 0, 0, 900))
        desktop_host = object.__new__(desktop.Desktop)
        desktop_host.region = regions[1]
        desktop_host.windows = True

        class Device:
            def __init__(self):
                self.calls = []

            def SetCursorPos(self, x, y):
                self.calls.append((x, y))
                return True

            def mouse_event(self, *args):
                self.calls.append(args)

        desktop_host.user = Device()
        desktop_host.click(40, 30, "up")
        self.assertEqual(desktop_host.user.calls[0], (-1400, 30))
        self.assertEqual(desktop_host.user.calls[1][:4], (0x800, 0, 0, 120))
        with patch.object(desktop, "enumerate_regions", return_value=[regions[0]]):
            with self.assertRaises(ValueError):
                desktop_host.capture()

    def test_actual_4k_encoding(self):
        img = Image.effect_noise((3840, 2160), 12).convert("RGB")
        w, h, encoded = desktop.jpeg(img, "ultra")
        self.assertEqual((w, h), (3840, 2160))
        self.assertLessEqual(len(encoded), 2097152)
        packets = list(desktop.picture_packets(1, w, h, encoded))
        self.assertGreater(len(packets), 1)
        raw = bytearray()
        for packet in packets:
            self.assertEqual(
                struct.unpack(">BIHHII", packet[:17]),
                (4, 1, w, h, len(encoded), len(raw)),
            )
            raw.extend(packet[17:])
        self.assertEqual(raw, encoded)

    def test_4k_busy_scene_adapts(self):
        w, h, b = desktop.jpeg(Image.effect_noise((3840, 2160), 35), "ultra")
        self.assertLessEqual(w * h, 3840 * 2160)
        self.assertGreaterEqual(w, 1920)
        self.assertLessEqual(len(b), 2097152)
