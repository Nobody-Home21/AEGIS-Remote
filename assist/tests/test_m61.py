"""Regression tests for opt-in actions and interrupted receiver checkpoints."""
import hashlib
from collections import deque
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bulk
import exchange
import gestures


class Peer:
    def __init__(self, control=False):
        self.v61 = self.live = True
        self.control = control
        self.paused = False
        self.sent = deque()
        self.request = dict(tenant="Lab", host_key="a"*64, technician_key="b"*64,
                            requested_control=control)
        self.ui = Mock()
        self.ui.visible.return_value = True
        self.ui.bounds.return_value = (400, 300, 600, 500)
        self.desktop = Mock()
        self.desktop.unlocked.return_value = True
        self.size = (1000, 800)
        self.desktop.capture.return_value.size = self.size
        self.ws = SimpleNamespace(closed=False)
        self.files = None if control else exchange.Exchange(self)
        self.seq = 3
        self.frame_time = time.monotonic()
        self.last_click = 0

    async def send(self, data):
        self.sent.append(data)

    async def deliver(self, peer):
        packet = self.sent.popleft()
        if isinstance(packet, bytes):
            assert packet[0] == 3
            packet = dict(type="bytes", id=packet[1:17].hex(), data=packet[17:])
        await peer.files.handle(packet)


class ActionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.s = Peer(True)
        self.a = gestures.Actions(self.s)
        self.a.enabled = True
        self.nav = dict(type="navigate", seq=3, key="left")

    async def check(self, message, status):
        self.a.last_input = self.s.last_click = 0
        self.s.frame_time = time.monotonic()
        await self.a.handle(message)
        self.assertEqual(self.s.sent.pop(), dict(type="input-status", result=status))

    async def test_opt_in_revocation_and_freshness(self):
        with patch.object(gestures, "keyboard") as press, patch.object(gestures, "target", return_value=42):
            for obj, attr, value in [(self.a, "enabled", False), (self.s, "v61", False),
                                     (self.s, "paused", True), (self.s, "files", object()),
                                     (self.s.ws, "closed", True), (self.s, "control", False),
                                     (self.s.ui, "visible", lambda: False),
                                     (self.s.desktop, "unlocked", lambda: False)]:
                with patch.object(obj, attr, value):
                    await self.check(self.nav, "refused")
            with patch.dict(self.s.request, requested_control=False):
                await self.check(self.nav, "refused")
            await self.check(dict(self.nav, key="enter"), "refused")
            await self.check(dict(self.nav, key="left", ctrl=True), "refused")
            await self.check(dict(self.nav, seq=2), "refused")
            self.s.frame_time = time.monotonic()-2
            await self.a.handle(self.nav)
            self.assertEqual(self.s.sent.pop()["result"], "refused")
            press.assert_not_called()
            await self.check(self.nav, "done")
            press.assert_called_once_with(self.s.desktop, self.s.ui, 42, key="left")

    async def test_whole_drag_must_clear_host_controls(self):
        drag = dict(type="drag", seq=3, x=.1, y=.1, toX=.9, toY=.1)
        with patch.object(gestures, "drag") as move:
            for change in (dict(toY=.9), dict(x=float("nan")), dict(toX=1),
                           dict(toX=.101), dict(y=-.1), dict(toY=True)):
                await self.check(dict(drag, **change), "refused")
            move.assert_not_called()
            await self.check(drag, "done")
            path = move.call_args.args[1]
            self.assertEqual((path[0], path[-1], len(path)), ((100, 80), (900, 80), 17))

    async def test_review_can_be_revoked_or_consumed_only_once(self):
        cmd = {"type":"type-request", "seq":3, "text":"Example 4"}
        with patch.object(gestures, "keyboard") as kb, patch.object(gestures, "target", return_value=42):
            for bad in ("", "line\n", "\t", "X"*81, "\0"):
                await self.check(dict(cmd, text=bad), "refused")
            await self.check(cmd, "review")
            old = self.a.pending
            await self.check(self.nav, "refused")
            self.a.clear()
            await self.a.apply(old)
            kb.assert_not_called()
            self.a.last_text = -60
            self.a.enabled = True
            await self.check(cmd, "review")
            new = self.a.pending
            await self.a.apply(old)
            kb.assert_not_called()
            await self.a.apply(new)
            await self.a.apply(new)
            kb.assert_called_once_with(self.s.desktop, self.s.ui, 42, text=cmd["text"])

    def test_wrong_window_never_gets_typing(self):
        d = self.s.desktop
        d.windows = False
        d.x.XKeysymToKeycode.return_value = 38
        d.x.XkbKeycodeToKeysym.return_value = ord("a")
        with patch.object(gestures, "target", return_value=56):
            with self.assertRaises(ValueError):
                gestures.keyboard(d, self.s.ui, 42, text="a")
        d.xt.XTestFakeKeyEvent.assert_not_called()


class TransferTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root/"sample.dat"
        with self.source.open("wb") as stream:
            for i in range(17):
                stream.write(bytes([i])*bulk.BLOCK)
            stream.write(b"end")
        cache = patch.object(bulk, "cache", return_value=self.root)
        cache.start()
        self.addCleanup(cache.stop)

    async def open_pair(self, offset=0):
        a, b = Peer(), Peer()
        self.addAsyncCleanup(a.files.close)
        self.addAsyncCleanup(b.files.close)
        f = bulk.Large(self.source.name, self.source.stat().st_size, "index", source=self.source)
        a.files.track(f)
        await f.prepare(a.files)
        await a.deliver(b)
        self.assertEqual((b.files.current.state, b.files.current.offset), ("offer", offset))
        self.assertFalse(b.sent)
        await b.files.accept(b.files.current)
        self.assertEqual(b.sent[0]["offset"], offset)
        return a, b

    async def advance(self, a, b):
        await b.deliver(a)
        while a.sent:
            await a.deliver(b)

    async def test_restart_resume_save_and_refuse_overwrite(self):
        a, b = await self.open_pair()
        for _ in range(2):
            await self.advance(a, b)
        part = b.files.current.path
        await a.files.close()
        await b.files.close()
        with part.open("ab") as out:
            out.write(b"incomplete")
        a, b = await self.open_pair(2*bulk.BLOCK)
        for _ in range(20):
            if not b.sent:
                break
            await self.advance(a, b)
        self.assertIsNone(a.files.current)
        f = b.files.current
        self.assertEqual(f.state, "verified")
        dest = self.root/"saved.dat"
        bulk.save_verified(f, dest)
        with self.source.open("rb") as src, dest.open("rb") as dst:
            self.assertEqual(hashlib.file_digest(src, "sha256").digest(),
                             hashlib.file_digest(dst, "sha256").digest())
        with self.assertRaises(FileExistsError):
            bulk.save_verified(f, dest)
        f.stream.seek(bulk.BLOCK)
        f.stream.write(b"!")
        failed = self.root/"refused.dat"
        with self.assertRaises(ValueError):
            bulk.save_verified(f, failed)
        self.assertFalse(failed.exists())
        await b.files.cancel(f, discard=True)
        self.assertFalse(part.exists())

    async def test_forged_checkpoint_does_not_send_content(self):
        a, b = await self.open_pair()
        b.sent[0].update(offset=bulk.BLOCK, proof="0"*64)
        await b.deliver(a)
        self.assertIsNone(a.files.current)
        self.assertEqual([packet["type"] for packet in a.sent], ["abort"])

    async def test_changed_file_and_untrusted_metadata(self):
        a, b = await self.open_pair()
        with self.source.open("r+b") as stream:
            stream.write(b"!")
        await b.deliver(a)
        self.assertEqual(a.sent.popleft()["type"], "abort")
        await b.files.close()
        for patch_data in [dict(name="../x"), dict(name="\ud800"), dict(size=bulk.LIMIT+1),
                           dict(size=True), dict(digest="f"*63)]:
            obj = dict(type="bulk-offer", name="doc", size=17*bulk.BLOCK, digest="0"*64, id="1"*32)
            obj.update(patch_data)
            await b.files.handle(obj)
            self.assertEqual(b.sent.pop()["type"], "reject")
        self.assertIsNone(b.files.current)

    def test_resumption_is_scoped_to_identities_and_tenant(self):
        request = Peer().request
        path = bulk.checkpoint(request, "0"*64, 17*bulk.BLOCK)
        for field in ("host_key", "technician_key", "tenant"):
            self.assertNotEqual(path, bulk.checkpoint(dict(request, **{field:"other"}), "0"*64, 17*bulk.BLOCK))
        try:
            path.symlink_to(self.source)
        except OSError:
            self.skipTest("Account cannot create symlinks")
        with self.assertRaises(ValueError):
            bulk.inspect(path, 17*bulk.BLOCK)


if __name__ == "__main__":
    unittest.main()
