"""Browser to desktop compatibility check. Only loopback, generated frames and mock input sinks."""
import asyncio
import hashlib
import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import Mock, patch
from aiohttp import web
from playwright.async_api import async_playwright, expect

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_desktop import FilesUI, Surface, UI
import bulk
import desktop
import exchange
import gestures
import hub


async def wait_for(predicate, task=None):
    for _ in range(600):
        if task and task.done():
            task.result()
            raise RuntimeError("Early desktop disconnect")
        if predicate():
            return
        await asyncio.sleep(.03)
    raise TimeoutError("Expected state was not reached")


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


async def exercise(browser, origin, control, folder):
    peer = desktop.Client(origin)
    await peer.start()
    live = None
    page = await browser.new_page(viewport={"width":1320, "height":850}, accept_downloads=True)
    page.set_default_timeout(14000)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    try:
        me = (await peer.call("desk"))["me"]
        await peer.call("online", "PUT")
        await page.goto(origin+"/assist/")
        await expect(page.locator("#health")).to_have_text("Hub connected")
        await page.fill("#remote", me["support_id"])
        if control:
            await page.check("#clicks")
        await page.click("#request")
        for _ in range(100):
            recent = (await peer.call("desk"))["recent"]
            if recent:
                break
            await asyncio.sleep(.04)
        request = await peer.call("sessions/"+recent[0]["id"])
        surface = Surface()
        ui = UI() if control else FilesUI()
        ui.extended = True
        ui.review_text = Mock()
        ui.clear_review = Mock()
        session = desktop.Session(peer, ui, surface, me, request)
        live = asyncio.create_task(session.run())
        await wait_for(lambda: hasattr(ui, 'code'), live)
        await expect(page.locator("#unlock")).to_be_visible()
        assert "".join((await page.inner_text("#finger")).split()) == session.keys.pin
        await page.check("#match")
        await page.fill("#pass", ui.code)
        await page.click("#unlock button")
        await expect(page.locator("#picture")).to_be_visible()
        await wait_for(lambda: session.v61, live)
        if control:
            await expect(page.locator("#attach")).to_be_hidden()
            await expect(page.locator("#mouse")).to_have_attribute("aria-pressed","true")
            await page.click("#keysToggle")
            with patch.object(gestures, "target", return_value=42), patch.object(gestures, "keyboard") as kb:
                await page.click('button[aria-label="Navigate home"]')
                await wait_for(lambda: kb.called, live)
                assert kb.call_args.kwargs == {"key":"home"}
                await asyncio.sleep(.35)
                await page.fill("#typeText", "Sample 61")
                await page.click("#typeForm button")
                await wait_for(lambda: session.actions.pending, live)
                assert kb.call_count == 1 and ui.review_text.called
                await session.actions.apply(session.actions.pending)
                assert kb.call_args.kwargs == {"text":"Sample 61"}
            await page.click("#hidePad")
            await asyncio.sleep(.32)
            with patch.object(gestures, "drag") as move:
                await page.click("#dragMode")
                rect = await page.locator("#picture").bounding_box()
                y = rect["y"] + .7*rect["height"]
                await page.mouse.move(rect["x"]+.66*rect["width"], y)
                await page.mouse.down()
                await page.mouse.move(rect["x"]+.8*rect["width"], y)
                await page.mouse.up()
                await wait_for(lambda: move.called, live)
                assert move.call_count == 1 and not surface.clicks
            await session.pause()
            await expect(page.locator("#keysToggle")).to_be_hidden()
            await expect(page.locator("#mouse")).to_be_hidden()
            await session.pause()
            await expect(page.locator("#picture")).to_be_visible()
            assert not session.actions.enabled and not session.control
            print("PASS browser to simulated desktop navigation, reviewed text, single drag, revocation")
        else:
            source = folder/"example.bin"
            with source.open("wb") as stream:
                for i in range(17):
                    stream.write(bytes([i])*bulk.BLOCK)
                stream.write(b"tail")
            x = session.files
            await page.set_input_files("#file", source)
            await wait_for(lambda: x.current and x.current.state=="offer", live)
            assert isinstance(x.current, bulk.Large)
            await x.accept(x.current)
            await wait_for(lambda: x.current and x.current.state=="verified", live)
            await session.pause()
            saved = folder/"copy.bin"
            with patch.object(exchange, "choose", return_value=saved):
                await x.pick("save")
                assert sha(saved)==sha(source)
                await x.pick("send")
            await page.click("#transfer button.primary")
            async with page.expect_download() as download:
                await page.get_by_role("link", name="Download copy.bin").click()
            assert sha(await (await download.value).path())==sha(source)
            await wait_for(lambda: x.current is None, live)
            print("PASS both directions between Chromium and desktop, 17 MiB plus tail, saved SHA-256 matched")
        await page.click("#stop")
        await expect(page.locator("#live")).to_be_hidden()
        assert not errors, errors
    except BaseException:
        print("Browser failures", errors, "notice", await page.locator("#toast").text_content())
        if live and live.done():
            live.result()
        raise
    finally:
        if live:
            live.cancel()
            await asyncio.gather(live, return_exceptions=True)
        await page.close()
        await peer.http.close()


async def main():
    if not __debug__:
        raise SystemExit("Enable assertions")
    state = hub.Hub("http://127.0.0.1:0")
    runner = web.AppRunner(state.app())
    await runner.setup()
    try:
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        state.origin = f"http://127.0.0.1:{runner.addresses[0][1]}"
        async with async_playwright() as client:
            browser = await client.chromium.launch(executable_path=os.getenv("AEGIS_CHROMIUM"))
            try:
                with tempfile.TemporaryDirectory() as folder, patch.object(bulk, "cache", return_value=Path(folder)):
                    for control in (True, False):
                        await exercise(browser, state.origin, control, Path(folder))
            finally:
                await browser.close()
    finally:
        await runner.cleanup()


if __name__ == "__main__":
    asyncio.run(main())
