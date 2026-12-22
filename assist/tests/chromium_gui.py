"""Playwright acceptance with ephemeral identities and a generated screen. Optional AEGIS_TEST_RUST_HUB and AEGIS_TEST_WEB."""

import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

if not __debug__:
    raise SystemExit("Do not disable test assertions.")
hub = os.environ.get("AEGIS_TEST_RUST_HUB")
assets = os.environ.get("AEGIS_TEST_WEB")
if assets and not hub:
    raise SystemExit("Provide the native hub for the technician client test.")
src = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
    root = Path(tmp) / "lab"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    domain = f"https://127.0.0.1:{port}"
    tls = {}
    if hub:

        def call(verb, *params):
            subprocess.run(
                [hub, verb, "-dir", str(root), "-tenant", "Browser", *params],
                check=True,
                stdout=subprocess.DEVNULL,
            )

        call("bootstrap", "-server-name", "127.0.0.1")
        cfg = root / "server" / "server.json"
        data = json.loads(cfg.read_bytes())
        data.update(listen=f"127.0.0.1:{port}", public_url=domain)
        cfg.write_text(json.dumps(data))
        for role in ["host", "technician"]:
            call("enroll", "-role", role, "-alias", role)
            folder = root / "clients" / f"Browser-{role}-{role}"
            tls[role] = dict(
                certPath=folder / "client-cert.pem", keyPath=folder / "client-key.pem"
            )
        shutil.move(str(root / "pki"), str(Path(tmp) / "authority"))
        cmd = [hub, "serve-web" if assets else "serve-assist", "-config", str(cfg)]
        if assets:
            cmd += ["-assets"]
            wrong = Path(tmp) / "bad"
            wrong.mkdir()
            for f in ["codec_bg.wasm", "codec.js"]:
                shutil.copy2(Path(assets) / f, wrong / f)
            with (wrong / "codec.js").open("ab") as out:
                out.write(b"\n")
            err = subprocess.run(cmd + [str(wrong)], capture_output=True, timeout=20)
            assert err.returncode and b"Web asset digest mismatch" in err.stderr, (
                err.stderr
            )
            print("PASS changed JavaScript refused")
            cmd.append(assets)
    else:
        sys.path.insert(0, str(src))
        import provision

        ca = secrets.token_hex(24).encode()
        pwd = secrets.token_hex(24)
        provision.init(root, "127.0.0.1", "127.0.0.1", port, ca)
        for role in ("host", "technician", "administrator"):
            folder, _ = provision.issue(root, "Browser", role, role, ca, pwd.encode())
            tls[role] = dict(pfxPath=folder / "identity.pfx", passphrase=pwd)
        cmd = [
            sys.executable,
            "-B",
            str(src / "hub.py"),
            "--server",
            str(root / "server"),
        ]
    process = subprocess.Popen(cmd)
    stack.callback(process.wait, 8)
    stack.callback(process.terminate)
    with sync_playwright() as pw:
        br = pw.chromium.launch(executable_path=os.environ.get("AEGIS_CHROMIUM"))
        errors = []

        def desk(role):
            ctx = br.new_context(
                client_certificates=[dict(origin=domain, **tls[role])],
                ignore_https_errors=True,
                viewport=dict(width=1340, height=900),
            )
            p = ctx.new_page()
            p.set_default_timeout(10000)
            p.on("pageerror", lambda e: errors.append(str(e)))
            if assets:
                hits = []
                p.on(
                    "response", lambda r: hits.append((r.url.split("/")[-1], r.status))
                )
                res = p.goto(domain + "/web/")
                if role == "host":
                    assert res.status == 403
                else:
                    assert res.status == 200
                    expect(p.locator("#alias")).to_have_text(
                        "technician", timeout=12000
                    )
                    assert ("codec_bg.wasm", 200) in hits and ("codec.js", 200) in hits
                return p
            res = p.goto(domain + "/assist/")
            assert res.ok, p.locator("body").inner_text()[:250]
            if role != "administrator":
                expect(p.locator("#health")).to_have_text(
                    "Hub connected", timeout=12000
                )
            return p

        try:
            a = desk("host")
            b = desk("technician")
            if assets:
                assert not errors, errors
                print("PASS host refused, technician admitted and WASM loaded")
                sys.exit(0)
            b.fill("#remote", a.inner_text("#myid"))
            b.click("#request")
            a.click("#approve")
            expect(a.locator("#displayCode")).to_be_visible()
            expect(b.locator("#unlock")).to_be_visible()
            assert a.inner_text("#finger") == b.inner_text("#finger")
            b.check("#match")
            b.fill("#pass", a.inner_text("#secret"))
            b.locator("#unlock").evaluate("e=>e.requestSubmit()")
            expect(a.locator("#live")).to_be_visible(timeout=10000)
            expect(b.locator("#live")).to_be_visible()
            b.fill("#message", "Chromium synthetic test")
            b.locator("#talk").evaluate("e=>e.requestSubmit()")
            expect(a.locator("#messages")).to_contain_text("Chromium synthetic test")
            a.evaluate("""() => {Object.defineProperty(navigator.mediaDevices,'getDisplayMedia',{value:async()=>{
              const canvas=document.createElement('canvas');canvas.width=864;canvas.height=540;
              const ctx=canvas.getContext('2d');const stream=canvas.captureStream(4);
              setInterval(()=>{ctx.fillStyle='#2650a3';ctx.fillRect(0,0,864,540);ctx.fillStyle='#fff';ctx.fillText(Date.now(),200,200)},180);
              return stream},configurable:true})}""")
            a.click("#share")
            expect(b.locator("#picture")).to_be_visible(timeout=8000)
            expect(b.locator("#picture")).to_have_js_property("width", 864)
            a.click("#pause")
            expect(b.locator("#picture")).to_be_hidden()
            if hub:
                b.click("#stop")
            else:
                admin = desk("administrator")
                expect(admin.locator("#ongoing")).to_have_text("1")
                if os.environ.get("AEGIS_ADMIN_SCREENSHOT"):
                    admin.screenshot(
                        path=os.environ["AEGIS_ADMIN_SCREENSHOT"], full_page=True
                    )
                admin.set_viewport_size({"width": 390, "height": 844})
                assert admin.evaluate(
                    "document.documentElement.scrollWidth<=window.innerWidth"
                )
                admin.set_viewport_size({"width": 1340, "height": 900})
                admin.locator("#active button").click()
                admin.click("#apply")
                expect(admin.locator("#audit")).to_contain_text("Ended session")
                expect(admin.locator("#ongoing")).to_have_text("0")
                admin.fill("#minutes", "25")
                admin.fill("#tabs", "2")
                admin.uncheck("#control")
                admin.click("#save")
                admin.click("#apply")
                expect(admin.locator("#audit")).to_contain_text("Policy updated")
                admin.reload()
                expect(admin.locator("#tabs")).to_have_value("2")
                expect(admin.locator("#minutes")).to_have_value("25")
                expect(admin.locator("#control")).not_to_be_checked()
                admin.fill("#search", "host")
                admin.get_by_role("button", name="Suspend", exact=True).click()
                admin.click("#apply")
                expect(admin.locator("#audit")).to_contain_text("Suspended")
                admin.get_by_role("button", name="Restore", exact=True).click()
                admin.click("#apply")
                expect(admin.locator("#audit")).to_contain_text("Restored")
                admin.click("#historyTab")
                expect(admin.locator("#audit")).to_contain_text("technician")
                print(
                    "PASS narrow layout, forced termination, policy reload, suspend, restore and history"
                )
            expect(a.locator("#live")).to_be_hidden(timeout=8000)
            expect(b.locator("#live")).to_be_hidden(timeout=8000)
            assert not errors, errors
            print(
                "PASS Chromium mTLS, consent, verified pairing, chat, synthetic frames, pause and disconnect"
            )
        finally:
            br.close()
