"""Exercise only a disposable, local Hub built from the supplied Linux kit.
Set AEGIS_EXPIRY_CLOCK=1 to wait the entire ten minutes and verify automatic expiry.
"""
import http.client
import json
import os
import ssl
import tempfile
import time
from pathlib import Path
import m66_accounts as h


def check(tmp):
    root = tmp / "hub"
    h.fresh(root)
    ledger = root / "team.json"
    tls = ssl.create_default_context(cafile=str(h.ca))

    def login(source, valid=True, path="/team/login"):
        conn = http.client.HTTPSConnection(
            "127.0.0.1", h.port, context=tls, timeout=12, source_address=(source, 0)
        )
        try:
            body = {"user": "owner", "password": h.adminpwd if valid else "incorrect"}
            conn.request("POST", path, json.dumps(body), {
                "Content-Type": "application/json", "X-Aegis-Team": "1", "Origin": h.url,
                "X-Forwarded-For": "192.0.2.81"
            })
            r = conn.getresponse()
            raw = r.read()
            wait = int(r.getheader("Retry-After", "0"))
            if r.status == 429:
                assert 0 < wait <= 600 and json.loads(raw)["retry_after"] == wait
                assert r.getheader("Cache-Control") == "no-store"
            return r.status, wait
        finally:
            conn.close()

    def bans():
        return json.loads(ledger.read_bytes())["payload"].get("ip_bans", {})

    peer, other = "127.0.0.1", "127.0.0.2"
    assert not bans()
    with h.serving(root, h.url) as proc:
        cookie = h.login()
        for _ in range(4):
            assert login(peer, False)[0] == 401
        assert not bans()
        before = time.time()
        assert login(peer, False) == (429, 600)
        # Abrupt termination immediately after the first acknowledged penalty.
        proc.kill()
        proc.wait(timeout=8)
    saved = bans()
    assert set(saved) == {peer}
    end = saved[peer] / 1000
    assert before + 599.95 < end <= time.time() + 600.01
    print("PASS penalty committed before the response, forced stop left an intact ledger")
    time.sleep(2.1)
    with h.serving(root, h.url):
        assert h.req("/team/directory", cookie=cookie)[0] == 401
        code, left = login(peer)
        assert code == 429 and 0 < left < 600 and abs(left - (end - time.time())) <= 2
        for path in ("/team/bind", "/team/manage", "/web/api/sessions", "/v1/sessions"):
            status, delay = login(peer, path=path)
            assert status == 429 and 0 < delay <= left
        assert login(other)[0] == 204
        assert bans() == saved
        print("PASS restart revoked prior session, retained IP deadline and admitted separate loopback peer", left)
    time.sleep(1.1)
    with h.serving(root, h.url):
        status, remaining = login(peer)
        assert status == 429 and 0 < remaining < left and bans() == saved
        print("PASS graceful restart kept the original block", remaining)
        if os.getenv("AEGIS_EXPIRY_CLOCK") == "1":
            for target in (530, 300, 55, 4):
                time.sleep(max(0, end - time.time() - target))
                status, delay = login(peer)
                assert status == 429 and 0 < delay <= target + 1 and bans() == saved
                print("PASS live expiry countdown", delay)
            time.sleep(max(0, end - time.time() + .3))
            assert login(peer)[0] == 204
            for _ in range(70):
                if not bans():
                    break
                time.sleep(.1)
            assert not bans()
            print("PASS valid login and automatic ledger cleanup after full ten-minute window")
    if os.getenv("AEGIS_EXPIRY_CLOCK") == "1":
        with h.serving(root, h.url):
            assert login(peer)[0] == 204 and not bans()
            print("PASS expired penalty did not reappear after restart")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    with tempfile.TemporaryDirectory() as folder:
        check(Path(folder))
