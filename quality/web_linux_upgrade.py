"""Run a staged M35-to-M36 upgrade with synthetic identity and session history on localhost."""
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import pexpect

os.umask(0o077)
old, new = [Path(x).resolve(strict=True) for x in sys.argv[1:]]
def run(kit, *cmd, reject=False):
    result = subprocess.run(cmd, cwd=kit, capture_output=True, text=True, timeout=12)
    assert (result.returncode != 0) == reject, (result.stdout, result.stderr)
    return result.stdout + result.stderr
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

with tempfile.TemporaryDirectory(prefix="aegis-verify-upgrade-") as temp:
    base = Path(temp)
    issued = base/"issued"
    stage = base/"stage"
    password = secrets.token_urlsafe(22)
    process = pexpect.spawn(str(old/"provision.sh"), [str(issued), "127.0.0.1", "Pilot", "Desk01", "Alex"],
                            encoding="utf-8", timeout=20)
    for prompt in ("password .*: ", "Confirm password: "):
        process.expect(prompt)
        process.sendline(password)
    process.expect(pexpect.EOF)
    process.close()
    assert process.exitstatus == 0
    run(old, "./install.sh", issued/"exports/server", "127.0.0.1", "--stage", stage)
    app = stage/"opt/aegis-web"
    state = stage/"var/lib/aegis-web/ledger.json"
    etc = stage/"etc/aegis-web"
    before = {p: digest(p) for p in etc.iterdir()}
    def request(who, method, path, data=None):
        identity = issued/"clients"/("Pilot-"+who)
        ctx = ssl.create_default_context(cafile=str(identity/"ca.pem"))
        ctx.load_cert_chain(identity/"client-cert.pem", identity/"client-key.pem")
        client = http.client.HTTPSConnection("127.0.0.1", 8443, context=ctx, timeout=6)
        try:
            client.request(method, path, json.dumps(data) if data is not None else None, {"Content-Type":"application/json"})
            response = client.getresponse()
            body = response.read()
            assert 200 <= response.status < 300, (method,path,response.status,body[:80])
            return body if path == "/web/" else json.loads(body)
        finally:
            client.close()
    @contextmanager
    def serve():
        child = subprocess.Popen([app/"bin/aegis-hub", "serve-web", "-config", etc/"server.json", "-assets", app/"web"])
        try:
            time.sleep(.65)
            assert child.poll() is None
            yield
        finally:
            child.terminate()
            child.wait(timeout=8)
    def upgrade(*args, reject=False):
        return run(new,"./upgrade.sh","--stage",stage,*args,reject=reject)
    with serve():
        support = request("host-Desk01","PUT","/v1/hosts/heartbeat/web")["support_id"]
        pending = request("technician-Alex","POST","/v1/sessions",
                          dict(support_id=support,allow_control=False,request_id=secrets.token_hex(16)))
        assert pending["phase"] == "pending"
        assert "Active writer" in upgrade("--apply",reject=True)
        print("PASS M35 live writer excluded")
    ledger = digest(state)
    old_app = digest(app/"bin/aegis-hub")
    codec = app/"web/codec.js"
    original = codec.read_bytes()
    codec.write_bytes(original + b' ')
    assert "original M35" in upgrade("--apply",reject=True)
    codec.write_bytes(original)
    assert "preflight passed" in upgrade()
    assert digest(app/"bin/aegis-hub") == old_app
    upgrade("--apply")
    assert digest(app/"bin/aegis-hub") == digest(new/"bin/aegis-hub")
    backup, = list((stage/"opt").glob("aegis-web-before-M36-*"))
    assert backup.stat().st_mode & 0o077 == 0
    assert digest(backup/"app/bin/aegis-hub") == old_app
    assert digest(backup/"ledger.json") == digest(state) == ledger
    assert before == {p: digest(p) for p in etc.iterdir()}
    upgrade("--apply",reject=True)
    print("PASS modified and repeat upgrades refused, atomic exchange, private backup, unchanged identities and ledger")
    with serve():
        assert request("host-Desk01","GET","/v1/self")["support_id"] == support
        assert b"Connect unattended" in request("technician-Alex","GET","/web/")
        historical = request("technician-Alex","GET","/v1/sessions/"+pending["id"])
        assert historical["phase"] == "revoked" and historical["request_id"] == pending["request_id"]
        print("PASS M36 browser and both existing identities, M35 history retained and pending request revoked")
