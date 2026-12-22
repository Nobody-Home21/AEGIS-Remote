"""Run real native enrollment on a private loopback Hub with disposable credentials."""

import argparse
import json
import os
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

if not __debug__:
    raise SystemExit("Enable assertions")


def run(*cmd, ok=True):
    p = subprocess.run(cmd, text=True, capture_output=True, timeout=45)
    assert (p.returncode == 0) == ok, (cmd[1], p.stderr[-350:])
    return p.stdout


@contextmanager
def running(hub, config, port):
    server = subprocess.Popen(
        [hub, "serve", "-config", config], stdout=subprocess.DEVNULL
    )
    try:
        for _ in range(200):
            if server.poll() is not None:
                raise RuntimeError("Hub stopped during startup")
            try:
                with socket.create_connection(("127.0.0.1", port), 0.15):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise TimeoutError("Hub did not come online")
        yield
    finally:
        server.terminate()
        server.wait(timeout=10)
        if os.name == "nt":
            # TerminateProcess cannot run Drop. Only remove a test-owned marker
            # after the exact child has exited and only in this disposable tree.
            marker = config.parent / "state/ledger.json.lock"
            if marker.is_file():
                assert marker.read_text().startswith(f"pid={server.pid} ")
                marker.unlink()


def compete(command, folders):
    # Start both native clients before waiting on either. The Hub must
    # atomically assign a single owner even for a copied file plus code.
    attempts = [
        subprocess.Popen(command(name), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for name in folders
    ]
    try:
        for child in attempts:
            child.communicate(timeout=45)
    finally:
        for child in attempts:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
    winners = [name for name, child in zip(folders, attempts) if child.returncode == 0]
    assert len(winners) == 1, [x.returncode for x in attempts]
    for dest in folders:
        assert dest.exists() == (dest in winners), "Partial identity or double claim"
    return winners[0]


def exercise(binaries, work):
    suffix = ".exe" if os.name == "nt" else ""
    hub = binaries / ("aegis-hub" + suffix)
    link = binaries / ("aegis-link" + suffix)
    root = work / "offline issuer"
    run(hub, "bootstrap", "-dir", root, "-server-name", "127.0.0.1", "-tenant", "Lab")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    cfg = root / "server/server.json"
    data = json.loads(cfg.read_bytes())
    origin = f"https://127.0.0.1:{port}"
    data.update(listen=f"127.0.0.1:{port}", public_url=origin)
    cfg.write_text(json.dumps(data))

    def issue(role, alias, output=None, ok=True):
        base = output or alias
        codefile = work / (base + ".code")
        invitation = work / (base + ".aegis")
        result = run(
            hub,
            "invite",
            "-dir",
            root,
            "-tenant",
            "Lab",
            "-role",
            role,
            "-alias",
            alias,
            "-output",
            invitation,
            "-code-file",
            codefile,
            ok=ok,
        )
        if ok:
            code = codefile.read_text().strip()
            assert len(code.replace("-", "")) == 16
            assert code not in result and code not in invitation.read_text()
            return result.strip().splitlines()[0].split()[-1]
        assert not invitation.exists() and not codefile.exists()

    tech = issue("technician", "Help01")
    issue("host", "PC01")
    issue("host", "Race")
    issue("host", "SharedParent")
    retired = issue("host", "Retired")
    run(hub, "disable", "-dir", root, "-pin", retired)
    issue("host", "PC01", output="Duplicate", ok=False)
    issue("admin", "NoAdmin", ok=False)
    (root / "pki/ca-key.pem").rename(work / "offline-ca-key.pem")
    # Simulate an ordinary downloaded envelope while protecting the code.
    os.chmod(work / "Help01.aegis", 0o644)
    tamper = json.loads((work / "Help01.aegis").read_bytes())
    tail = "0" if tamper["ciphertext"][-1] != "0" else "1"
    tamper["ciphertext"] = tamper["ciphertext"][:-1] + tail
    (work / "tampered.aegis").write_text(json.dumps(tamper))

    def command(alias, role, destination, code=None, addr=None):
        return [
            link,
            "join",
            "-hub",
            addr or origin,
            "-invite",
            work / (alias + ".aegis"),
            "-code-file",
            work / ((code or alias) + ".code"),
            "-destination",
            destination,
            "-role",
            role,
        ]

    def join(alias, role, folder, ok=True, **kw):
        dest = work / folder
        before = dest.exists()
        run(*command(alias, role, dest, **kw), ok=ok)
        assert dest.exists() == (before or ok)

    join("PC01", "host", "first", False)
    successful = [work / "first", work / "Full identity"]
    for cycle in range(2):
        with running(hub, cfg, port):
            if cycle == 0:
                join("Help01", "host", "wrong-role", False)
                join("Help01", "technician", "wrong-code", False, code="PC01")
                join(
                    "Help01",
                    "technician",
                    "wrong-origin",
                    False,
                    addr="https://other.example.test",
                )
                join("tampered", "technician", "bad", False, code="Help01")
                join("Retired", "host", "blocked", False)
                print(
                    "PASS role, activation code, origin, modified invitation and revocation rejected"
                )
                join("PC01", "host", "first")
                join("Help01", "technician", "Full identity")
                join("Help01", "technician", "Full identity", False)
                join("PC01", "host", "second", False)
                print(
                    "PASS offline retry, Host and Full activation, replay and overwrite refused"
                )
                for name in ["profile1", "profile2"]:
                    (work / name).mkdir(mode=0o700)
                successful.append(
                    compete(
                        lambda p: command("Race", "host", p),
                        [work / "profile1/id", work / "profile2/id"],
                    )
                )
                successful.append(
                    compete(
                        lambda p: command("SharedParent", "host", p),
                        [work / "sibling1", work / "sibling2"],
                    )
                )
                print(
                    "PASS concurrent redemption has exactly one winner across profiles and in one profile"
                )
            for folder in successful:
                f = folder / "client.json"
                run(link, "status", "-config", f)
                assert "PRIVATE KEY" not in f.read_text()
                key = folder / "client-key.dat"
                if os.name == "nt":
                    assert key.read_bytes().startswith(b"AEGIS-DPAPI-CLIENTKEY")
                else:
                    assert key.stat().st_mode & 0o077 == 0
            join("Help01", "technician", "other-profile", False)
    print("PASS all identities after restart and second-profile replay refused")
    run(hub, "disable", "-dir", root, "-pin", tech)
    with running(hub, cfg, port):
        run(link, "status", "-config", successful[1] / "client.json", ok=False)
        run(link, "status", "-config", successful[0] / "client.json")
        join("Help01", "technician", "after-revocation", False)
    print("PASS post-enrollment revocation and unaffected host status")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binaries", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as td:
        private = Path(td).resolve()
        os.chmod(private, 0o700)
        exercise(args.binaries.resolve(), private)
