#!/usr/bin/env python3
"""M19 executable engineering validation. Never certifies commercial release.

Runs the actual Go signaling tests and, only when installed and dependency-locked,
Rust native + WASM gates. No --fix, Cargo.lock generation, synthetic PASS records,
or source modification is permitted. All failures survive in a JSON report.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
SIGNALING = ROOT / "services" / "aegis-signaling"
ROOT_INPUTS = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".gitignore", "README.md")
SOURCE_DIRS = ("crates", "installer", "services", "tools", "deploy", ".github", "quality", "docs", "m10", "m11", "m12")
EXCLUDED = {"target", "dist", "__pycache__", ".git", "pkg", ".pytest_cache", "m19-execution", "consolidated-runs"}


def source_fingerprint(root: Path = ROOT) -> tuple[str, int]:
    """Length-delimited path + content hashes, resistant to path/value ambiguity."""
    entries = []
    for name in ROOT_INPUTS:
        if (root / name).is_file():
            entries.append(root / name)
    for base in SOURCE_DIRS:
        folder = root / base
        if folder.is_dir():
            for p in folder.rglob("*"):
                if EXCLUDED.intersection(p.relative_to(folder).parts):
                    continue
                if p.is_symlink():
                    raise ValueError(f"Refuse symlink in release source: {p}")
                if p.is_file():
                    entries.append(p)
    digest = hashlib.sha256()
    for path in sorted(set(entries)):
        relative = path.relative_to(root).as_posix().encode("utf-8")
        body_hash = hashlib.sha256(path.read_bytes()).digest()
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        digest.update(body_hash)
    return digest.hexdigest(), len(entries)


def go_version_supported(version: str) -> bool:
    match = re.search(r"\bgo(\d+)\.(\d+)(?:\.(\d+))?\b", version)
    return bool(match and tuple(map(int, (match.group(1), match.group(2), match.group(3) or "0"))) >= (1, 27, 5))


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def run_command(name: str, argv: list[str], cwd: Path, logs: Path, *,
                env: dict[str, str] | None = None, timeout: int = 1200) -> dict:
    log_path = logs / (name + ".log")
    started = time.monotonic()
    record = {"name": name, "arguments": argv, "status": "NOT_RUN", "exit_code": None,
              "log_file": log_path.name, "started_utc": utc_now()}
    try:
        with log_path.open("wb") as stream:
            try:
                os.chmod(log_path, 0o600)
            except OSError:
                pass
            process = subprocess.run(argv, cwd=str(cwd), env=env, stdout=stream,
                                     stderr=subprocess.STDOUT, timeout=timeout, check=False)
            record["exit_code"] = process.returncode
            record["status"] = "PASS" if process.returncode == 0 else "FAIL"
    except (OSError, subprocess.TimeoutExpired) as exc:
        record["status"] = "FAIL"
        record["error"] = str(exc)
    record["elapsed_seconds"] = round(time.monotonic() - started, 2)
    if log_path.exists():
        record["log_sha256"] = hashlib.sha256(log_path.read_bytes()).hexdigest()
    return record


def execute(report_path: Path) -> dict:
    root = ROOT
    run_dir = report_path.parent
    logs = run_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    before, paths = source_fingerprint(root)
    report: dict = {
        "schema": "aegis.m19.validation.v1", "created_utc": utc_now(),
        "classification": "ENGINEERING_ONLY_NOT_A_RELEASE_ATTESTATION",
        "machine": platform.node(), "platform": platform.platform(),
        "source_sha256_before": before, "hashed_source_files": paths,
        "cargo_lock_present": (root / "Cargo.lock").is_file(),
        "rust_toolchain_present": bool(shutil.which("cargo") and shutil.which("rustc")),
        "go_toolchain_present": bool(shutil.which("go")),
        "go_version": None, "go_security_patch_baseline_met": False,
        "steps": [], "source_unchanged": False,
        "native_and_wasm_verified": False, "production_ready": False,
        "release_verdict": "NO_GO",
    }
    try:
        go = shutil.which("go")
        if go:
            result = subprocess.run([go, "version"], cwd=str(SIGNALING),
                                    capture_output=True, text=True, check=False, timeout=20)
            report["go_version"] = result.stdout.strip()
            report["go_security_patch_baseline_met"] = go_version_supported(result.stdout)
            environment = os.environ.copy()
            environment["GOPROXY"] = "off"
            environment["GOSUMDB"] = "off"
            def go_step(name: str, args: list[str], extra: dict[str, str] | None = None):
                env = environment.copy()
                if extra:
                    env.update(extra)
                report["steps"].append(run_command(name, [go] + args, SIGNALING, logs, env=env))
            go_step("go-vet", ["vet", "./..."])
            # Race coverage is mandatory on ALL hosts; never downgrade to plain
            # tests simply because the workstation is Windows. Windows users
            # must provision a supported C compiler for Go's race detector.
            go_step("go-race-tests", ["test", "-race", "-count=1", "./..."])
            with tempfile.TemporaryDirectory(prefix="aegis-m19-build-") as temporary:
                build_out = Path(temporary) / "aegis-signaling-dev.exe"
                go_step("go-windows-build", ["build", "-trimpath", "-o", str(build_out),
                                             "./cmd/aegis-signaling"],
                        {"GOOS":"windows", "GOARCH":"amd64", "CGO_ENABLED":"0"})
                report["windows_dev_binary_compiled"] = build_out.is_file()
                if build_out.exists():
                    report["windows_dev_binary_sha256"] = hashlib.sha256(build_out.read_bytes()).hexdigest()
        else:
            report["steps"].append({"name":"go-toolchain", "status":"NOT_RUN", "reason":"Go missing"})
        # Source-only tests remain useful, but do not substitute for native Rust.
        report["steps"].append(run_command("python-source-regressions",
            [sys.executable, "-B", "-m", "pytest", "-q", "quality/tests"], root, logs))
        if report["rust_toolchain_present"] and report["cargo_lock_present"]:
            cargo = shutil.which("cargo")
            specs = [
                ("rustfmt", ["fmt", "--all", "--", "--check"]),
                ("rust-native-check", ["check", "--keep-going", "--locked", "--workspace", "--exclude", "aegis-web", "--all-targets"]),
                ("rust-native-clippy", ["clippy", "--keep-going", "--locked", "--workspace", "--exclude", "aegis-web", "--all-targets", "--", "-D", "warnings"]),
                ("rust-native-tests", ["test", "--locked", "--workspace", "--exclude", "aegis-web"]),
                ("rust-signed-grant-integration", ["test", "--locked", "-p", "aegis-coordinator", "--test", "m17_authorized_attended"]),
                ("rust-encrypted-loopback", ["run", "--locked", "--release", "-p", "aegis-session-client", "--", "--self-test"]),
                ("rust-wasm-check", ["check", "--locked", "--target", "wasm32-unknown-unknown", "-p", "aegis-browser-session", "-p", "aegis-web", "--all-targets"]),
                ("rust-wasm-clippy", ["clippy", "--keep-going", "--locked", "--target", "wasm32-unknown-unknown", "-p", "aegis-browser-session", "-p", "aegis-web", "--all-targets", "--", "-D", "warnings"]),
                ("rust-release-build", ["build", "--locked", "--release", "--workspace", "--exclude", "aegis-web"]),
            ]
            for name, args in specs:
                report["steps"].append(run_command(name, [cargo] + args, root, logs))
        else:
            report["steps"].append({"name":"rust-executable-gates", "status":"NOT_RUN",
                "reason": "Cargo/rustc missing or reviewed Cargo.lock not supplied"})
    finally:
        after, count = source_fingerprint(root)
        report["source_sha256_after"] = after
        report["source_unchanged"] = before == after and count == paths
        completed = {entry["name"]: entry["status"] == "PASS" for entry in report["steps"]}
        rust_steps = ["rustfmt", "rust-native-check", "rust-native-clippy", "rust-native-tests",
                      "rust-signed-grant-integration", "rust-encrypted-loopback", "rust-wasm-check",
                      "rust-wasm-clippy", "rust-release-build"]
        report["native_and_wasm_verified"] = all(completed.get(x, False) for x in rust_steps)
        report["engineering_checks_passed"] = (report["native_and_wasm_verified"] and
            report["source_unchanged"] and report["go_security_patch_baseline_met"] and
            all(entry["status"] == "PASS" for entry in report["steps"]))
        report["release_verdict"] = "NO_GO"  # G1-G7 unimplemented/unverified
        report["production_ready"] = False
        report["completed_utc"] = utc_now()
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path,
                   default=ROOT / "quality" / "m19-execution" / "verification.json")
    opts = p.parse_args()
    result = execute(opts.output.resolve())
    print("M19 engineering checks passed:", result["engineering_checks_passed"])
    print("Commercial release verdict: NO_GO (G1-G7 not accepted)")
    print("Evidence:", opts.output.resolve())
    return 0 if result["engineering_checks_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
