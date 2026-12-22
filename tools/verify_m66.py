#!/usr/bin/env python3
"""Check this evaluation delivery and reconstruct the original source gate in isolation."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from verify_linux_source import require, safe_name, sha256, source_files

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT / "docs" / "history" / "m57" / "input"
BASE_MANIFEST = "6da3ab3aa670328525f331c5d76783d5d6ed56bdccdf748de55a3a34222c00d1"
LOCK = "a80ea865e7b57f787058751ae78943ca369c20c93e58631a93af0f0068dc0d43"
GATES = (
    "production_ready",
    "commercial_approval",
    "native_compilation_verified",
    "windows_installer_verified",
    "physical_windows_linux_acceptance",
    "independent_security_review",
    "signed_release",
    "high_availability_and_recovery_tested",
    "feature_parity",
)


def inventory():
    actual = set()
    for directory, folders, files in os.walk(ROOT):
        here = Path(directory)
        for folder in list(folders):
            entry = here / folder
            require(not entry.is_symlink(), "Linked directory " + str(entry))
            if (here == ROOT and folder in {".git", "target", "dist"}) or folder in {
                "__pycache__",
                ".pytest_cache",
            }:
                folders.remove(folder)
        for file in files:
            item = here / file
            require(not item.is_symlink(), "Linked file " + str(item))
            actual.add(item.relative_to(ROOT).as_posix())
    return actual


def baseline():
    original = ORIGINAL / "SOURCE_MANIFEST.json.original"
    require(sha256(original) == BASE_MANIFEST, "The M57 manifest changed")
    old = json.loads(original.read_bytes())["files"]
    with tempfile.TemporaryDirectory() as work:
        base = Path(work)
        (base / "SOURCE_MANIFEST.json").write_bytes(original.read_bytes())
        for name, digest in old.items():
            name = safe_name(name)
            src = ORIGINAL / (name + ".original")
            if not src.is_file():
                src = ROOT / name
            require(sha256(src) == digest, "M57 snapshot mismatch " + name)
            target = base / name
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_bytes(src.read_bytes())
        command = [
            sys.executable,
            "-B",
            "-X",
            "utf8",
            "tools/m57_release_gate.py",
            "--root",
            str(base),
        ]
        subprocess.run(command, cwd=base, check=True)
        result = subprocess.run(
            command + ["--require-production"], cwd=base, capture_output=True
        )
        require(
            result.returncode == 3 and b"M57 PRODUCTION NO-GO" in result.stdout,
            "Original negative gate changed",
        )


def verify():
    expected = source_files(ROOT)
    require(
        hashlib.sha256("\n".join(sorted(expected)).encode()).hexdigest()
        == "003c18f9254c1b2aebf79225d5ee87129989228d5e25ac6b510299d4b9f58e88",
        "Unexpected M66 inventory",
    )
    require(
        len({name.casefold() for name in expected}) == len(expected),
        "Duplicate source path",
    )
    names = inventory()
    delta = names ^ (set(expected) | {"SOURCE_MANIFEST.json"})
    require(not delta, "Unexpected inventory difference " + repr(sorted(delta)[:10]))
    require(expected["Cargo.lock"] == LOCK, "Cargo lock changed")
    members = tomllib.loads((ROOT / "Cargo.toml").read_text("utf8"))["workspace"][
        "members"
    ]
    require(
        len(members) == 18 and all(m + "/Cargo.toml" in expected for m in members),
        "Incomplete workspace",
    )
    features = tomllib.loads((ROOT / "crates/aegis-hub/Cargo.toml").read_text("utf8"))[
        "features"
    ]
    require(
        features["default"] == [] and features["attended-assist"] == [],
        "Unexpected hub defaults",
    )
    manifest = json.loads((ROOT / "SOURCE_MANIFEST.json").read_bytes())
    require(
        manifest["application_runtime_rust_files"]
        == len(list((ROOT / "crates").rglob("*.rs"))),
        "Rust file count mismatch",
    )
    require(
        manifest["application_runtime_language"]
        == "Rust workspace, Python Assist reference, browser JavaScript",
        "Incorrect runtime list",
    )
    require(
        manifest["milestone"] == "M66"
        and manifest["native_compilation_verified"] is False
        and manifest["commercial_approval"] is False,
        "Incorrect delivery status",
    )
    gates = json.loads((ROOT / "M66_RELEASE_GATES.json").read_bytes())
    require(
        gates["milestone"] == "M66" and all(gates.get(k) is False for k in GATES),
        "Evaluation status or gates changed",
    )
    baseline()
    print(
        f"M66 SOURCE PASS. {len(expected)} hashed files, 18 crates, pinned Cargo.lock and original M57 negative gate."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-production", action="store_true")
    args = parser.parse_args()
    try:
        verify()
    except (
        ValueError,
        OSError,
        TypeError,
        AttributeError,
        KeyError,
        KeyError,
        subprocess.CalledProcessError,
    ) as exc:
        print("M66 SOURCE FAIL.", exc, file=sys.stderr)
        return 1
    if args.require_production:
        print("M66 PRODUCTION NO-GO. See M66-VERIFICATION.md for outstanding checks.")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
