#!/usr/bin/env python3
"""Fail closed on M51 native relay production claims, even under python -O.

This gate verifies declared evidence posture, not that Rust compiled.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

EXPECTED_FALSE = (
    "experimental_relay_enabled_by_default",
    "managed_relay_password_modes_enabled",
    "managed_relay_browser_control_enabled",
    "runtime_presence_renewal_verified",
    "runtime_idle_session_verified",
    "native_compilation_verified",
    "native_windows_runtime_verified",
    "two_endpoint_encrypted_desktop_session_verified",
    "full_and_quick_password_cryptographically_bound_to_e2ee",
    "unattended_host_verified",
    "production_portal_browser_remote_control_verified",
    "production_installers_signed",
    "production_deployment_approved",
)
EXPECTED_TRUE = (
    "experimental_relay_requires_build_feature_and_server_setting",
    "managed_relay_attended_only",
    "automated_signed_presence_renewal_implemented_in_source",
    "websocket_ping_keepalive_implemented_in_source",
)

def validate(root: Path) -> list[str]:
    failures = []
    gates = json.loads((root / "M51_RELEASE_GATES.json").read_text(encoding="utf-8"))
    if gates.get("status") != "NO-GO":
        failures.append("release was incorrectly promoted")
    if gates.get("safe_existing_hub") != "LEAVE_UNCHANGED":
        failures.append("existing Hub deployment was incorrectly approved")
    for field in EXPECTED_FALSE:
        if gates.get(field) is not False:
            failures.append("non-verified gate incorrectly enabled: " + field)
    for field in EXPECTED_TRUE:
        if gates.get(field) is not True:
            failures.append("required source/feature policy missing: " + field)
    if len(gates.get("unverified", [])) < 8:
        failures.append("incomplete blocker evidence")
    for filename in ("crates/aegis-hub/src/managed_relay.rs",
                     "crates/aegis-hub/src/server/managed/relay.rs"):
        if not (root / filename).is_file():
            failures.append("required Rust source missing: " + filename)
    baseline = json.loads((root / "M51_UNCHANGED_BASELINE.json").read_text(encoding="utf-8"))
    import hashlib
    for filename, expected in baseline["files"].items():
        actual = hashlib.sha256((root / filename).read_bytes()).hexdigest()
        if actual != expected:
            failures.append("M50 critical compatibility baseline changed: " + filename)
    return failures

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--require-production", action="store_true")
    args = parser.parse_args()
    try:
        errors = validate(args.root.resolve())
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        errors = [str(exc)]
    if errors:
        for error in errors:
            print("M51 EVIDENCE INVALID:", error, file=sys.stderr)
        return 3
    print("AEGIS M51: managed attended liveness source checks only / production NO-GO")
    return 3 if args.require_production else 0

if __name__ == "__main__":
    raise SystemExit(main())
