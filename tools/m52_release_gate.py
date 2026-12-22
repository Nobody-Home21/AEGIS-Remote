#!/usr/bin/env python3
"""M52 fail-closed production gate; evidence posture and compatibility only.

A passing invocation validates *source declarations*, NOT Cargo compilation,
runtime behavior, audited crypto, installers, or an approved production release.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

REQUIRED_FALSE = (
    "experimental_relay_enabled_by_default",
    "managed_relay_password_modes_enabled",
    "managed_relay_browser_control_enabled",
    "native_compilation_verified",
    "native_windows_runtime_verified",
    "native_pairing_policy_tests_executed",
    "two_endpoint_encrypted_desktop_session_verified",
    "full_and_quick_password_cryptographically_bound_to_e2ee",
    "unattended_host_verified",
    "production_portal_browser_remote_control_verified",
    "production_installers_signed",
    "production_deployment_approved",
)
REQUIRED_TRUE = (
    "experimental_relay_requires_build_feature_and_server_setting",
    "managed_relay_attended_only",
    "automated_signed_presence_renewal_implemented_in_source",
    "websocket_ping_keepalive_implemented_in_source",
    "atomic_pairing_policy_implemented_in_source",
    "signed_websocket_actor_bound_to_live_socket_in_source",
    "managed_pairing_rust_negative_tests_authored",
)


def validate(root: Path) -> list[str]:
    errors = []
    data = json.loads((root / "M52_RELEASE_GATES.json").read_text(encoding="utf8"))
    if data.get("status") != "NO-GO" or data.get("safe_existing_hub") != "LEAVE_UNCHANGED":
        errors.append("unverified release approval or unsafe Hub replacement")
    for key in REQUIRED_FALSE:
        if data.get(key) is not False:
            errors.append("unverified claim set to true: " + key)
    for key in REQUIRED_TRUE:
        if data.get(key) is not True:
            errors.append("required source-only indicator not recorded: " + key)
    if len(data.get("unverified", [])) < 8:
        errors.append("release blockers missing")
    original = json.loads((root / "M51_UNCHANGED_BASELINE.json").read_text(encoding="utf8"))
    for name, digest in original["files"].items():
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != digest:
            errors.append("M51 security-sensitive unchanged-file hash mismatch: " + name)
    paths = (
        "crates/aegis-hub/src/server/managed/relay.rs",
        "crates/aegis-hub/src/managed_relay.rs",
        "crates/aegis-hub/src/server/managed.rs",
        "crates/aegis-hub/Cargo.toml",
        "quality/tests/test_m52_managed_pairing_atomicity.py",
    )
    for name in paths:
        if not (root / name).is_file():
            errors.append("source file absent: " + name)
    relay = (root / paths[0]).read_text(encoding="utf8")
    for fragment in (
        "h.relay_socket(id, actor.id, role, socket).await",
        "fn pairing_policy(managed: &ManagedState",
        "pairing_policy(&state.managed, id, signed_host_id, &now)?;",
        "state.managed.consumed_relay_requests.insert(id.to_owned())",
        "self.consume_registered_room(&id, &participant, &room).await",
        "self.consume_once(id, signed_host_id)",
    ):
        if fragment not in relay:
            errors.append("atomic pairing source missing: " + fragment)
    cargo = (root / "crates/aegis-hub/Cargo.toml").read_text(encoding="utf8")
    if "default = []" not in cargo or 'experimental-managed-relay = []' not in cargo:
        errors.append("feature no longer default off")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--require-production", action="store_true")
    args = parser.parse_args()
    try:
        errors = validate(args.root.resolve())
    except (OSError, ValueError, TypeError, KeyError) as exc:
        errors = [str(exc)]
    if errors:
        for error in errors:
            print("M52 EVIDENCE INVALID:", error, file=sys.stderr)
        return 3
    print("AEGIS M52: signed-actor and atomic-pairing source evidence only / production NO-GO")
    return 3 if args.require_production else 0


if __name__ == "__main__":
    raise SystemExit(main())
