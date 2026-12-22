#!/usr/bin/env python3
"""M55 strict source provenance and negative production-approval check.

This script CANNOT verify native Rust compilation, user consent on Windows,
remote desktop E2EE, or authorize production deployment.
"""
from __future__ import annotations
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

HUB_LINK = 'crates/aegis-hub/src/bin/aegis-link.rs'
TRANSPORT = 'crates/aegis-hub/src/managed_relay.rs'
ATTENDED = 'crates/aegis-attended/src/main.rs'
EXPECTED_CHANGED = {HUB_LINK, TRANSPORT, ATTENDED}
PINNED_TRUE = {
    'feature_gated_managed_relay', 'requires_server_config_opt_in',
    'attended_only', 'explicit_host_approval_required',
    'approval_has_join_deadline', 'signed_presence_during_controller_poll_and_host_prompt',
    'foreground_consent_reader_nonblocking_to_tokio',
    'immutable_native_request_id_verified', 'attended_lab_viewer_path_and_sha256_pinned',
    'viewer_launch_uses_fixed_args_without_shell', 'host_windows_live_explicit_loopback_port',
    'local_attended_engine_still_requires_pin_code_and_consent',
}
PINNED_FALSE = {
    'remote_control_authorized_by_managed_signaling',
    'unattended_or_password_modes_enabled_on_managed_relay',
    'browser_screen_control_enabled_on_managed_relay', 'native_compilation_verified',
    'native_tests_executed', 'strict_clippy_verified',
    'windows_two_machine_e2ee_verified', 'full_host_quick_ui_end_to_end_verified',
    'live_screen_and_input_over_managed_relay_verified', 'signed_installers_produced',
    'independent_security_review_passed', 'production_deployment_approved',
}


def hash_file(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def validate(root: Path) -> list[str]:
    errors: list[str] = []
    gate = json.loads((root / 'M55_RELEASE_GATES.json').read_text())
    if gate.get('status') != 'NO-GO' or gate.get('safe_existing_hub') != 'LEAVE_UNCHANGED':
        errors.append('M55 production safety posture invalid')
    if gate.get('official_hub_origin') != 'https://aegis.securegatewaylabs.com' or gate.get('tls_port') != 443:
        errors.append('unapproved HUB endpoint')
    if gate.get('default_cargo_features') != [] or len(gate.get('unverified', [])) < 9:
        errors.append('gates omit feature or release blockers')
    for key in PINNED_TRUE:
        if gate.get(key) is not True:
            errors.append('required source property missing: ' + key)
    for key in PINNED_FALSE:
        if gate.get(key) is not False:
            errors.append('unsupported production property enabled: ' + key)

    baseline = json.loads((root / 'M54_SOURCE_BASELINE.json').read_text())
    expected = baseline['rust_files']
    if len(expected) != 82 or baseline.get('source_files_count') != 626:
        errors.append('M54 signed source inventory incomplete')
    actual = {p.relative_to(root).as_posix() for p in root.rglob('*.rs')}
    if actual != set(expected):
        errors.append('Rust file added/removed from cumulative source')
    changed = {name for name, digest in expected.items()
               if not (root / name).is_file() or hash_file(root / name) != digest}
    if changed != EXPECTED_CHANGED:
        errors.append('unexpected M54-to-M55 Rust file changes: ' + ', '.join(sorted(changed)))
    pinned = json.loads((root / 'M51_UNCHANGED_BASELINE.json').read_text())['files']
    for name, digest in pinned.items():
        if hash_file(root / name) != digest:
            errors.append('legacy mTLS or cryptographic trust boundary altered: ' + name)

    cargo = (root / 'crates/aegis-hub/Cargo.toml').read_text()
    hub = (root / 'crates/aegis-hub/src/server/managed.rs').read_text()
    legacy = (root / 'crates/aegis-hub/src/server.rs').read_text()
    link = (root / HUB_LINK).read_text()
    transport = (root / TRANSPORT).read_text()
    attended = (root / ATTENDED).read_text()
    invariants = {
        'default-disabled experiment': bool(re.search(r'(?m)^default\s*=\s*\[\s*\]$', cargo)),
        'double feature/config gating': 'if relay_enabled { router.merge(relay::routes()) } else { router }' in hub,
        'old mTLS enforced': '.layer(middleware::from_fn(require_legacy_certificate))' in legacy,
        'signed presence through approval': 'managed_relay::with_verified_presence(config, async {' in link,
        'signed presence through Host prompt': link.count('managed_relay::with_verified_presence(config, async {') >= 2,
        'nonblocking foreground reader': 'std::thread::Builder::new().name("aegis-attended-consent"' in link,
        'prompt deadline and fail closed': 'approval window elapsed; restart foreground Host' in link,
        'exact signed human approval': 'let expected = format!("APPROVE {}", intent.id);' in link,
        'immutable request nonce': 'request_id: String,' in link and 'valid_request_id(request_id)' in link,
        'remote authorization false': 'get("remote_control_authorized")' in link and '== Some(false)' in link,
        'viewer launch flags pinned': '"-viewer-sha256"' in link and '"-viewer-exe"' in link,
        'local viewer no shell': 'tokio::process::Command::new(viewer_path)' in transport and '.arg("--client")' in transport,
        'viewer hash digest': 'validate_attended_viewer(viewer_path, viewer_sha256)?' in transport and
            'hex::encode(digest.finalize()).eq_ignore_ascii_case(sha256_pin)' in transport,
        'viewer failure reported': 'ensure!(status.success()' in transport and 'kill_on_drop(true)' in transport,
        'local Windows Host explicit port': '"--host-windows-live-port"' in attended and
            '(34920..=34927).contains(&port)' in attended,
        'Host Windows capture path intact': 'serve_one_with_stop(' in attended,
        'managed relay attended-only': 'ManagedAccessMode::Attended' in (root / 'crates/aegis-hub/src/server/managed/relay.rs').read_text(),
        'no automatic approval': 'auto_approve = true' not in link,
    }
    for name, ok in invariants.items():
        if not ok:
            errors.append('M55 source invariant absent: ' + name)
    if any(x in (link + transport + attended).lower() for x in
           ('thepalaceus.com', 'thepalaceus.org', 'http://aegis.securegatewaylabs.com')):
        errors.append('unapproved/disallowed endpoint in modified Rust source')

    manifest = json.loads((root / 'SOURCE_MANIFEST.json').read_text())
    declared = manifest.get('files', {})
    files: dict[str, Path] = {}
    for item in root.rglob('*'):
        rel = item.relative_to(root)
        if {'.pytest_cache', '__pycache__'}.intersection(rel.parts) or item.suffix == '.pyc':
            continue
        if item.is_symlink():
            errors.append('symlink in source package: ' + rel.as_posix())
        if item.is_file() and rel.as_posix() != 'SOURCE_MANIFEST.json':
            files[rel.as_posix()] = item
    if len(files) < 628 or manifest.get('application_runtime_rust_files') != 82:
        errors.append('M55 cumulative application inventory too small')
    if set(files) != set(declared):
        errors.append('source manifest paths are incomplete or have extras')
    for name, path in files.items():
        if declared.get(name) != hash_file(path):
            errors.append('SHA-256 mismatch: ' + name)
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--require-production', action='store_true')
    args = parser.parse_args()
    try:
        errors = validate(args.root.resolve())
    except (OSError, ValueError, TypeError, KeyError, ValueError) as exc:
        errors = [str(exc)]
    if errors:
        for reason in errors:
            print('M55 EVIDENCE INVALID: ' + reason, file=sys.stderr)
        return 3
    print('AEGIS M55 cumulative source and attended LAB safeguards PASS; production NO-GO')
    return 3 if args.require_production else 0

if __name__ == '__main__':
    raise SystemExit(main())
