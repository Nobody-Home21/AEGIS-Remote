#!/usr/bin/env python3
"""AEGIS M54 source-integrity and explicitly nonproduction evidence gate.

A successful invocation proves only source provenance and fail-closed policies;
it is not native compilation, live Windows testing, or release authorization.
Exit status 3 is ALWAYS returned if production approval is requested.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

LINK = 'crates/aegis-hub/src/bin/aegis-link.rs'
RELAY = 'crates/aegis-hub/src/server/managed/relay.rs'
LEGACY = 'crates/aegis-hub/src/server.rs'
MANAGED = 'crates/aegis-hub/src/server/managed.rs'
CLIENT = 'crates/aegis-hub/src/managed_relay.rs'


def digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def check(root: Path) -> list[str]:
    errors: list[str] = []
    gates = json.loads((root / 'M54_RELEASE_GATES.json').read_text('utf8'))
    required_true = (
        'opt_in_lab_only', 'exact_host_request_confirmation', 'immutable_signed_intent_rechecked',
        'host_does_not_auto_approve', 'controller_cancels_on_exit',
        'managed_mode_attended_only', 'loopback_only_controller_and_host',
        'signed_presence_refresh', 'native_tests_authored_only',
        'existing_hub_untouched', 'zero_production_keys',
    )
    required_false = (
        'native_compilation_verified', 'native_unit_tests_executed',
        'native_clippy_verified', 'windows_full_host_quick_verified',
        'two_machine_e2ee_verified', 'password_mode_media_authorized',
        'unattended_media_authorized', 'browser_media_authorized',
        'signed_installers_delivered', 'production_deployment_approved',
    )
    if gates.get('status') != 'NO-GO' or gates.get('safe_existing_hub') != 'LEAVE_UNCHANGED':
        errors.append('NO-GO / unchanged existing HUB condition violated')
    if (gates.get('official_hub_origin') != 'https://aegis.securegatewaylabs.com'
            or gates.get('port') != 443):
        errors.append('registered hub origin or TLS port changed')
    for key in required_true:
        if gates.get(key) is not True:
            errors.append('required source-only M54 property absent: ' + key)
    for key in required_false:
        if gates.get(key) is not False:
            errors.append('unsupported production-ready property asserted: ' + key)
    if len(gates.get('unverified', [])) < 7:
        errors.append('release blocker inventory incomplete')

    baseline = json.loads((root / 'M53_SOURCE_BASELINE.json').read_text('utf8'))
    original = baseline['rust_files']
    if len(original) != 82 or len(baseline.get('all_files', {})) < 617:
        errors.append('M53 complete source baseline incomplete')
    present = {p.relative_to(root).as_posix() for p in root.rglob('*.rs')}
    if set(original) != present:
        errors.append('Rust workspace source files unexpectedly changed')
    changed = {file for file, hash_expected in original.items()
               if not (root / file).is_file() or digest(root / file) != hash_expected}
    # The M55 cumulative milestone intentionally adds a local attended port
    # and signed-presence/viewer launcher to the M54 workflow. Historical
    # invariants remain enforced rather than assuming the old one-file delta.
    expected = {LINK, CLIENT, 'crates/aegis-attended/src/main.rs'}
    if changed != expected:
        errors.append('unexpected M53-to-M55 Rust source changes: ' + ','.join(sorted(changed)))
    pinned = json.loads((root / 'M51_UNCHANGED_BASELINE.json').read_text('utf8'))['files']
    for file, expected in pinned.items():
        if not (root / file).is_file() or digest(root / file) != expected:
            errors.append('old mTLS or device trust-boundary modified: ' + file)

    link = (root / LINK).read_text('utf8')
    requirements = (
        '"managed-attended-connect" => {', '"managed-attended-serve" => {',
        '"managed-attended-relay" => {',
        '#[cfg(feature = "experimental-managed-relay")]',
        'async fn managed_controller_workflow(', 'async fn managed_host_workflow(',
        'fn managed_intent(', 'fn same_managed_intent(',
        'aegis_hub::managed_client::heartbeat(config).await?',
        'aegis_hub::managed_client::request_attended(config, support, pointer).await?',
        'aegis_hub::managed_client::attended_status(config, &intent.id).await',
        'same_managed_intent(&observed, &intent)',
        'current.get("phase").and_then(serde_json::Value::as_str) == Some("pending")',
        'let expected = format!("APPROVE {}", intent.id);',
        'let approve = answer == expected;',
        'aegis_hub::managed_client::decide_attended(config, &intent.id, approve).await?',
        'aegis_hub::managed_relay::host(config, &intent.id, forward)',
        'aegis_hub::managed_relay::controller(config, &intent.id, listen).await',
        'aegis_hub::managed_client::cancel_attended(config, &intent.id).await',
        'item.get("access_mode").and_then(serde_json::Value::as_str) != Some("attended")',
        'managed_loopback(listen, false)?;', 'managed_loopback(forward, true)?;',
        'cfg.edition == "full"', 'Some("consented_transport_only")',
        'fn parsed_intent_requires_valid_exact_roles_and_scope()',
        'fn intent_identity_is_immutable_from_request_through_consent()',
    )
    for required in requirements:
        if required not in link:
            errors.append('M54 operator workflow guard removed: ' + required)
    forbidden = (
        '--auto-approve', 'auto_approve = true', 'managed-password-relay',
        'managed-unattended-relay', 'http://aegis.securegatewaylabs.com',
        'thepalaceus.com',
    )
    for item in forbidden:
        if item in link.lower():
            errors.append('unsafe or unrelated endpoint/access in new CLI: ' + item)
    cargo = (root / 'crates/aegis-hub/Cargo.toml').read_text('utf8')
    managed = (root / MANAGED).read_text('utf8')
    legacy = (root / LEGACY).read_text('utf8')
    relay = (root / RELAY).read_text('utf8')
    transport = (root / CLIENT).read_text('utf8')
    if not re.search(r'(?m)^default\s*=\s*\[\s*\]$', cargo):
        errors.append('experimental feature enabled by default')
    if 'if relay_enabled { router.merge(relay::routes()) } else { router }' not in managed:
        errors.append('second runtime feature gate missing')
    if '.layer(middleware::from_fn(require_legacy_certificate))' not in legacy:
        errors.append('existing legacy certificate guard missing')
    if ('fn pairing_policy(managed: &ManagedState' not in relay or
            'self.consume_registered_room(&id, &participant, &room).await' not in relay or
            'take_matching_room(&mut entries, id, room)' not in relay or
            'self.may_attach(&id, &participant, technician, false)' not in relay):
        errors.append('prior managed relay security properties missing')
    if 'with_verified_presence(config_path' not in transport:
        errors.append('signed presence worker missing')

    manifest = json.loads((root / 'SOURCE_MANIFEST.json').read_text('utf8'))
    files = manifest.get('files', {})
    existing = {}
    for path in root.rglob('*'):
        relative = path.relative_to(root)
        if {'.pytest_cache', '__pycache__'}.intersection(relative.parts) or path.suffix == '.pyc':
            continue
        if path.is_symlink():
            errors.append('source package contains symbolic link: ' + relative.as_posix())
        if path.is_file() and relative.as_posix() != 'SOURCE_MANIFEST.json':
            existing[relative.as_posix()] = path
    if manifest.get('application_runtime_rust_files') != 82 or len(files) < 617:
        errors.append('cumulative source inventory unexpectedly incomplete')
    if set(existing) != set(files):
        errors.append('unmanifested or missing files in full source')
    for name, file in existing.items():
        if files.get(name) != digest(file):
            errors.append('incorrect source SHA-256: ' + name)
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--require-production', action='store_true')
    args = parser.parse_args()
    try:
        errors = check(args.root.resolve())
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        errors = [str(error)]
    if errors:
        for item in errors:
            print('M54 EVIDENCE INVALID:', item, file=sys.stderr)
        return 3
    print('AEGIS M54 complete source manifest and attended LAB guards PASS; production NO-GO')
    return 3 if args.require_production else 0


if __name__ == '__main__':
    raise SystemExit(main())
