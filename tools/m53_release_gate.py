#!/usr/bin/env python3
"""M53 source evidence gate: ALWAYS NO-GO for actual production release.

This validates source provenance and fail-closed security declarations only.
Not a substitute for native compilation, runtime tests, signed installers or
external security evidence. Deliberately avoids assert statements (-O safe).
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

TRUTHY_SOURCE_ONLY = (
    'managed_relay_feature_off_by_default',
    'managed_relay_requires_separate_config_opt_in',
    'only_attended_mode_in_experimental_managed_transport',
    'signer_device_identity_bound_to_socket_in_source',
    'exact_grant_and_consent_checked_atomically_on_pairing_in_source',
    'stale_relay_room_teardown_scoped_to_arc_identity_in_source',
    'room_registration_checked_during_pair_commit_in_source',
    'persisted_one_use_tombstone_required_for_active_forwarding_in_source',
    'original_join_expiry_not_reused_as_live_session_limit',
    'rust_unit_tests_authored_not_executed',
)
UNVERIFIED_FALSE = (
    'default_hub_or_legacy_mtls_paths_modified',
    'password_or_quick_mode_permitted_on_experimental_transport',
    'browser_control_permitted_on_experimental_transport',
    'native_compilation_verified',
    'native_rust_unit_tests_executed',
    'linux_or_windows_clippy_verified',
    'full_host_quick_windows_build_verified',
    'two_physical_windows_end_to_end_verified',
    'desktop_media_e2ee_handshake_verified',
    'full_password_e2ee_bound_to_managed_transport',
    'quick_rotating_password_e2ee_bound_to_managed_transport',
    'host_unattended_access_verified',
    'browser_remote_desktop_verified',
    'signed_native_installers_delivered',
    'production_deployment_approved',
)
RELAY = 'crates/aegis-hub/src/server/managed/relay.rs'


def digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def validate(root: Path) -> list[str]:
    errors: list[str] = []
    gates = json.loads((root / 'M53_RELEASE_GATES.json').read_text(encoding='utf-8'))
    if gates.get('status') != 'NO-GO' or gates.get('safe_existing_hub') != 'LEAVE_UNCHANGED':
        errors.append('production NO-GO or existing Hub safety guard missing')
    if gates.get('official_hub_origin') != 'https://aegis.securegatewaylabs.com' or gates.get('tls_port') != 443:
        errors.append('unexpected registered Hub endpoint')
    if gates.get('rust_source_files_preserved') != 82:
        errors.append('Rust source inventory changed without review')
    for name in TRUTHY_SOURCE_ONLY:
        if gates.get(name) is not True:
            errors.append('source-only feature not evidenced: ' + name)
    for name in UNVERIFIED_FALSE:
        if gates.get(name) is not False:
            errors.append('unverified production claim promoted: ' + name)
    if len(gates.get('unverified', [])) < 9:
        errors.append('production release blockers omitted')

    baseline = json.loads((root / 'M52_SOURCE_BASELINE.json').read_text(encoding='utf-8'))
    rust_files = baseline.get('rust_files', {})
    if len(rust_files) != 82 or len(baseline.get('source_files', {})) != 608:
        errors.append('M52 trusted baseline incomplete')
    for name, expected in rust_files.items():
        actual = digest(root / name)
        if (actual != expected) != (name == RELAY):
            errors.append('unexpected Rust source change: ' + name)
    if {str(p.relative_to(root)) for p in root.rglob('*.rs')} != set(rust_files):
        errors.append('Rust source files added or removed')
    pinned = json.loads((root / 'M51_UNCHANGED_BASELINE.json').read_text(encoding='utf-8'))['files']
    for name, expected in pinned.items():
        if digest(root / name) != expected:
            errors.append('legacy or managed trust-boundary file modified: ' + name)

    relay = (root / RELAY).read_text(encoding='utf-8')
    required_source = (
        'h.relay_socket(id, actor.id, role, socket).await',
        'fn relay_stage_allows(session: &ManagedConnectRequest',
        '!consumed && &session.expires_at > now',
        'let stage = if joining {',
        'relay_stage_allows(session, consumed, joining, &now)',
        'fn take_matching_room(rooms: &mut HashMap',
        'Arc::ptr_eq(active, room)',
        'take_matching_room(&mut entries, id, room)',
        'let Some(current) = removed else { return; };',
        'async fn consume_registered_room(',
        '*guard.stop.borrow() || !*guard.ready.borrow()',
        'self.consume_once(id, signed_host_id)',
        'self.consume_registered_room(&id, &participant, &room).await',
        'pairing_policy(&state.managed, id, signed_host_id, &now)?;',
        'state.managed.consumed_relay_requests.insert(id.to_owned())',
        'self.close_relay(&id, &room).await',
        'fn stale_room_teardown_never_closes_a_new_registered_room()',
        'fn relay_state_requires_durable_one_use_commit_for_live_forwarding()',
    )
    for check in required_source:
        if check not in relay:
            errors.append('M53 relay invariant missing: ' + check)
    if 'self.close_relay(&id).await' in relay:
        errors.append('unsafe ID-only room teardown present')
    cargo = (root / 'crates/aegis-hub/Cargo.toml').read_text(encoding='utf-8')
    managed = (root / 'crates/aegis-hub/src/server/managed.rs').read_text(encoding='utf-8')
    legacy = (root / 'crates/aegis-hub/src/server.rs').read_text(encoding='utf-8')
    if not re.search(r'(?m)^default\s*=\s*\[\s*\]$', cargo):
        errors.append('experimental feature became a default Cargo feature')
    if 'if relay_enabled { router.merge(relay::routes()) } else { router }' not in managed:
        errors.append('explicit managed relay server opt-in missing')
    if '.layer(middleware::from_fn(require_legacy_certificate))' not in legacy:
        errors.append('legacy mTLS relay guard changed')
    if 'thepalaceus.com' in '\n'.join((root / p).read_text(errors='replace').lower()
         for p in (RELAY, 'crates/aegis-hub/src/managed_relay.rs')):
        errors.append('forbidden corporate hostname present in experimental relay')

    manifest = json.loads((root / 'SOURCE_MANIFEST.json').read_text(encoding='utf-8'))
    files = manifest.get('files', {})
    actual_files = {p.relative_to(root).as_posix() for p in root.rglob('*')
                    if p.is_file() and not ({'.pytest_cache', '__pycache__'} &
                                             set(p.relative_to(root).parts))
                    and p.suffix != '.pyc'}
    if len(files) < 608 or manifest.get('application_runtime_rust_files') != 82:
        errors.append('incomplete cumulative source inventory')
    if actual_files != set(files) | {'SOURCE_MANIFEST.json'}:
        errors.append('undeclared or missing source paths in release package')
    for name, expected in files.items():
        file = root / name
        if not file.is_file() or file.is_symlink() or digest(file) != expected:
            errors.append('source manifest digest mismatch: ' + name)
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--require-production', action='store_true')
    args = parser.parse_args()
    try:
        errors = validate(args.root.resolve())
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as error:
        errors = [str(error)]
    if errors:
        for error in errors:
            print('M53 EVIDENCE INVALID:', error, file=sys.stderr)
        return 3
    print('AEGIS M53 source integrity and managed-relay lifecycle controls PASS; production NO-GO')
    return 3 if args.require_production else 0


if __name__ == '__main__':
    raise SystemExit(main())
