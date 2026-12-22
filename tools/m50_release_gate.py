#!/usr/bin/env python3
"""Fail closed: native-source checks are never commercial deployment evidence."""
from pathlib import Path
import argparse
import json
import sys


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    p.add_argument('--require-production', action='store_true')
    args = p.parse_args()
    try:
        r = args.root.resolve()
        gates = json.loads((r / 'M50_RELEASE_GATES.json').read_text(encoding='utf-8'))
        assert gates['status'] == 'NO-GO'
        assert gates['safe_existing_hub'] == 'LEAVE_UNCHANGED'
        assert gates['experimental_relay_enabled_by_default'] is False
        assert gates['experimental_relay_requires_build_feature_and_server_setting'] is True
        assert gates['remote_control_authorized_by_managed_api'] is False
        assert gates['password_modes_permitted_on_experimental_relay'] is False
        assert gates['commercially_supported_managed_relay'] is False
        for name in ('native_compilation_verified', 'native_windows_runtime_verified',
                     'two_endpoint_encrypted_desktop_session_verified',
                     'production_portal_browser_remote_control_verified',
                     'production_installers_signed', 'production_deployment_approved'):
            assert gates[name] is False, f'unsupported release evidence: {name}'
        assert len(gates['unverified']) >= 8
        assert (r / 'crates/aegis-hub/src/server/managed/relay.rs').is_file()
        assert (r / 'crates/aegis-hub/src/managed_relay.rs').is_file()
        print('AEGIS M50: EXPERIMENTAL SOURCE / COMMERCIAL RELEASE NO-GO')
        for item in gates['unverified']:
            print('BLOCKED:', item)
        return 3 if args.require_production else 0
    except (AssertionError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f'M50 release-gate evidence invalid: {exc}', file=sys.stderr)
        return 3


if __name__ == '__main__':
    raise SystemExit(main())
