#!/usr/bin/env python3
"""Fail-closed AEGIS M46 release gate. Never treats source tests as UAT."""
from __future__ import annotations
import argparse
import json
from pathlib import Path

BLOCKERS={
    'native_hub_compilation':'Native Linux Hub/Link build, test, clippy and release smoke evidence',
    'native_windows_builds':'Compiled and exercised Full/Host/Quick on supported Windows installations',
    'password_and_relay_binding':'Full+Quick endpoint-only password proof enforced by the actual encrypted Rust session',
    'unattended_policy':'Unattended authorization tied to tenant RBAC, group scope, host consent policy and termination',
    'multi_tenant_oidc_mfa':'Production OIDC+MFA portal with tenant/group RBAC, audited device/user administration and browser control',
    'commercial_acceptance':'Signed installers, independent crypto/security review, backup/upgrade and real two-PC LAN/WAN acceptance',
}

def evaluate(root:Path) -> dict:
    # These checks only ensure that the source package has the right fail-closed
    # integration seam; no local file flag may claim the product is ready.
    routes=(root/'crates/aegis-hub/src/server/managed/consent.rs').read_text()
    model=(root/'crates/aegis-hub/src/model.rs').read_text()
    if '"remote_control_authorized":false' not in routes or 'ManagedConnectPhase' not in model:
        raise RuntimeError('missing native managed session guardrails')
    return {'product':'AEGIS M46 native managed signaling integration',
            'release':'NO-GO',
            'status':'SOURCE INTEGRATION ONLY - NATIVE BUILD NOT EXECUTED HERE',
            'gates':{key:{'status':'BLOCKED','requirement':reason} for key,reason in BLOCKERS.items()},
            'note':'Source integrity and CI workflows alone are not a production acceptance or native build.'}

def main()->int:
    parser=argparse.ArgumentParser()
    parser.add_argument('--root',type=Path,default=Path('.'))
    parser.add_argument('--require-native-evidence',action='store_true')
    args=parser.parse_args()
    report=evaluate(args.root)
    print(json.dumps(report,indent=2))
    # Explicit production gate NEVER passes without independently verified
    # signed build, UAT, OIDC/MFA and relay authorization evidence.
    return 2 if args.require_native_evidence else 0

if __name__=='__main__':
    raise SystemExit(main())
