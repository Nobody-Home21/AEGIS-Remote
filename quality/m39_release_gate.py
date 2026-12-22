"""Machine-readable M39 release/acceptance audit: intentionally NO-GO.

Usage:
 python -m quality.m39_release_gate --root . --json report.json
 python -m quality.m39_release_gate --require-production  # exits nonzero

A source inventory and offline unit tests never establish end-to-end feature
completion, signed release provenance, physical machine acceptance or security
approval. Unknown milestones are explicitly blocked, never guessed green.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from quality.full_product_sanity import check

GATES = {
    'hub_v2': 'Rust Hub v2 authenticated tenant control plane, persistent migration, real online enrollment and TLS compatibility',
    'windows_auto_enrollment': 'Full/Host/Quick automatically connect to actual Hub and obtain IDs; signed Windows deployment',
    'password_session_authorization': 'Full custom password PAKE, Quick rotating one-use password and live revocation bound to E2EE remote control',
    'web_portal': 'Production tenant-aware MFA-backed login, user/roles/groups/device CRUD and browser remote sessions',
    'commercial_acceptance': 'Native Windows/Linux builds, end-to-end 2-PC acceptance, signed packages, security review and recovery tests',
}

def evaluate(root: Path) -> dict:
    errors=check(root)
    tests=(root/'managed_control/tests/test_m39_integration.py').is_file()
    return {
        'product': 'AEGIS M42 sealed-Full-password engineering-lab continuation',
        'release_status': 'NO-GO',
        'source_integrity': 'PASS' if not errors else 'FAIL',
        'source_errors': errors,
        'offline_integration_tests_present': tests,
        'gates': {k:{'status':'BLOCKED','requirement':v} for k,v in GATES.items()},
        'lab_capabilities': {
            'loopback_https_enrollment': 'TESTED-ONLY-IN-LAB',
            'tenant_device_registry': 'TESTED-ONLY-IN-LAB',
            'signed_presence': 'TESTED-ONLY-IN-LAB',
            'quick_temporary_id': 'TESTED-ONLY-IN-LAB',
            'operator_portal': 'LOOPBACK-ONLY; NO OIDC/MFA',
            'attended_connection_intents': 'TESTED-ONLY-IN-LAB; NO RELAY AUTHORIZATION',
            'signed_endpoint_consent': 'TESTED-ONLY-IN-LAB; NO DESKTOP CONTROL',
            'sealed_full_password_signaling': 'TESTED-ONLY-IN-LAB; endpoint-only Argon2id check; NO RELAY GRANT',
            'browser_webcrypto_python_interop': 'TESTED-ONLY-IN-LAB; no production key pinning',
            'loopback_transport_redirect_and_proxy_block': 'TESTED-ONLY-IN-LAB',
        },
        'explanation': 'M42 Python HTTPS lab now verifies an endpoint-sealed Full password, but all approvals remain signaling-only. The live Rust Hub, native Full/Host/Quick clients, OIDC/MFA portal and E2EE relay remain unintegrated.',
    }

def main(argv=None) -> int:
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[1])
    p.add_argument('--json',type=Path,default=None)
    p.add_argument('--require-production',action='store_true')
    args=p.parse_args(argv)
    report=evaluate(args.root)
    if args.json:
        args.json.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(f"AEGIS M42: {report['source_integrity']} source; {report['release_status']} production")
    for k,v in report['gates'].items(): print(f" {v['status']}: {k}: {v['requirement']}")
    if report['source_errors']:
        for e in report['source_errors']: print('SOURCE FAIL:',e,file=sys.stderr)
        return 2
    return 3 if args.require_production else 0

if __name__=='__main__': raise SystemExit(main())
