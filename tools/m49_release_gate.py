#!/usr/bin/env python3
"""M49 release gate. Source checks cannot substitute for native acceptance."""
from pathlib import Path
import argparse, json, sys

p=argparse.ArgumentParser()
p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[1])
p.add_argument('--require-production',action='store_true')
a=p.parse_args()
try:
    gates=json.loads((a.root/'M49_RELEASE_GATES.json').read_text())
    checks=(
        gates['status']=='NO-GO',
        gates['safe_existing_hub']=='LEAVE_UNCHANGED',
        gates['remote_control_authorized_by_managed_api'] is False,
        gates['native_compilation_verified'] is False,
        gates['production_deployment_approved'] is False,
        len(gates['unverified'])>=6,
    )
    if not all(checks):
        raise ValueError('production gate evidence is missing, incomplete, or unsafe')
    print('AEGIS M49 native managed-session source: PRODUCTION NO-GO')
    for reason in gates['unverified']:print('BLOCKED:',reason)
    sys.exit(3 if a.require_production else 0)
except (AssertionError, OSError, TypeError, ValueError, KeyError) as exc:
    print('M49 release-gate validation error:',exc,file=sys.stderr)
    sys.exit(3)
