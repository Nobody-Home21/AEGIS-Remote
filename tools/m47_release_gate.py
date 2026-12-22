#!/usr/bin/env python3
"""Fail-closed M47 product gate; source integrity is not product acceptance."""
import argparse
import json
from pathlib import Path
import sys

p=argparse.ArgumentParser()
p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[1])
p.add_argument('--require-production',action='store_true')
a=p.parse_args()
try:
    gates=json.loads((a.root/'M47_RELEASE_GATES.json').read_text())
    blockers=gates['blocking_gates']
    if gates['status']!='NO-GO' or gates['live_release_approved'] is not False or len(blockers)<5:
        raise ValueError('M47 release evidence unexpectedly changed: independent review required')
    print('AEGIS M47: source candidate verified separately; PRODUCTION NO-GO')
    for name,reason in blockers.items(): print(f'BLOCKED {name}: {reason}')
    sys.exit(2 if a.require_production else 0)
except (OSError,KeyError,ValueError,TypeError) as exc:
    print(f'GATE ERROR: {exc}',file=sys.stderr)
    sys.exit(2)
