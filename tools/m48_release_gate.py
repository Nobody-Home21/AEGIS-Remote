#!/usr/bin/env python3
"""Explicitly refuse production promotion without independent native evidence."""
from pathlib import Path
import argparse
import json
import sys

p=argparse.ArgumentParser()
p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[1])
p.add_argument('--require-production',action='store_true')
a=p.parse_args()
try:
    meta=json.loads((a.root/'M48_RELEASE_GATES.json').read_text())
    if (meta.get('release_status')!='NO-GO' or len(meta.get('blocking',[]))!=5
            or meta.get('safe_existing_hub')!='LEAVE_UNCHANGED'):
        raise ValueError('release-gate evidence altered or incomplete')
    print('AEGIS M48 engineering source. Production gate: NO-GO.')
    for item in meta['blocking']:print('OPEN:',item)
    sys.exit(3 if a.require_production else 0)
except (OSError,ValueError) as exc:
    print('RELEASE GATE ERROR:',exc,file=sys.stderr)
    sys.exit(3)
