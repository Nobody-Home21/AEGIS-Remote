"""Validate a PROPOSED M39 Windows installer config without printing secrets.

Run: python3 -m managed_control.validate_config /secure/host-enroll.json

This does NOT enroll or install AEGIS on any endpoint.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import re
import sys
import uuid
from urllib.parse import urlsplit
from .registry import ControlError

_FIELDS={'schema','hub_url','tenant_id','group_id','enrollment_key',
         'edition','auto_assign','update_channel'}
TOKEN=re.compile(r'^ae1\.[a-f0-9-]{36}\.[A-Za-z0-9_-]{43}$')


def _strict_pairs(pairs):
    data={}
    for key,value in pairs:
        if key in data:
            raise ControlError('duplicate JSON field')
        data[key]=value
    return data


def validate_config(path: str) -> dict:
    target=Path(path)
    if not target.is_absolute() or target.is_symlink() or not target.is_file() or target.stat().st_size>16_384:
        raise ControlError('require regular, nonlinked absolute config path <=16 KiB')
    if os.name != 'nt' and target.stat().st_mode & 0o077:
        raise ControlError('config file must not be readable by group/others')
    data=json.loads(target.read_text(encoding='utf-8'),object_pairs_hook=_strict_pairs)
    if not isinstance(data,dict) or set(data)!=_FIELDS:
        raise ControlError('missing or unknown configuration fields')
    if type(data['schema']) is not int or data['schema']!=2 or data['edition']!='host' or \
       data['auto_assign'] is not True or data['update_channel'] not in ('stable','pilot'):
        raise ControlError('unsupported configuration version or values')
    for name in ('tenant_id','group_id'):
        try:uuid.UUID(data[name])
        except (ValueError,TypeError,AttributeError) as exc:raise ControlError('invalid '+name) from exc
    if not isinstance(data['enrollment_key'],str) or not TOKEN.fullmatch(data['enrollment_key']):
        raise ControlError('missing or malformed enrollment key')
    url=urlsplit(data['hub_url'])
    if url.scheme!='https' or url.hostname!='aegis.securegatewaylabs.com' or \
       url.port not in (None,443) or url.username or url.password or url.path or url.query or url.fragment:
        raise ControlError('unexpected Hub origin')
    return {'tenant_id':data['tenant_id'], 'group_id':data['group_id'],
            'edition':data['edition'], 'hub_url':data['hub_url']}


def main(argv=None):
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('path',help='absolute path to protected future-installer configuration')
    args=p.parse_args(argv)
    try:
        result=validate_config(args.path)
    except (ControlError,OSError,ValueError) as exc:
        print('FAIL: configuration is not ready:',str(exc),file=sys.stderr)
        return 1
    print('PASS: M39 proposed config schema and permissions; no enrollment was attempted.')
    print('Edition:',result['edition'],'Tenant:',result['tenant_id'])
    return 0


if __name__=='__main__':raise SystemExit(main())
