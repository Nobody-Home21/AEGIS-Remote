"""M42 loopback lab operator: request a Full ID and send sealed password.

No password appears in process arguments, URLs, logs, or the Hub registry.
The approved result is only an application-level signaling state, not remote
control authorization. A password is never accepted from an unauthenticated
operator or sent in cleartext in HTTP JSON.
"""
from __future__ import annotations
import argparse
import getpass
import hashlib
import hmac
import re
import json
from pathlib import Path
import sys
import time
from urllib.error import HTTPError
from .secure_transport import request as secure_request
from .sealed_password import seal_password, decode, verify_challenge
from .registry import ControlError


def _api(endpoint: str, ca_cert: str, token: str, method: str, route: str, data: dict | None = None) -> dict:
    try:
        return secure_request(endpoint,ca_cert,route,method,
            payload=json.dumps(data,separators=(',',':'),sort_keys=True).encode('utf-8') if data is not None else None,
            headers={'Authorization':'Bearer '+token},timeout=5)
    except HTTPError as exc:
        raise ControlError(f'M42 lab request denied (HTTP {exc.code})') from exc


def require_trusted_device(key: dict, pinned_fingerprint: str) -> None:
    """Reject an untrusted intermediary substituting both signing key and challenge."""
    if not isinstance(pinned_fingerprint,str) or not re.fullmatch(r'[0-9a-fA-F]{64}',pinned_fingerprint):
        raise ControlError('independently verified device-key SHA-256 fingerprint required')
    verify_challenge(key,key['challenge_spki'],key['challenge_signature'],key['device_spki'])
    actual=hashlib.sha256(decode(key['device_spki'],1500)).hexdigest()
    if not hmac.compare_digest(actual,pinned_fingerprint.lower()):
        raise ControlError('trusted device-key fingerprint mismatch')


def connect_full(endpoint: str, ca_cert: str, operator_token: str, device_id: str,
                 password: str, scope: str = 'view', *, trusted_device_sha256: str,
                 clock=time.time,
                 sleeper=time.sleep, on_request=None) -> dict:
    if not isinstance(device_id,str) or len(device_id)!=16 or not device_id.isdecimal():
        raise ControlError('16-digit Support ID required')
    if scope not in ('view','pointer'):
        raise ControlError('invalid scope')
    req=_api(endpoint,ca_cert,operator_token,'POST','/api/v2/sessions',
             {'target_id':device_id,'scope':scope,'require_password':True})
    request_id=req['request_id']
    if on_request is not None: on_request(req)
    # Only an enrolled Full endpoint can publish its signed ephemeral key.
    # Short expiry limits credential exposure even if the operator abandons the tab.
    key_deadline = min(req['expires_at'], clock()+20)
    while clock() < key_deadline:
        try:
            key=_api(endpoint,ca_cert,operator_token,'GET',
                     f'/api/v2/sessions/{request_id}/password-key')
            break
        except ControlError:
            sleeper(0.5)
    else:
        return {'request_id':request_id,'state':'challenge-unavailable',
                'remote_control_authorized':False}
    require_trusted_device(key,trusted_device_sha256)
    envelope=seal_password(password,key)
    _api(endpoint,ca_cert,operator_token,'POST',f'/api/v2/sessions/{request_id}/sealed-password',envelope)
    del password, envelope
    while clock() < req['expires_at']:
        status=_api(endpoint,ca_cert,operator_token,'GET',f'/api/v2/sessions/{request_id}')
        if status['state']!='pending':
            return status
        sleeper(0.5)
    return {'request_id':request_id,'state':'expired','remote_control_authorized':False}


def main():
    p=argparse.ArgumentParser(description='M42 LAB Full password consent, NOT remote control')
    p.add_argument('--endpoint',required=True)
    p.add_argument('--ca-cert',required=True)
    p.add_argument('--operator-token-file',required=True,help='Operator token file; never pass token on CLI')
    p.add_argument('--support-id',required=True)
    p.add_argument('--scope',choices=['view','pointer'],default='view')
    p.add_argument('--trusted-device-sha256',required=True,
                   help='Independently verified enrolled device signing-key fingerprint (64 hex digits)')
    a=p.parse_args()
    token_file=Path(a.operator_token_file)
    if token_file.is_symlink() or not token_file.is_file() or token_file.stat().st_size>512:
        p.error('invalid operator token file')
    import os
    if os.name!='nt' and token_file.stat().st_mode & 0o077:
        p.error('operator token file must be owner-only')
    token=token_file.read_text(encoding='ascii').strip()
    pwd=getpass.getpass('Full custom unattended password (M42 lab only): ')
    print('Requesting endpoint-sealed password authorization. No remote control is available.')
    result=connect_full(a.endpoint,a.ca_cert,token,a.support_id,pwd,a.scope,
                        trusted_device_sha256=a.trusted_device_sha256)
    del pwd
    print('Request',result['request_id'],'result:',result['state'])
    print('Remote desktop control: NOT AVAILABLE in M42 lab')


if __name__=='__main__':main()
