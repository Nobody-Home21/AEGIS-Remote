"""M41 managed Host/Full signed attended-consent console (LAB ONLY).

This only proves that a registered endpoint receives and answers a technician
request. Approval does not enable capture/input, relay or unattended control.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import secrets
import sys
import time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from urllib.error import HTTPError
from .client_agent import _load_private,b64,heartbeat
from .device_proofs import device_transcript
from .registry import ControlError
from .secure_transport import request as secure_request


_ID = re.compile(r'^[0-9]{16}$')
_TICKET = re.compile(r'^[0-9a-f]{32}$')


def _identity(root: str):
    path=Path(root)
    if not path.is_absolute() or path.is_symlink():
        raise ControlError('absolute identity directory required')
    receipt_file=path/'enrollment.json'
    if receipt_file.is_symlink() or not receipt_file.is_file() or receipt_file.stat().st_size>4096:
        raise ControlError('invalid enrollment receipt')
    receipt=json.loads(receipt_file.read_text(encoding='utf-8'))
    device_id=receipt.get('device_id')
    if not isinstance(device_id,str) or not _ID.fullmatch(device_id) or receipt.get('edition') not in ('host','full'):
        raise ControlError('invalid Host or Full enrollment receipt')
    private=_load_private(path/('device-key.dpapi' if sys.platform=='win32' else 'device-key.der'))
    return device_id,private


def signed_action(endpoint: str, ca_cert: str, identity_dir: str,
                  method: str, route: str, data: dict | None = None) -> dict:
    device_id,private=_identity(identity_dir)
    if not route.startswith(f'/api/v2/devices/{device_id}/requests'):
        raise ControlError('request path does not match device identity')
    payload=json.dumps(data,separators=(',',':'),sort_keys=True).encode('utf-8') if data is not None else b''
    if (method=='GET' and data is not None) or (method=='POST' and data is None):
        raise ControlError('invalid signed method/body')
    now=int(time.time())
    nonce=secrets.token_hex(32)
    signature=private.sign(device_transcript(device_id,now,nonce,method,route,payload),
                            ec.ECDSA(hashes.SHA384()))
    try:
        return secure_request(endpoint,ca_cert,route,method,payload=payload if method=='POST' else None,
            headers={'X-Aegis-Timestamp':str(now),'X-Aegis-Nonce':nonce,
                     'X-Aegis-Signature':b64(signature)})
    except HTTPError as exc:
        raise ControlError(f'consent API rejected request: HTTP {exc.code}') from exc


def pending(endpoint: str, ca_cert: str, identity_dir: str) -> dict:
    device_id,_=_identity(identity_dir)
    return signed_action(endpoint,ca_cert,identity_dir,'GET',f'/api/v2/devices/{device_id}/requests')


def decide(endpoint: str, ca_cert: str, identity_dir: str, request_id: str, *, approve: bool) -> dict:
    if not isinstance(request_id,str) or not _TICKET.fullmatch(request_id):
        raise ControlError('invalid request identifier')
    device_id,_=_identity(identity_dir)
    return signed_action(endpoint,ca_cert,identity_dir,'POST',
        f'/api/v2/devices/{device_id}/requests/{request_id}/decision',
        {'decision':'approve' if approve else 'deny'})




def full_password_step(endpoint: str, ca_cert: str, identity_dir: str,
                       ephemeral_state: dict, vault=None) -> list[dict]:
    """One signed Full password-poll step; private challenges live in RAM only.

    A valid local secret changes only the lab request status. This never
    enables capture/input, the Rust relay, or a Windows unattended session.
    """
    from .full_password_store import FullPasswordVault
    from .sealed_password import Recipient, sign_challenge, encode, open_password, canonical
    device_id,device_key=_identity(identity_dir)
    identity=json.loads((Path(identity_dir)/'enrollment.json').read_text(encoding='utf-8'))
    if identity.get('edition')!='full':
        raise ControlError('Full password worker requires a Full device identity')
    vault=vault if vault is not None else FullPasswordVault(identity_dir)
    result=pending(endpoint,ca_cert,identity_dir)
    events=[]
    active={row['request_id'] for row in result['requests'] if row.get('password_required')}
    for key in list(ephemeral_state):
        if key not in active:del ephemeral_state[key]
    for item in result['requests']:
        if not item.get('password_required'):
            continue
        ticket=item['request_id']
        if ticket not in ephemeral_state:
            # A lost ephemeral private key cannot be recovered from the Hub;
            # the request must time out instead of reusing a static recipient.
            if item['challenge_ready']:
                events.append({'request_id':ticket,'state':'ephemeral-key-lost'})
                continue
            recipient=Recipient.generate()
            challenge_nonce=encode(secrets.token_bytes(32))
            metadata={'request_id':ticket,'target_id':device_id,'actor_subject':item['requested_by'],
                      'scope':item['scope'],'expires_at':item['expires_at'],
                      'challenge_nonce':challenge_nonce}
            signature=sign_challenge(device_key,metadata,recipient.spki)
            route=f'/api/v2/devices/{device_id}/requests/{ticket}/password-challenge'
            signed_action(endpoint,ca_cert,identity_dir,'POST',route,
                {'challenge_spki':recipient.spki,'challenge_nonce':challenge_nonce,
                 'device_signature':signature})
            ephemeral_state[ticket]=(recipient,metadata)
            events.append({'request_id':ticket,'state':'challenge-published'})
        if not item['envelope_ready']:
            continue
        recipient,metadata=ephemeral_state[ticket]
        route=f'/api/v2/devices/{device_id}/requests/{ticket}/sealed-password'
        delivery=signed_action(endpoint,ca_cert,identity_dir,'GET',route)
        # The broker must not be able to substitute a different request context
        # or recipient without triggering a locally verified mismatch.
        if canonical(delivery)!=canonical(metadata) or delivery['challenge_spki']!=recipient.spki:
            raise ControlError('password delivery context changed')
        valid=False
        try:
            candidate=open_password(recipient,metadata,delivery['envelope'])
            valid=vault.verify_local(candidate)
            del candidate
        except ControlError:
            valid=False
        route=f'/api/v2/devices/{device_id}/requests/{ticket}/password-decision'
        outcome=signed_action(endpoint,ca_cert,identity_dir,'POST',route,{'valid':valid})
        del ephemeral_state[ticket]
        events.append({'request_id':ticket,'state':outcome['state'],
                       'remote_control_authorized':False})
    return events

def main():
    p=argparse.ArgumentParser(description='M41 LAB consent console; NO remote control capability')
    p.add_argument('--endpoint',required=True)
    p.add_argument('--ca-cert',required=True)
    p.add_argument('--identity-dir',required=True)
    p.add_argument('--once',action='store_true',help='read and print pending requests, do not approve')
    p.add_argument('--full-password-worker',action='store_true',help='run endpoint-only sealed Full-password worker, never remote control')
    args=p.parse_args()
    if args.full_password_worker:
        print('AEGIS M42 LAB: Full custom-password verifier; signaling only, no relay grant.')
        ephemeral={}
        next_heartbeat=0.0
        backoff=2
        try:
            while True:
                try:
                    if time.monotonic()>=next_heartbeat:
                        heartbeat(args.endpoint,args.ca_cert,args.identity_dir)
                        next_heartbeat=time.monotonic()+30
                    for event in full_password_step(args.endpoint,args.ca_cert,args.identity_dir,ephemeral):
                        print('Password request',event['request_id'],event['state'],'(NO relay grant)')
                    backoff=2
                    time.sleep(3)
                except (ControlError,OSError) as exc:
                    print('Full password worker unavailable:',type(exc).__name__,file=sys.stderr)
                    time.sleep(backoff);backoff=min(backoff*2,30);next_heartbeat=0.0
        except KeyboardInterrupt:
            print('Full password worker stopped; ephemeral challenge keys discarded.')
        return
    if args.once:
        heartbeat(args.endpoint,args.ca_cert,args.identity_dir)
        result=pending(args.endpoint,args.ca_cert,args.identity_dir)
        print(json.dumps(result,indent=2))
        return
    if not sys.stdin.isatty():
        p.error('interactive TTY required to approve or deny requests')
    print('AEGIS M41 LAB: attended-authorization console. No remote control can start.')
    seen=set()
    next_heartbeat=0.0
    backoff=2
    try:
        while True:
            try:
                if time.monotonic() >= next_heartbeat:
                    # Keep a presence lease. No separate heartbeat terminal needed.
                    heartbeat(args.endpoint,args.ca_cert,args.identity_dir)
                    next_heartbeat=time.monotonic()+30
                result=pending(args.endpoint,args.ca_cert,args.identity_dir)
                for item in result['requests']:
                    if item['request_id'] in seen:
                        continue
                    seen.add(item['request_id'])
                    print('Request:',item['request_id'],'from',item['requested_by'],
                          'scope',item['scope'],'expires',item['expires_at'])
                    choice=input('Approve this LAB request? Type approve, deny, or skip: ').strip().lower()
                    if choice in ('approve','deny'):
                        answer=decide(args.endpoint,args.ca_cert,args.identity_dir,
                                      item['request_id'],approve=choice=='approve')
                        print('Signed decision:',answer['state'],'(NO relay grant)')
                backoff=2
                time.sleep(5)
            except (OSError,ControlError) as exc:
                print('Endpoint temporarily unavailable or no longer authorized:',
                      type(exc).__name__, file=sys.stderr)
                time.sleep(backoff)
                backoff=min(backoff*2,30)
                next_heartbeat=0
    except KeyboardInterrupt:
        print('Consent console stopped.')


if __name__=='__main__':
    main()
