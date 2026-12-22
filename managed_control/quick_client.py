"""Process-lifetime Quick Support ID and rotating local secret demonstration.

Cannot currently transfer a screen: the production Rust relay and matching
Quick Support Windows UI are not integrated with this API.
"""
from __future__ import annotations
import argparse
import json
import secrets
import signal
import ssl
import time
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .client_agent import b64
from .secure_transport import request as secure_request
from .device_proofs import device_transcript
from .quick_access import QuickAccess
from .quick_leases import quick_transcript


def post(endpoint,ca,path,payload,headers=None,method='POST'):
    body=json.dumps(payload,separators=(',',':')).encode() if method=='POST' else None
    return secure_request(endpoint,ca,path,method,payload=body,headers=headers or {},timeout=10)


def launch_quick(endpoint,ca,alias):
    private=ec.generate_private_key(ec.SECP384R1())
    spki=private.public_key().public_bytes(serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    challenge=post(endpoint,ca,'/api/v2/quick/challenges',{'alias':alias,'public_key_spki':b64(spki)})
    signature=private.sign(quick_transcript(challenge['challenge_id'],challenge['nonce'],alias),
                           ec.ECDSA(hashes.SHA384()))
    enrollment=post(endpoint,ca,'/api/v2/quick/registrations',
          {'challenge_id':challenge['challenge_id'],'public_key_spki':b64(spki),'signature':b64(signature)})
    quick=QuickAccess()
    quick.id=enrollment['device_id']
    return private,quick


def action(private, endpoint,ca,device_id,method,path):
    now=int(time.time());nonce=secrets.token_hex(32)
    payload=b'' if method=='DELETE' else b'{}'
    signature=private.sign(device_transcript(device_id,now,nonce,method,path,payload),
                            ec.ECDSA(hashes.SHA384()))
    return post(endpoint,ca,path,{},headers={'X-Aegis-Timestamp':str(now),
         'X-Aegis-Nonce':nonce,'X-Aegis-Signature':b64(signature)},method=method)


def main():
    parser=argparse.ArgumentParser(description='Lab Quick Support ID lifecycle (NO desktop control)')
    parser.add_argument('--endpoint',required=True)
    parser.add_argument('--ca-cert',required=True)
    parser.add_argument('--alias',default='QuickSupport')
    args=parser.parse_args()
    private,quick=launch_quick(args.endpoint,args.ca_cert,args.alias)
    print('AEGIS Quick Support LAB ID:',quick.id)
    print('Temporary local password:',quick.visible_password)
    print('No remote-control session can be established in this pilot API.')
    print('Press Ctrl+C to revoke the temporary ID.')
    try:
        while True:
            action(private,args.endpoint,args.ca_cert,quick.id,'POST',f'/api/v2/quick/{quick.id}/heartbeat')
            time.sleep(30)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            action(private,args.endpoint,args.ca_cert,quick.id,'DELETE',f'/api/v2/quick/{quick.id}')
            print('Temporary Quick ID revoked.')
        except (OSError,HTTPError):
            print('Server revocation not confirmed; lease automatically expires.')
        quick.close()


if __name__=='__main__':main()
