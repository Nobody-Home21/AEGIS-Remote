"""Temporary signed Quick Support lab registration; NOT a remote-session grant.

Quick private keys and passwords are process scoped. The server has no copy of
the local password and never provides an unattended control authorization.
"""
from __future__ import annotations
import hashlib
import re
import secrets
import threading
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .registry import ControlError, Registry
from .device_proofs import device_transcript


def quick_transcript(challenge_id: str,nonce: str,alias: str) -> bytes:
    return f'AEGIS-M40-QUICK-V1\n{challenge_id}\n{nonce}\n{alias}\n'.encode('utf-8')


class QuickLeases:
    def __init__(self, registry: Registry, clock=time.time):
        self._registry=registry
        self._clock=clock
        self._lock=threading.RLock()
        self._pending={}
        self._leases={}

    def _purge(self):
        now=self._clock()
        self._pending={k:v for k,v in self._pending.items() if v['expires']>now}
        self._leases={k:v for k,v in self._leases.items() if v['expires']>now}

    def challenge(self,alias:str,spki:bytes)->dict:
        if not isinstance(alias,str) or not 1<=len(alias)<=64 or not alias.isprintable():
            raise ControlError('invalid Quick Support alias')
        try:
            pub=serialization.load_der_public_key(spki)
        except ValueError as exc:
            raise ControlError('invalid Quick Support public key') from exc
        if not isinstance(pub,ec.EllipticCurvePublicKey) or not isinstance(pub.curve,ec.SECP384R1):
            raise ControlError('P-384 Quick Support identity required')
        with self._lock:
            self._purge()
            if len(self._pending)>=128:
                raise ControlError('Quick registration capacity exceeded')
            challenge_id=secrets.token_hex(16)
            nonce=secrets.token_hex(32)
            self._pending[challenge_id]={'nonce':nonce,'alias':alias,
                  'spki':spki,'expires':self._clock()+120}
            return {'challenge_id':challenge_id,'nonce':nonce,'expires_in_seconds':120}

    def register(self, challenge_id:str, spki:bytes,signature:bytes)->dict:
        with self._lock:
            self._purge()
            pending=self._pending.pop(challenge_id,None)
            if pending is None or pending['spki']!=spki or not isinstance(signature,bytes) or len(signature)>256:
                raise ControlError('Quick registration proof invalid or expired')
            pub=serialization.load_der_public_key(spki)
            try:
                pub.verify(signature,quick_transcript(challenge_id,pending['nonce'],pending['alias']),
                            ec.ECDSA(hashes.SHA384()))
            except InvalidSignature as exc:
                raise ControlError('Quick registration signature mismatch') from exc
            if len(self._leases)>=128:
                raise ControlError('Quick registration capacity exceeded')
            with self._registry._mutation():
                now=int(self._clock())
                self._registry._db.execute('DELETE FROM quick_reservations WHERE expires<=?',(now,))
                for _ in range(50):
                    code=''.join(secrets.choice('0123456789') for _ in range(16))
                    if (code not in self._leases and
                          not self._registry._db.execute('SELECT 1 FROM devices WHERE id=?',(code,)).fetchone() and
                          not self._registry._db.execute('SELECT 1 FROM quick_reservations WHERE device_id=?',(code,)).fetchone()):
                        break
                else:
                    raise ControlError('Quick ID allocation exhausted')
                self._registry._db.execute('INSERT INTO quick_reservations(device_id,expires) VALUES(?,?)',
                                           (code,now+900))
            self._leases[code]={'alias':pending['alias'],'spki':spki,
                'expires':self._clock()+900,'nonces':set()}
            return {'device_id':code,'edition':'quick','expires_in_seconds':900,
                    'remote_control_authorized':False}

    def device_action(self,device_id:str,*,timestamp:int,nonce:str,signature:bytes,
                      method:str,path:str,body:bytes)->dict:
        if (not isinstance(device_id,str) or not re.fullmatch(r'[0-9]{16}',device_id)
            or type(timestamp) is not int or abs(self._clock()-timestamp)>60
            or not isinstance(nonce,str) or not re.fullmatch(r'[0-9a-f]{64}',nonce)
            or not isinstance(signature,bytes) or len(signature)>256):
            raise ControlError('invalid Quick proof')
        with self._lock:
            self._purge()
            item=self._leases.get(device_id)
            if item is None or nonce in item['nonces']:
                raise ControlError('Quick device lease missing or proof replayed')
            pub=serialization.load_der_public_key(item['spki'])
            try:
                pub.verify(signature,device_transcript(device_id,timestamp,nonce,method,path,body),
                           ec.ECDSA(hashes.SHA384()))
            except InvalidSignature as exc:
                raise ControlError('Quick proof signature mismatch') from exc
            item['nonces'].add(nonce)
            if method=='DELETE':
                with self._registry._mutation():
                    self._registry._db.execute('DELETE FROM quick_reservations WHERE device_id=?',(device_id,))
                del self._leases[device_id]
                return {'closed':True}
            if method=='POST' and path.endswith('/heartbeat'):
                with self._registry._mutation():
                    self._registry._db.execute('UPDATE quick_reservations SET expires=? WHERE device_id=?',
                                               (int(self._clock())+900,device_id))
                item['expires']=self._clock()+900
                return {'device_id':device_id,'online':True,'expires_in_seconds':900}
            raise ControlError('invalid Quick action')

    def active(self)->int:
        with self._lock:
            self._purge()
            return len(self._leases)
