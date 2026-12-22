"""Device-bound signed requests and presence. Does not authorize remote control."""
from __future__ import annotations
import hashlib
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .registry import ControlError, Registry


def device_transcript(device_id: str, timestamp: int, nonce: str, method: str, path: str, body: bytes) -> bytes:
    return (f'AEGIS-M40-DEVICE-V1\n{device_id}\n{timestamp}\n{nonce}\n{method}\n{path}\n'
            f'{hashlib.sha256(body).hexdigest()}\n').encode('ascii')


class DeviceProofs:
    def __init__(self, registry: Registry):
        self.registry = registry

    def verify_request(self, device_id: str, *, timestamp: int, nonce: str, signature: bytes,
                       method: str, path: str, body: bytes, refresh_presence: bool = False) -> dict:
        """Authenticate and consume a signed device request nonce atomically."""
        if (not isinstance(device_id, str) or len(device_id) != 16 or not device_id.isascii()
            or not device_id.isdecimal() or type(timestamp) is not int
            or abs(int(time.time()) - timestamp) > 60
            or not isinstance(nonce, str) or len(nonce) != 64
            or any(c not in '0123456789abcdef' for c in nonce)
            or not isinstance(signature, bytes) or len(signature) > 256
            or method not in ('GET', 'POST')
            or not isinstance(path, str) or not path.startswith('/api/v2/devices/')
            or not isinstance(body, bytes) or len(body) > 8192):
            raise ControlError('device proof invalid or outside time window')
        now = int(time.time())
        with self.registry._mutation():
            row = self.registry._db.execute('''SELECT d.disabled,d.tenant_id,k.public_key_spki
                FROM devices d JOIN device_keys k ON k.device_id=d.id WHERE d.id=?''',
                (device_id,)).fetchone()
            if row is None or row['disabled']:
                raise ControlError('device disabled or not registered')
            try:
                pub = serialization.load_der_public_key(row['public_key_spki'])
                if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP384R1):
                    raise ControlError('invalid device key curve')
                pub.verify(signature, device_transcript(device_id,timestamp,nonce,method,path,body),
                           ec.ECDSA(hashes.SHA384()))
            except (InvalidSignature, ValueError, TypeError) as exc:
                raise ControlError('device signature invalid') from exc
            if self.registry._db.execute('''SELECT 1 FROM device_nonces WHERE device_id=? AND nonce=?''',
                    (device_id,nonce)).fetchone():
                raise ControlError('replayed device proof')
            self.registry._db.execute('''INSERT INTO device_nonces(device_id,nonce,expires)
                VALUES(?,?,?)''', (device_id,nonce,now+180))
            if refresh_presence:
                self.registry._db.execute('''INSERT INTO device_presence(device_id,last_seen,expires)
                   VALUES(?,?,?) ON CONFLICT(device_id) DO UPDATE SET
                   last_seen=excluded.last_seen,expires=excluded.expires''', (device_id,now,now+90))
                self.registry._audit(row['tenant_id'],'device:'+device_id,'device.heartbeat',device_id)
            self.registry._db.execute('DELETE FROM device_nonces WHERE expires<?', (now-30,))
            return {'device_id':device_id,'online':True,'lease_expires':now+90}

    def heartbeat(self, device_id: str, *, timestamp: int, nonce: str, signature: bytes,
                  path: str, body: bytes) -> dict:
        return self.verify_request(device_id,timestamp=timestamp,nonce=nonce,signature=signature,
                                   method='POST',path=path,body=body,refresh_presence=True)
