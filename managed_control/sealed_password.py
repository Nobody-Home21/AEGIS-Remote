"""M42 pilot-only endpoint-sealed Full password request (no relay entitlement).

A P-384 ephemeral ECDH exchange encrypts a *single* operator-supplied Full
password to an endpoint-generated, request-scoped P-384 ephemeral public key.
The local service persists ciphertext only. Endpoint signs its temporary public
key and the canonical request context with its enrolled P-384 identity.

This is an engineering control-plane experiment, NOT a PAKE, production E2EE,
or an unattended desktop-access grant. The current lab operator token model is
not MFA and an operator must independently pin device public-key fingerprints
before treating the broker as untrusted.
"""
from __future__ import annotations

import base64
import json
import secrets
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from .registry import ControlError

_B64 = re.compile(r'^[A-Za-z0-9_-]+$')
_CONTEXT_KEYS = ('actor_subject', 'challenge_nonce', 'expires_at', 'request_id', 'scope', 'target_id')
_DOMAIN = b'AEGIS-M42-full-password-sealed-request-v1'
_SIGNATURE_DOMAIN = b'AEGIS-M42-signed-password-challenge-v1\x00'


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def decode(value: str, maximum: int) -> bytes:
    if not isinstance(value, str) or not 1 <= len(value) <= maximum or not _B64.fullmatch(value):
        raise ControlError('invalid sealed-password encoding')
    try:
        result=base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_',validate=True)
    except (ValueError,base64.binascii.Error) as exc:
        raise ControlError('invalid sealed-password encoding') from exc
    if encode(result) != value:
        raise ControlError('noncanonical sealed-password encoding')
    return result


def spki_public(data: bytes) -> ec.EllipticCurvePublicKey:
    if len(data)>1024:
        raise ControlError('public key exceeds limit')
    try:
        result=serialization.load_der_public_key(data)
    except (ValueError,TypeError) as exc:
        raise ControlError('invalid ephemeral public key') from exc
    if not isinstance(result,ec.EllipticCurvePublicKey) or not isinstance(result.curve,ec.SECP384R1):
        raise ControlError('P-384 ECDH key required')
    return result


def public_der(key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey) -> bytes:
    pub=key.public_key() if isinstance(key,ec.EllipticCurvePrivateKey) else key
    return pub.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)


def context(metadata: dict) -> dict:
    if not isinstance(metadata,dict) or not all(k in metadata for k in _CONTEXT_KEYS):
        raise ControlError('sealed-password context is incomplete')
    result={k:metadata[k] for k in _CONTEXT_KEYS}
    if (not isinstance(result['request_id'],str) or not re.fullmatch(r'[0-9a-f]{32}',result['request_id'])
            or not isinstance(result['target_id'],str) or not re.fullmatch(r'[0-9]{16}',result['target_id'])
            or not isinstance(result['actor_subject'],str) or not 1<=len(result['actor_subject'])<=250
            or result['scope'] not in ('view','pointer')
            or type(result['expires_at']) is not int
            or len(decode(result['challenge_nonce'],48))!=32):
        raise ControlError('invalid sealed-password context')
    return result


def canonical(metadata: dict) -> bytes:
    return json.dumps(context(metadata),separators=(',',':'),sort_keys=True,ensure_ascii=False).encode('utf-8')


def signed_transcript(metadata: dict, challenge_spki: str) -> bytes:
    pub=decode(challenge_spki,1500)
    spki_public(pub)
    return _SIGNATURE_DOMAIN+canonical(metadata)+b'\x00'+pub


def sign_challenge(device_private: ec.EllipticCurvePrivateKey, metadata: dict, challenge_spki: str) -> str:
    der=device_private.sign(signed_transcript(metadata,challenge_spki),ec.ECDSA(hashes.SHA384()))
    r,s=utils.decode_dss_signature(der)
    return encode(r.to_bytes(48,'big')+s.to_bytes(48,'big'))


def verify_challenge(metadata: dict, challenge_spki: str, signature: str, device_spki: str) -> None:
    device=spki_public(decode(device_spki,1500))
    raw=decode(signature,150)
    if len(raw)!=96:
        raise ControlError('invalid signed password challenge')
    der=utils.encode_dss_signature(int.from_bytes(raw[:48],'big'),int.from_bytes(raw[48:],'big'))
    try:
        device.verify(der,signed_transcript(metadata,challenge_spki),ec.ECDSA(hashes.SHA384()))
    except Exception as exc:
        raise ControlError('invalid signed password challenge') from exc


@dataclass
class Recipient:
    """Ephemeral endpoint-only key. Never persist or serialize this private key."""
    key: ec.EllipticCurvePrivateKey

    @classmethod
    def generate(cls):
        return cls(ec.generate_private_key(ec.SECP384R1()))

    @property
    def spki(self) -> str:
        return encode(public_der(self.key))


def _derive(private: ec.EllipticCurvePrivateKey, peer: ec.EllipticCurvePublicKey, nonce: str) -> bytes:
    return HKDF(algorithm=hashes.SHA384(),length=32,salt=decode(nonce,48),info=_DOMAIN).derive(
        private.exchange(ec.ECDH(),peer))


def validate_envelope(envelope: dict) -> None:
    if not isinstance(envelope,dict) or set(envelope)!= {'v','ephemeral_spki','nonce','sealed'} or type(envelope['v']) is not int or envelope['v']!=1:
        raise ControlError('invalid password envelope structure')
    spki_public(decode(envelope['ephemeral_spki'],1500))
    if len(decode(envelope['nonce'],32))!=12 or not 32<=len(decode(envelope['sealed'],1600))<=1024:
        raise ControlError('invalid password envelope size')


def seal_password(password: str, challenge: dict) -> dict:
    if not isinstance(password,str) or not 16 <= len(password) <= 256:
        raise ControlError('Full password must contain 16-256 characters')
    verify_challenge(challenge,challenge['challenge_spki'],challenge['challenge_signature'],challenge['device_spki'])
    ephemeral=ec.generate_private_key(ec.SECP384R1())
    peer=spki_public(decode(challenge['challenge_spki'],1500))
    key=_derive(ephemeral,peer,challenge['challenge_nonce'])
    nonce=secrets.token_bytes(12)
    sealed=AESGCM(key).encrypt(nonce,password.encode('utf-8'),canonical(challenge))
    result={'v':1,'ephemeral_spki':encode(public_der(ephemeral)),
            'nonce':encode(nonce),'sealed':encode(sealed)}
    validate_envelope(result)
    return result


def open_password(recipient: Recipient, challenge: dict, envelope: dict) -> str:
    validate_envelope(envelope)
    if recipient.spki!=challenge.get('challenge_spki',recipient.spki):
        raise ControlError('wrong ephemeral recipient')
    peer=spki_public(decode(envelope['ephemeral_spki'],1500))
    key=_derive(recipient.key,peer,challenge['challenge_nonce'])
    try:
        raw=AESGCM(key).decrypt(decode(envelope['nonce'],32),
                decode(envelope['sealed'],1600),canonical(challenge))
        text=raw.decode('utf-8')
    except (InvalidTag,ValueError,UnicodeDecodeError) as exc:
        raise ControlError('sealed password authentication failed') from exc
    if not 16<=len(text)<=256:
        raise ControlError('sealed password length invalid')
    return text
