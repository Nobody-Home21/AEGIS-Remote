"""M40 executable Host/Full auto-ID enrollment laboratory client.

This is a CLI reference, NOT a Windows Host service, Full UI, remote-control
agent, or replacement for the original mTLS-only Rust Hub.
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import asdict
import json
import os
from pathlib import Path
import ssl
import stat
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import secrets
import time
from .device_proofs import device_transcript
from .secure_transport import request as secure_request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .registry import ControlError, Registry


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def _dpapi(data: bytes, *, decrypt: bool) -> bytes:
    if os.name != 'nt':
        raise RuntimeError('DPAPI is Windows-only')
    # Windows CurrentUser DPAPI: encrypted file is useless to other users.
    import ctypes
    from ctypes import wintypes
    class DataBlob(ctypes.Structure):
        _fields_=[('cbData',wintypes.DWORD),('pbData',ctypes.POINTER(ctypes.c_byte))]
    buffer=ctypes.create_string_buffer(data,len(data))
    inp=DataBlob(len(data),ctypes.cast(buffer,ctypes.POINTER(ctypes.c_byte)))
    out=DataBlob()
    crypt32=ctypes.WinDLL('crypt32',use_last_error=True)
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    fn=crypt32.CryptUnprotectData if decrypt else crypt32.CryptProtectData
    fn.restype=wintypes.BOOL
    if decrypt:
        fn.argtypes=[ctypes.POINTER(DataBlob),ctypes.c_void_p,ctypes.POINTER(DataBlob),ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(DataBlob)]
        ok=fn(ctypes.byref(inp),None,None,None,None,0,ctypes.byref(out))
    else:
        fn.argtypes=[ctypes.POINTER(DataBlob),wintypes.LPCWSTR,ctypes.POINTER(DataBlob),ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(DataBlob)]
        ok=fn(ctypes.byref(inp),'AEGIS-M40-Device-Identity',None,None,None,0,ctypes.byref(out))
    if not ok:
        raise OSError(ctypes.get_last_error(),'Windows DPAPI failed')
    try:
        return ctypes.string_at(out.pbData,out.cbData)
    finally:
        kernel.LocalFree.argtypes=[ctypes.c_void_p]
        kernel.LocalFree.restype=ctypes.c_void_p
        kernel.LocalFree(out.pbData)


def _private_dir(path: Path) -> None:
    if not path.is_absolute() or path.is_symlink():
        raise ControlError('identity directory must be absolute and not linked')
    path.mkdir(mode=0o700,parents=True,exist_ok=True)
    if os.name != 'nt':
        mode=path.stat().st_mode
        if mode & 0o077 or path.stat().st_uid != os.geteuid():
            raise ControlError('identity directory must be owner-only')


def _write_private(path: Path, data: bytes) -> None:
    if path.exists() or path.is_symlink():
        raise ControlError('refusing to overwrite existing device identity')
    mode=0o600
    fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),mode)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _load_private(path: Path) -> ec.EllipticCurvePrivateKey:
    if path.is_symlink() or not path.is_file():
        raise ControlError('private key missing or unsafe')
    if os.name != 'nt' and (path.stat().st_mode & 0o077 or path.stat().st_nlink != 1):
        raise ControlError('private key permissions unsafe')
    material = path.read_bytes()
    if os.name == 'nt':
        material=_dpapi(material,decrypt=True)
    result = serialization.load_der_private_key(material,password=None)
    if not isinstance(result,ec.EllipticCurvePrivateKey) or not isinstance(result.curve,ec.SECP384R1):
        raise ControlError('stored identity key is not P-384')
    return result


def api_post(endpoint: str, route: str, body: dict, credential: str, ca_cert: str) -> dict:
    payload=json.dumps(body,sort_keys=True,separators=(',',':')).encode('utf-8')
    try:
        return secure_request(endpoint,ca_cert,route,'POST',payload=payload,
                   headers={'Authorization':'Bearer '+credential})
    except HTTPError as exc:
        # Do not expose remote error body or bearer credentials.
        raise ControlError(f'enrollment API returned HTTP {exc.code}') from exc


def enroll(endpoint: str, *, edition: str, alias: str, token: str, ca_cert: str, identity_dir: str) -> dict:
    if edition not in ('host','full') or not alias or len(alias)>64:
        raise ControlError('valid Host or Full edition and alias required')
    root=Path(identity_dir)
    _private_dir(root)
    key_file=root/('device-key.dpapi' if os.name=='nt' else 'device-key.der')
    receipt_file=root/'enrollment.json'
    if receipt_file.exists():
        raise ControlError('device already enrolled; refusing to replace permanent Support ID')
    if key_file.exists():
        private=_load_private(key_file)
    else:
        private=ec.generate_private_key(ec.SECP384R1())
        material=private.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption())
        if os.name=='nt':
            material=_dpapi(material,decrypt=False)
        _write_private(key_file,material)
    pub=private.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    challenge=api_post(endpoint,'/api/v2/enroll/challenges',
                  {'edition':edition,'alias':alias,'public_key_spki':b64(pub)},token,ca_cert)
    if challenge.get('edition') != edition:
        raise ControlError('server issued unexpected device edition')
    signed=Registry.challenge_transcript(challenge,alias)
    signature=private.sign(signed,ec.ECDSA(hashes.SHA384()))
    result=api_post(endpoint,'/api/v2/enroll/complete',
                 {'challenge_id':challenge['challenge_id'],'public_key_spki':b64(pub),
                  'signature':b64(signature)},token,ca_cert)
    if (result.get('edition')!=edition or result.get('alias')!=alias or
          not isinstance(result.get('device_id'),str) or
          len(result['device_id'])!=16 or not result['device_id'].isdigit()):
        raise ControlError('invalid enrollment receipt')
    _write_private(receipt_file,json.dumps(result,sort_keys=True).encode('utf-8'))
    return result


def heartbeat(endpoint: str, ca_cert: str, identity_dir: str) -> dict:
    """Authenticated one-shot presence report, not a Rust relay connection."""
    root=Path(identity_dir)
    key_file=root/('device-key.dpapi' if os.name=='nt' else 'device-key.der')
    private=_load_private(key_file)
    receipt_file=root/'enrollment.json'
    if receipt_file.is_symlink() or not receipt_file.is_file():
        raise ControlError('enrollment receipt unavailable')
    receipt=json.loads(receipt_file.read_text(encoding='utf-8'))
    device_id=receipt.get('device_id','')
    if len(device_id)!=16 or not device_id.isdigit():
        raise ControlError('invalid stored device ID')
    route=f'/api/v2/devices/{device_id}/heartbeat'
    timestamp=int(time.time())
    nonce=secrets.token_hex(32)
    payload=b'{}'
    sig=private.sign(device_transcript(device_id,timestamp,nonce,'POST',route,payload),
                     ec.ECDSA(hashes.SHA384()))
    try:
        return secure_request(endpoint,ca_cert,route,'POST',payload=payload,
            headers={'X-Aegis-Timestamp':str(timestamp),'X-Aegis-Nonce':nonce,
                     'X-Aegis-Signature':b64(sig)})
    except HTTPError as exc:
        raise ControlError(f'heartbeat API returned HTTP {exc.code}') from exc


def main() -> None:
    p=argparse.ArgumentParser(description='M40 LAB Host/Full automatic-ID enrollment; does not control a desktop')
    p.add_argument('--endpoint')
    p.add_argument('--ca-cert')
    p.add_argument('--edition',choices=['host','full'])
    p.add_argument('--alias')
    p.add_argument('--token-file',help='One-line tenant enrollment token; never supply on command line')
    p.add_argument('--identity-dir')
    p.add_argument('--deploy-config',help='Protected per-endpoint M40 lab config JSON; token erased after success')
    p.add_argument('--erase-token',action='store_true',help='Remove local token file on success')
    p.add_argument('--heartbeat',action='store_true',help='Report presence using previously enrolled key')
    a=p.parse_args()
    if a.deploy_config:
        from .m40_config import read_deployment, redact_after_success
        config=read_deployment(a.deploy_config)
        result=enroll(config['endpoint'],edition=config['edition'],alias=config['alias'],
                      token=config['enrollment_token'],ca_cert=config['ca_cert'],
                      identity_dir=config['identity_dir'])
        redact_after_success(a.deploy_config)
        print('AEGIS M40 lab assigned ID:',result['device_id'])
        print('This ID is not registered in the production Rust relay.')
        return
    if not all((a.endpoint,a.ca_cert,a.identity_dir)):
        p.error('--endpoint, --ca-cert and --identity-dir are required')
    if a.heartbeat:
        result=heartbeat(a.endpoint,a.ca_cert,a.identity_dir)
        print('AEGIS M40 lab presence:',result['device_id'],'online until',result['lease_expires'])
        return
    if not all((a.edition,a.alias,a.token_file)):
        p.error('--edition, --alias and --token-file required for enrollment')
    tf=Path(a.token_file)
    if tf.is_symlink() or not tf.is_file() or tf.stat().st_size > 300:
        p.error('invalid token file')
    if os.name!='nt' and tf.stat().st_mode & 0o077:
        p.error('token file must be owner-only')
    token=tf.read_text(encoding='ascii').strip()
    result=enroll(a.endpoint,edition=a.edition,alias=a.alias,token=token,
                  ca_cert=a.ca_cert,identity_dir=a.identity_dir)
    if a.erase_token:
        tf.unlink()
    print('AEGIS M40 laboratory enrollment complete:',result['device_id'],result['edition'],result['alias'])
    print('This is NOT yet registered in the production Rust relay.')


if __name__ == '__main__':
    main()
