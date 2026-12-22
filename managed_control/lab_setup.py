"""Secure first-run *local-only* engineering lab bootstrap.

Does not modify /etc/aegis-web, its systemd service, Rust Hub, keys or ledger.
Does not bind or expose TCP 443; never deploy as an internet-facing service.
"""
from __future__ import annotations
from datetime import datetime,timedelta,timezone
from ipaddress import ip_address
import os
from pathlib import Path
import stat
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from .operator_tokens import OperatorTokens
from .registry import ControlError, Principal,Registry


def create_lab(directory: str, tenant_name: str, owner: str) -> dict:
    path=Path(directory)
    if not path.is_absolute() or path.is_symlink():
        raise ControlError('absolute, nonlinked lab directory required')
    if path.exists():
        raise ControlError('refusing to overwrite existing lab state')
    path.mkdir(mode=0o700,parents=True,exist_ok=False)
    if path.is_symlink() or path.stat().st_mode & 0o077:
        raise ControlError('lab directory not private')
    tls_key=ec.generate_private_key(ec.SECP384R1())
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'AEGIS LAB localhost')])
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(tls_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(datetime.now(timezone.utc)-timedelta(minutes=5))
          .not_valid_after(datetime.now(timezone.utc)+timedelta(days=10))
          .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address('127.0.0.1'))]),critical=False)
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
          .sign(tls_key,hashes.SHA384()))
    for filename,content in (
        ('tls-cert.pem',cert.public_bytes(serialization.Encoding.PEM)),
        ('tls-key.pem',tls_key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))):
        file=path/filename
        descriptor=os.open(str(file),os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
        with os.fdopen(descriptor,'wb') as out:
            out.write(content)
    db=Registry(str(path/'control.sqlite'))
    try:
        tenant_id=db.create_tenant(tenant_name,owner)
        operator=OperatorTokens(db).issue_local(Principal(tenant_id,owner),900)
    finally:
        db.close()
    return {'tenant_id':tenant_id,'operator_token':operator,'database':str(path/'control.sqlite'),
            'tls_certificate':str(path/'tls-cert.pem'),'tls_key':str(path/'tls-key.pem')}


def main():
    import argparse
    p=argparse.ArgumentParser(description='AEGIS M40 local-only engineering-lab setup')
    p.add_argument('--state-dir',required=True,help='Absolute path that DOES NOT exist')
    p.add_argument('--tenant-name',required=True)
    p.add_argument('--owner-subject',required=True)
    a=p.parse_args()
    info=create_lab(a.state_dir,a.tenant_name,a.owner_subject)
    print('AEGIS M40 LAB initialized (Rust Hub untouched).')
    print('TENANT_ID='+info['tenant_id'])
    print('OPERATOR_TOKEN='+info['operator_token'])
    print('Operator token expires after 15 minutes; do not log or share it.')
    print('Run: python3 -m managed_control.cli --database '+info['database']+
          ' serve --tls-cert '+info['tls_certificate']+' --tls-key '+info['tls_key'])


if __name__=='__main__':main()
