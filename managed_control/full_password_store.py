"""Local Full unattended password verifier vault (lab utility, no Rust PAKE).

The stored record contains an Argon2id verifier, encrypted with Windows DPAPI
CurrentUser when on Windows; on Linux it is limited to an owner-only file.
It is NOT a credential that can independently unlock a remote AEGIS session.
"""
from __future__ import annotations
import getpass
import json
import os
from pathlib import Path
from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError,VerificationError
from .client_agent import _dpapi, _private_dir
from .registry import ControlError

class FullPasswordVault:
    def __init__(self, identity_dir: str):
        self.root=Path(identity_dir)
        _private_dir(self.root)
        self.path=self.root/'full-unattended-verifier.dat'
        self.hasher=PasswordHasher(time_cost=3,memory_cost=65536,parallelism=1,
                                   hash_len=32,salt_len=16,type=Type.ID)
        self.failures=0

    def _write(self,data: bytes) -> None:
        encrypted=_dpapi(data,decrypt=False) if os.name=='nt' else data
        tmp=self.root/'.full-verifier.tmp'
        if tmp.exists() or tmp.is_symlink():raise ControlError('existing unexpected temporary verifier')
        fd=os.open(str(tmp),os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
        try:
            with os.fdopen(fd,'wb') as f:
                f.write(encrypted);f.flush();os.fsync(f.fileno())
            os.replace(tmp,self.path)
            if os.name!='nt':self.path.chmod(0o600)
        finally:
            tmp.unlink(missing_ok=True)

    def _read(self) -> str:
        if self.path.is_symlink() or not self.path.is_file():
            raise ControlError('Full unattended password not enabled')
        if os.name!='nt' and (self.path.stat().st_mode & 0o077 or self.path.stat().st_nlink!=1):
            raise ControlError('password verifier file permissions unsafe')
        data=self.path.read_bytes()
        raw=_dpapi(data,decrypt=True) if os.name=='nt' else data
        try:
            record=json.loads(raw)
            if record['version']!=1 or not record['verifier'].startswith('$argon2id$'):
                raise ValueError('wrong password record format')
            return record['verifier']
        except (ValueError,KeyError,TypeError) as exc:
            raise ControlError('invalid Full password verifier') from exc

    def set_password(self,password: str) -> None:
        if not isinstance(password,str) or not 16<=len(password)<=256:
            raise ControlError('Full password must contain 16-256 characters')
        self._write(json.dumps({'version':1,'verifier':self.hasher.hash(password)}).encode('utf-8'))

    def verify_local(self,guess: str) -> bool:
        if self.failures>=5:
            raise ControlError('locked for this process after excessive failures')
        verifier=self._read()
        try:
            valid=self.hasher.verify(verifier,guess)
        except (VerifyMismatchError,VerificationError,TypeError):
            valid=False
        self.failures=0 if valid else self.failures+1
        return valid

    def disable(self) -> None:
        if self.path.is_symlink():raise ControlError('unsafe password file')
        self.path.unlink(missing_ok=True)


def main():
    import argparse
    p=argparse.ArgumentParser(description='M40 lab local Full password vault; not the live Rust relay')
    p.add_argument('--identity-dir',required=True)
    p.add_argument('action',choices=['set','verify','disable'])
    a=p.parse_args()
    vault=FullPasswordVault(a.identity_dir)
    if a.action=='set':
        password=getpass.getpass('Full unattended password (min 16 chars): ')
        confirm=getpass.getpass('Confirm: ')
        if password!=confirm:p.error('passwords did not match')
        vault.set_password(password)
        print('Local Argon2id verifier stored. Not connected to the Rust relay.')
    elif a.action=='verify':
        candidate=getpass.getpass('Test password: ')
        print('PASS' if vault.verify_local(candidate) else 'DENIED')
    else:
        vault.disable()
        print('Local unattended verifier disabled.')


if __name__=='__main__':main()
