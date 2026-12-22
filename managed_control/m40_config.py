"""M40 LAB deployment config; never a production silent Windows installer.

The token is supplied in a protected per-machine file, not a command line,
and removed from that file atomically after enrollment succeeds.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit
from .registry import ControlError

_FIELDS={'schema','edition','alias','endpoint','ca_cert','identity_dir','enrollment_token'}
_TOKEN=re.compile(r'^ae1\.[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$')


def read_deployment(path: str) -> dict:
    file=Path(path)
    if not file.is_absolute() or file.is_symlink() or not file.is_file() or file.stat().st_size>8192:
        raise ControlError('protected absolute JSON config file required')
    if os.name!='nt' and (file.stat().st_mode & 0o077 or file.stat().st_nlink!=1):
        raise ControlError('unsafe deployment config permissions')
    def pairs(items):
        out={}
        for key,value in items:
            if key in out:raise ControlError('duplicate config field')
            out[key]=value
        return out
    try:
        raw=json.loads(file.read_text(encoding='utf-8'),object_pairs_hook=pairs)
    except (UnicodeError,ValueError) as exc:
        raise ControlError('invalid deployment JSON') from exc
    if not isinstance(raw,dict) or set(raw)!=_FIELDS or type(raw['schema']) is not int or raw['schema']!=40:
        raise ControlError('unexpected deployment schema')
    if raw['edition'] not in ('full','host') or not isinstance(raw['alias'],str) or not 1<=len(raw['alias'])<=64:
        raise ControlError('invalid edition or alias')
    if not isinstance(raw['enrollment_token'],str) or not _TOKEN.fullmatch(raw['enrollment_token']):
        raise ControlError('invalid tenant enrollment token')
    endpoint=raw['endpoint']
    if not isinstance(endpoint,str):raise ControlError('invalid endpoint URL')
    parsed=urlsplit(endpoint)
    # Deliberately restricted to SSH-forwarded local pilot controller.
    if parsed.scheme!='https' or parsed.hostname!='127.0.0.1' or not parsed.port or not 1024<=parsed.port<=65535 or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        raise ControlError('M40 lab endpoint must be local HTTPS tunnel')
    for name in ('ca_cert','identity_dir'):
        value=raw[name]
        if not isinstance(value,str) or not Path(value).is_absolute() or Path(value).is_symlink():
            raise ControlError('invalid absolute '+name)
    if not Path(raw['ca_cert']).is_file():raise ControlError('certificate trust anchor not available')
    return raw


def redact_after_success(path: str) -> None:
    target=Path(path)
    if target.is_symlink() or not target.is_file():raise ControlError('deployment configuration changed')
    cfg=read_deployment(path)
    cfg.pop('enrollment_token')
    tmp=target.with_name('.'+target.name+'.redacted')
    fd=os.open(str(tmp),os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as file:
            json.dump(cfg,file,sort_keys=True,indent=2)
            file.write('\n');file.flush();os.fsync(file.fileno())
        os.replace(tmp,target)
        if os.name!='nt':target.chmod(0o600)
    finally:
        tmp.unlink(missing_ok=True)
