"""M39 control-plane DOMAIN MODEL, not an HTTP enrollment service.

This is a runnable offline reference with tenant isolation and signed bootstrap
challenges. It is deliberately not integrated with the M38 TLS listener,
Windows editions, or desktop-control engine. Do not deploy as an API server.
"""
from __future__ import annotations
from dataclasses import dataclass
from contextlib import contextmanager
import base64
import hashlib
import hmac
import json
from pathlib import Path
import os
import stat
import secrets
import sqlite3
import threading
import time
import uuid
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


class ControlError(ValueError):
    """Fail-closed business-rule or authorization rejection."""


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    subject: str  # authenticated, verified IdP subject; NOT a display name


_ALLOWED = {
    'owner': {'tenant.read', 'tenant.manage', 'users.manage', 'groups.manage',
              'devices.read', 'devices.manage', 'keys.issue', 'sessions.connect', 'audit.read'},
    'admin': {'tenant.read', 'users.manage', 'groups.manage', 'devices.read',
              'devices.manage', 'keys.issue', 'sessions.connect', 'audit.read'},
    'group_admin': {'tenant.read', 'groups.manage', 'devices.read', 'devices.manage', 'sessions.connect'},
    'operator': {'tenant.read', 'devices.read', 'sessions.connect'},
    'viewer': {'tenant.read', 'devices.read'},
    'auditor': {'tenant.read', 'devices.read', 'audit.read'},
}
_ROLE_CHOICES = frozenset(_ALLOWED)
_DEVICE_EDITION = frozenset({'host', 'full'})
_ALPHABET = '0123456789'
# Supports bounded parallel fleet enrollment without unbounded pending state.
MAX_ACTIVE_CHALLENGES_PER_KEY = 64


def _uid() -> str:
    return str(uuid.uuid4())


def _time() -> int:
    return int(time.time())


def _keyhash(token: str) -> str:
    # API secrets are 256 bits randomly generated, so a fast digest is safe
    # against offline guessing. Human-entered passwords are NOT stored here.
    return hashlib.sha256(token.encode('ascii')).hexdigest()


def _require_str(value: str, maximum: int = 100) -> str:
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= maximum:
        raise ControlError('invalid nonempty field')
    if any(ord(c) < 32 for c in value):
        raise ControlError('control characters prohibited')
    return value.strip()


def _public_p384(public_der: bytes) -> ec.EllipticCurvePublicKey:
    if not isinstance(public_der, bytes) or len(public_der) > 1024:
        raise ControlError('invalid key encoding')
    try:
        key = serialization.load_der_public_key(public_der)
    except ValueError as exc:
        raise ControlError('invalid public key') from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP384R1):
        raise ControlError('P-384 public key required')
    return key


class Registry:
    """Offline transactional reference model. Caller MUST authenticate user itself."""

    def __init__(self, database: str = ':memory:') -> None:
        # A file-backed DB requires a private, non-symlinked path on an
        # encrypted local filesystem when used in laboratory tests.
        if database != ':memory:':
            target = Path(database)
            if not target.is_absolute() or target.is_symlink():
                raise ControlError('database path must be absolute and not a link')
            parent = target.parent
            pstat = parent.stat()
            if not parent.is_dir() or pstat.st_mode & 0o077:
                raise ControlError('database parent must be owner-only')
            if target.exists():
                meta = target.lstat()
                if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or \
                   meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
                    raise ControlError('database file unsafe')
            else:
                fd=os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os,'O_NOFOLLOW',0), 0o600)
                os.close(fd)
        self._db = sqlite3.connect(database, isolation_level=None, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._db.execute('PRAGMA foreign_keys=ON')
        self._db.execute('PRAGMA journal_mode=WAL')
        self._db.executescript('''
        CREATE TABLE IF NOT EXISTS tenants (
          id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, disabled INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS members (
          tenant_id TEXT NOT NULL REFERENCES tenants(id), subject TEXT NOT NULL,
          role TEXT NOT NULL, group_scope TEXT, disabled INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY (tenant_id, subject)
        );
        CREATE TABLE IF NOT EXISTS groups (
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
          name TEXT NOT NULL, UNIQUE (tenant_id,name), UNIQUE(id,tenant_id)
        );
        CREATE TABLE IF NOT EXISTS enrollment_keys (
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
          digest TEXT NOT NULL, edition TEXT NOT NULL, group_id TEXT,
          expires INTEGER NOT NULL, remaining INTEGER NOT NULL,
          revoked INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS challenges (
          id TEXT PRIMARY KEY, key_id TEXT NOT NULL REFERENCES enrollment_keys(id),
          nonce TEXT NOT NULL, alias TEXT NOT NULL,
          public_key_hash TEXT NOT NULL, expires INTEGER NOT NULL,
          consumed INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS devices (
          id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
          edition TEXT NOT NULL, alias TEXT NOT NULL, group_id TEXT,
          public_key_hash TEXT NOT NULL UNIQUE, disabled INTEGER NOT NULL DEFAULT 0,
          created INTEGER NOT NULL, UNIQUE(id,tenant_id),
          FOREIGN KEY (group_id,tenant_id) REFERENCES groups(id,tenant_id)
        );
        CREATE TABLE IF NOT EXISTS device_keys (
          device_id TEXT PRIMARY KEY REFERENCES devices(id),
          public_key_spki BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_nonces (
          device_id TEXT NOT NULL REFERENCES devices(id),
          nonce TEXT NOT NULL, expires INTEGER NOT NULL,
          PRIMARY KEY(device_id,nonce)
        );
        CREATE TABLE IF NOT EXISTS quick_reservations (
          device_id TEXT PRIMARY KEY, expires INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_presence (
          device_id TEXT PRIMARY KEY REFERENCES devices(id),
          last_seen INTEGER NOT NULL, expires INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit (
          id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
          actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, at INTEGER NOT NULL
        );
        ''')

    def close(self) -> None:
        self._db.close()

    def _begin(self) -> None:
        self._db.execute('BEGIN IMMEDIATE')

    def _commit(self) -> None:
        self._db.execute('COMMIT')

    def _rollback(self) -> None:
        self._db.execute('ROLLBACK')

    def _audit(self, tenant: str, actor: str, action: str, target: str) -> None:
        self._db.execute('INSERT INTO audit(tenant_id,actor,action,target,at) VALUES(?,?,?,?,?)',
                         (tenant, actor, action, target, _time()))

    @contextmanager
    def _mutation(self):
        """Commit mutations and their audit event atomically."""
        with self._lock:
            self._begin()
            try:
                yield
                self._commit()
            except BaseException:
                self._rollback()
                raise

    def create_tenant(self, name: str, owner_subject: str) -> str:
        """Lab bootstrap only; production creation requires platform authorization."""
        name = _require_str(name)
        owner_subject = _require_str(owner_subject, 250)
        tenant = _uid()
        with self._lock:
            self._begin()
            try:
                self._db.execute('INSERT INTO tenants(id,name) VALUES (?,?)', (tenant,name))
                self._db.execute('INSERT INTO members(tenant_id,subject,role) VALUES (?,?,?)',
                                 (tenant,owner_subject,'owner'))
                self._audit(tenant, 'platform-provisioner', 'tenant.create', tenant)
                self._commit()
            except Exception:
                self._rollback()
                raise
        return tenant

    def _member(self, actor: Principal):
        if not isinstance(actor, Principal):
            raise ControlError('verified principal required')
        return self._db.execute('''SELECT m.role,m.group_scope FROM members m JOIN tenants t ON t.id=m.tenant_id
            WHERE m.tenant_id=? AND m.subject=? AND m.disabled=0 AND t.disabled=0''',
            (actor.tenant_id,actor.subject)).fetchone()

    def _check_group_scope(self, actor: Principal, group_id: Optional[str]) -> None:
        row=self._member(actor)
        if not row or row['role']=='group_admin' and row['group_scope']!=group_id:
            raise ControlError('group permission denied')

    def _authorize(self, actor: Principal, action: str) -> None:
        row = self._member(actor)
        if not row or action not in _ALLOWED[row['role']]:
            raise ControlError('not authorized')

    def add_user(self, actor: Principal, subject: str, role: str,
                 group_scope: Optional[str]=None) -> None:
        subject = _require_str(subject,250)
        if role not in _ROLE_CHOICES or role == 'owner':
            raise ControlError('invalid assignable role')
        with self._mutation():
            self._authorize(actor,'users.manage')
            if role == 'group_admin':
                if not group_scope or not self._db.execute('SELECT 1 FROM groups WHERE id=? AND tenant_id=?',
                        (group_scope,actor.tenant_id)).fetchone():
                    raise ControlError('group admin requires tenant-owned scope')
            elif group_scope is not None:
                raise ControlError('group scope permitted only for group admin')
            self._db.execute('INSERT INTO members(tenant_id,subject,role,group_scope) VALUES (?,?,?,?)',
                             (actor.tenant_id,subject,role,group_scope))
            self._audit(actor.tenant_id,actor.subject,'user.add',subject)

    def change_user_role(self, actor: Principal, subject: str, role: str,
                         group_scope: Optional[str]=None) -> None:
        if role not in _ROLE_CHOICES or role == 'owner':
            raise ControlError('invalid assignable role')
        with self._mutation():
            self._authorize(actor,'users.manage')
            row=self._db.execute('SELECT role FROM members WHERE tenant_id=? AND subject=?',
                                 (actor.tenant_id,subject)).fetchone()
            if not row or row['role']=='owner':
                raise ControlError('cannot change tenant owner or missing user')
            if role == 'group_admin':
                if not group_scope or not self._db.execute('SELECT 1 FROM groups WHERE id=? AND tenant_id=?',
                    (group_scope,actor.tenant_id)).fetchone():
                    raise ControlError('group admin requires tenant-owned scope')
            elif group_scope is not None:
                raise ControlError('invalid group scope')
            self._db.execute('UPDATE members SET role=?,group_scope=? WHERE tenant_id=? AND subject=?',
                             (role,group_scope,actor.tenant_id,subject))
            self._audit(actor.tenant_id,actor.subject,'user.role',subject)

    def disable_user(self, actor: Principal, subject: str) -> None:
        with self._mutation():
            self._authorize(actor,'users.manage')
            row=self._db.execute('SELECT role FROM members WHERE tenant_id=? AND subject=?',
                                 (actor.tenant_id,subject)).fetchone()
            if not row or row['role']=='owner':
                raise ControlError('cannot disable tenant owner or missing user')
            self._db.execute('UPDATE members SET disabled=1 WHERE tenant_id=? AND subject=?',
                             (actor.tenant_id,subject))
            self._audit(actor.tenant_id,actor.subject,'user.disable',subject)

    def create_group(self, actor: Principal, name: str) -> str:
        name=_require_str(name)
        with self._mutation():
            self._authorize(actor, 'groups.manage')
            if self._member(actor)['role']=='group_admin':
                raise ControlError('scoped group admin may not create top-level groups')
            gid=_uid()
            self._db.execute('INSERT INTO groups(id,tenant_id,name) VALUES (?,?,?)',
                             (gid,actor.tenant_id,name))
            self._audit(actor.tenant_id,actor.subject,'group.create',gid)
            return gid

    def list_groups(self, actor: Principal) -> list[dict]:
        with self._lock:
            self._authorize(actor,'tenant.read')
            row=self._member(actor)
            if row['role']=='group_admin':
                rows=self._db.execute('SELECT id,name FROM groups WHERE id=? AND tenant_id=?',
                                      (row['group_scope'],actor.tenant_id)).fetchall()
            else:
                rows=self._db.execute('SELECT id,name FROM groups WHERE tenant_id=? ORDER BY name',
                                      (actor.tenant_id,)).fetchall()
            return [dict(row) for row in rows]

    def rename_group(self, actor: Principal, group_id: str, name: str) -> None:
        name=_require_str(name)
        with self._mutation():
            self._authorize(actor,'groups.manage')
            self._check_group_scope(actor,group_id)
            cur=self._db.execute('UPDATE groups SET name=? WHERE id=? AND tenant_id=?',
                                 (name,group_id,actor.tenant_id))
            if not cur.rowcount:
                raise ControlError('group not found')
            self._audit(actor.tenant_id,actor.subject,'group.rename',group_id)

    def delete_group(self, actor: Principal, group_id: str) -> None:
        with self._mutation():
            self._authorize(actor,'groups.manage')
            if self._member(actor)['role']=='group_admin':
                raise ControlError('scoped group admin may not delete group')
            if self._db.execute('SELECT 1 FROM devices WHERE group_id=? AND tenant_id=?',
                                (group_id,actor.tenant_id)).fetchone():
                raise ControlError('cannot delete nonempty group')
            # A group with live bootstrap credentials must remain resolvable.
            # Otherwise registration fails with a foreign-key exception, and
            # a deleted group might be unexpectedly reused in authorization.
            if self._db.execute('''SELECT 1 FROM enrollment_keys WHERE group_id=? AND tenant_id=?
                   AND revoked=0 AND expires>? AND remaining>0 LIMIT 1''',
                   (group_id,actor.tenant_id,_time())).fetchone():
                raise ControlError('revoke outstanding group enrollment keys before deletion')
            if self._db.execute('''SELECT 1 FROM members WHERE group_scope=? AND tenant_id=?
                   AND disabled=0 LIMIT 1''',(group_id,actor.tenant_id)).fetchone():
                raise ControlError('reassign group administrators before deleting group')
            cur=self._db.execute('DELETE FROM groups WHERE id=? AND tenant_id=?',
                                 (group_id,actor.tenant_id))
            if not cur.rowcount:
                raise ControlError('group not found')
            self._audit(actor.tenant_id,actor.subject,'group.delete',group_id)

    def issue_key(self, actor: Principal, *, edition: str='host', group_id: Optional[str]=None,
                  lifetime_seconds: int=3600, uses: int=1) -> str:
        if edition not in _DEVICE_EDITION:
            raise ControlError('bootstrap key not permitted for this edition')
        if not 60 <= lifetime_seconds <= 86400 or not 1 <= uses <= 1000:
            raise ControlError('invalid key issuance limits')
        with self._mutation():
            self._authorize(actor,'keys.issue')
            if group_id:
                if not self._db.execute('SELECT 1 FROM groups WHERE id=? AND tenant_id=?',
                    (group_id,actor.tenant_id)).fetchone():
                    raise ControlError('group not in tenant')
            kid=_uid()
            secret=base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode('ascii')
            token=f'ae1.{kid}.{secret}'
            self._db.execute('''INSERT INTO enrollment_keys
              (id,tenant_id,digest,edition,group_id,expires,remaining,created)
              VALUES(?,?,?,?,?,?,?,?)''',
              (kid,actor.tenant_id,_keyhash(token),edition,group_id,
               _time()+lifetime_seconds,uses,_time()))
            self._audit(actor.tenant_id,actor.subject,'key.issue',kid)
        return token

    def revoke_key(self, actor: Principal, key_id: str) -> None:
        with self._mutation():
            self._authorize(actor,'keys.issue')
            cur=self._db.execute('UPDATE enrollment_keys SET revoked=1 WHERE id=? AND tenant_id=?',
                                 (key_id,actor.tenant_id))
            if cur.rowcount != 1:
                raise ControlError('key not found')
            self._audit(actor.tenant_id,actor.subject,'key.revoke',key_id)

    def _valid_key(self, token: str):
        if not isinstance(token,str) or len(token)>160:
            raise ControlError('invalid enrollment credential')
        parts=token.split('.')
        if len(parts)!=3 or parts[0]!='ae1':
            raise ControlError('invalid enrollment credential')
        row=self._db.execute('''SELECT e.* FROM enrollment_keys e JOIN tenants t ON t.id=e.tenant_id
          WHERE e.id=? AND t.disabled=0''',(parts[1],)).fetchone()
        if not row or row['revoked'] or row['expires'] <= _time() or row['remaining'] <= 0:
            raise ControlError('invalid enrollment credential')
        if not hmac.compare_digest(_keyhash(token),row['digest']):
            raise ControlError('invalid enrollment credential')
        return row

    def issue_challenge(self, token: str, alias: str, public_der: bytes) -> dict:
        """Issue a short-lived challenge bound to token, alias and device public key."""
        alias=_require_str(alias,64)
        _public_p384(public_der)
        pin=hashlib.sha256(public_der).hexdigest()
        with self._lock:
            row=self._valid_key(token)
            # Bound state growth for one leaked/misused bootstrap token.
            # Expired challenges do not consume a token use.
            pending=self._db.execute('''SELECT count(*) FROM challenges
               WHERE key_id=? AND consumed=0 AND expires>?''',(row['id'],_time())).fetchone()[0]
            if pending >= MAX_ACTIVE_CHALLENGES_PER_KEY:
                raise ControlError('too many pending enrollment challenges')
            cid=_uid()
            nonce=secrets.token_hex(32)
            self._db.execute('''INSERT INTO challenges
              (id,key_id,nonce,alias,public_key_hash,expires)
              VALUES(?,?,?,?,?,?)''',(cid,row['id'],nonce,alias,pin,_time()+120))
            return {'challenge_id':cid,'nonce':nonce,'tenant_id':row['tenant_id'],
                    'edition':row['edition']}

    @staticmethod
    def challenge_transcript(challenge: dict, alias: str) -> bytes:
        # Domain-separated, canonical signed message, no arbitrary JSON ordering.
        return (f"AEGIS-M39-ENROLL-V1\n{challenge['challenge_id']}\n"
                f"{challenge['nonce']}\n{challenge['tenant_id']}\n"
                f"{challenge['edition']}\n{alias}\n").encode('utf-8')

    def complete_enrollment(self, token: str, challenge_id: str,
                            public_der: bytes, signature: bytes) -> dict:
        public=_public_p384(public_der)
        pin=hashlib.sha256(public_der).hexdigest()
        with self._lock:
            self._begin()
            try:
                key=self._valid_key(token)
                row=self._db.execute('SELECT * FROM challenges WHERE id=? AND key_id=?',
                                     (challenge_id,key['id'])).fetchone()
                if not row or row['consumed'] or row['expires'] <= _time() or \
                   not hmac.compare_digest(row['public_key_hash'],pin):
                    raise ControlError('invalid or expired enrollment challenge')
                challenge={'challenge_id':row['id'],'nonce':row['nonce'],
                           'tenant_id':key['tenant_id'],'edition':key['edition']}
                try:
                    public.verify(signature,self.challenge_transcript(challenge,row['alias']),
                                  ec.ECDSA(hashes.SHA384()))
                except (InvalidSignature,ValueError) as exc:
                    raise ControlError('device does not possess private key') from exc
                device_id=None
                for _ in range(30):
                    candidate=''.join(secrets.choice(_ALPHABET) for _ in range(16))
                    if (not self._db.execute('SELECT 1 FROM devices WHERE id=?',(candidate,)).fetchone()
                       and not self._db.execute('SELECT 1 FROM quick_reservations WHERE device_id=? AND expires>?',
                                                (candidate,_time())).fetchone()):
                        device_id=candidate; break
                if device_id is None:
                    raise ControlError('device ID exhausted')
                self._db.execute('''INSERT INTO devices
                  (id,tenant_id,edition,alias,group_id,public_key_hash,created)
                  VALUES(?,?,?,?,?,?,?)''',
                  (device_id,key['tenant_id'],key['edition'],row['alias'],
                   key['group_id'],pin,_time()))
                self._db.execute('INSERT INTO device_keys(device_id,public_key_spki) VALUES (?,?)',
                                 (device_id,public_der))
                self._db.execute('UPDATE challenges SET consumed=1 WHERE id=?',(challenge_id,))
                self._db.execute('UPDATE enrollment_keys SET remaining=remaining-1 WHERE id=?',
                                 (key['id'],))
                self._audit(key['tenant_id'],'bootstrap:'+key['id'],'device.enroll',device_id)
                self._commit()
                return {'device_id':device_id,'tenant_id':key['tenant_id'],
                        'edition':key['edition'],'alias':row['alias']}
            except Exception as exc:
                self._rollback()
                if isinstance(exc, sqlite3.IntegrityError):
                    # Never expose raw database constraint details to a caller.
                    raise ControlError('device already enrolled or registry constraint denied') from exc
                raise

    def list_devices(self, actor: Principal) -> list[dict]:
        with self._lock:
            self._authorize(actor,'devices.read')
            scope=self._member(actor)
            if scope['role']=='group_admin':
                items=self._db.execute('''SELECT id,edition,alias,group_id,disabled,created
                  FROM devices WHERE tenant_id=? AND group_id=? ORDER BY alias,id''',
                  (actor.tenant_id,scope['group_scope'])).fetchall()
            else:
                items=self._db.execute('''SELECT id,edition,alias,group_id,disabled,created
                  FROM devices WHERE tenant_id=? ORDER BY alias,id''',(actor.tenant_id,)).fetchall()
            result=[dict(row) for row in items]
            now=_time()
            for device in result:
                lease=self._db.execute('SELECT last_seen,expires FROM device_presence WHERE device_id=?',
                                       (device['id'],)).fetchone()
                device['last_seen']=lease['last_seen'] if lease else None
                device['online']=bool(lease and lease['expires']>now and not device['disabled'])
            return result

    def update_device(self, actor: Principal, device_id: str, *, alias: Optional[str]=None,
                      group_id: Optional[str]=None, disabled: Optional[bool]=None,
                      clear_group: bool=False) -> None:
        with self._mutation():
            self._authorize(actor,'devices.manage')
            row=self._db.execute('SELECT * FROM devices WHERE id=? AND tenant_id=?',
                                 (device_id,actor.tenant_id)).fetchone()
            if not row:
                raise ControlError('device not found')
            self._check_group_scope(actor,row['group_id'])
            if self._member(actor)['role']=='group_admin' and (clear_group or group_id not in (None,row['group_id'])):
                raise ControlError('group admin cannot move device out of scope')
            if group_id is not None and not self._db.execute('SELECT 1 FROM groups WHERE id=? AND tenant_id=?',
                                                              (group_id,actor.tenant_id)).fetchone():
                raise ControlError('group not in tenant')
            nxtalias=_require_str(alias,64) if alias is not None else row['alias']
            nxtgroup=None if clear_group else (group_id if group_id is not None else row['group_id'])
            if disabled is not None and type(disabled) is not bool:
                raise ControlError('disabled must be a boolean')
            nxtdisabled=int(disabled) if disabled is not None else row['disabled']
            self._db.execute('''UPDATE devices SET alias=?,group_id=?,disabled=?
                 WHERE id=? AND tenant_id=?''',
                 (nxtalias,nxtgroup,nxtdisabled,device_id,actor.tenant_id))
            self._audit(actor.tenant_id,actor.subject,'device.update',device_id)

    def list_users(self, actor: Principal) -> list[dict]:
        """Only tenant administrators may inspect account roles and disabled flags."""
        with self._lock:
            self._authorize(actor,'users.manage')
            rows=self._db.execute('''SELECT subject,role,group_scope,disabled FROM members
               WHERE tenant_id=? ORDER BY subject''',(actor.tenant_id,)).fetchall()
            return [dict(row) for row in rows]

    def target_for_session(self, actor: Principal, device_id: str) -> dict:
        """Preflight policy only, NOT a session grant or password proof."""
        with self._lock:
            self._authorize(actor,'sessions.connect')
            row=self._db.execute('''SELECT id,tenant_id,edition,alias,group_id,disabled
                FROM devices WHERE id=? AND tenant_id=?''',
                (device_id,actor.tenant_id)).fetchone()
            if not row or row['disabled']:
                raise ControlError('target unavailable or not authorized')
            self._check_group_scope(actor,row['group_id'])
            return {'device_id':row['id'],'edition':row['edition'],
                    'alias':row['alias'],'tenant_id':row['tenant_id']}

    def retire_device(self, actor: Principal, device_id: str) -> None:
        """Tombstone a device: retain the ID and audit; never return it to pool."""
        with self._mutation():
            self._authorize(actor,'devices.manage')
            row=self._db.execute('''SELECT group_id FROM devices WHERE id=? AND tenant_id=?''',
                (device_id,actor.tenant_id)).fetchone()
            if not row:
                raise ControlError('device not found')
            self._check_group_scope(actor,row['group_id'])
            self._db.execute('''UPDATE devices SET disabled=1 WHERE id=? AND tenant_id=?''',
                             (device_id,actor.tenant_id))
            self._audit(actor.tenant_id,actor.subject,'device.retire',device_id)

    def audit_events(self, actor: Principal) -> list[dict]:
        with self._lock:
            # Tenant-wide audit metadata can reveal other groups' devices,
            # subjects and enrollment activity. Not scoped to group admins.
            self._authorize(actor,'audit.read')
            rows=self._db.execute('''SELECT actor,action,target,at FROM audit
              WHERE tenant_id=? ORDER BY id DESC LIMIT 500''',(actor.tenant_id,)).fetchall()
            return [dict(row) for row in rows]
