"""Lab-only, short-lived operator bearer tokens.

Only a trusted local administrator can mint these tokens via the local CLI.
This is NOT OIDC, WebAuthn, MFA, or a production user login system.
The network service must only bind 127.0.0.1 behind an SSH tunnel.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import uuid

from .registry import ControlError, Principal, Registry


class OperatorTokens:
    def __init__(self, registry: Registry):
        self._registry = registry
        with registry._lock:
            registry._db.execute('''CREATE TABLE IF NOT EXISTS operator_tokens (
                id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, subject TEXT NOT NULL,
                digest TEXT NOT NULL, expires INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (tenant_id,subject) REFERENCES members(tenant_id,subject)
            )''')

    def issue_local(self, actor: Principal, lifetime_seconds: int = 900) -> str:
        if type(lifetime_seconds) is not int or not 60 <= lifetime_seconds <= 3600:
            raise ControlError('operator token lifetime out of range')
        key_id = str(uuid.uuid4())
        secret = secrets.token_urlsafe(48)
        token = f'ao1.{key_id}.{secret}'
        digest = hashlib.sha256(token.encode('ascii')).hexdigest()
        with self._registry._mutation():
            self._registry._authorize(actor, 'tenant.read')
            self._registry._db.execute('''INSERT INTO operator_tokens
                 (id,tenant_id,subject,digest,expires) VALUES(?,?,?,?,?)''',
                 (key_id,actor.tenant_id,actor.subject,digest,int(time.time())+lifetime_seconds))
            self._registry._audit(actor.tenant_id,actor.subject,'operator.token.issue',key_id)
        return token

    def authenticate(self, token: str) -> Principal:
        if not isinstance(token, str) or not 50 < len(token) < 220 or '\n' in token:
            raise ControlError('unauthorized')
        parts = token.split('.')
        if len(parts) != 3 or parts[0] != 'ao1':
            raise ControlError('unauthorized')
        with self._registry._lock:
            row = self._registry._db.execute('''SELECT tenant_id,subject,digest,expires,revoked
                        FROM operator_tokens WHERE id=?''',(parts[1],)).fetchone()
            digest = hashlib.sha256(token.encode('utf-8')).hexdigest()
            if not row or row['revoked'] or row['expires'] <= int(time.time()) or not hmac.compare_digest(row['digest'],digest):
                raise ControlError('unauthorized')
            principal = Principal(row['tenant_id'],row['subject'])
            self._registry._authorize(principal,'tenant.read')
            return principal

    def revoke_local(self, key_id: str) -> None:
        with self._registry._mutation():
            if self._registry._db.execute('UPDATE operator_tokens SET revoked=1 WHERE id=?',(key_id,)).rowcount != 1:
                raise ControlError('operator token not found')
