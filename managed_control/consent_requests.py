"""M42 lab-only durable consent and endpoint-sealed password signaling.

Neither an attended approval nor an endpoint-verified password is a desktop
capture, remote-input, or Rust relay entitlement. The complete credential
proof must be re-bound to a production E2EE session protocol in a later gate.
"""
from __future__ import annotations

import json
import re
import secrets
import time
from .registry import ControlError, Principal, Registry
from .sealed_password import (encode,decode,spki_public,validate_envelope,
                              verify_challenge)

_REQUEST_ID = re.compile(r'^[0-9a-f]{32}$')
_DEVICE_ID = re.compile(r'^[0-9]{16}$')
_SCOPES = frozenset({'view', 'pointer'})


class ConsentRequests:
    def __init__(self, registry: Registry, clock=time.time):
        self.registry = registry
        self.clock = clock
        with registry._lock:
            registry._db.execute('''CREATE TABLE IF NOT EXISTS connection_requests (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL REFERENCES tenants(id),
                actor_subject TEXT NOT NULL,
                target_id TEXT NOT NULL REFERENCES devices(id),
                scope TEXT NOT NULL CHECK(scope IN ('view','pointer')),
                state TEXT NOT NULL CHECK(state IN ('pending','approved','denied','cancelled')),
                created INTEGER NOT NULL,
                expires INTEGER NOT NULL,
                decided INTEGER,
                password_required INTEGER NOT NULL DEFAULT 0
            )''')
            # Versioned non-destructive schema migration for M41 SQLite files.
            cols={row[1] for row in registry._db.execute('PRAGMA table_info(connection_requests)')}
            if 'password_required' not in cols:
                registry._db.execute('''ALTER TABLE connection_requests
                    ADD COLUMN password_required INTEGER NOT NULL DEFAULT 0''')
            registry._db.execute('''CREATE INDEX IF NOT EXISTS idx_connection_pending
                 ON connection_requests(target_id, state, expires)''')
            registry._db.execute('''CREATE INDEX IF NOT EXISTS idx_connection_actor
                 ON connection_requests(tenant_id,actor_subject,created)''')
            registry._db.execute('''CREATE TABLE IF NOT EXISTS connection_password_challenges (
                request_id TEXT PRIMARY KEY REFERENCES connection_requests(id) ON DELETE CASCADE,
                challenge_spki TEXT NOT NULL,
                challenge_nonce TEXT NOT NULL,
                challenge_signature TEXT NOT NULL,
                sealed_json TEXT,
                submitted_at INTEGER
            )''')
            registry._db.execute('''CREATE TABLE IF NOT EXISTS connection_password_failures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_id TEXT NOT NULL REFERENCES devices(id),
                occurred INTEGER NOT NULL
            )''')
            registry._db.execute('''CREATE INDEX IF NOT EXISTS idx_password_attempts
                ON connection_password_failures(target_id,occurred)''')

    def _now(self):
        return int(self.clock())

    def _failure_lock(self, target_id: str, now: int):
        attempts=self.registry._db.execute('''SELECT COUNT(*) FROM connection_password_failures
            WHERE target_id=? AND occurred>?''',(target_id,now-900)).fetchone()[0]
        if attempts>=5:
            raise ControlError('Full unattended password temporarily locked')

    def request(self, actor: Principal, device_id: str, scope: str = 'view', *, require_password: bool = False) -> dict:
        if not isinstance(device_id, str) or not _DEVICE_ID.fullmatch(device_id):
            raise ControlError('invalid target ID')
        if scope not in _SCOPES or type(require_password) is not bool:
            raise ControlError('invalid session scope or password option')
        now = self._now()
        with self.registry._mutation():
            target = self.registry.target_for_session(actor, device_id)
            if require_password:
                if target['edition'] != 'full':
                    raise ControlError('custom password authorization is available to Full only')
                self._failure_lock(device_id,now)
            presence = self.registry._db.execute('''SELECT expires FROM device_presence
                WHERE device_id=?''', (device_id,)).fetchone()
            if not presence or presence['expires'] <= now:
                raise ControlError('target is offline')
            by_actor = self.registry._db.execute('''SELECT COUNT(*) FROM connection_requests
                WHERE tenant_id=? AND actor_subject=? AND state='pending' AND expires>?''',
                (actor.tenant_id,actor.subject,now)).fetchone()[0]
            by_target = self.registry._db.execute('''SELECT COUNT(*) FROM connection_requests
                WHERE target_id=? AND state='pending' AND expires>?''',
                (device_id,now)).fetchone()[0]
            if by_actor >= 5 or by_target >= 5:
                raise ControlError('too many pending connection requests')
            request_id=secrets.token_hex(16)
            self.registry._db.execute('''INSERT INTO connection_requests
                (id,tenant_id,actor_subject,target_id,scope,state,created,expires,password_required)
                VALUES (?,?,?,?,?,'pending',?,?,?)''',
                (request_id,actor.tenant_id,actor.subject,device_id,scope,now,now+90,int(require_password)))
            self.registry._audit(actor.tenant_id,actor.subject,'connection.request',device_id)
            return {'request_id':request_id,'target_id':target['device_id'],
                    'scope':scope,'state':'pending','expires_at':now+90,
                    'password_required':require_password,'remote_control_authorized':False}

    def _actor_request(self, actor: Principal, request_id: str):
        self.registry._authorize(actor,'sessions.connect')
        if not isinstance(request_id,str) or not _REQUEST_ID.fullmatch(request_id):
            raise ControlError('request not found')
        row=self.registry._db.execute('''SELECT * FROM connection_requests WHERE
                id=? AND tenant_id=? AND actor_subject=?''',
                (request_id,actor.tenant_id,actor.subject)).fetchone()
        if row is None:
            raise ControlError('request not found')
        self.registry.target_for_session(actor,row['target_id'])
        return row

    @staticmethod
    def _public(row, now: int) -> dict:
        state='expired' if row['state']=='pending' and row['expires']<=now else row['state']
        return {'request_id':row['id'],'target_id':row['target_id'],
                'scope':row['scope'],'state':state,'expires_at':row['expires'],
                'password_required':bool(row['password_required']),
                'remote_control_authorized':False}

    def status(self, actor: Principal, request_id: str) -> dict:
        with self.registry._lock:
            row=self._actor_request(actor,request_id)
            return self._public(row,self._now())

    def cancel(self, actor: Principal, request_id: str) -> dict:
        with self.registry._mutation():
            row=self._actor_request(actor,request_id)
            if row['state']!='pending' or row['expires']<=self._now():
                raise ControlError('request is not pending')
            self.registry._db.execute('''UPDATE connection_requests SET state='cancelled', decided=?
                WHERE id=?''',(self._now(),request_id))
            self.registry._audit(actor.tenant_id,actor.subject,'connection.cancel',row['target_id'])
            return self._public(self.registry._db.execute('SELECT * FROM connection_requests WHERE id=?',
                                                  (request_id,)).fetchone(),self._now())

    def pending_for_device(self, device_id: str) -> dict:
        if not isinstance(device_id,str) or not _DEVICE_ID.fullmatch(device_id):
            raise ControlError('invalid device ID')
        with self.registry._lock:
            device=self.registry._db.execute('SELECT disabled FROM devices WHERE id=?',
                                             (device_id,)).fetchone()
            if not device or device['disabled']:
                raise ControlError('device unavailable')
            rows=self.registry._db.execute('''SELECT c.id, c.actor_subject,c.scope,c.created,c.expires,
                c.password_required, p.challenge_spki, p.sealed_json
                FROM connection_requests c LEFT JOIN connection_password_challenges p ON c.id=p.request_id
                WHERE c.target_id=? AND c.state='pending' AND c.expires>?
                ORDER BY c.created,c.id LIMIT 5''', (device_id,self._now())).fetchall()
            return {'device_id':device_id,'requests':[
                    {'request_id':r['id'],'requested_by':r['actor_subject'],
                     'scope':r['scope'],'expires_at':r['expires'],
                     'password_required':bool(r['password_required']),
                     'challenge_ready':r['challenge_spki'] is not None,
                     'envelope_ready':r['sealed_json'] is not None}
                    for r in rows], 'remote_control_available':False}

    def _device_request(self, device_id: str, request_id: str, *, password_only: bool = True):
        if not isinstance(device_id,str) or not _DEVICE_ID.fullmatch(device_id) or not isinstance(request_id,str) or not _REQUEST_ID.fullmatch(request_id):
            raise ControlError('invalid device or session ID')
        row=self.registry._db.execute('''SELECT c.*,d.disabled,d.edition FROM connection_requests c
            JOIN devices d ON d.id=c.target_id WHERE c.id=? AND c.target_id=? AND c.tenant_id=d.tenant_id''',
            (request_id,device_id)).fetchone()
        if not row or row['disabled'] or row['state']!='pending' or row['expires']<=self._now():
            raise ControlError('request expired, closed or unknown')
        if password_only and (not row['password_required'] or row['edition']!='full'):
            raise ControlError('request does not support Full password')
        # Membership can be revoked after request creation; recheck before
        # releasing the operator identity or consuming any secret.
        self.registry.target_for_session(Principal(row['tenant_id'],row['actor_subject']),device_id)
        return row

    @staticmethod
    def _metadata(row, nonce: str) -> dict:
        return {'request_id':row['id'],'target_id':row['target_id'],
                'actor_subject':row['actor_subject'],'scope':row['scope'],
                'expires_at':row['expires'],'challenge_nonce':nonce}

    def publish_password_challenge(self, device_id: str, request_id: str,
                                   challenge_spki: str, challenge_nonce: str, device_signature: str) -> dict:
        with self.registry._mutation():
            row=self._device_request(device_id,request_id)
            spki_public(decode(challenge_spki,1500))
            if len(decode(challenge_nonce,48))!=32:
                raise ControlError('invalid password challenge nonce')
            public=self.registry._db.execute('SELECT public_key_spki FROM device_keys WHERE device_id=?',
                                             (device_id,)).fetchone()
            if public is None:
                raise ControlError('missing enrolled device key')
            verify_challenge(self._metadata(row,challenge_nonce),challenge_spki,device_signature,encode(public[0]))
            if self.registry._db.execute('SELECT 1 FROM connection_password_challenges WHERE request_id=?',
                                         (request_id,)).fetchone():
                raise ControlError('password challenge already issued')
            self.registry._db.execute('''INSERT INTO connection_password_challenges
                (request_id,challenge_spki,challenge_nonce,challenge_signature)
                VALUES (?,?,?,?)''',(request_id,challenge_spki,challenge_nonce,device_signature))
            self.registry._audit(row['tenant_id'],'device:'+device_id,'password.challenge',device_id)
            return {'ready':True,'remote_control_authorized':False}

    def password_key(self, actor: Principal, request_id: str) -> dict:
        with self.registry._lock:
            row=self._actor_request(actor,request_id)
            if not row['password_required'] or row['state']!='pending' or row['expires']<=self._now():
                raise ControlError('Full password request unavailable')
            challenge=self.registry._db.execute('''SELECT * FROM connection_password_challenges
                WHERE request_id=?''',(request_id,)).fetchone()
            if not challenge:
                raise ControlError('endpoint has not published a password challenge')
            public=self.registry._db.execute('SELECT public_key_spki FROM device_keys WHERE device_id=?',
                                             (row['target_id'],)).fetchone()
            if public is None:
                raise ControlError('device enrollment unavailable')
            return {**self._metadata(row,challenge['challenge_nonce']),
                    'challenge_spki':challenge['challenge_spki'],
                    'challenge_signature':challenge['challenge_signature'],
                    'device_spki':encode(public[0]),'remote_control_authorized':False}

    def submit_password(self, actor: Principal, request_id: str, envelope: dict) -> dict:
        validate_envelope(envelope)
        with self.registry._mutation():
            row=self._actor_request(actor,request_id)
            if not row['password_required'] or row['state']!='pending' or row['expires']<=self._now():
                raise ControlError('Full password request unavailable')
            challenge=self.registry._db.execute('''SELECT * FROM connection_password_challenges
                WHERE request_id=?''',(request_id,)).fetchone()
            if not challenge or challenge['sealed_json'] is not None:
                raise ControlError('password already submitted or challenge missing')
            self._failure_lock(row['target_id'],self._now())
            self.registry._db.execute('''UPDATE connection_password_challenges
                SET sealed_json=?,submitted_at=? WHERE request_id=?''',
                (json.dumps(envelope,sort_keys=True,separators=(',',':')),self._now(),request_id))
            self.registry._audit(row['tenant_id'],row['actor_subject'],'password.envelope',row['target_id'])
            return {'sealed':True,'remote_control_authorized':False}

    def get_sealed_for_device(self, device_id: str, request_id: str) -> dict:
        with self.registry._lock:
            row=self._device_request(device_id,request_id)
            challenge=self.registry._db.execute('SELECT * FROM connection_password_challenges WHERE request_id=?',
                                                 (request_id,)).fetchone()
            if not challenge or challenge['sealed_json'] is None:
                raise ControlError('sealed password not available')
            return {**self._metadata(row,challenge['challenge_nonce']),
                    'challenge_spki':challenge['challenge_spki'],
                    'envelope':json.loads(challenge['sealed_json']),
                    'remote_control_authorized':False}

    def decide_password(self, device_id: str, request_id: str, valid: bool) -> dict:
        if type(valid) is not bool:
            raise ControlError('password decision must be boolean')
        with self.registry._mutation():
            row=self._device_request(device_id,request_id)
            challenge=self.registry._db.execute('''SELECT sealed_json FROM connection_password_challenges
                WHERE request_id=?''',(request_id,)).fetchone()
            if not challenge or not challenge['sealed_json']:
                raise ControlError('password envelope not delivered')
            state='approved' if valid else 'denied'
            self.registry._db.execute('UPDATE connection_requests SET state=?,decided=? WHERE id=?',
                                      (state,self._now(),request_id))
            if not valid:
                self.registry._db.execute('''INSERT INTO connection_password_failures(target_id,occurred)
                                            VALUES (?,?)''',(device_id,self._now()))
            self.registry._audit(row['tenant_id'],'device:'+device_id,'password.'+state,device_id)
            return {'request_id':request_id,'state':state,'remote_control_authorized':False}

    def decide(self, device_id: str, request_id: str, decision: str) -> dict:
        if not isinstance(request_id,str) or not _REQUEST_ID.fullmatch(request_id):
            raise ControlError('invalid request ID')
        if decision not in ('approve','deny'):
            raise ControlError('invalid decision')
        now=self._now()
        with self.registry._mutation():
            device=self.registry._db.execute('SELECT tenant_id,disabled FROM devices WHERE id=?',
                                             (device_id,)).fetchone()
            if not device or device['disabled']:
                raise ControlError('device unavailable')
            row=self.registry._db.execute('''SELECT * FROM connection_requests
                WHERE id=? AND target_id=? AND tenant_id=?''',
                (request_id,device_id,device['tenant_id'])).fetchone()
            if row is None or row['state']!='pending' or row['expires']<=now:
                raise ControlError('request expired, closed or unknown')
            # A generic consent approval cannot bypass endpoint-only password verification.
            if row['password_required']:
                raise ControlError('Full password requires sealed endpoint proof')
            self.registry.target_for_session(Principal(row['tenant_id'],row['actor_subject']),device_id)
            state='approved' if decision=='approve' else 'denied'
            self.registry._db.execute('''UPDATE connection_requests SET state=?,decided=?
                WHERE id=?''',(state,now,request_id))
            self.registry._audit(row['tenant_id'],'device:'+device_id,
                                 'connection.'+state,device_id)
            return {'request_id':request_id,'state':state,
                    'remote_control_authorized':False}
