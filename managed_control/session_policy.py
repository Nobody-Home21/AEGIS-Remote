"""M39-D authenticated-request policy reference; NOT a remote-control session.

It admits/denies session *intent* under RBAC. An accepted intent never grants
capture, keyboard, pointer, relay or unattended control. The target must still
perform verified device authentication, one-time consent or PAKE proof inside a
real end-to-end authenticated Rust protocol. This module has no network port.
"""
from __future__ import annotations
from dataclasses import dataclass
import secrets
import threading
import time
from typing import Callable
from .registry import ControlError, Principal, Registry

@dataclass(frozen=True)
class SessionIntent:
    request_id: str
    tenant_id: str
    target_id: str
    edition: str
    expires_at: float
    state: str = 'pending_target_authorization'

class SessionPolicy:
    def __init__(self, registry: Registry, clock: Callable[[], float] = time.monotonic):
        self._registry = registry
        self._clock = clock
        self._lock = threading.RLock()
        self._pending: dict[str, tuple[Principal, SessionIntent]] = {}

    def request(self, actor: Principal, device_id: str, *, lifetime_seconds: int = 90) -> SessionIntent:
        if not isinstance(lifetime_seconds, int) or not 10 <= lifetime_seconds <= 120:
            raise ControlError('invalid authorization request lifetime')
        # Recheck authorization at every operation; do not trust a cached role.
        device = self._registry.target_for_session(actor, device_id)
        with self._lock:
            self._pending = {k:v for k,v in self._pending.items() if v[1].expires_at > self._clock()}
            if sum(1 for value in self._pending.values() if value[0] == actor) >= 5:
                raise ControlError('too many outstanding requests')
            intent = SessionIntent(secrets.token_hex(24), actor.tenant_id, device_id,
                                   device['edition'], self._clock() + lifetime_seconds)
            self._pending[intent.request_id] = (actor, intent)
            return intent

    def status(self, actor: Principal, request_id: str) -> SessionIntent:
        with self._lock:
            entry = self._pending.get(request_id)
            if entry is None or entry[0] != actor:
                raise ControlError('request not found')
            if self._clock() >= entry[1].expires_at:
                self._pending.pop(request_id, None)
                raise ControlError('authorization request expired')
            self._registry.target_for_session(actor, entry[1].target_id)
            return entry[1]

    def cancel(self, actor: Principal, request_id: str) -> None:
        self.status(actor, request_id)
        with self._lock:
            self._pending.pop(request_id, None)

    def stop_all_for_target(self, device_id: str) -> int:
        """Reference invalidation, not equivalent to closing Rust relays."""
        with self._lock:
            ids = [k for k,v in self._pending.items() if v[1].target_id == device_id]
            for key in ids:
                self._pending.pop(key, None)
            return len(ids)
