"""Executable state machine for M39 Quick Support secret lifecycle.

NOT connected to AEGIS's current relay. Program-process lifetime scope only.
The pairing protocol and challenge proof still require implementation in Rust.
"""
from __future__ import annotations
import hashlib
import hmac
import secrets
import time
from typing import Callable
from .registry import ControlError

# Exclude visually ambiguous characters. 16 characters = >78 bits entropy.
_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'


class QuickAccess:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self.id = ''.join(secrets.choice('0123456789') for _ in range(16))
        self._password = ''
        self._digest = b''
        self._salt = b''
        self._failures = 0
        self._blocked_until = 0.0
        self._active = False
        self._closed = False
        self._generation = 0
        self._rotate()

    def _rotate(self) -> None:
        self._generation += 1
        self._password = ''.join(secrets.choice(_ALPHABET) for _ in range(16))
        self._salt = secrets.token_bytes(16)
        self._digest = hashlib.pbkdf2_hmac('sha256', self._password.encode(),
                                           self._salt, 600_000)
        self._failures = 0
        self._blocked_until = 0.0

    @property
    def visible_password(self) -> str:
        if self._closed:
            raise ControlError('Quick Support is closed')
        return self._password

    @property
    def generation(self) -> int:
        return self._generation

    def authorize(self, candidate: str) -> bool:
        """Local password gate. Does not authorize a relay without technician auth."""
        if self._closed or self._active:
            raise ControlError('not accepting new sessions')
        if self._clock() < self._blocked_until:
            raise ControlError('too many attempts')
        if not isinstance(candidate, str) or len(candidate) > 512:
            self._failed()
            return False
        guess = hashlib.pbkdf2_hmac('sha256', candidate.encode('utf-8'),
                                    self._salt, 600_000)
        if not hmac.compare_digest(guess, self._digest):
            self._failed()
            return False
        self._active = True
        self._password = ''  # no further display or reuse while active
        self._failures = 0
        return True

    def _failed(self) -> None:
        self._failures += 1
        if self._failures >= 5:
            self._blocked_until = self._clock() + 300.0

    def end_session(self) -> None:
        if self._closed:
            raise ControlError('Quick Support is closed')
        if self._active:
            self._active = False
            self._rotate()

    def reset_password(self) -> None:
        if self._closed or self._active:
            raise ControlError('cannot rotate during active or closed session')
        self._rotate()

    def close(self) -> None:
        self._password = ''
        self._salt = b''
        self._digest = b''
        self._active = False
        self._closed = True


class FullLocalPassword:
    """Reference: a client-local custom password verifier, NEVER sent to Hub.

    The final implementation must persist its verifier using Windows DPAPI
    or platform secure storage and run a PAKE-bound E2EE session handshake.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        from argon2 import PasswordHasher, Type
        self._hasher = PasswordHasher(time_cost=3, memory_cost=65536,
                                      parallelism=1, hash_len=32, salt_len=16,
                                      type=Type.ID)
        self._verifier: str | None = None
        self._clock = clock
        self._failures = 0
        self._blocked_until = 0.0

    def set_password(self, password: str) -> None:
        if not isinstance(password, str) or not 16 <= len(password) <= 256:
            raise ControlError('full unattended password must be at least 16 characters')
        self._verifier = self._hasher.hash(password)
        self._failures = 0
        self._blocked_until = 0

    def verify_local(self, password: str) -> bool:
        """Local demo only; do NOT transmit a password to a Hub verifier."""
        from argon2.exceptions import VerifyMismatchError, VerificationError
        if self._verifier is None:
            raise ControlError('unattended access not configured')
        if self._clock() < self._blocked_until:
            raise ControlError('too many attempts')
        try:
            ok = self._hasher.verify(self._verifier, password)
        except (VerifyMismatchError, VerificationError, TypeError):
            ok = False
        if not ok:
            self._failures += 1
            if self._failures >= 5:
                self._blocked_until = self._clock() + 300
            return False
        self._failures = 0
        return True

    def clear(self) -> None:
        self._verifier = None
        self._failures = 0
