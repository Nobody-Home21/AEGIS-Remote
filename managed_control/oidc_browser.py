"""Loopback-only OAuth2 Authorization Code + PKCE operator web login.

The login session is not an API credential, TLS identity, or relay grant.
An OIDC-issued access token stays on this process only; the browser receives
an HttpOnly opaque session cookie and an independently checked CSRF token.
This module is intentionally NOT an internet-facing production auth service.
"""
from __future__ import annotations

from dataclasses import dataclass
import base64
import hashlib
import hmac
import json
import re
import secrets
import ssl
import threading
import time
from urllib.parse import urlencode
from urllib.request import (Request, HTTPSHandler, ProxyHandler, build_opener)

from .oidc_auth import OidcAuthenticator, _DenyRedirect, _parse
from .registry import ControlError, Principal

_FLOW_TTL = 300
_MAX_SESSIONS = 256
_MAX_FLOWS = 64
_MAX_TOKEN_BYTES = 32768
_COOKIE_FLOW = '__Host-AegisLoginFlow'
_COOKIE_SESSION = '__Host-AegisPortalSession'
_OPAQUE = re.compile(r'^[A-Za-z0-9_-]{32,128}$')


def opaque(n: int = 32) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(n)).decode('ascii').rstrip('=')


def digest(value: str) -> str:
    return hashlib.sha256(value.encode('ascii')).hexdigest()


def cookies(raw: str) -> dict[str, str]:
    if not isinstance(raw, str) or len(raw) > 4096:
        raise ControlError('invalid authentication cookie')
    pairs: dict[str, str] = {}
    for part in raw.split(';'):
        if not part.strip():
            continue
        if '=' not in part:
            raise ControlError('invalid authentication cookie')
        key, value = part.strip().split('=', 1)
        if key in pairs:
            raise ControlError('duplicate authentication cookie')
        pairs[key] = value
    return pairs


def cookie(name: str, value: str, ttl: int, same_site: str = 'Lax') -> str:
    return (f'{name}={value}; Path=/; Max-Age={ttl}; Secure; HttpOnly; '
            f'SameSite={same_site}')


@dataclass(frozen=True)
class Pending:
    issuer: str
    challenge: str
    verifier: str
    nonce: str
    cookie_hash: str
    created: float


@dataclass(frozen=True)
class BrowserSession:
    token: str
    principal: Principal
    csrf: str
    expiry: float


class BrowserLogin:
    def __init__(self, oidc: OidcAuthenticator, origin: str, *, test_exchange=None):
        if (not origin.startswith('https://127.0.0.1:')
                or not origin.rsplit(':', 1)[-1].isdigit()):
            raise ValueError('interactive OIDC is restricted to the loopback TLS origin')
        self.oidc = oidc
        self.origin = origin
        self.redirect_uri = origin + '/auth/callback'
        self.test_exchange = test_exchange
        self._lock = threading.RLock()
        self._pending: dict[str, Pending] = {}
        self._sessions: dict[str, BrowserSession] = {}

    def providers(self) -> list[dict]:
        return [{'index': i, 'issuer': p.issuer} for i, p in
                enumerate(p for p in self.oidc._policies.values() if p.browser)]

    def _policy(self, index: int):
        policies = [p for p in self.oidc._policies.values() if p.browser]
        if not 0 <= index < len(policies):
            raise ControlError('unknown OIDC provider')
        return policies[index]

    def _prune(self) -> None:
        now = time.monotonic()
        self._pending = {k: p for k, p in self._pending.items()
                         if now-p.created < _FLOW_TTL}
        self._sessions = {k: s for k, s in self._sessions.items()
                          if now < s.expiry}

    def start(self, index: int) -> tuple[str, str]:
        policy = self._policy(index)
        with self._lock:
            self._prune()
            if len(self._pending) >= _MAX_FLOWS:
                raise ControlError('too many authentication attempts')
            state = opaque()
            browser_cookie = opaque()
            verifier = opaque(48)
            nonce = opaque()
            challenge = base64.urlsafe_b64encode(
                hashlib.sha256(verifier.encode('ascii')).digest()).decode('ascii').rstrip('=')
            self._pending[digest(state)] = Pending(policy.issuer, challenge, verifier, nonce,
                                                   digest(browser_cookie), time.monotonic())
        browser = policy.browser
        query = urlencode({'client_id': browser.client_id,
                           'redirect_uri': self.redirect_uri,
                           'response_type': 'code',
                           'response_mode': 'query',
                           'scope': 'openid ' + policy.scope,
                           'code_challenge': challenge,
                           'code_challenge_method': 'S256',
                           'nonce': nonce,
                           'state': state})
        return browser.authorize_url + ('&' if '?' in browser.authorize_url else '?') + query, cookie(_COOKIE_FLOW, browser_cookie, _FLOW_TTL)

    @staticmethod
    def _exchange(policy, redirect_uri: str, code: str, verifier: str) -> dict:
        body = urlencode({'grant_type': 'authorization_code',
                          'code': code, 'redirect_uri': redirect_uri,
                          'client_id': policy.browser.client_id,
                          'code_verifier': verifier}).encode('ascii')
        opener = build_opener(ProxyHandler({}), _DenyRedirect(),
                              HTTPSHandler(context=ssl.create_default_context()))
        req = Request(policy.browser.token_url, data=body,
                      headers={'Accept': 'application/json',
                               'Content-Type': 'application/x-www-form-urlencoded',
                               'User-Agent': 'AEGIS-M48-OIDC/1'}, method='POST')
        with opener.open(req, timeout=5) as response:
            if response.status != 200 or response.headers.get_content_type() != 'application/json':
                raise ControlError('OIDC code exchange rejected')
            raw = response.read(_MAX_TOKEN_BYTES + 1)
        return _parse(raw, _MAX_TOKEN_BYTES)

    def callback(self, state: str, code: str, cookie_header: str) -> str:
        if not _OPAQUE.fullmatch(state) or not isinstance(code, str) or not 1 <= len(code) <= 2048 \
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in code):
            raise ControlError('invalid OAuth callback')
        received = cookies(cookie_header).get(_COOKIE_FLOW, '')
        with self._lock:
            # Consume state BEFORE token exchange, including on any failure.
            pending = self._pending.pop(digest(state), None)
        if (not pending or time.monotonic() - pending.created >= _FLOW_TTL
                or not _OPAQUE.fullmatch(received)
                or not hmac.compare_digest(pending.cookie_hash, digest(received))):
            raise ControlError('expired or unrelated OAuth transaction')
        policy = self.oidc._policies[pending.issuer]
        if not policy.browser:
            raise ControlError('OIDC login not configured')
        result = (self.test_exchange(policy, self.redirect_uri, code, pending.verifier)
                  if self.test_exchange is not None
                  else self._exchange(policy, self.redirect_uri, code, pending.verifier))
        if not isinstance(result, dict) or result.get('token_type') != 'Bearer':
            raise ControlError('invalid OAuth token response')
        access_token = result.get('access_token')
        id_token = result.get('id_token')
        if not isinstance(access_token, str) or not isinstance(id_token, str):
            raise ControlError('OIDC access and ID tokens required')
        principal = self.oidc.authenticate(access_token)
        id_claims = self.oidc.verify_id_token(id_token, policy.issuer,
                                                policy.browser.client_id, pending.nonce)
        access_claims = self.oidc.verified_access_claims(access_token)
        if 'at_hash' in id_claims:
            at_hash = base64.urlsafe_b64encode(
                hashlib.sha256(access_token.encode('ascii')).digest()[:16]
            ).decode('ascii').rstrip('=')
            if not isinstance(id_claims['at_hash'], str) or not hmac.compare_digest(
                    id_claims['at_hash'], at_hash):
                raise ControlError('OIDC access-token hash mismatch')
        if (id_claims.get('sub') != access_claims.get('sub')
                or id_claims.get('tid') != access_claims.get('tid')):
            raise ControlError('OIDC subject mismatch')
        now_epoch, now_mono = time.time(), time.monotonic()
        remaining = min(3600, access_claims['exp'] - now_epoch,
                        id_claims['exp'] - now_epoch)
        if remaining < 30:
            raise ControlError('OIDC session too close to expiry')
        sid, csrf = opaque(), opaque()
        with self._lock:
            self._prune()
            if len(self._sessions) >= _MAX_SESSIONS:
                raise ControlError('maximum portal sessions reached')
            self._sessions[digest(sid)] = BrowserSession(access_token, principal, csrf,
                                                         now_mono+remaining)
        return sid

    def session(self, cookie_header: str) -> BrowserSession:
        sid = cookies(cookie_header).get(_COOKIE_SESSION, '')
        if not _OPAQUE.fullmatch(sid):
            raise ControlError('unauthorized')
        with self._lock:
            self._prune()
            s = self._sessions.get(digest(sid))
        if s is None:
            raise ControlError('unauthorized')
        # OIDC token and local role are verified on each request. Revocation of
        # the AEGIS account applies immediately, not at cookie expiry.
        actor = self.oidc.authenticate(s.token)
        if actor != s.principal:
            raise ControlError('unauthorized')
        return s

    def logout(self, cookie_header: str, csrf: str, origin: str) -> None:
        s = self.session(cookie_header)
        if origin != self.origin or not hmac.compare_digest(csrf, s.csrf):
            raise ControlError('cross-site request denied')
        sid = cookies(cookie_header).get(_COOKIE_SESSION, '')
        with self._lock:
            self._sessions.pop(digest(sid), None)

    def authorized_token(self, cookie_header: str, csrf: str, origin: str,
                         method: str) -> str:
        s = self.session(cookie_header)
        if method not in ('GET', 'POST', 'PATCH', 'DELETE'):
            raise ControlError('method denied')
        if method != 'GET':
            if origin != self.origin or not hmac.compare_digest(csrf, s.csrf):
                raise ControlError('cross-site request denied')
        return s.token

    @staticmethod
    def session_cookie(sid: str) -> str:
        return cookie(_COOKIE_SESSION, sid, 3600)

    @staticmethod
    def clear_session_cookie() -> str:
        return cookie(_COOKIE_SESSION, '', 0)

    @staticmethod
    def clear_flow_cookie() -> str:
        return cookie(_COOKIE_FLOW, '', 0)
