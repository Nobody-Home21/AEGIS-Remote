"""AEGIS M47: allowlisted OIDC access-token verification for the tenant API.

This module authenticates verified *API access tokens* only. It does not mint
sessions or authorize a desktop relay. The opt-in separate oidc_browser
module implements loopback OAuth authorization-code+PKCE login; neither
module changes the Rust Hub TLS configuration. Tenant authorization is
always rechecked against the local Registry on every request.

Issuer metadata, audience, scopes, tenant mappings and allowed signing keys
come from a private administrator-managed file, NEVER from a token. JWKS
refresh uses an exact HTTPS URL on the configured issuer host and disables
redirects and HTTP proxies to prevent attacker-selected key fetches.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import ssl
import stat
import threading
import time
from urllib.parse import urlsplit
from urllib.request import (build_opener, HTTPSHandler, HTTPRedirectHandler,
                            ProxyHandler, Request)

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.exceptions import PyJWTError

from .registry import ControlError, Principal, Registry

_MAX_CONFIG = 32768
_MAX_JWKS = 65536
_MAX_TOKEN = 16384
_MAX_KEY_COUNT = 24
_REFRESH_SECONDS = 300
_SUPPORTED_ALGS = ('RS256',)
_IDP_TENANT = re.compile(r'^[A-Za-z0-9_-]{1,128}$')
_LOCAL_TENANT = re.compile(r'^[0-9a-f-]{36}$')
_CLIENT_ID = re.compile(r'^[A-Za-z0-9_:\-./]{1,256}$')
_SCOPE = re.compile(r'^[A-Za-z0-9_.:\-]{1,128}$')


def _no_repeats(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ControlError('duplicate OIDC metadata key')
        result[key] = value
    return result


def _parse(data: bytes, limit: int) -> dict:
    if not 2 <= len(data) <= limit:
        raise ControlError('OIDC metadata size invalid')
    try:
        parsed = json.loads(data.decode('utf-8'), object_pairs_hook=_no_repeats)
    except (UnicodeError, ValueError) as exc:
        raise ControlError('invalid OIDC metadata') from exc
    if not isinstance(parsed, dict):
        raise ControlError('OIDC metadata must be an object')
    return parsed


def _private_file(path: Path) -> dict:
    if not path.is_absolute() or path.is_symlink():
        raise ControlError('OIDC config requires an absolute, nonlinked file')
    metadata = path.lstat()
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
            or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077):
        raise ControlError('OIDC configuration file permissions or owner unsafe')
    if metadata.st_size > _MAX_CONFIG:
        raise ControlError('OIDC configuration file oversized')
    return _parse(path.read_bytes(), _MAX_CONFIG)


def _origin(value: object) -> tuple[str, str]:
    if not isinstance(value, str) or len(value) > 512 or any(ord(c) < 33 for c in value):
        raise ControlError('invalid OIDC HTTPS URL')
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ControlError('invalid OIDC HTTPS URL or port') from exc
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password
            or port not in (None, 443) or parsed.query or parsed.fragment
            or '\\' in value or parsed.hostname.endswith('.')):
        raise ControlError('OIDC endpoints must use HTTPS and port 443')
    return value.rstrip('/'), parsed.hostname.lower()


@dataclass(frozen=True)
class BrowserPolicy:
    authorize_url: str
    token_url: str
    client_id: str


@dataclass(frozen=True)
class IssuerPolicy:
    issuer: str
    audience: str
    jwks_url: str
    allowed_tenants: dict[str, str]
    scope: str
    allowed_clients: tuple[str, ...]
    mfa_amr: tuple[str, ...]
    mfa_acrs: tuple[str, ...]
    browser: BrowserPolicy | None = None

    @classmethod
    def from_dict(cls, obj: dict) -> 'IssuerPolicy':
        keys = {'issuer', 'audience', 'jwks_url', 'allowed_tenants', 'scope',
                'allowed_clients', 'mfa_amr', 'mfa_acrs'}
        if not isinstance(obj, dict) or set(obj) not in (keys, keys | {'browser'}):
            raise ControlError('incomplete OIDC issuer policy')
        issuer, origin_host = _origin(obj['issuer'])
        jwks_url, jwks_host = _origin(obj['jwks_url'])
        if origin_host != jwks_host or issuer == jwks_url:
            raise ControlError('JWKS must be on the configured issuer host and separate path')
        if not isinstance(obj['audience'], str) or not _CLIENT_ID.fullmatch(obj['audience']):
            raise ControlError('invalid API audience')
        if not isinstance(obj['scope'], str) or not _SCOPE.fullmatch(obj['scope']):
            raise ControlError('invalid API scope')
        clients = obj['allowed_clients']
        if (not isinstance(clients, list) or not 1 <= len(clients) <= 32
                or any(not isinstance(c, str) or not _CLIENT_ID.fullmatch(c) for c in clients)
                or len(set(clients)) != len(clients)):
            raise ControlError('explicit allowlisted OAuth clients required')
        tenants = obj['allowed_tenants']
        if (not isinstance(tenants, dict) or not 1 <= len(tenants) <= 100
                or any(not isinstance(k, str) or not _IDP_TENANT.fullmatch(k)
                       or not isinstance(v, str) or not _LOCAL_TENANT.fullmatch(v)
                       for k, v in tenants.items())):
            raise ControlError('invalid OIDC tenant mapping')
        amr, acr = obj['mfa_amr'], obj['mfa_acrs']
        if (not isinstance(amr, list) or not isinstance(acr, list)
                or not (amr or acr) or len(amr) > 16 or len(acr) > 16
                or any(not isinstance(i, str) or not _SCOPE.fullmatch(i) for i in amr + acr)):
            raise ControlError('an explicit MFA authentication-context policy is required')
        browser = None
        if 'browser' in obj:
            option = obj['browser']
            if not isinstance(option, dict) or set(option) != {'authorize_url','token_url','client_id'}:
                raise ControlError('incomplete OIDC browser login config')
            authorize_url, auth_host = _origin(option['authorize_url'])
            token_url, token_host = _origin(option['token_url'])
            if (auth_host != origin_host or token_host != origin_host
                    or authorize_url == token_url or option['client_id'] not in clients):
                raise ControlError('OIDC browser endpoints must be issuer-hosted and client allowlisted')
            browser = BrowserPolicy(authorize_url, token_url, option['client_id'])
        return cls(issuer, obj['audience'], jwks_url, dict(tenants), obj['scope'],
                   tuple(clients), tuple(amr), tuple(acr), browser)


class _DenyRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ControlError('OIDC JWKS redirect rejected')


class OidcAuthenticator:
    """Signature verifier with bounded trusted JWKS cache and tenant RBAC.

    Pass `test_jwks` only in isolated tests; the CLI never loads keys from a
    browser or from a provided token. Do not treat a public JWT subject as an
    admin account until a local platform administrator creates that membership.
    """
    def __init__(self, registry: Registry, policies: list[IssuerPolicy],
                 *, test_jwks: dict[str, dict] | None = None):
        if not policies or len(policies) > 16 or len({p.issuer for p in policies}) != len(policies):
            raise ControlError('OIDC issuer allowlist empty or ambiguous')
        self.registry = registry
        self._policies = {p.issuer: p for p in policies}
        self._lock = threading.Lock()
        self._jwks_cache: dict[str, tuple[float, dict[str, object]]] = {}
        self._test_jwks = test_jwks

    @classmethod
    def from_private_config(cls, registry: Registry, path: Path) -> 'OidcAuthenticator':
        data = _private_file(path)
        if set(data) != {'version', 'issuers'} or data['version'] not in (1,2):
            raise ControlError('unsupported OIDC config version')
        if not isinstance(data['issuers'], list):
            raise ControlError('OIDC issuer entries required')
        policies = [IssuerPolicy.from_dict(p) for p in data['issuers']]
        if data['version'] == 2 and any(p.browser is None for p in policies):
            raise ControlError('OIDC browser login endpoints required for version 2')
        if data['version'] == 1 and any(p.browser is not None for p in policies):
            raise ControlError('OIDC browser login requires config version 2')
        return cls(registry, policies)

    @staticmethod
    def subject(issuer: str, sub: str) -> str:
        if not 1 <= len(sub) <= 250 or any(ord(c) < 33 for c in sub):
            raise ControlError('invalid OIDC subject')
        return 'oidc:' + hashlib.sha256((issuer + '\x00' + sub).encode('utf-8')).hexdigest()

    def _download_keys(self, policy: IssuerPolicy) -> dict:
        opener = build_opener(ProxyHandler({}), _DenyRedirect(),
                              HTTPSHandler(context=ssl.create_default_context()))
        request = Request(policy.jwks_url, headers={'Accept': 'application/json',
                                                   'User-Agent': 'AEGIS-M47-OIDC/1'})
        with opener.open(request, timeout=5) as response:
            if response.status != 200 or response.headers.get_content_type() != 'application/json':
                raise ControlError('OIDC JWKS response invalid')
            raw = response.read(_MAX_JWKS + 1)
        return _parse(raw, _MAX_JWKS)

    def _keys(self, policy: IssuerPolicy) -> dict[str, object]:
        with self._lock:
            cache = self._jwks_cache.get(policy.issuer)
            if cache is not None and cache[0] > time.monotonic():
                return cache[1]
            raw = (self._test_jwks[policy.issuer] if self._test_jwks is not None
                   else self._download_keys(policy))
            if set(raw) != {'keys'} or not isinstance(raw['keys'], list) or not 1 <= len(raw['keys']) <= _MAX_KEY_COUNT:
                raise ControlError('invalid OIDC JWKS key set')
            keys = {}
            for jwk in raw['keys']:
                if (not isinstance(jwk, dict) or not isinstance(jwk.get('kid'), str)
                        or len(jwk['kid']) > 128 or not jwk['kid']
                        or jwk.get('kty') != 'RSA' or jwk.get('alg', 'RS256') != 'RS256'
                        or jwk.get('use', 'sig') != 'sig'):
                    raise ControlError('invalid OIDC signing key')
                try:
                    key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))
                except (TypeError, ValueError) as exc:
                    raise ControlError('invalid OIDC RSA key material') from exc
                if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048 or jwk['kid'] in keys:
                    raise ControlError('OIDC key collision or insecure RSA strength')
                keys[jwk['kid']] = key
            self._jwks_cache[policy.issuer] = (time.monotonic() + _REFRESH_SECONDS, keys)
            return keys

    def verified_access_claims(self, token: str) -> dict:
        """Return verified claims only after the normal MFA and RBAC gates."""
        self.authenticate(token)
        header = jwt.get_unverified_header(token)
        raw = jwt.decode(token, options={'verify_signature': False})
        policy = self._policies[raw['iss']]
        return jwt.decode(token, self._keys(policy)[header['kid']],
                          algorithms=['RS256'], audience=policy.audience,
                          issuer=policy.issuer,
                          options={'require':['exp','iat','nbf','sub','tid']}, leeway=30)

    def verify_id_token(self, token: str, issuer: str, client_id: str, nonce: str) -> dict:
        """Verify browser OIDC nonce/sub separately from the API access token."""
        if (not isinstance(token,str) or not 200 <= len(token) <= _MAX_TOKEN
                or token.count('.') != 2):
            raise ControlError('invalid OIDC ID token')
        policy = self._policies.get(issuer)
        if policy is None or policy.browser is None or policy.browser.client_id != client_id:
            raise ControlError('untrusted OIDC browser client')
        try:
            header=jwt.get_unverified_header(token)
            if (not isinstance(header,dict) or header.get('alg')!='RS256'
                    or not isinstance(header.get('kid'),str)
                    or set(header) & {'jku','x5u','crit'}):
                raise ControlError('invalid OIDC ID token header')
            key=self._keys(policy).get(header['kid'])
            if key is None:
                raise ControlError('untrusted OIDC ID token key')
            claims=jwt.decode(token,key,algorithms=['RS256'],audience=client_id,
                              issuer=issuer,
                              options={'require':['exp','iat','nbf','sub','tid','nonce']},
                              leeway=30)
            now=int(time.time())
            if (any(type(claims.get(k)) is not int for k in ('exp','iat','nbf'))
                    or claims['exp']-claims['iat']>3600 or claims['iat']>now+30
                    or claims['exp']<=now or claims['nbf']>now+30):
                raise ControlError('OIDC ID token lifetime invalid')
            if (not isinstance(claims.get('nonce'),str)
                    or not hmac.compare_digest(claims['nonce'],nonce)):
                raise ControlError('OIDC ID token nonce invalid')
            aud=claims.get('aud')
            if isinstance(aud,list) and len(aud)>1 and claims.get('azp')!=client_id:
                raise ControlError('OIDC authorized client mismatch')
            if (not isinstance(claims.get('tid'),str)
                    or claims['tid'] not in policy.allowed_tenants
                    or not isinstance(claims.get('sub'),str)
                    or not 1<=len(claims['sub'])<=250):
                raise ControlError('OIDC ID token tenant or subject invalid')
            return claims
        except (KeyError,TypeError,ValueError,PyJWTError) as exc:
            raise ControlError('invalid OIDC ID token') from exc

    def authenticate(self, token: str) -> Principal:
        if (not isinstance(token, str) or not 200 <= len(token) <= _MAX_TOKEN
                or token.count('.') != 2 or '\n' in token):
            raise ControlError('unauthorized')
        try:
            header = jwt.get_unverified_header(token)
            claims = jwt.decode(token, options={'verify_signature': False})
            if not isinstance(header, dict) or set(header) & {'jku', 'x5u', 'crit'}:
                raise ControlError('unauthorized')
            if header.get('alg') != 'RS256' or not isinstance(header.get('kid'), str):
                raise ControlError('unauthorized')
            policy = self._policies.get(claims.get('iss'))
            if policy is None:
                raise ControlError('unauthorized')
            key = self._keys(policy).get(header['kid'])
            if key is None:
                # fail closed rather than trusting token-provided keys/URLs
                raise ControlError('unauthorized')
            verified = jwt.decode(token, key, algorithms=['RS256'], audience=policy.audience,
                                  issuer=policy.issuer,
                                  options={'require': ['exp', 'iat', 'nbf', 'sub', 'iss', 'aud', 'tid']},
                                  leeway=30)
            if any(type(verified.get(n)) is not int for n in ('iat', 'nbf', 'exp')):
                raise ControlError('unauthorized')
            now = int(time.time())
            if (verified['exp'] - verified['iat'] > 7200 or verified['iat'] > now + 30
                    or verified['exp'] <= now or verified['nbf'] > now + 30):
                raise ControlError('unauthorized')
            if verified.get('azp', verified.get('appid')) not in policy.allowed_clients:
                raise ControlError('unauthorized')
            scopes = verified.get('scp')
            if not isinstance(scopes, str) or len(scopes) > 2048 or policy.scope not in scopes.split():
                raise ControlError('unauthorized')
            if not isinstance(verified.get('tid'), str):
                raise ControlError('unauthorized')
            local_tenant = policy.allowed_tenants.get(verified['tid'])
            if local_tenant is None:
                raise ControlError('unauthorized')
            amr = verified.get('amr', [])
            acrs = verified.get('acrs', [])
            if (not isinstance(amr, list) or not isinstance(acrs, list)
                    or not (set(amr) & set(policy.mfa_amr) or set(acrs) & set(policy.mfa_acrs))):
                raise ControlError('unauthorized')
            subject = self.subject(policy.issuer, verified['sub'])
            principal = Principal(local_tenant, subject)
            # Membership and disablement are checked on EVERY request. A
            # correctly signed token does not itself grant an AEGIS role.
            with self.registry._lock:
                self.registry._authorize(principal, 'tenant.read')
            return principal
        except (KeyError, TypeError, ValueError, PyJWTError) as exc:
            raise ControlError('unauthorized') from exc
