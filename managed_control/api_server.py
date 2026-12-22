"""Live loopback HTTPS laboratory adapter for the AEGIS M39 domain model.

Security boundary: *never* listen on a public interface. This module is not
integrated into the production Rust Hub and does not authorize a Rust relay.
It offers durable, authenticated management and signed device enrollment so
client and API contracts can be exercised as real network requests.

No self-asserted user identity, X-Forwarded-User, password login, or public
Quick Support guest enrollment is implemented. Opt-in browser OIDC sessions
remain HttpOnly, CSRF-protected and bound to the loopback TLS origin.
"""
from __future__ import annotations

import base64
from collections import defaultdict, deque
from dataclasses import asdict
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import ssl
import threading
import time
from urllib.parse import urlsplit, parse_qsl

from .device_proofs import DeviceProofs
from .consent_requests import ConsentRequests
from .quick_leases import QuickLeases
from .operator_tokens import OperatorTokens
from .oidc_auth import OidcAuthenticator
from .oidc_browser import BrowserLogin, _COOKIE_SESSION, _COOKIE_FLOW
from .portal_adapter import PortalAdapter
from .registry import ControlError, Principal, Registry

_MAX_REQUEST = 8192
_B64_RE = re.compile(r'^[A-Za-z0-9_-]{1,4096}$')
_DEVICE_ID_RE = re.compile(r'^[0-9]{16}$')
_TENANT_RE = re.compile(r'^[0-9a-f-]{36}$')


def _b64(value: object) -> bytes:
    if not isinstance(value, str) or not _B64_RE.fullmatch(value):
        raise ControlError('invalid base64url field')
    try:
        decoded = base64.b64decode(value+'='*((-len(value))%4), altchars=b'-_', validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ControlError('invalid base64url field') from exc
    if base64.urlsafe_b64encode(decoded).decode('ascii').rstrip('=') != value:
        raise ControlError('noncanonical base64url field')
    return decoded


def _not_duplicates(pairs: list[tuple[str, object]]) -> dict:
    out = {}
    for k, v in pairs:
        if k in out or not isinstance(k, str):
            raise ControlError('duplicate or invalid JSON field')
        out[k] = v
    return out


def _parse_json(body: bytes) -> dict:
    try:
        result = json.loads(body.decode('utf-8'), object_pairs_hook=_not_duplicates,
                            parse_constant=lambda v: (_ for _ in ()).throw(ControlError('non-finite JSON')))
    except (UnicodeError, ValueError) as exc:
        raise ControlError('invalid JSON') from exc
    if not isinstance(result, dict):
        raise ControlError('JSON object required')
    return result


def _exact(data: dict, required: set[str], optional: set[str] = frozenset()) -> None:
    if not required.issubset(data) or not set(data).issubset(required | optional):
        raise ControlError('missing or unexpected field')


class Gate:
    def __init__(self):
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def admit(self, ip: str, route: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 1000:
                self._hits = defaultdict(deque, {k:v for k,v in self._hits.items() if v and now-v[-1] < 60})
            item = self._hits[(ip, route)]
            while item and now - item[0] > 60:
                item.popleft()
            limit = 30 if route.startswith('/api/v2/enroll/') else 120
            if len(item) >= limit:
                return False
            item.append(now)
            return True


class Service:
    def __init__(self, registry: Registry, *, oidc: OidcAuthenticator | None = None,
                 oidc_test_exchange=None):
        self.registry = registry
        self.oidc = oidc
        # Test-only exchange injection; the CLI never supplies a callback.
        self.oidc_test_exchange = oidc_test_exchange
        self.operators = OperatorTokens(registry)
        self.devices = DeviceProofs(registry)
        self.sessions = ConsentRequests(registry)
        self.quick = QuickLeases(registry)
        self.portal = PortalAdapter(registry)
        self.gate = Gate()

    def authenticate_token(self, token: str) -> Principal:
        # Explicit OIDC mode refuses local operator bearer tokens: no fallback
        # to an MFA-less account even if a token was minted before startup.
        if self.oidc is not None:
            return self.oidc.authenticate(token)
        return self.operators.authenticate(token)

    def authenticate(self, authorization: str) -> Principal:
        if not isinstance(authorization, str) or not authorization.startswith('Bearer '):
            raise ControlError('unauthorized')
        return self.authenticate_token(authorization[7:])

    def handle(self, method: str, route: str, data: dict, bearer: str) -> tuple[int, dict]:
        """Dispatch. No trust in HTTP-supplied usernames or tenant IDs."""
        if route == '/api/v2/enroll/challenges' and method == 'POST':
            _exact(data, {'edition','alias','public_key_spki'})
            if data['edition'] not in ('host', 'full'):
                raise ControlError('invalid enrollment edition')
            challenge = self.registry.issue_challenge(bearer, data['alias'], _b64(data['public_key_spki']))
            if challenge['edition'] != data['edition']:
                raise ControlError('bootstrap token scoped to different edition')
            return 200, challenge
        if route == '/api/v2/enroll/complete' and method == 'POST':
            _exact(data,{'challenge_id','public_key_spki','signature'})
            result = self.registry.complete_enrollment(bearer,data['challenge_id'],
                    _b64(data['public_key_spki']), _b64(data['signature']))
            return 201, result
        if route.startswith('/api/v2/quick/'):
            raise ControlError('Quick API uses signed process identity, not an operator password')

        actor = self.authenticate_token(bearer)
        match = re.fullmatch(r'/api/v2/tenants/([a-f0-9-]{36})/(devices|groups|users|audit|enrollment-keys)(?:/([a-zA-Z0-9-]{1,90}))?', route)
        if match:
            tenant, resource, item = match.groups()
            if tenant != actor.tenant_id:
                raise ControlError('tenant not authorized')
            if resource == 'devices':
                if method == 'GET' and item is None:
                    return 200, {'devices': self.portal.devices(actor)}
                if item and method == 'PATCH':
                    _exact(data,set(),{'alias','group_id','disabled','clear_group'})
                    self.registry.update_device(actor,item,**data)
                    return 200, {'ok':True}
                if item and method == 'DELETE':
                    self.portal.retire_device(actor,item)
                    return 200, {'ok':True,'retired':item}
            if resource == 'groups':
                if method == 'GET' and item is None:
                    return 200, {'groups':self.portal.groups(actor)}
                if method == 'POST' and item is None:
                    _exact(data,{'name'})
                    return 201, {'group_id':self.portal.create_group(actor,data['name'])}
                if method == 'PATCH' and item:
                    _exact(data,{'name'})
                    self.portal.rename_group(actor,item,data['name'])
                    return 200, {'ok':True}
                if method == 'DELETE' and item:
                    self.portal.delete_group(actor,item)
                    return 200, {'ok':True}
            if resource == 'users':
                if method=='POST' and item=='change-role':
                    _exact(data,{'subject','role'}, {'group_scope'})
                    self.portal.change_user_role(actor,data['subject'],data['role'],data.get('group_scope'))
                    return 200, {'ok':True}
                if method=='POST' and item=='disable':
                    _exact(data,{'subject'})
                    self.portal.disable_user(actor,data['subject'])
                    return 200, {'ok':True}
                if method == 'GET' and item is None:
                    return 200, {'users':self.portal.users(actor)}
                if method == 'POST' and item is None:
                    _exact(data,{'subject','role'}, {'group_scope'})
                    self.portal.add_user(actor,data['subject'],data['role'],data.get('group_scope'))
                    return 201, {'ok':True}
                if method == 'PATCH' and item:
                    _exact(data,{'role'}, {'group_scope'})
                    self.portal.change_user_role(actor,item,data['role'],data.get('group_scope'))
                    return 200, {'ok':True}
                if method == 'DELETE' and item:
                    self.portal.disable_user(actor,item)
                    return 200, {'ok':True}
            if resource == 'enrollment-keys':
                if method == 'POST' and item is None:
                    _exact(data,{'edition'}, {'group_id','uses','lifetime_seconds'})
                    token = self.registry.issue_key(actor,edition=data['edition'],group_id=data.get('group_id'),
                            uses=data.get('uses',1),lifetime_seconds=data.get('lifetime_seconds',3600))
                    return 201, {'token':token,'warning':'Secret shown only once. Do not include it in logs or URLs.'}
                if method == 'DELETE' and item:
                    self.portal.revoke_enrollment_key(actor,item)
                    return 200, {'ok':True}
            if resource == 'audit' and method == 'GET' and item is None:
                return 200, {'events':self.portal.audit(actor)}

        # M41 attended intent. Approval is never a Rust remote-control grant.
        if route == '/api/v2/sessions' and method == 'POST':
            _exact(data,{'target_id'}, {'scope','require_password'})
            return 201, self.sessions.request(actor,data['target_id'],data.get('scope','view'),
                                               require_password=data.get('require_password',False))
        password_key = re.fullmatch(r'/api/v2/sessions/([0-9a-f]{32})/password-key',route)
        if password_key and method == 'GET':
            return 200, self.sessions.password_key(actor,password_key.group(1))
        password_post = re.fullmatch(r'/api/v2/sessions/([0-9a-f]{32})/sealed-password',route)
        if password_post and method == 'POST':
            _exact(data,{'v','ephemeral_spki','nonce','sealed'})
            return 200, self.sessions.submit_password(actor,password_post.group(1),data)
        ticket = re.fullmatch(r'/api/v2/sessions/([0-9a-f]{32})',route)
        if ticket and method == 'GET':
            return 200, self.sessions.status(actor,ticket.group(1))
        if ticket and method == 'DELETE':
            return 200, self.sessions.cancel(actor,ticket.group(1))
        return 404, {'error':'route not found'}


class LoopbackServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def process_request_thread(self, request, client_address):
        # Browsers can preconnect before the first page load. Keep the accept loop free.
        try:
            request.settimeout(8)
            request.do_handshake()
            request.settimeout(20)
        except OSError:
            self.shutdown_request(request)
            return
        super().process_request_thread(request, client_address)

    def __init__(self, address: tuple[str,int], service: Service):
        host, port = address
        if host != '127.0.0.1':
            raise ValueError('M42 pilot API may only bind 127.0.0.1; no internet exposure')
        self.control = service
        super().__init__((host,port), ControllerHandler)
        self.browser = (BrowserLogin(service.oidc, f'https://127.0.0.1:{self.server_port}',
                       test_exchange=service.oidc_test_exchange)
                       if service.oidc is not None and any(p.browser for p in service.oidc._policies.values())
                       else None)


class ControllerHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server: LoopbackServer

    def log_message(self, fmt: str, *args) -> None:
        # URLs, headers, credentials and request bodies may contain secrets.
        # Do not log any user-controlled request data.
        pass

    def _send(self, code: int, obj: dict) -> None:
        encoded = json.dumps(obj, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(encoded)))
        self.send_header('Cache-Control','no-store, max-age=0')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'")
        self.send_header('Strict-Transport-Security','max-age=31536000')
        self.end_headers()
        self.wfile.write(encoded)

    def _redirect(self, location: str, *set_cookies: str) -> None:
        # Location is only ever a vetted IdP authorization endpoint or a fixed
        # local path. OAuth codes are never returned in JSON to browser script.
        self.send_response(303)
        self.send_header('Location', location)
        self.send_header('Content-Length', '0')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        for value in set_cookies:
            self.send_header('Set-Cookie', value)
        self.end_headers()

    def _browser_auth(self, route: str, query: str) -> bool:
        """Handle login endpoints; return False for all other routes."""
        portal = self.server.browser
        if route not in ('/auth/providers','/auth/session','/auth/callback','/auth/logout') \
                and not re.fullmatch(r'/auth/start/[0-9]{1,2}', route):
            return False
        if portal is None:
            self._send(404, {'error':'OIDC browser login disabled'})
            return True
        if route=='/auth/providers' and self.command=='GET':
            self._send(200, {'providers':portal.providers(),'mode':'oidc-browser'})
            return True
        if route.startswith('/auth/start/') and self.command=='GET':
            location, flow_cookie=portal.start(int(route.rsplit('/',1)[-1]))
            self._redirect(location,flow_cookie)
            return True
        if route=='/auth/callback' and self.command=='GET':
            try:
                params=parse_qsl(query,keep_blank_values=True,strict_parsing=True,
                                 max_num_fields=4)
                values={k:v for k,v in params}
                if len(values)!=len(params) or set(values)!={'state','code'}:
                    raise ControlError('OAuth state or code missing')
                sid=portal.callback(values['state'],values['code'],
                                    self.headers.get('Cookie',''))
            except (ValueError,ControlError):
                self._redirect('/portal/',portal.clear_flow_cookie())
                return True
            self._redirect('/portal/',portal.clear_flow_cookie(),portal.session_cookie(sid))
            return True
        if route=='/auth/session' and self.command=='GET':
            s=portal.session(self.headers.get('Cookie',''))
            self._send(200, {'tenant':s.principal.tenant_id,'subject':s.principal.subject,
                             'csrf':s.csrf,'mode':'oidc-browser'})
            return True
        if route=='/auth/logout' and self.command=='POST':
            if self.headers.get('Content-Length','0')!='0':
                self._send(400,{'error':'logout request must be empty'})
                return True
            portal.logout(self.headers.get('Cookie',''),
                          self.headers.get('X-Aegis-CSRF',''),
                          self.headers.get('Origin',''))
            self._redirect('/portal/',portal.clear_session_cookie())
            return True
        self._send(405,{'error':'method not allowed'})
        return True

    def _asset(self, name: str, content_type: str) -> None:
        path=Path(__file__).with_name(name)
        content=path.read_bytes()
        self.send_response(200)
        self.send_header('Content-Type',content_type)
        self.send_header('Content-Length',str(len(content)))
        self.send_header('Cache-Control','no-store, max-age=0')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Cross-Origin-Resource-Policy','same-origin')
        self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(content)

    def _dispatch(self) -> None:
        try:
            parsed = urlsplit(self.path)
            if ((parsed.query and parsed.path!='/auth/callback') or parsed.fragment
                    or not parsed.path.startswith('/') or '\\' in parsed.path or '%' in parsed.path):
                return self._send(400, {'error':'invalid request path'})
            # Prevent DNS-rebinding use of a loopback-only browser credential.
            if len(self.headers.get_all('Host') or []) != 1 or self.headers.get('Host','') != f'127.0.0.1:{self.server.server_port}':
                return self._send(421,{'error':'incorrect loopback origin'})
            if len(self.headers.get_all('Cookie') or []) > 1:
                return self._send(400,{'error':'duplicate Cookie header'})
            if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length') or []) > 1:
                return self._send(400,{'error':'invalid request framing'})
            if self.command == 'GET' and self.headers.get('Content-Length','0') != '0':
                return self._send(400,{'error':'GET cannot carry a body'})
            route = parsed.path
            if not self.server.control.gate.admit(self.client_address[0],route):
                return self._send(429,{'error':'rate limit exceeded'})
            if route == '/healthz' and self.command == 'GET':
                return self._send(200, {'status':'ok','mode':'loopback-lab','relay_available':False})
            if route.startswith('/auth/'):
                if self._browser_auth(route,parsed.query):
                    return
                return self._send(404,{'error':'unknown authentication endpoint'})
            if self.command=='GET' and route in ('/portal/','/portal.js','/portal.css','/password-browser.js'):
                name,typ={'/portal/':('portal.html','text/html; charset=utf-8'),
                    '/portal.js':('portal.js','application/javascript; charset=utf-8'),
                    '/portal.css':('portal.css','text/css; charset=utf-8'),
                    '/password-browser.js':('password-browser.js','application/javascript; charset=utf-8')}[route]
                return self._asset(name,typ)
            if self.command not in ('POST','GET','PATCH','DELETE'):
                return self._send(405,{'error':'method not allowed'})
            if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length') or []) > 1:
                return self._send(400,{'error':'invalid request framing'})
            raw_length = self.headers.get('Content-Length','0')
            if not raw_length.isdigit() or int(raw_length)>_MAX_REQUEST:
                return self._send(413,{'error':'request too large'})
            length = int(raw_length)
            if self.command in ('POST','PATCH') and (length == 0 or self.headers.get('Content-Type','').lower() != 'application/json'):
                return self._send(415,{'error':'JSON request body required'})
            if self.command in ('GET','DELETE') and length:
                return self._send(400,{'error':'unexpected body'})
            body = self.rfile.read(length) if length else b''
            data = _parse_json(body) if body else {}
            if route=='/api/v2/quick/challenges' and self.command=='POST':
                _exact(data,{'alias','public_key_spki'})
                return self._send(200,self.server.control.quick.challenge(data['alias'],
                            _b64(data['public_key_spki'])))
            if route=='/api/v2/quick/registrations' and self.command=='POST':
                _exact(data,{'challenge_id','public_key_spki','signature'})
                return self._send(201,self.server.control.quick.register(data['challenge_id'],
                           _b64(data['public_key_spki']),_b64(data['signature'])))
            quick_action=re.fullmatch(r'/api/v2/quick/([0-9]{16})(/heartbeat)?',route)
            if quick_action and self.command in ('POST','DELETE'):
                _exact(data,set())
                try:
                    timestamp=int(self.headers.get('X-Aegis-Timestamp',''))
                    signature=_b64(self.headers.get('X-Aegis-Signature',''))
                    nonce=self.headers.get('X-Aegis-Nonce','')
                except (ValueError,TypeError):
                    return self._send(401,{'error':'invalid Quick signature'})
                result=self.server.control.quick.device_action(quick_action.group(1),
                     timestamp=timestamp,nonce=nonce,signature=signature,
                     method=self.command,path=route,body=body)
                return self._send(200,result)
            # Device consent is separate from operator login: each device signs
            # the exact verb/path/body, and nonce reuse is rejected.
            pending = re.fullmatch(r'/api/v2/devices/([0-9]{16})/requests',route)
            decision = re.fullmatch(r'/api/v2/devices/([0-9]{16})/requests/([0-9a-f]{32})/decision',route)
            password_challenge = re.fullmatch(r'/api/v2/devices/([0-9]{16})/requests/([0-9a-f]{32})/password-challenge',route)
            sealed_password = re.fullmatch(r'/api/v2/devices/([0-9]{16})/requests/([0-9a-f]{32})/sealed-password',route)
            password_decision = re.fullmatch(r'/api/v2/devices/([0-9]{16})/requests/([0-9a-f]{32})/password-decision',route)
            signed_route = pending or decision or password_challenge or sealed_password or password_decision
            if signed_route and (
                (pending and self.command=='GET') or (decision and self.command=='POST')
                or (password_challenge and self.command=='POST')
                or (sealed_password and self.command=='GET')
                or (password_decision and self.command=='POST')):
                if decision:
                    _exact(data,{'decision'})
                elif password_challenge:
                    _exact(data,{'challenge_spki','challenge_nonce','device_signature'})
                elif password_decision:
                    _exact(data,{'valid'})
                else:
                    _exact(data,set())
                try:
                    timestamp=int(self.headers.get('X-Aegis-Timestamp',''))
                    signature=_b64(self.headers.get('X-Aegis-Signature',''))
                    nonce=self.headers.get('X-Aegis-Nonce','')
                except (ValueError,TypeError):
                    return self._send(401,{'error':'invalid device signature'})
                device_id=signed_route.group(1)
                self.server.control.devices.verify_request(device_id,timestamp=timestamp,
                    nonce=nonce,signature=signature,method=self.command,path=route,body=body)
                if pending:
                    return self._send(200,self.server.control.sessions.pending_for_device(device_id))
                if decision:
                    return self._send(200,self.server.control.sessions.decide(device_id,
                                        decision.group(2),data['decision']))
                if password_challenge:
                    return self._send(200,self.server.control.sessions.publish_password_challenge(
                        device_id,password_challenge.group(2),data['challenge_spki'],
                        data['challenge_nonce'],data['device_signature']))
                if sealed_password:
                    return self._send(200,self.server.control.sessions.get_sealed_for_device(
                        device_id,sealed_password.group(2)))
                return self._send(200,self.server.control.sessions.decide_password(
                    device_id,password_decision.group(2),data['valid']))
            # Agent presence uses P-384 proof tied to the complete request.
            match = re.fullmatch(r'/api/v2/devices/([0-9]{16})/heartbeat',route)
            if match and self.command=='POST':
                _exact(data,set())
                try:
                    timestamp=int(self.headers.get('X-Aegis-Timestamp',''))
                    signature=_b64(self.headers.get('X-Aegis-Signature',''))
                    nonce=self.headers.get('X-Aegis-Nonce','')
                except (ValueError,TypeError):
                    return self._send(401,{'error':'invalid device signature'})
                result=self.server.control.devices.heartbeat(match.group(1),
                    timestamp=timestamp,nonce=nonce,signature=signature,
                    path=route,body=body)
                return self._send(200,result)
            authorization = self.headers.get_all('Authorization') or []
            cookie_values = self.headers.get_all('Cookie') or []
            if len(authorization)>1 or len(cookie_values)>1 or (authorization and cookie_values):
                return self._send(401,{'error':'ambiguous authentication source'})
            if len(authorization)==1 and authorization[0].startswith('Bearer '):
                credential=authorization[0][7:]
            elif not authorization and cookie_values and self.server.browser is not None:
                credential=self.server.browser.authorized_token(
                    cookie_values[0],self.headers.get('X-Aegis-CSRF',''),
                    self.headers.get('Origin',''),self.command)
            else:
                return self._send(401,{'error':'operator or enrollment credential required'})
            # Role/tenant checks are still performed by Service on EVERY call.
            code, result = self.server.control.handle(self.command,route,data,credential)
            return self._send(code,result)
        except ControlError as exc:
            message = str(exc)
            # Return uniform auth denials, not tenant existence or key IDs.
            auth = (message == 'unauthorized' or 'enrollment credential' in message)
            return self._send(401 if auth else 403, {'error':'not authorized' if auth else message})
        except (TypeError, KeyError, ValueError):
            return self._send(400,{'error':'invalid request'})
        except Exception:
            return self._send(503,{'error':'control-plane unavailable'})

    def do_GET(self): self._dispatch()
    def do_POST(self): self._dispatch()
    def do_PATCH(self): self._dispatch()
    def do_DELETE(self): self._dispatch()


def start_loopback_tls(service: Service, port: int, tls_cert: str, tls_key: str) -> LoopbackServer:
    if not 1024 <= port <= 65535:
        raise ValueError('lab API port must be unprivileged')
    for file in (tls_cert,tls_key):
        path = Path(file)
        if not path.is_absolute() or path.is_symlink() or not path.is_file():
            raise ValueError('TLS key and certificate require absolute regular paths')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(tls_cert,tls_key)
    server = LoopbackServer(('127.0.0.1',port),service)
    server.socket = context.wrap_socket(server.socket,server_side=True,do_handshake_on_connect=False)
    return server
