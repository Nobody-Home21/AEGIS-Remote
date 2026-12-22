"""Hardened M41 lab TLS transport: no proxies, redirects or credential forwarding.

Only loopback is allowed. The existing Rust Hub is not compatible with this
protocol and no endpoint may accidentally enroll into a non-lab HTTPS service.
"""
from __future__ import annotations
import json
from pathlib import Path
import ssl
from urllib.parse import urlsplit
from urllib.request import Request, HTTPSHandler, ProxyHandler, HTTPRedirectHandler, build_opener
from .registry import ControlError


class DenyRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # urllib otherwise forwards authorization headers to redirects.
        return None


def _url(endpoint: str, route: str) -> str:
    if not isinstance(endpoint,str) or not isinstance(route,str):
        raise ControlError('invalid lab API endpoint')
    parts=urlsplit(endpoint)
    if (parts.scheme!='https' or parts.hostname!='127.0.0.1'
        or parts.username or parts.password or parts.query or parts.fragment
        or parts.path not in ('','/') or not isinstance(parts.port,int)
        or not 1024<=parts.port<=65535 or parts.netloc != f'127.0.0.1:{parts.port}'
        or not route.startswith('/') or route.startswith('//')
        or any(c in route for c in ('\\','?','#','%'))):
        raise ControlError('M41 lab accepts only https://127.0.0.1:<port> and canonical API paths')
    return endpoint.rstrip('/') + route


def request(endpoint: str, ca_cert: str, route: str, method: str, *,
            payload: bytes | None = None, headers: dict[str,str] | None = None,
            timeout: int = 12) -> dict:
    if method not in ('GET','POST','DELETE') or timeout > 30 or timeout < 1:
        raise ControlError('invalid HTTPS request')
    if payload is not None and (method != 'POST' or len(payload)>8192):
        raise ControlError('invalid request body')
    if method == 'POST' and payload is None:
        raise ControlError('POST body required')
    path=Path(ca_cert)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ControlError('verified absolute CA certificate required')
    url=_url(endpoint,route)
    ctx=ssl.create_default_context(cafile=str(path))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    request_headers=dict(headers or {})
    if payload is not None:
        request_headers['Content-Type']='application/json'
    req=Request(url, payload, request_headers, method=method)
    opener=build_opener(ProxyHandler({}),DenyRedirect(),HTTPSHandler(context=ctx))
    with opener.open(req,timeout=timeout) as response:
        if response.headers.get('Content-Type','').split(';')[0].strip().lower()!='application/json':
            raise ControlError('unexpected API response format')
        data=response.read(65537)
        if len(data)>65536:
            raise ControlError('API response too large')
    try:
        result=json.loads(data)
    except (ValueError,UnicodeError) as exc:
        raise ControlError('invalid API response JSON') from exc
    if not isinstance(result,dict):
        raise ControlError('API response must be an object')
    return result
