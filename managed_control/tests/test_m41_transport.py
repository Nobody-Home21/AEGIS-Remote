"""Transport hardening: HTTPS credentials never follow 30x or environment proxy."""
from __future__ import annotations
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import os
from pathlib import Path
import ssl
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from managed_control.client_agent import api_post
from managed_control.secure_transport import _url,request
from managed_control.registry import ControlError
from managed_control.tests.test_m40_network import ApiNetworkTests


class TransportPolicy(unittest.TestCase):
    def test_only_literal_loopback_tls_origin_allowed(self):
        invalid=[
            'https://example.test:9445', 'https://localhost:9445',
            'http://127.0.0.1:9445','https://127.0.0.1:443',
            'https://127.0.0.1','https://127.0.0.1:abc',
            'https://127.0.0.1:9445/path',
            'https://operator@127.0.0.1:9445',
            'https://127.0.0.1:9445/?x=1',
            'https://127.0.0.1:9445#fragment',
            'https://127.0.0.1:9445@evil.test',
        ]
        for origin in invalid:
            with self.subTest(origin=origin),self.assertRaises((ControlError,ValueError)):
                _url(origin,'/api/v2/enroll/challenges')
        self.assertEqual(_url('https://127.0.0.1:9445','/healthz'),
                         'https://127.0.0.1:9445/healthz')
        for path in ('//evil.test','/x%2fy','/x?token=abc','/x#evil','/x\\a'):
            with self.subTest(path=path),self.assertRaises(ControlError):
                _url('https://127.0.0.1:9445',path)


class LiveTransport(ApiNetworkTests):
    def test_proxy_environment_cannot_intercept_device_or_operator_secrets(self):
        proxy='http://127.0.0.1:1'
        with patch.dict(os.environ,{'HTTPS_PROXY':proxy,'HTTP_PROXY':proxy,
                                    'https_proxy':proxy,'http_proxy':proxy},clear=False):
            self.assertEqual(request(self.url,self.cert,'/healthz','GET')['mode'],'loopback-lab')

    def test_https_redirect_cannot_forward_token_to_other_listener(self):
        observed=[]
        class Sniffer(BaseHTTPRequestHandler):
            def do_GET(self):
                observed.append((self.path,self.headers.get('Authorization')))
                self.send_response(200);self.end_headers()
            def do_POST(self):
                observed.append((self.path,self.headers.get('Authorization')))
                self.send_response(200);self.end_headers()
            def log_message(self,*a):pass
        receiver=ThreadingHTTPServer(('127.0.0.1',0),Sniffer)
        watch=threading.Thread(target=receiver.serve_forever,daemon=True)
        watch.start()
        self.addCleanup(receiver.server_close)
        self.addCleanup(receiver.shutdown)
        secret='not-a-real-enrollment-token'
        address=f'http://127.0.0.1:{receiver.server_port}/steal'
        class Redirect(BaseHTTPRequestHandler):
            def do_POST(self):
                self.send_response(307)
                self.send_header('Location',address)
                self.send_header('Content-Length','0')
                self.end_headers()
            def log_message(self,*a):pass
        redirector=ThreadingHTTPServer(('127.0.0.1',0),Redirect)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(self.cert,self.key)
        redirector.socket=ctx.wrap_socket(redirector.socket,server_side=True)
        thread=threading.Thread(target=redirector.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(redirector.server_close)
        self.addCleanup(redirector.shutdown)
        with self.assertRaises(ControlError) as rejected:
            api_post(f'https://127.0.0.1:{redirector.server_port}',
                     '/api/v2/enroll/challenges',{'alias':'Host','edition':'host'},secret,self.cert)
        self.assertIn('HTTP 307',str(rejected.exception))
        self.assertEqual(observed,[])
