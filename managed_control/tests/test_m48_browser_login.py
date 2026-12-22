"""M48 end-to-end TLS browser-code+PKCE tests with synthetic signed IdP.

No HTTP/mock token bypass: all access/ID JWTs are RSA-signed and validated by
OidcAuthenticator, and every request traverses the actual loopback TLS server.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import ssl
import time
import unittest
from urllib.parse import parse_qs, urlsplit, urlencode

import jwt
import pytest
from managed_control.api_server import Service
from managed_control.oidc_auth import IssuerPolicy, OidcAuthenticator
from managed_control.oidc_browser import BrowserLogin
from managed_control.tests import test_m47_oidc as oidc_fixture
from managed_control.tests import test_m40_network as network_fixture
from managed_control.registry import ControlError


class BrowserLoginTests(unittest.TestCase):
    # Reuse only the fixture setup, not the older test cases themselves; this
    # keeps the M48 test count independent from M40/M47 regression totals.
    _free_server = network_fixture.ApiNetworkTests._free_server
    stop = network_fixture.ApiNetworkTests.stop
    token = oidc_fixture.OidcIntegrationTests.token

    def setUp(self):
        oidc_fixture.OidcIntegrationTests.setUp(self)
        payload={
            'issuer':self.issuer,'audience':self.aud,
            'jwks_url':'https://login.example.net/tenant/discovery/v2.0/keys',
            'allowed_tenants':{'idp-A':self.ta,'idp-B':self.tb},
            'scope':'aegis.portal','allowed_clients':['trusted-spa'],
            'mfa_amr':['mfa','fido2'],'mfa_acrs':['c1'],
            'browser':{
                'authorize_url':'https://login.example.net/tenant/oauth2/v2.0/authorize',
                'token_url':'https://login.example.net/tenant/oauth2/v2.0/token',
                'client_id':'trusted-spa'
            }
        }
        self.policy=IssuerPolicy.from_dict(payload)
        self.oidc=OidcAuthenticator(self.reg,[self.policy],test_jwks={self.issuer:self.jwks})
        self.server.control=Service(self.reg,oidc=self.oidc)
        self.issued_nonce=None
        self.challenge=None
        self.behavior={}
        self.server.browser=BrowserLogin(self.oidc,self.url,test_exchange=self.exchange)

    def id_token(self, nonce, **changes):
        now=int(time.time())
        claims={'iss':self.issuer,'aud':'trusted-spa','sub':'alpha-oidc-user','tid':'idp-A',
                'iat':now,'nbf':now-1,'exp':now+900,'nonce':nonce}
        claims.update(changes)
        return jwt.encode(claims,self.key,algorithm='RS256',headers={'kid':'key-1'})

    def exchange(self,policy,redirect_uri,code,verifier):
        assert policy==self.policy and redirect_uri==self.url+'/auth/callback'
        assert self.challenge == base64.urlsafe_b64encode(hashlib.sha256(
            verifier.encode('ascii')).digest()).decode('ascii').rstrip('=')
        if code!='testcode':
            raise ControlError('authorization code invalid')
        return {'access_token':self.token(**self.behavior.get('access',{})),
                'id_token':self.id_token(self.behavior.get('id',{}).get('nonce',self.issued_nonce),
                                          **{k:v for k,v in self.behavior.get('id',{}).items() if k!='nonce'}),
                'token_type':'Bearer','expires_in':900}

    def http(self,method,path,body=None,headers=None):
        ctx=ssl.create_default_context(cafile=self.cert)
        conn=http.client.HTTPSConnection('127.0.0.1',self.server.server_port,
                                         timeout=5,context=ctx)
        try:
            conn.request(method,path,body,headers or {})
            resp=conn.getresponse()
            raw=resp.read()
            return resp.status,resp.getheaders(),raw
        finally:
            conn.close()

    @staticmethod
    def h(headers,name):
        return [v for k,v in headers if k.lower()==name.lower()]

    def flow(self):
        status,headers,_=self.http('GET','/auth/start/0')
        self.assertEqual(status,303)
        loc=self.h(headers,'Location')[0]
        query=parse_qs(urlsplit(loc).query)
        self.assertEqual(query['code_challenge_method'],['S256'])
        self.assertEqual(query['response_type'],['code'])
        self.assertEqual(query['redirect_uri'],[self.url+'/auth/callback'])
        self.assertIn('openid',query['scope'][0].split())
        self.assertIn('aegis.portal',query['scope'][0].split())
        self.challenge=query['code_challenge'][0]
        self.issued_nonce=query['nonce'][0]
        flow_cookie=self.h(headers,'Set-Cookie')[0].split(';',1)[0]
        self.assertIn('__Host-AegisLoginFlow=',flow_cookie)
        return query['state'][0],flow_cookie

    def login(self):
        state,fc=self.flow()
        path='/auth/callback?'+urlencode({'state':state,'code':'testcode'})
        status,h,_=self.http('GET',path,headers={'Cookie':fc})
        self.assertEqual(status,303)
        self.assertEqual(self.h(h,'Location'),['/portal/'])
        session=[c for c in self.h(h,'Set-Cookie')
                 if c.startswith('__Host-AegisPortalSession=')]
        if not session:return None,None,path,fc
        self.assertIn('Secure',session[0])
        self.assertIn('HttpOnly',session[0])
        self.assertIn('SameSite=Lax',session[0])
        c=session[0].split(';',1)[0]
        status,_,body=self.http('GET','/auth/session',headers={'Cookie':c})
        self.assertEqual(status,200)
        return c,json.loads(body.decode('utf8')),path,fc

    def test_real_https_auth_code_pkce_oidc_cookie_and_crud(self):
        status,_,raw=self.http('GET','/auth/providers')
        self.assertEqual(status,200)
        self.assertEqual(json.loads(raw)['providers'][0]['issuer'],self.issuer)
        c,info,path,fc=self.login()
        self.assertIsNotNone(c)
        self.assertEqual(info['tenant'],self.ta)
        self.assertTrue(info['subject'].startswith('oidc:'))
        self.assertRegex(info['csrf'],r'^[A-Za-z0-9_-]{32,}$')
        status,_,raw=self.http('GET',f'/api/v2/tenants/{self.ta}/devices',headers={'Cookie':c})
        self.assertEqual(status,200)
        self.assertEqual(json.loads(raw)['devices'],[])
        body=json.dumps({'name':'Infrastructure'},separators=(',',':')).encode('utf8')
        status,_,raw=self.http('POST',f'/api/v2/tenants/{self.ta}/groups',body,
                              headers={'Cookie':c,'Origin':self.url,
                                       'X-Aegis-CSRF':info['csrf'],
                                       'Content-Type':'application/json'})
        self.assertEqual(status,201)
        self.assertIn('group_id',json.loads(raw))
        self.assertEqual(self.http('GET',f'/api/v2/tenants/{self.ta}/groups',
                                   headers={'Cookie':c})[0],200)
        # State is consumed, even if request is repeated with same flow cookie.
        self.assertEqual(self.http('GET',path,headers={'Cookie':fc})[0],303)
        # Remove browser session on sign-out; stale cookies cannot access API.
        status,h,_=self.http('POST','/auth/logout',b'',headers={
            'Cookie':c,'Origin':self.url,'X-Aegis-CSRF':info['csrf']})
        self.assertEqual(status,303)
        self.assertTrue(any('Max-Age=0' in x for x in self.h(h,'Set-Cookie')))
        self.assertEqual(self.http('GET','/auth/session',headers={'Cookie':c})[0],401)

    def test_csrf_origin_cookie_bearer_ambiguity_and_cross_tenant(self):
        c,info,_,_=self.login()
        self.assertIsNotNone(c)
        b=b'{"name":"bad"}'
        route=f'/api/v2/tenants/{self.ta}/groups'
        def post(overrides):
            return self.http('POST',route,b,headers={'Cookie':c,
                'Content-Type':'application/json',**overrides})[0]
        self.assertEqual(post({}),403)
        self.assertEqual(post({'Origin':'https://evil.invalid','X-Aegis-CSRF':info['csrf']}),403)
        self.assertEqual(post({'Origin':self.url,'X-Aegis-CSRF':'wrong'}),403)
        self.assertEqual(self.http('GET',f'/api/v2/tenants/{self.tb}/devices',
                                   headers={'Cookie':c})[0],403)
        self.assertEqual(self.http('GET',f'/api/v2/tenants/{self.ta}/devices',
                                   headers={'Cookie':c,'Authorization':'Bearer '+self.token()})[0],401)
        self.assertEqual(self.http('GET','/auth/session',headers={'Cookie':c,
                                                               'Host':'attack.example'})[0],421)
        # Cross-origin logout must not invalidate the session.
        self.assertEqual(self.http('POST','/auth/logout',b'',headers={'Cookie':c,
            'Origin':'https://evil.invalid','X-Aegis-CSRF':info['csrf']})[0],403)
        self.assertEqual(self.http('GET','/auth/session',headers={'Cookie':c})[0],200)

    def test_invalid_mfa_nonce_tenant_subject_and_revocation_fail_closed(self):
        for bad in (
            {'access':{'amr':['pwd']}},
            {'access':{'aud':'api://wrong'}},
            {'access':{'tid':'idp-not-mapped'}},
            {'access':{'sub':'unknown-member'}},
            {'id':{'nonce':'wrong'}},
            {'id':{'sub':'other-subject'}},
            {'id':{'tid':'idp-B'}},
            {'id':{'aud':'wrong-client'}},
            {'id':{'at_hash':'invalid'}},
            {'id':{'exp':int(time.time())-5}},
        ):
            with self.subTest(bad=bad):
                self.behavior=bad
                c,_,_,_=self.login()
                self.assertIsNone(c)
        self.behavior={}
        c,_,_,_=self.login()
        self.assertIsNotNone(c)
        self.reg.disable_user(self.oa,self.first)
        self.assertEqual(self.http('GET','/auth/session',headers={'Cookie':c})[0],401)

    def test_wrong_state_cookie_replay_duplicate_query_and_login_config(self):
        state,fc=self.flow()
        callback='/auth/callback?'+urlencode({'state':state,'code':'testcode'})
        self.assertEqual(self.http('GET',callback,headers={'Cookie':'__Host-AegisLoginFlow=bad'})[0],303)
        # The first invalid attempt consumes the state.
        status,heads,_=self.http('GET',callback,headers={'Cookie':fc})
        self.assertEqual(status,303)
        self.assertFalse(any(v.startswith('__Host-AegisPortalSession=') for v in self.h(heads,'Set-Cookie')))
        state,fc=self.flow()
        duplicate=f'/auth/callback?state={state}&state={state}&code=testcode'
        status,heads,_=self.http('GET',duplicate,headers={'Cookie':fc})
        self.assertEqual(status,303)
        self.assertFalse(any(v.startswith('__Host-AegisPortalSession=') for v in self.h(heads,'Set-Cookie')))
        self.assertEqual(self.http('GET','/auth/start/90')[0],403)
        self.assertEqual(self.http('GET','/healthz?x=1')[0],400)
        self.assertEqual(self.http('GET','/auth/callback?code=x&state=y',b'junk')[0],400)
        self.assertEqual(self.http('GET','/auth/providers',headers={'Host':'external.invalid'})[0],421)


class BrowserPolicyTests(unittest.TestCase):
    def test_oidc_browser_config_strict(self):
        raw={'issuer':'https://idp.example.net/v2.0','audience':'api://app',
             'jwks_url':'https://idp.example.net/discovery/keys',
             'allowed_tenants':{'tid':'12345678-1234-1234-1234-123456789012'},
             'scope':'aegis.portal','allowed_clients':['client'],
             'mfa_amr':['mfa'],'mfa_acrs':[],
             'browser':{'authorize_url':'https://idp.example.net/oauth2/authorize',
                        'token_url':'https://idp.example.net/oauth2/token','client_id':'client'}}
        self.assertIsNotNone(IssuerPolicy.from_dict(raw).browser)
        for mutation in ({'authorize_url':'http://idp.example.net/login'},
                         {'token_url':'https://evil.example.org/token'},
                         {'client_id':'untrusted'}):
            variant=json.loads(json.dumps(raw))
            variant['browser'].update(mutation)
            with self.assertRaises(ControlError):IssuerPolicy.from_dict(variant)
        from managed_control.oidc_browser import BrowserLogin
        with self.assertRaises(ValueError):BrowserLogin.__init__(object(),None,'https://example.org:443')


def test_private_versioned_oidc_browser_config_and_existing_v1_compatibility(tmp_path):
    from managed_control.registry import Registry
    root=tmp_path/'db';root.mkdir(mode=0o700)
    reg=Registry(str(root/'control.sqlite'))
    try:
        tenant=reg.create_tenant('ConfigTenant','owner')
        cfg={'issuer':'https://idp.example.net/tenant/v2.0',
             'audience':'api://aegis-management-api',
             'jwks_url':'https://idp.example.net/tenant/discovery/keys',
             'allowed_tenants':{'external':tenant},'scope':'aegis.portal',
             'allowed_clients':['browser-id'],'mfa_amr':['mfa'],'mfa_acrs':[],
             'browser':{'authorize_url':'https://idp.example.net/tenant/oauth2/authorize',
                        'token_url':'https://idp.example.net/tenant/oauth2/token',
                        'client_id':'browser-id'}}
        path=tmp_path/'issuer.json'
        path.write_text(json.dumps({'version':2,'issuers':[cfg]}))
        path.chmod(0o600)
        auth=OidcAuthenticator.from_private_config(reg,path)
        assert auth._policies[cfg['issuer']].browser is not None
        legacy=dict(cfg);legacy.pop('browser')
        path.write_text(json.dumps({'version':1,'issuers':[legacy]}))
        assert OidcAuthenticator.from_private_config(reg,path)._policies[cfg['issuer']].browser is None
        for version,data in ((1,cfg),(2,legacy)):
            path.write_text(json.dumps({'version':version,'issuers':[data]}))
            with pytest.raises(ControlError):OidcAuthenticator.from_private_config(reg,path)
    finally:
        reg.close()
