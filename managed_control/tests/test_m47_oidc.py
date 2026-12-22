"""M47 verified OIDC API authentication, MFA, RBAC and tenant isolation.

Exercises the actual loopback HTTPS API. The RSA issuer in this test is
locally generated; there is no external IdP dependency and no claims about
production issuer policy acceptance.
"""
from __future__ import annotations
import base64
import json
from pathlib import Path
import time
from urllib.error import HTTPError

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest
import unittest

from managed_control.api_server import Service
from managed_control.oidc_auth import IssuerPolicy, OidcAuthenticator
from managed_control.registry import ControlError, Principal
from managed_control.tests.test_m40_network import ApiNetworkTests


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


class OidcIntegrationTests(unittest.TestCase):
    _free_server = ApiNetworkTests._free_server
    stop = ApiNetworkTests.stop
    req = ApiNetworkTests.req

    def setUp(self):
        ApiNetworkTests.setUp(self)
        self.issuer = 'https://login.example.net/tenant/v2.0'
        self.aud = 'api://aegis-portal-api'
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = self.key.public_key().public_numbers()
        self.jwks = {'keys':[{'kty':'RSA','kid':'key-1','alg':'RS256','use':'sig',
                     'n':_b64(public.n.to_bytes((public.n.bit_length()+7)//8, 'big')),
                     'e':_b64(public.e.to_bytes((public.e.bit_length()+7)//8,'big'))}]}
        obj = {'issuer':self.issuer,'audience':self.aud,
               'jwks_url':'https://login.example.net/tenant/discovery/v2.0/keys',
               'allowed_tenants':{'idp-A':self.ta,'idp-B':self.tb},
               'scope':'aegis.portal','allowed_clients':['trusted-spa'],
               'mfa_amr':['mfa','fido2'],'mfa_acrs':['c1']}
        self.policy = IssuerPolicy.from_dict(obj)
        self.oidc = OidcAuthenticator(self.reg,[self.policy],test_jwks={self.issuer:self.jwks})
        self.server.control = Service(self.reg,oidc=self.oidc)
        self.first = OidcAuthenticator.subject(self.issuer,'alpha-oidc-user')
        self.second = OidcAuthenticator.subject(self.issuer,'beta-oidc-user')
        self.reg.add_user(self.oa,self.first,'admin')
        self.reg.add_user(self.ob,self.second,'viewer')

    def token(self, sub='alpha-oidc-user', tid='idp-A', **overrides):
        now=int(time.time())
        payload={'iss':self.issuer,'aud':self.aud,'sub':sub,'tid':tid,
                 'iat':now,'nbf':now-1,'exp':now+1800,
                 'azp':'trusted-spa','scp':'aegis.portal','amr':['pwd','mfa']}
        payload.update(overrides)
        return jwt.encode(payload,self.key,algorithm='RS256',headers={'kid':'key-1','typ':'at+jwt'})

    def test_real_https_mfa_and_tenant_rbac(self):
        token=self.token()
        code,result=self.req('GET',f'/api/v2/tenants/{self.ta}/devices',token=token)
        self.assertEqual(code,200)
        self.assertEqual(result['devices'],[])
        _,created=self.req('POST',f'/api/v2/tenants/{self.ta}/groups',{'name':'Engineering'},token)
        self.assertTrue(created['group_id'])
        beta=self.token(sub='beta-oidc-user',tid='idp-B')
        self.assertEqual(self.req('GET',f'/api/v2/tenants/{self.tb}/devices',token=beta)[0],200)
        with self.assertRaises(HTTPError) as group_write:
            self.req('POST',f'/api/v2/tenants/{self.tb}/groups',{'name':'Should fail'},beta)
        self.assertEqual(group_write.exception.code,403)
        with self.assertRaises(HTTPError) as cross:
            self.req('GET',f'/api/v2/tenants/{self.ta}/devices',token=beta)
        self.assertEqual(cross.exception.code,403)
        with self.assertRaises(HTTPError) as local_bypass:
            self.req('GET',f'/api/v2/tenants/{self.ta}/devices',token=self.operator)
        self.assertEqual(local_bypass.exception.code,401)

    def test_mfa_scope_audience_client_issuer_and_timestamp_rejection(self):
        variants = [
            self.token(amr=['pwd']),
            self.token(amr=['pwd'],acrs=[]),
            self.token(scp='wrong.scope'),
            self.token(aud='api://another'),
            self.token(azp='untrusted-spa'),
            self.token(iss='https://evil.example.net'),
            self.token(exp=int(time.time())-5),
            self.token(iat=int(time.time())-8000),
            self.token(tid='idp-unknown'),
            self.token(sub='not-an-enrolled-user'),
            self.token(scp=['aegis.portal']),
            self.token(scp={'admin':'aegis.portal'}),
            self.token(amr=[{'mfa':True}]),
        ]
        for candidate in variants:
            with self.subTest(candidate=candidate[-16:]):
                with self.assertRaises(HTTPError):
                    self.req('GET',f'/api/v2/tenants/{self.ta}/devices',token=candidate)
        self.assertEqual(self.req('GET',f'/api/v2/tenants/{self.ta}/devices',
                                  token=self.token(amr=['pwd'],acrs=['c1']))[0],200)

    def test_revoked_local_membership_immediately_denied(self):
        token=self.token()
        self.assertEqual(self.req('GET',f'/api/v2/tenants/{self.ta}/devices',token=token)[0],200)
        self.reg.disable_user(self.oa,self.first)
        with self.assertRaises(HTTPError):
            self.req('GET',f'/api/v2/tenants/{self.ta}/devices',token=token)

    def test_signing_key_and_algorithm_fail_closed(self):
        token=self.token()
        parts=token.split('.')
        parts[-1]=parts[-1][:-4]+'aaaa'
        with self.assertRaises(HTTPError):
            self.req('GET',f'/api/v2/tenants/{self.ta}/devices',token='.'.join(parts))
        stranger=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        alien=self.token()
        raw=jwt.decode(alien,options={'verify_signature':False})
        bad=jwt.encode(raw,stranger,algorithm='RS256',headers={'kid':'key-1'})
        with self.assertRaises(HTTPError):
            self.req('GET',f'/api/v2/tenants/{self.ta}/devices',token=bad)
        bad_kid=jwt.encode(raw,self.key,algorithm='RS256',headers={'kid':'unknown'})
        with self.assertRaises(HTTPError):
            self.req('GET',f'/api/v2/tenants/{self.ta}/devices',token=bad_kid)


def test_private_config_permissions_and_issuer_policy(tmp_path: Path):
    private=tmp_path/'issuer.json'
    private.write_text('{}')
    private.chmod(0o644)
    from managed_control.oidc_auth import _private_file
    with pytest.raises(ControlError):_private_file(private)
    private.chmod(0o600)
    assert _private_file(private)=={}
    with pytest.raises(ControlError):IssuerPolicy.from_dict({'issuer':'http://insecure.example.net'})
    from managed_control.oidc_auth import _origin
    for malformed in ('https://idp.example.net:xyz/issuer',
                      'https://idp.example.net:70000/issuer',
                      'https://idp.example.net:444/issuer',
                      'http://idp.example.net/issuer',
                      'https://user:pass@idp.example.net/issuer'):
        with pytest.raises(ControlError):_origin(malformed)
    with pytest.raises(ControlError):IssuerPolicy.from_dict({
        'issuer':'https://idp.example.net/v2.0','audience':'api://app',
        'jwks_url':'https://attacker.example.org/keys','allowed_tenants':{'tid':'12345678-1234-1234-1234-123456789012'},
        'scope':'aegis.portal','allowed_clients':['client'], 'mfa_amr':['mfa'],'mfa_acrs':[]})


def test_no_key_selection_from_unverified_token_or_duplicate_jwks(tmp_path: Path):
    from managed_control.oidc_auth import _parse
    with pytest.raises(ControlError):_parse(b'{"keys":[],"keys":[]}',4096)
    assert OidcAuthenticator.subject('https://issuer.example.org','abc') == OidcAuthenticator.subject('https://issuer.example.org','abc')
    assert OidcAuthenticator.subject('https://issuer.example.org','abc') != OidcAuthenticator.subject('https://another.example.org','abc')
