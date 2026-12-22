"""Real TLS Quick registration, signed lease and clean revocation tests."""
from __future__ import annotations
import secrets
import time
from urllib.error import HTTPError
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from managed_control.client_agent import b64
from managed_control.device_proofs import device_transcript
from managed_control.quick_access import QuickAccess
from managed_control.quick_client import launch_quick, action
from managed_control.quick_leases import quick_transcript
from managed_control.tests.test_m40_network import ApiNetworkTests

class QuickNetworkTests(ApiNetworkTests):
    def test_signed_quick_registration_lease_and_revoke(self):
        private,q=launch_quick(self.url,self.cert,'HelpDesk')
        self.assertRegex(q.id,r'^\d{16}$')
        self.assertEqual(self.server.control.quick.active(),1)
        oldpassword=q.visible_password
        self.assertTrue(q.authorize(oldpassword))
        q.end_session()
        self.assertNotEqual(q.visible_password,oldpassword)
        self.assertTrue(action(private,self.url,self.cert,q.id,'POST',f'/api/v2/quick/{q.id}/heartbeat')['online'])
        result=action(private,self.url,self.cert,q.id,'DELETE',f'/api/v2/quick/{q.id}')
        self.assertEqual(result['closed'],True)
        self.assertEqual(self.server.control.quick.active(),0)
        with self.assertRaises(HTTPError) as denied:
            action(private,self.url,self.cert,q.id,'POST',f'/api/v2/quick/{q.id}/heartbeat')
        self.assertEqual(denied.exception.code,403)
        q.close()

    def test_quick_registration_requires_matching_key_and_single_challenge(self):
        from managed_control.quick_client import post
        key=ec.generate_private_key(ec.SECP384R1())
        pub=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        proof=post(self.url,self.cert,'/api/v2/quick/challenges',{'alias':'Portable','public_key_spki':b64(pub)})
        other=ec.generate_private_key(ec.SECP384R1())
        wrong=other.sign(quick_transcript(proof['challenge_id'],proof['nonce'],'Portable'),ec.ECDSA(hashes.SHA384()))
        with self.assertRaises(HTTPError):
            post(self.url,self.cert,'/api/v2/quick/registrations',{
                'challenge_id':proof['challenge_id'],'public_key_spki':b64(pub),'signature':b64(wrong)})
        right=key.sign(quick_transcript(proof['challenge_id'],proof['nonce'],'Portable'),ec.ECDSA(hashes.SHA384()))
        with self.assertRaises(HTTPError):
            post(self.url,self.cert,'/api/v2/quick/registrations',{
                'challenge_id':proof['challenge_id'],'public_key_spki':b64(pub),'signature':b64(right)})

    def test_quick_password_not_present_in_server_or_registrations(self):
        private,q=launch_quick(self.url,self.cert,'Portable')
        password=q.visible_password
        self.assertNotIn(password,repr(self.server.control.quick._leases))
        self.assertNotIn(password,repr(self.server.control.registry.list_devices(self.oa)))
        q.close()

    def test_portal_static_assets_no_token_in_page(self):
        from urllib.request import Request,urlopen
        import ssl
        ctx=ssl.create_default_context(cafile=self.cert)
        for path in ('/portal/','/portal.js','/portal.css'):
            with urlopen(Request(self.url+path),context=ctx,timeout=5) as response:
                body=response.read()
                self.assertEqual(response.status,200)
                self.assertIn('no-store',response.headers['Cache-Control'])
                self.assertGreater(len(body),100)
                self.assertNotIn(self.operator.encode(),body)

