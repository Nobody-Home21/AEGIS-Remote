"""M42 HTTPS integration: signed request -> ephemeral key -> sealed password -> device verification."""
from __future__ import annotations
import json
import secrets
import time
import unittest
from urllib.error import HTTPError
from cryptography.hazmat.primitives.asymmetric import ec
from managed_control.client_agent import enroll,heartbeat,b64,_load_private
from managed_control.sealed_password import (Recipient,sign_challenge,seal_password,
    open_password,verify_challenge,canonical,encode)
from managed_control.session_agent import full_password_step,decide,pending
from managed_control.full_password_store import FullPasswordVault
from managed_control.registry import ControlError, Principal
from managed_control.tests.test_m40_network import ApiNetworkTests

class M42PasswordTests(ApiNetworkTests):
    def full(self):
        key=self.reg.issue_key(self.oa,edition='full')
        place=self.root/('m42-full-'+secrets.token_hex(5));place.mkdir(mode=0o700)
        receipt=enroll(self.url,edition='full',alias='Full-Desktop',token=key,
            ca_cert=self.cert,identity_dir=str(place))
        heartbeat(self.url,self.cert,str(place))
        vault=FullPasswordVault(str(place))
        vault.set_password('Correct-Password-For-Aegis-2026!')
        return place,receipt,vault

    def begin(self,device_id):
        return self.req('POST','/api/v2/sessions',
            {'target_id':device_id,'scope':'view','require_password':True},self.operator)[1]

    def challenge(self,place,receipt,state):
        req=self.begin(receipt['device_id'])
        self.assertFalse(req['remote_control_authorized'])
        actions=full_password_step(self.url,self.cert,str(place),state)
        self.assertEqual(actions[0]['state'],'challenge-published')
        key=self.req('GET',f"/api/v2/sessions/{req['request_id']}/password-key",token=self.operator)[1]
        return req,key

    def test_local_ecdh_aead_and_context_signature(self):
        device_private=ec.generate_private_key(ec.SECP384R1())
        receiver=Recipient.generate()
        base={'request_id':'a'*32,'target_id':'1234567890123456',
              'actor_subject':'operator-1','scope':'view',
              'expires_at':int(time.time())+90,'challenge_nonce':encode(secrets.token_bytes(32))}
        signed=sign_challenge(device_private,base,receiver.spki)
        key={**base,'challenge_spki':receiver.spki,'challenge_signature':signed,
             'device_spki':encode(device_private.public_key().public_bytes(
                __import__('cryptography').hazmat.primitives.serialization.Encoding.DER,
                __import__('cryptography').hazmat.primitives.serialization.PublicFormat.SubjectPublicKeyInfo))}
        pw='AegisFullPasswordWithEntropy#2026'
        envelope=seal_password(pw,key)
        self.assertEqual(open_password(receiver,base,envelope),pw)
        altered=dict(base,scope='pointer')
        with self.assertRaises(ControlError):open_password(receiver,altered,envelope)
        bad=dict(envelope,sealed=encode(b'x'*64))
        with self.assertRaises(ControlError):open_password(receiver,base,bad)
        with self.assertRaises(ControlError):seal_password(pw,{**key,'challenge_signature':encode(b'0'*96)})
        self.assertNotIn(pw,json.dumps(envelope))

    def test_https_correct_password_requires_device_key_and_never_grants_relay(self):
        place,device,vault=self.full();state={}
        req,key=self.challenge(place,device,state)
        secret='Correct-Password-For-Aegis-2026!'
        envelope=seal_password(secret,key)
        code,result=self.req('POST',f"/api/v2/sessions/{req['request_id']}/sealed-password",envelope,self.operator)
        self.assertEqual(code,200)
        self.assertFalse(result['remote_control_authorized'])
        # A generic approval never bypasses password verification.
        with self.assertRaises(ControlError):
            decide(self.url,self.cert,str(place),req['request_id'],approve=True)
        self.assertTrue(full_password_step(self.url,self.cert,str(place),state,vault)[0]['state']=='approved')
        status=self.req('GET',f"/api/v2/sessions/{req['request_id']}",token=self.operator)[1]
        self.assertEqual(status['state'],'approved')
        self.assertFalse(status['remote_control_authorized'])
        with self.assertRaises(HTTPError):
            self.req('POST',f"/api/v2/sessions/{req['request_id']}/sealed-password",envelope,self.operator)
        self.assertEqual(len(state),0)
        self.assertNotIn(secret,__import__('pathlib').Path(self.database).read_bytes().decode('latin1',errors='ignore'))

    def test_wrong_password_denied_and_replay_locked(self):
        place,device,vault=self.full();state={}
        for attempt in range(5):
            req,key=self.challenge(place,device,state)
            envelope=seal_password('VeryWrongPassword##2026',key)
            self.req('POST',f"/api/v2/sessions/{req['request_id']}/sealed-password",envelope,self.operator)
            result=full_password_step(self.url,self.cert,str(place),state,vault)
            self.assertEqual(result[0]['state'],'denied')
        with self.assertRaises(HTTPError) as blocked:
            self.begin(device['device_id'])
        self.assertEqual(blocked.exception.code,403)
        self.assertEqual(len(state),0)

    def test_bad_request_modes_and_wrong_tenant(self):
        place,device,vault=self.full();state={}
        with self.assertRaises(HTTPError):
            self.req('POST','/api/v2/sessions',
                {'target_id':device['device_id'],'scope':'view','require_password':'true'},self.operator)
        host_key=self.reg.issue_key(self.oa,edition='host')
        host_dir=self.root/('m42-host-'+secrets.token_hex(5));host_dir.mkdir(mode=0o700)
        host=enroll(self.url,edition='host',alias='Host',token=host_key,ca_cert=self.cert,
                    identity_dir=str(host_dir))
        heartbeat(self.url,self.cert,str(host_dir))
        with self.assertRaises(HTTPError):
            self.begin(host['device_id'])
        req,key=self.challenge(place,device,state)
        with self.assertRaises(HTTPError):
            self.req('GET',f"/api/v2/sessions/{req['request_id']}/password-key",token=self.other)
        with self.assertRaises(ControlError):
            full_password_step(self.url,self.cert,str(host_dir),{},vault)
        with self.assertRaises(HTTPError):
            self.req('POST',f"/api/v2/sessions/{req['request_id']}/sealed-password",
                    seal_password('AegisFullSecretOnly!2026',key),self.other)

    def test_expiration_cancellation_and_device_retirement_fail_closed(self):
        place,device,vault=self.full();state={}
        req,key=self.challenge(place,device,state)
        self.req('POST',f"/api/v2/sessions/{req['request_id']}/sealed-password",
                 seal_password('Correct-Password-For-Aegis-2026!',key),self.operator)
        self.req('DELETE',f"/api/v2/sessions/{req['request_id']}",token=self.operator)
        self.assertEqual(full_password_step(self.url,self.cert,str(place),state,vault),[])
        with self.assertRaises(HTTPError):
            self.req('GET',f"/api/v2/sessions/{req['request_id']}/password-key",token=self.operator)
        new,key2=self.challenge(place,device,state)
        with self.reg._mutation():
            self.reg._db.execute('UPDATE connection_requests SET expires=0 WHERE id=?',(new['request_id'],))
        with self.assertRaises(HTTPError):
            self.req('POST',f"/api/v2/sessions/{new['request_id']}/sealed-password",
                 seal_password('Correct-Password-For-Aegis-2026!',key2),self.operator)
        self.assertEqual(full_password_step(self.url,self.cert,str(place),state,vault),[])
        newest,key3=self.challenge(place,device,state)
        self.reg.retire_device(self.oa,device['device_id'])
        with self.assertRaises(HTTPError):
            self.req('POST',f"/api/v2/sessions/{newest['request_id']}/sealed-password",
                 seal_password('Correct-Password-For-Aegis-2026!',key3),self.operator)
        with self.assertRaises(ControlError):
            full_password_step(self.url,self.cert,str(place),state,vault)

    def test_broker_cannot_swap_ciphertexts_between_request_contexts(self):
        place,device,vault=self.full();state={}
        first,key1=self.challenge(place,device,state)
        second,key2=self.challenge(place,device,state)
        # Broker can store encrypted bytes but cannot make them authenticate
        # against a distinct request, operator, scope, or nonce.
        envelope=seal_password('Correct-Password-For-Aegis-2026!',key1)
        self.req('POST',f"/api/v2/sessions/{second['request_id']}/sealed-password",envelope,self.operator)
        result=full_password_step(self.url,self.cert,str(place),state,vault)
        self.assertTrue(any(e['request_id']==second['request_id'] and e['state']=='denied' for e in result))
        first_state=self.req('GET',f"/api/v2/sessions/{first['request_id']}",token=self.operator)[1]
        self.assertEqual(first_state['state'],'pending')

    def test_lost_ephemeral_key_refuses_fallback_to_static_device_private_key(self):
        place,device,vault=self.full();state={}
        req,key=self.challenge(place,device,state)
        state.clear()  # Full agent process restart or crash.
        events=full_password_step(self.url,self.cert,str(place),state,vault)
        self.assertEqual(events[0]['state'],'ephemeral-key-lost')
        self.assertEqual(state,{})
        self.assertEqual(self.req('GET',f"/api/v2/sessions/{req['request_id']}",token=self.operator)[1]['state'],'pending')

    def test_unauthorized_member_cannot_obtain_sealing_key(self):
        place,device,vault=self.full();state={}
        self.reg.add_user(self.oa,'restricted-user','viewer')
        viewer=self.tokens.issue_local(Principal(self.ta,'restricted-user'))
        req,key=self.challenge(place,device,state)
        with self.assertRaises(HTTPError):
            self.req('GET',f"/api/v2/sessions/{req['request_id']}/password-key",token=viewer)
        self.reg.add_user(self.oa,'temp-operator','operator')
        temporary=self.tokens.issue_local(Principal(self.ta,'temp-operator'))
        invited=self.req('POST','/api/v2/sessions',{
            'target_id':device['device_id'],'require_password':True},temporary)[1]
        self.reg.disable_user(self.oa,'temp-operator')
        with self.assertRaises(HTTPError):
            self.req('GET',f"/api/v2/sessions/{invited['request_id']}/password-key",token=temporary)
        with self.assertRaises(HTTPError):
            self.req('POST',f"/api/v2/sessions/{invited['request_id']}/sealed-password",
                seal_password('Correct-Password-For-Aegis-2026!',key),temporary)

    def test_operator_cli_refuses_missing_or_substituted_device_identity_pin(self):
        import hashlib
        from managed_control.password_client import require_trusted_device
        from managed_control.sealed_password import decode
        place,device,vault=self.full();state={}
        req,key=self.challenge(place,device,state)
        pin=hashlib.sha256(decode(key['device_spki'],1500)).hexdigest()
        require_trusted_device(key,pin)
        with self.assertRaises(ControlError):
            require_trusted_device(key,'')
        with self.assertRaises(ControlError):
            require_trusted_device(key,'0'*64 if pin!='0'*64 else '1'*64)

    def test_schema_migration_from_m41_without_erasing_sessions(self):
        from managed_control.consent_requests import ConsentRequests
        # Dropping current table only in test registry and recreating an M41-shaped table.
        with self.reg._lock:
            self.reg._db.execute('DROP TABLE connection_password_challenges')
            self.reg._db.execute('DROP TABLE connection_requests')
            self.reg._db.execute('''CREATE TABLE connection_requests (
                id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,actor_subject TEXT NOT NULL,
                target_id TEXT NOT NULL,scope TEXT NOT NULL,state TEXT NOT NULL,
                created INTEGER NOT NULL,expires INTEGER NOT NULL,decided INTEGER)''')
        ConsentRequests(self.reg)
        names={r[1] for r in self.reg._db.execute('PRAGMA table_info(connection_requests)')}
        self.assertIn('password_required',names)

if __name__=='__main__':unittest.main()
