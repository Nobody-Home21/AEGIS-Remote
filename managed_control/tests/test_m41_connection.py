"""M41 true loopback HTTPS connection-intent / endpoint-consent integration."""
from __future__ import annotations
import json
import secrets
import time
from urllib.error import HTTPError
import unittest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from managed_control.client_agent import enroll,heartbeat,b64,_load_private
from managed_control.device_proofs import device_transcript
from managed_control.registry import ControlError,Principal
from managed_control.session_agent import pending,decide
from managed_control.tests.test_m40_network import ApiNetworkTests


class M41ConnectionTests(ApiNetworkTests):
    def _enrolled(self, tenant=None, actor=None, edition='host', alias='Host', group_id=None):
        actor=actor or self.oa
        enrollment_key=self.reg.issue_key(actor,edition=edition,group_id=group_id)
        directory=self.root/('id-'+secrets.token_hex(6))
        directory.mkdir(mode=0o700)
        receipt=enroll(self.url,edition=edition,alias=alias,token=enrollment_key,
                       ca_cert=self.cert,identity_dir=str(directory))
        heartbeat(self.url,self.cert,str(directory))
        return directory,receipt

    def _request(self,id,scope='view',token=None):
        return self.req('POST','/api/v2/sessions',{'target_id':id,'scope':scope},token or self.operator)[1]

    def test_request_signed_poll_approve_status_and_replay(self):
        directory,device=self._enrolled()
        receipt=self._request(device['device_id'],'view')
        self.assertRegex(receipt['request_id'],r'^[0-9a-f]{32}$')
        self.assertFalse(receipt['remote_control_authorized'])
        available=pending(self.url,self.cert,str(directory))
        self.assertEqual(available['requests'][0]['requested_by'],'alpha-owner')
        self.assertEqual(available['requests'][0]['scope'],'view')
        granted=decide(self.url,self.cert,str(directory),receipt['request_id'],approve=True)
        self.assertEqual(granted['state'],'approved')
        self.assertFalse(granted['remote_control_authorized'])
        status=self.req('GET','/api/v2/sessions/'+receipt['request_id'],token=self.operator)[1]
        self.assertEqual(status['state'],'approved')
        self.assertFalse(status['remote_control_authorized'])
        self.assertEqual(pending(self.url,self.cert,str(directory))['requests'],[])
        with self.assertRaises(ControlError):
            decide(self.url,self.cert,str(directory),receipt['request_id'],approve=True)
        audit=self.req('GET',f'/api/v2/tenants/{self.ta}/audit',token=self.operator)[1]['events']
        self.assertTrue(any(e['action']=='connection.approved' for e in audit))

    def test_deny_cancel_expire_and_capacity(self):
        directory,device=self._enrolled()
        a=self._request(device['device_id'])
        self.assertEqual(decide(self.url,self.cert,str(directory),a['request_id'],approve=False)['state'],'denied')
        b=self._request(device['device_id'],'pointer')
        self.assertEqual(self.req('DELETE','/api/v2/sessions/'+b['request_id'],token=self.operator)[1]['state'],'cancelled')
        with self.assertRaises(HTTPError) as repeat:
            self.req('DELETE','/api/v2/sessions/'+b['request_id'],token=self.operator)
        self.assertEqual(repeat.exception.code,403)
        tickets=[self._request(device['device_id']) for _ in range(5)]
        with self.assertRaises(HTTPError) as extra:
            self._request(device['device_id'])
        self.assertEqual(extra.exception.code,403)
        with self.reg._mutation():
            self.reg._db.execute('UPDATE connection_requests SET expires=0 WHERE id=?',
                                 (tickets[0]['request_id'],))
        result=self.req('GET','/api/v2/sessions/'+tickets[0]['request_id'],token=self.operator)[1]
        self.assertEqual(result['state'],'expired')
        self.assertEqual(len(pending(self.url,self.cert,str(directory))['requests']),4)
        with self.assertRaises(ControlError):
            decide(self.url,self.cert,str(directory),tickets[0]['request_id'],approve=True)

    def test_tenant_scope_wrong_key_replay_user_disable_and_device_revocation(self):
        directory,device=self._enrolled()
        attacker=self._enrolled(actor=self.ob,alias='Other')[0]
        with self.assertRaises(HTTPError) as err:
            self._request(device['device_id'],token=self.other)
        self.assertEqual(err.exception.code,403)
        req=self._request(device['device_id'])
        with self.assertRaises(ControlError):
            decide(self.url,self.cert,str(attacker),req['request_id'],approve=True)
        # Signature is bound to each exact method/path/body and nonce.
        key=_load_private(directory/'device-key.der');id=device['device_id']
        path=f'/api/v2/devices/{id}/requests';timestamp=int(time.time());nonce=secrets.token_hex(32)
        sig=key.sign(device_transcript(id,timestamp,nonce,'GET',path,b''),ec.ECDSA(hashes.SHA384()))
        hdr={'X-Aegis-Timestamp':str(timestamp),'X-Aegis-Nonce':nonce,'X-Aegis-Signature':b64(sig)}
        self.assertEqual(self.req('GET',path,headers=hdr)[0],200)
        with self.assertRaises(HTTPError) as replay:
            self.req('GET',path,headers=hdr)
        self.assertEqual(replay.exception.code,403)
        # Disabling a device invalidates any pending consent.
        self.reg.update_device(self.oa,id,disabled=True)
        with self.assertRaises(HTTPError) as disabled:
            self.req('GET','/api/v2/sessions/'+req['request_id'],token=self.operator)
        self.assertEqual(disabled.exception.code,403)
        with self.assertRaises(ControlError):
            pending(self.url,self.cert,str(directory))

    def test_role_change_between_request_and_decision_denied(self):
        directory,device=self._enrolled()
        self.reg.add_user(self.oa,'operator-x','operator')
        agent_token=self.tokens.issue_local(Principal(self.ta,'operator-x'))
        request=self._request(device['device_id'],token=agent_token)
        self.reg.disable_user(self.oa,'operator-x')
        with self.assertRaises(ControlError):
            decide(self.url,self.cert,str(directory),request['request_id'],approve=True)
        with self.assertRaises(HTTPError):
            self.req('GET','/api/v2/sessions/'+request['request_id'],token=agent_token)

    def test_connection_state_survives_restart_without_reenrollment(self):
        directory,device=self._enrolled()
        req=self._request(device['device_id'])
        self.stop();self.reg.close()
        from managed_control.api_server import Service
        from managed_control.registry import Registry
        self.reg=Registry(self.database)
        self.server=self._free_server()
        import threading
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start();self.url='https://127.0.0.1:'+str(self.server.server_port)
        self.assertEqual(self.req('GET','/api/v2/sessions/'+req['request_id'],token=self.operator)[1]['state'],'pending')
        self.assertEqual(len(pending(self.url,self.cert,str(directory))['requests']),1)
        self.assertEqual(decide(self.url,self.cert,str(directory),req['request_id'],approve=False)['state'],'denied')

    def test_missing_or_invalid_credential_never_leaks_requester_details(self):
        directory,device=self._enrolled()
        self._request(device['device_id'])
        path=f'/api/v2/devices/{device["device_id"]}/requests'
        with self.assertRaises(HTTPError) as unauth:
            self.req('GET',path)
        self.assertIn(unauth.exception.code,(401,403))
        with self.assertRaises(HTTPError) as malformed:
            self.req('POST','/api/v2/sessions',{'target_id':device['device_id'],'scope':'admin'},self.operator)
        self.assertEqual(malformed.exception.code,403)
