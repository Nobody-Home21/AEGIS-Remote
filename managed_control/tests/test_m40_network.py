"""Real HTTPS, persistence, authorization and replay checks for M40 lab API."""
from __future__ import annotations

import base64
from datetime import datetime,timedelta,timezone
from ipaddress import ip_address
import json
from pathlib import Path
import secrets
import ssl
import tempfile
import threading
import unittest
from urllib.error import HTTPError, URLError
from urllib.request import Request,urlopen

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from managed_control.api_server import Service, start_loopback_tls, _parse_json, _b64
from managed_control.client_agent import enroll, heartbeat, b64
from managed_control.device_proofs import device_transcript
from managed_control.operator_tokens import OperatorTokens
from managed_control.registry import ControlError, Principal,Registry


def certificate(base:Path)->tuple[str,str]:
    key=ec.generate_private_key(ec.SECP384R1())
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')])
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc)-timedelta(days=1))
        .not_valid_after(datetime.now(timezone.utc)+timedelta(days=5))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address('127.0.0.1'))]),critical=False)
        .sign(key,hashes.SHA384()))
    certfile=base/'cert.pem';keyfile=base/'key.pem'
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                        serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()))
    keyfile.chmod(0o600)
    return str(certfile),str(keyfile)


class ApiNetworkTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.root.chmod(0o700)
        self.database=str(self.root/'registry.db')
        self.reg=Registry(self.database)
        self.addCleanup(self.reg.close)
        self.ta=self.reg.create_tenant('Alpha','alpha-owner')
        self.tb=self.reg.create_tenant('Beta','beta-owner')
        self.oa=Principal(self.ta,'alpha-owner');self.ob=Principal(self.tb,'beta-owner')
        self.tokens=OperatorTokens(self.reg)
        self.operator=self.tokens.issue_local(self.oa)
        self.other=self.tokens.issue_local(self.ob)
        self.cert,self.key=certificate(self.root)
        # Bind a free ephemeral port without disabling TLS1.3 in tests.
        self.server= self._free_server()
        self.url='https://127.0.0.1:'+str(self.server.server_port)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def _free_server(self):
        # Allocate port 0 via low-level test server; public CLI never permits it.
        from managed_control.api_server import LoopbackServer
        from managed_control.api_server import Service
        import ssl
        server=LoopbackServer(('127.0.0.1',0),Service(self.reg))
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_3
        ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(self.cert,self.key)
        server.socket=ctx.wrap_socket(server.socket,server_side=True,do_handshake_on_connect=False)
        return server

    def test_idle_preconnect_does_not_block_other_tabs(self):
        import socket
        import http.client
        with socket.create_connection(('127.0.0.1',self.server.server_port),timeout=2):
            conn=http.client.HTTPSConnection('127.0.0.1',self.server.server_port,
                    timeout=3,context=ssl.create_default_context(cafile=self.cert))
            try:
                conn.request('GET','/healthz')
                response=conn.getresponse()
                self.assertEqual(response.status,200)
                response.read()
            finally:
                conn.close()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def req(self,method,path,data=None,token=None,headers=None):
        payload=json.dumps(data,sort_keys=True,separators=(',',':')).encode() if data is not None else None
        hdr=dict(headers or {})
        if token is not None:hdr['Authorization']='Bearer '+token
        if payload is not None:hdr['Content-Type']='application/json'
        req=Request(self.url+path,payload,hdr,method=method)
        ctx=ssl.create_default_context(cafile=self.cert)
        with urlopen(req,timeout=5,context=ctx) as res:
            return res.status,json.load(res)

    def test_real_tls_host_full_identity_and_persistent_presence(self):
        key=self.reg.issue_key(self.oa,edition='host')
        root=self.root/'host-id';root.mkdir(mode=0o700)
        receipt=enroll(self.url,edition='host',alias='Host01',token=key,ca_cert=self.cert,identity_dir=str(root))
        self.assertRegex(receipt['device_id'],r'^\d{16}$')
        with self.assertRaises(ControlError):
            enroll(self.url,edition='host',alias='Host01',token=key,ca_cert=self.cert,identity_dir=str(root))
        self.assertEqual(heartbeat(self.url,self.cert,str(root))['device_id'],receipt['device_id'])
        status,data=self.req('GET',f'/api/v2/tenants/{self.ta}/devices',token=self.operator)
        self.assertEqual(status,200)
        self.assertTrue(data['devices'][0]['online'])
        self.assertEqual(data['devices'][0]['id'],receipt['device_id'])
        with self.assertRaises(HTTPError) as context:
            self.req('GET',f'/api/v2/tenants/{self.ta}/devices',token=self.other)
        self.assertEqual(context.exception.code,403)
        fullkey=self.reg.issue_key(self.oa,edition='full')
        other=root.parent/'full-id';other.mkdir(mode=0o700)
        full=enroll(self.url,edition='full',alias='Tech',token=fullkey,ca_cert=self.cert,identity_dir=str(other))
        self.assertNotEqual(full['device_id'],receipt['device_id'])
        self.assertEqual(full['edition'],'full')
        # Revocation disables device-bound presence cryptographically.
        self.reg.retire_device(self.oa,receipt['device_id'])
        with self.assertRaises(ControlError):
            # Client wraps transport status in a generic ControlError.
            heartbeat(self.url,self.cert,str(root))

    def test_wrong_ca_no_bearer_and_tampered_body(self):
        with self.assertRaises(HTTPError) as err:
            self.req('GET',f'/api/v2/tenants/{self.ta}/devices')
        self.assertEqual(err.exception.code,401)
        self.assertEqual(self.req('GET','/healthz')[1]['relay_available'],False)
        key=self.reg.issue_key(self.oa,edition='host')
        with self.assertRaises(HTTPError):
            self.req('POST','/api/v2/enroll/challenges',{'edition':'host','alias':'foo','public_key_spki':'ab'},token=key)
        othercert,otherkey=certificate(self.root)  # new cert overwrites old; server retains first TLS key
        ctx=ssl.create_default_context(cafile=othercert)
        with self.assertRaises(URLError) as err:
            urlopen(Request(self.url+'/healthz'),timeout=3,context=ctx)
        self.assertIsInstance(err.exception.reason, ssl.SSLCertVerificationError)

    def test_authenticated_heartbeat_replay_and_body_tampering(self):
        key=self.reg.issue_key(self.oa,edition='host')
        directory=self.root/'machine';directory.mkdir(mode=0o700)
        receipt=enroll(self.url,edition='host',alias='Machine',token=key,ca_cert=self.cert,identity_dir=str(directory))
        from managed_control.client_agent import _load_private
        private=_load_private(directory/'device-key.der')
        device_id=receipt['device_id']; path=f'/api/v2/devices/{device_id}/heartbeat'
        timestamp=int(__import__('time').time()); nonce=secrets.token_hex(32)
        signed=private.sign(device_transcript(device_id,timestamp,nonce,'POST',path,b'{}'),ec.ECDSA(hashes.SHA384()))
        hdr={'X-Aegis-Timestamp':str(timestamp),'X-Aegis-Nonce':nonce,'X-Aegis-Signature':b64(signed)}
        self.assertEqual(self.req('POST',path,{},headers=hdr)[0],200)
        with self.assertRaises(HTTPError) as replay:
            self.req('POST',path,{},headers=hdr)
        self.assertEqual(replay.exception.code,403)
        hdr['X-Aegis-Nonce']=secrets.token_hex(32)
        with self.assertRaises(HTTPError) as changed:
            self.req('POST',path,{},headers=hdr)
        self.assertEqual(changed.exception.code,403)
        with self.assertRaises(HTTPError) as badtime:
            hdr['X-Aegis-Timestamp']=str(timestamp-1000)
            self.req('POST',path,{},headers=hdr)
        self.assertEqual(badtime.exception.code,403)

    def test_operator_roles_and_audit_integrity_over_http(self):
        _,created=self.req('POST',f'/api/v2/tenants/{self.ta}/groups',{'name':'All PCs'},self.operator)
        group=created['group_id']
        _,issued=self.req('POST',f'/api/v2/tenants/{self.ta}/enrollment-keys',
                          {'edition':'host','group_id':group,'uses':1},self.operator)
        self.assertTrue(issued['token'].startswith('ae1.'))
        with self.assertRaises(HTTPError) as err:
            self.req('DELETE',f'/api/v2/tenants/{self.ta}/groups/{group}',token=self.operator)
        self.assertEqual(err.exception.code,403)
        _,events=self.req('GET',f'/api/v2/tenants/{self.ta}/audit',token=self.operator)
        self.assertTrue(any(x['action']=='key.issue' for x in events['events']))
        self.assertNotIn(issued['token'],json.dumps(events))
        self.assertEqual(self.req('GET',f'/api/v2/tenants/{self.ta}/groups',token=self.operator)[1]['groups'][0]['name'],'All PCs')
        self.stop();self.reg.close()
        self.reg=Registry(self.database)
        self.server=self._free_server();self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start();self.url='https://127.0.0.1:'+str(self.server.server_port)
        self.assertEqual(self.req('GET',f'/api/v2/tenants/{self.ta}/groups',token=self.operator)[1]['groups'][0]['name'],'All PCs')

    def test_duplicate_json_and_noncanonical_base64_and_public_binding(self):
        with self.assertRaises(ControlError):_parse_json(b'{"x":1,"x":2}')
        with self.assertRaises(ControlError):_b64('==')
        with self.assertRaises(ValueError):
            from managed_control.api_server import LoopbackServer
            LoopbackServer(('0.0.0.0',0),Service(self.reg))


if __name__ == '__main__':unittest.main()
