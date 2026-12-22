"""Real Node WebCrypto to Python endpoint P-384 / HKDF / AES-GCM interoperability."""
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time
import unittest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from managed_control.sealed_password import (Recipient,sign_challenge,open_password,encode)
from managed_control.registry import ControlError

ROOT=Path(__file__).resolve().parents[2]

@unittest.skipUnless(shutil.which('node'),'Node.js unavailable')
class BrowserInteropTests(unittest.TestCase):
    def test_node_seals_python_decrypts_and_signature_tamper_fails(self):
        recipient=Recipient.generate()
        signing=ec.generate_private_key(ec.SECP384R1())
        public=signing.public_key().public_bytes(serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        key={'request_id':secrets.token_hex(16),'target_id':'1234567890123456',
             'actor_subject':'technician-Emilia-é','scope':'pointer','expires_at':int(time.time())+90,
             'challenge_nonce':encode(secrets.token_bytes(32)),
             'challenge_spki':recipient.spki,'device_spki':encode(public)}
        key['challenge_signature']=sign_challenge(signing,key,recipient.spki)
        password='Test-Only-Strong-Password!2026'
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'challenge.json'
            path.write_text(json.dumps(key))
            script=ROOT/'quality/m42-browser-interop.mjs'
            result=subprocess.run(['node',str(script),str(path)],capture_output=True,text=True,timeout=15)
            self.assertEqual(result.returncode,0,result.stderr[:600])
            envelope=json.loads(result.stdout)
            self.assertNotIn(password,result.stdout)
            self.assertEqual(open_password(recipient,key,envelope),password)
            key['challenge_signature']=encode(b'X'*96)
            path.write_text(json.dumps(key))
            invalid=subprocess.run(['node',str(script),str(path)],capture_output=True,text=True,timeout=15)
            self.assertNotEqual(invalid.returncode,0)
            self.assertNotIn(password,invalid.stderr)

if __name__=='__main__':unittest.main()
