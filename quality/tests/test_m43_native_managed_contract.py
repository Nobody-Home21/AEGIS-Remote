"""M43 native source-bound regression guards, not Rust compilation or live TLS tests."""
from pathlib import Path
from quality.rust_contract import read_contract_text
import unittest
import hashlib
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes,serialization
from managed_control.registry import Registry
from managed_control.device_proofs import device_transcript

ROOT=Path(__file__).resolve().parents[2]

class NativeManagedContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=read_contract_text((ROOT/'crates/aegis-hub/src/server.rs'))
        cls.model=read_contract_text((ROOT/'crates/aegis-hub/src/model.rs'))
        cls.managed=read_contract_text((ROOT/'crates/aegis-hub/src/server/managed.rs'))
        cls.client=read_contract_text((ROOT/'crates/aegis-hub/src/managed_client.rs'))
        cls.installer=(ROOT/'deploy/web-linux/install.py').read_text()

    def test_legacy_client_certificate_gate_remains(self):
        self.assertIn('require_legacy_certificate',self.server)
        self.assertIn('.layer(middleware::from_fn(require_legacy_certificate))',self.server)
        self.assertIn('if managed_enabled {',self.server)
        self.assertIn('builder.allow_unauthenticated().build()?',self.server)
        self.assertIn('WebPkiClientVerifier',self.server)
        self.assertIn('with_client_cert_verifier(verifier)',self.server)
        self.assertIn('if let Some(managed) = managed_ledger',self.server)
        self.assertIn('Some(Arc::new(Ledger::open(path)?))',self.server)
        self.assertIn('config.managed_state_file.is_some()',self.server)

    def test_legacy_state_has_default_omittable_managed_field(self):
        self.assertIn('#[serde(default, skip_serializing_if = "ManagedState::is_empty")]',self.model)
        self.assertIn('self.managed.validate()?;',self.model)
        self.assertIn('pub managed: ManagedState,',self.model)

    def test_managed_registration_enforces_crypto_boundaries(self):
        for required in ('AEGIS-M39-ENROLL-V1','AEGIS-M40-DEVICE-V1',
                         'AEGIS-M43-RECOVER-V1','p384::PublicKey::from_public_key_der',
                         'Signature::from_der','token.remaining','challenge binding invalid',
                         'device identity already enrolled','legacy_ids.contains(&candidate)','replayed recovery proof',
                         'replayed device request','remote_control_authorized','Utc::now()'):
            self.assertIn(required,self.managed)
        self.assertIn('redirect(reqwest::redirect::Policy::none())',self.client)
        self.assertIn('.no_proxy()',self.client)
        self.assertIn('DefaultBodyLimit::max(8192)',self.managed)
        self.assertIn('port_or_known_default()==Some(443)',self.client)
        self.assertIn('tls_built_in_root_certs(false)',self.client)
        self.assertIn('X25519MLKEM768',self.client)
        self.assertIn('CryptProtectData',self.client)
        self.assertIn('recover_by_private_key',self.client)

    def test_python_and_rust_signature_transcript_contract(self):
        key=ec.generate_private_key(ec.SECP384R1())
        pub=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        example={'challenge_id':'a'*32,'nonce':'b'*64,'tenant_id':'Pilot','edition':'host'}
        data=Registry.challenge_transcript(example,'Host01')
        self.assertEqual(data,b'AEGIS-M39-ENROLL-V1\n'+b'a'*32+b'\n'+b'b'*64+b'\nPilot\nhost\nHost01\n')
        key.public_key().verify(key.sign(data,ec.ECDSA(hashes.SHA384())),data,ec.ECDSA(hashes.SHA384()))
        self.assertEqual(len(hashlib.sha256(pub).hexdigest()),64)
        hb=device_transcript('1234567890123456',12345678,'b'*64,'POST','/api/v2/devices/1234567890123456/heartbeat',b'{}')
        self.assertTrue(hb.startswith(b'AEGIS-M40-DEVICE-V1\n'))

    def test_installer_keeps_existing_server_export_contract(self):
        self.assertIn('set(cfg)=={"listen","public_url","tls_cert","tls_key","client_ca","state_file"}',self.installer)
        self.assertIn('p.add_argument("--enable-managed"',self.installer)
        self.assertIn('"managed-init"',self.installer)
        self.assertIn('"managed-issue"',self.installer)
        self.assertIn('"managed_state_file"',self.installer)
        self.assertIn('os.chown(managed_file,uid,gid)',self.installer)
        self.assertIn('M43 initial enrollment keys stored privately',self.installer)
        wizard=(ROOT/'deploy/web-linux/AEGIS-Deploy.sh').read_text()
        builder=(ROOT/'deploy/web-linux/build.sh').read_text()
        self.assertIn('M43-native-v1-compiled',wizard)
        self.assertIn('--enable-managed',wizard)
        self.assertIn('MANAGED_ENROLLMENT.md',builder)
        self.assertIn('native_managed_enrollment',builder)

if __name__=='__main__':unittest.main()
