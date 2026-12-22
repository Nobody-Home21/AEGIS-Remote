import os
from pathlib import Path
import ssl
import tempfile
import unittest
from managed_control.lab_setup import create_lab
from managed_control.registry import ControlError,Registry,Principal
from managed_control.operator_tokens import OperatorTokens

class FreshLabTests(unittest.TestCase):
    def test_private_lab_setup_and_prevent_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            base=Path(folder)/'lab'
            result=create_lab(str(base),'Aegis Test','owner@lab')
            self.assertTrue(result['operator_token'].startswith('ao1.'))
            self.assertEqual(base.stat().st_mode&0o777,0o700)
            self.assertEqual((base/'tls-key.pem').stat().st_mode&0o777,0o600)
            registry=Registry(result['database'])
            try:
                actor=OperatorTokens(registry).authenticate(result['operator_token'])
                self.assertEqual(actor.tenant_id,result['tenant_id'])
                self.assertEqual(actor.subject,'owner@lab')
            finally:registry.close()
            with self.assertRaises(ControlError):create_lab(str(base),'Again','owner')
            self.assertTrue((base/'control.sqlite').exists())

if __name__=='__main__':unittest.main()
