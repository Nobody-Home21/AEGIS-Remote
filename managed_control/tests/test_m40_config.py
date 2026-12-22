"""Configuration-file and secret-handling regressions."""
import json
from pathlib import Path
import tempfile
import unittest
from managed_control.m40_config import read_deployment,redact_after_success
from managed_control.registry import ControlError,Registry,Principal

class ConfigLabTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.root.chmod(0o700)
        self.reg=Registry();self.addCleanup(self.reg.close)
        tenant=self.reg.create_tenant('PilotLab','owner')
        token=self.reg.issue_key(Principal(tenant,'owner'))
        (self.root/'ca.pem').write_text('test certificate')
        self.config=self.root/'config.json'
        self.data={'schema':40,'edition':'host','alias':'Host01','endpoint':'https://127.0.0.1:9445',
                   'ca_cert':str(self.root/'ca.pem'),'identity_dir':str(self.root/'id'),'enrollment_token':token}
        self.save()
    def save(self):
        self.config.write_text(json.dumps(self.data));self.config.chmod(0o600)
    def test_valid_and_redacts_secret_after_success(self):
        self.assertEqual(read_deployment(str(self.config))['edition'],'host')
        redact_after_success(str(self.config))
        self.assertNotIn('enrollment_token',self.config.read_text())
        self.assertEqual(self.config.stat().st_mode & 0o777,0o600)
    def test_reject_public_endpoint(self):
        self.data['endpoint']='https://aegis.securegatewaylabs.com';self.save()
        with self.assertRaises(ControlError):read_deployment(str(self.config))
    def test_reject_world_readable_and_symlink_and_duplicate(self):
        self.config.chmod(0o644)
        with self.assertRaises(ControlError):read_deployment(str(self.config))
        self.save()
        link=self.root/'linked.json';link.symlink_to(self.config)
        with self.assertRaises(ControlError):read_deployment(str(link))
        self.config.write_text(self.config.read_text()[:-1]+',"schema":40}')
        with self.assertRaises(ControlError):read_deployment(str(self.config))

if __name__=='__main__':unittest.main()
