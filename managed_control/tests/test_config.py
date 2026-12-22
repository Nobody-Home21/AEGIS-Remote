import json
import os
from pathlib import Path
import tempfile
import unittest
from managed_control.validate_config import validate_config
from managed_control import ControlError, Registry, Principal


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/'host.json'
        self.db=Registry()
        self.tenant=self.db.create_tenant('TenantA','oidc:owner')
        self.actor=Principal(self.tenant,'oidc:owner')
        self.group=self.db.create_group(self.actor,'Production')
        self.payload={'schema':2,'hub_url':'https://aegis.securegatewaylabs.com',
                      'tenant_id':self.tenant,'group_id':self.group,
                      'enrollment_key':self.db.issue_key(self.actor),
                      'edition':'host','auto_assign':True,'update_channel':'stable'}
        self.write(self.payload)

    def tearDown(self):
        self.db.close();self.tmp.cleanup()

    def write(self,item):
        self.path.write_text(json.dumps(item))
        self.path.chmod(0o600)

    def test_valid(self):
        self.assertEqual(validate_config(str(self.path))['edition'],'host')

    def test_rejects_insecure_mode(self):
        self.path.chmod(0o644)
        with self.assertRaises(ControlError):validate_config(str(self.path))

    def test_no_unknown_field(self):
        payload=dict(self.payload);payload['secret_sneak']='bad';self.write(payload)
        with self.assertRaises(ControlError):validate_config(str(self.path))

    def test_no_duplicate_keys(self):
        self.path.write_text(self.path.read_text()[:-1]+',"schema":2}')
        with self.assertRaises(ControlError):validate_config(str(self.path))

    def test_no_insecure_hub(self):
        payload=dict(self.payload);payload['hub_url']='http://aegis.securegatewaylabs.com';self.write(payload)
        with self.assertRaises(ControlError):validate_config(str(self.path))

    def test_rejects_placeholder(self):
        payload=dict(self.payload);payload['enrollment_key']='<TOKEN>';self.write(payload)
        with self.assertRaises(ControlError):validate_config(str(self.path))

    def test_never_accepts_link(self):
        other=self.path.with_suffix('.link')
        other.symlink_to(self.path)
        with self.assertRaises(ControlError):validate_config(str(other))

if __name__=='__main__':unittest.main()
