import tempfile
from pathlib import Path
import unittest
from managed_control.full_password_store import FullPasswordVault
from managed_control.registry import ControlError
class FullVaultTests(unittest.TestCase):
    def test_full_password_persists_across_vault_reopen_and_revokes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'machine'
            first=FullPasswordVault(str(root))
            with self.assertRaises(ControlError):first.set_password('short')
            first.set_password('A-long-custom-Password1234!')
            self.assertFalse(first.verify_local('bad'))
            next=FullPasswordVault(str(root))
            self.assertTrue(next.verify_local('A-long-custom-Password1234!'))
            self.assertNotIn('A-long-custom-Password1234!',(root/'full-unattended-verifier.dat').read_text())
            self.assertEqual((root/'full-unattended-verifier.dat').stat().st_mode&0o777,0o600)
            next.disable()
            with self.assertRaises(ControlError):next.verify_local('A-long-custom-Password1234!')
if __name__=='__main__':unittest.main()
