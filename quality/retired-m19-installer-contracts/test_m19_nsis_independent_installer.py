from pathlib import Path
import unittest
import re

ROOT = Path(__file__).resolve().parents[2]

class NsIsIndependentInstallerContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.nsi = (ROOT / 'installer' / 'AEGIS-Engineering-Setup.nsi').read_text()
        cls.ps = (ROOT / 'installer' / 'Build-NSIS.ps1').read_text()
        cls.smoke = (ROOT / 'installer' / 'Test-NSIS-OnWindows.ps1').read_text()

    def test_does_not_call_wix(self):
        self.assertNotRegex(self.ps, r'(?im)^\s*&\s*wix(?:\.exe)?\b')
        self.assertNotIn('WixToolset.', self.nsi)
        self.assertIn('makensis.exe', self.ps)

    def test_existing_service_and_install_refused(self):
        self.assertIn('sc.exe" query AegisRemoteService', self.nsi)
        self.assertIn('${If} $0 != 1060', self.nsi)
        self.assertIn('ReadRegStr $0 HKLM "Software\\AEGISRemote" "InstallDir"', self.nsi)

    def test_admin_64bit_and_localservice(self):
        for val in ['RequestExecutionLevel admin','${RunningX64}','SetRegView 64','LocalService','sc.exe" create AegisRemoteService']:
            self.assertIn(val, self.nsi)

    def test_sc_recovery_and_uninstall(self):
        for val in ['reset= 86400','restart/15000/restart/15000/restart/15000','sc.exe" delete AegisRemoteService', 'Uninstall-AEGIS.exe']:
            self.assertIn(val, self.nsi)

    def test_prod_explicitly_blocked(self):
        self.assertIn("if ($Production) {", self.ps)
        self.assertIn('Production distribution is BLOCKED:', self.ps)

    def test_nsi_only_non_lab_exes(self):
        self.assertEqual(sorted(set(re.findall(r'File "\$\{BUILD_DIR\}\\([^\"]+\.exe)"',self.nsi))),
                         sorted(['aegis-service.exe','aegis-host.exe','aegis-tray.exe','aegis-remote.exe','aegis-quicksupport.exe']))
        self.assertNotIn('aegis-attended-lab.exe',self.nsi)

    def test_packageonly_preflight(self):
        self.assertIn('if ($PackageOnly)',self.ps)
        self.assertIn('No lockfile requirement here',self.ps)
        self.assertIn('if (-not (Test-Path -LiteralPath $lock', self.ps)
        self.assertIn('.pending.exe',self.ps)
        self.assertIn('Get-FileHash',self.ps)

    def test_smoke_requires_explicit_vm(self):
        self.assertIn('-ConfirmDisposableVm', self.smoke)
        self.assertIn('http://127.0.0.1:34918/healthz',self.smoke)
        self.assertIn('Win32_Service',self.smoke)
        self.assertIn("$record.uninstall = 'PASS'",self.smoke)

if __name__ == '__main__': unittest.main()
