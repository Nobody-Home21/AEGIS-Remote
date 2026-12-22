"""M20 current installer contracts replacing retired M7-M19 bundled-MSI/NSIS assertions.

These are SOURCE contracts only. Native NSIS /WX and real Windows VM acceptance
are mandatory and are not inferred from passing these Python tests.
"""
from pathlib import Path
import re
import tomllib


def assert_nsis_contract(root: Path, case: str = 'complete') -> None:
    nsi = (root/'installer/AEGIS-Engineering-Setup.nsi').read_text()
    builder = (root/'installer/Build-Editions.ps1').read_text()
    wrapper = (root/'installer/Build-Windows.ps1').read_text()
    smoke = (root/'installer/Test-NSIS-OnWindows.ps1').read_text()
    preflight = (root/'installer/Test-NSIS-Compiler.ps1').read_text()
    ci = (root/'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text()
    ui = (root/'crates/aegis-ui/src/lib.rs').read_text()

    if case in ('complete','version'):
        version=tomllib.loads((root/'Cargo.toml').read_text())['workspace']['package']['version']
        assert version == '3.6.0'
        assert version in nsi and version in builder
        assert version in (root/'crates/aegis-common/src/lib.rs').read_text()
    if case in ('complete','backend','builder'):
        assert 'Build-Editions.ps1' in wrapper
        assert "[ValidateSet('All','Full','Host','QuickSupport')]" in wrapper
        assert 'cargo.exe build' not in wrapper  # compilation delegated to builder
        assert 'cargo.exe @args' in builder
        assert 'if ($PackageOnly)' in builder
        assert 'cargo.exe generate-lockfile' in builder
        assert 'Test-WindowsPE' in builder
        assert 'Get-FileHash' in builder and 'Source/staged SHA-256 mismatch' in builder
        assert 'makensis.exe' in builder
        assert "'/WX'" in builder
        assert '& wix.exe' not in builder
        assert not list((root/'installer').glob('*.wxs'))
    if case in ('complete','service'):
        for x in ('RequestExecutionLevel admin','${RunningX64}', 'SetRegView 64',
                  'sc.exe" create AegisRemoteService', 'NT AUTHORITY\\LocalService',
                  'start= auto', 'failure AegisRemoteService',
                  'restart/15000/restart/15000/restart/15000'):
            assert x in nsi,x
    if case in ('complete','security','policy'):
        assert 'if ($Production)' in builder
        assert 'NO-GO: commercial remote access' in builder
        assert 'production_approved=$false' in builder
        assert 'Call RequireServiceAbsent' in nsi
        assert 'ReadRegStr $0 HKLM "Software\\AEGISRemote" "ActiveEdition"' in nsi
        assert 'IfFileExists "$INSTDIR\\*.*" refuseDestination destinationClear' in nsi
        # M25 only permits a foreground one-time LAN invitation with fingerprint,
        # secret and explicit opt-in. The installer still blocks production mode.
        assert 'Remote sessions disabled' in ui
        assert 'Connect with host consent' in ui
        assert 'lan_fingerprint_confirmed' in ui
        assert 'pairing_secret(&self.lan_code_input).is_ok()' in ui
        assert 'allow_attended_lan' in ui
    if case in ('complete','lifecycle','smoke'):
        for x in ('Function WaitServiceGone','Function un.WaitServiceGone',
                  'Call un.WaitServiceGone','Call RollbackOwnedService',
                  'DeleteRegKey HKLM "Software\\AEGISRemote"'):
            assert x in nsi,x
        assert '-ConfirmDisposableVm' in smoke
        assert 'Win32_Service' in smoke
        assert '127.0.0.1:34918/healthz' in smoke
        assert 'result.json' in smoke
        assert "[ValidateSet('Full','Host')]" in smoke
    if case in ('complete','payload'):
        assert 'File "${BUILD_DIR}\\aegis-service.exe"' in nsi
        assert 'File "${BUILD_DIR}\\aegis-tray.exe"' in nsi
        assert 'File "${BUILD_DIR}\\${MAIN_EXE}"' in nsi
        assert '!define MAIN_EXE "aegis-remote.exe"' in nsi
        assert '!define MAIN_EXE "aegis-host.exe"' in nsi
        assert 'File "${BUILD_DIR}\\aegis-quicksupport.exe"' not in nsi
        assert 'Compress-Archive' in builder
        assert "@('aegis-quicksupport.exe')" in builder
        assert 'aegis-viewer-lab.exe' not in nsi
        assert 'aegis-coordinator.exe' not in nsi
    if case in ('complete','tray'):
        assert 'AEGISRemoteTray' in nsi
        assert 'aegis-tray.exe' in nsi
        assert 'probe_service()' in (root/'crates/aegis-tray/src/main.rs').read_text()
    if case in ('complete','ci'):
        for x in ('rust-windows-nsis', 'cargo check --keep-going --locked',
                  'cargo clippy --keep-going --locked', 'cargo build --locked --release',
                  'choco install nsis', 'Test-NSIS-OnWindows.ps1',
                  '-ConfirmDisposableVm','actions/upload-artifact@v4',
                  'dist/M25-Engineering-Editions/Full/', 'dist/M25-Engineering-Editions/Host/', 'dist/M25-Engineering-Editions/QuickSupport/'):
            assert x in ci,x
    if case in ('complete','signing'):
        assert 'signtool.exe sign' in builder
        assert 'signtool.exe verify' in builder
        assert "if ($SignThumbprint)" in builder
    if case in ('complete','backend','security','payload'):
        assert '!ifdef AEGIS_FULL' in nsi and '!ifdef AEGIS_HOST' in nsi
        assert 'mutually exclusive installer editions' in nsi
        assert 'MUI_LANGUAGE "English"' in nsi
        fields=re.findall(r'(?m)^VIAddVersionKey\s+/LANG=1033 ',nsi)
        assert len(fields)==8, 'all NSIS version fields must use English 1033'
        assert 'LegalCopyright' in nsi
        assert "foreach ($edition in @('Full','Host'))" in preflight
        assert "'/WX'" in preflight
