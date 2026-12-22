"""NSIS release hardening contracts; must also pass REAL Windows acceptance.

No mocked MSI/WiX compiler claims. These tests protect the new packaging
control flow and prevent reintroduction of the prior Cargo.lock defect.
"""
from pathlib import Path
import re
import tomllib

R = Path(__file__).resolve().parents[2]
B = (R / 'installer/Build-NSIS.ps1').read_text()
W = (R / 'installer/Build-Windows.ps1').read_text()
N = (R / 'installer/AEGIS-Engineering-Setup.nsi').read_text()
S = (R / 'installer/Test-NSIS-OnWindows.ps1').read_text()
CI = (R / '.github/workflows/windows-engineering.yml').read_text()


def test_no_wix_sources_or_active_build_commands():
    assert not list((R / 'installer').glob('*.wxs'))
    assert not (R / 'installer/Test-InstallerOnWindows.ps1').exists()
    assert not (R / 'installer/Install-HostOnly.ps1').exists()
    assert "Build-NSIS.ps1" in W
    assert 'WixVersion' not in W and 'InstallerBackend' not in W
    assert '& wix.exe' not in B and '& wix.exe' not in W
    assert 'dotnet tool install --global wix' not in CI.lower()


def test_packageonly_has_no_cargo_or_lock_prerequisite():
    package_start = B.index('if ($PackageOnly) {')
    fullbuild = B.index('} else {\n    if ($BinaryDirectory -or $ExistingBuildRoot)')
    package = B[package_start:fullbuild]
    assert 'Cargo.lock required' not in package
    assert 'cargo.exe' not in package
    assert 'No lockfile requirement here' in package
    assert 'if (-not (Test-Path -LiteralPath $lock' in B[fullbuild:]
    assert '-ExistingBuildRoot' in W
    assert 'Multiple prior M19 builds found. Refusing ambiguous selection' in package


def test_compiler_preflight_is_prior_to_any_cargo_or_output_overwrite():
    assert B.index('$MakeNsisPath = Find-NSISCompiler') < B.index('if ($PackageOnly) {')
    assert B.index('if ($PackageOnly) {') < B.index('cargo.exe build --release')
    assert B.index('Test-WindowsPE (Join-Path $binDir $name)') < B.index('[System.IO.File]::Replace($pending, $setup, $backup)')
    assert B.index('Staging checksum mismatch') < B.index('[System.IO.File]::Replace($pending, $setup, $backup)')


def test_only_expected_x64_executables_pass_application_preflight():
    for token in ['0x5a4d','0x3c','0x00004550','0x8664','0x014c']:
        assert token in B
    assert 'Test-WindowsPE (Join-Path $binDir $name)' in B
    assert 'Test-WindowsPE $pending -AllowX86' in B
    assert B.count("'aegis-service.exe'") >= 1


def test_nsis_no_path_with_spaces_command_line_macros():
    assert "'/DBUILD_DIR=.nsis-stage'" in B
    assert "'/DOUTPUT_EXE=..\\dist\\AEGISRemote-3.6.0-Engineering-NSIS-Setup.pending.exe'" in B
    assert 'Push-Location $PSScriptRoot' in B
    assert 'File "${BUILD_DIR}\\aegis-service.exe"' in N


def test_previous_package_survives_compiler_and_signing_failure():
    assert '.pending.exe' in B
    assert 'existing installer preserved' in B
    assert B.index("signtool.exe verify /pa /all $pending") < B.index('[System.IO.File]::Replace($pending, $setup, $backup)')
    assert 'finally {' in B
    assert 'Remove-Item -LiteralPath $stage -Recurse -Force' in B


def test_fail_closed_production_and_signed_engineering_label():
    assert "if ($Production) {" in B
    assert 'Production distribution is BLOCKED' in B
    assert 'production_ready=$false' in B
    assert 'NSIS_ENGINEERING_BUILD_EVIDENCE.json' in B
    assert 'signtool.exe verify /pa /all' in B


def test_nsis_stops_unsafe_reinstall_before_any_copy():
    assert 'Function .onInit' in N and 'Call RequireServiceAbsent' in N
    assert 'IfFileExists "$INSTDIR\\*.*" refuseDestination destinationClear' in N
    assert 'NEVER delete a third-party service' in N
    assert N.index('Call RequireServiceAbsent\n    ; Refuse ANY nonempty target folder') < N.index('SetOutPath "$INSTDIR"')


def test_nsis_failure_paths_preserve_admin_recovery():
    for label in ['copyFailed:','createFailed:','recoveryFailed:','startupFailed:', 'unDeleteFailed:', 'unFilesFailed:']:
        assert label in N
    assert N.index('WriteUninstaller "$INSTDIR\\Uninstall-AEGIS.exe"') < N.index('sc.exe" create AegisRemoteService')
    assert N.count('Call RollbackOwnedService') >= 2
    assert 'Function un.WaitServiceGone' in N
    assert 'Call un.WaitServiceGone' in N
    assert 'SetErrorLevel 2' in N and '/SD IDOK' in N


def test_nsis_payload_has_no_lab_control_executables():
    payload = set(re.findall(r'File "\$\{BUILD_DIR\}\\([\w-]+\.exe)"', N))
    assert payload == {'aegis-service.exe','aegis-host.exe','aegis-tray.exe','aegis-remote.exe','aegis-quicksupport.exe'}
    for name in ['aegis-coordinator.exe','aegis-attended-lab.exe','aegis-viewer-lab.exe']:
        assert name not in N


def test_vm_acceptance_checks_failed_reinstall_without_touching_service():
    for marker in ('-ConfirmDisposableVm','Win32_Service','http://127.0.0.1:34918/healthz',
                   'no_overwrite','Unsafe overwrite','Get-FileHash','Uninstall-AEGIS.exe',
                   'result.json','production_ready=$false'):
        assert marker in S
    assert 'not (Get-Service -Name AegisRemoteService' in S
    assert 'HKLM:\\Software\\AEGISRemote' in S


def test_ci_compiles_and_executes_disposable_vm_lifecycle():
    assert 'rust-windows-nsis' in CI
    assert 'choco install nsis' in CI
    assert 'Build-Windows.ps1 -PackageOnly -Strict' in CI
    assert 'Test-NSIS-OnWindows.ps1' in CI
    assert '-ConfirmDisposableVm' in CI
    assert 'dist/*.exe' in CI
    assert 'dist/*.msi' not in CI
    assert 'Cargo.lock missing. Generate, review and commit' in CI


def test_version_is_consistent():
    version=tomllib.loads((R/'Cargo.toml').read_text())['workspace']['package']['version']
    assert version == '3.6.0'
    assert version in N and version in B


def test_nsis_syntax_structure_well_balanced():
    # Syntactic checks supplement, but never replace, executing makensis.
    assert N.count('FunctionEnd') == len(re.findall(r'(?m)^Function\s+', N))
    assert N.count('SectionEnd') == len(re.findall(r'(?m)^Section\s+', N))
    assert N.count('${If}') + N.count('${IfNot}') == N.count('${EndIf}')
    # All local goto labels occur exactly once within their containing routine.
    labels = re.findall(r'(?m)^([A-Za-z]\w*):\s*$',N)
    assert len(labels) == len(set(labels)), f'duplicate jump label(s): {labels}'


def test_legacy_gates_have_no_executable_wix_or_msi_paths():
    for milestone in range(11, 19):
        path = R / f'installer/Invoke-M{milestone}-EngineeringGates.ps1'
        content = path.read_text()
        assert 'wix.exe' not in content.lower(), str(path)
        assert 'Test-InstallerOnWindows.ps1' not in content, str(path)
        assert '-BuildInstallers' in content or '$BuildInstallers' in content
        assert 'installer/Build-Windows.ps1 (NSIS only)' in content

def test_installer_checks_uninstaller_and_registry_marker_writes():
    assert 'ClearErrors\n    WriteUninstaller "$INSTDIR\\Uninstall-AEGIS.exe"\n    IfErrors copyFailed' in N
    assert 'WriteRegStr HKLM "Software\\AEGISRemote" "InstallDir" "$INSTDIR"\n    IfErrors copyFailed' in N
    assert N.index('WriteUninstaller "$INSTDIR\\Uninstall-AEGIS.exe"') < N.index('sc.exe" create AegisRemoteService')
