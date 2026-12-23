"""M36 source contracts. Native Windows acceptance is separate."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def test_metadata_checks_survive_windows_and_unix_line_endings():
    nsi = read("installer/AEGIS-Engineering-Setup.nsi")
    script = read("installer/Test-NSIS-Compiler.ps1")
    pattern = re.search(r"Matches\(\$source, '([^']+)'\)", script).group(1)
    for newline in ("\r\n", "\n"):
        assert len(re.findall(pattern, nsi.replace("\n", newline))) == 8
    assert '"FileVersion" "3.6.0.67"' in nsi
    assert "FileVersion -ne '3.6.0.67'" in script
    assert "FILEVERSION 3,6,0,67" in read("crates/aegis-ui/build.rs")
    assert "AEGIS ${PRODUCT_EDITION} M67 remote support - engineering build" in nsi
    assert "AEGIS $edition M67 remote support - engineering build" in script


def test_service_probe_precedes_shortcuts_and_failure_rolls_back():
    nsi = read("installer/AEGIS-Engineering-Setup.nsi")
    start = nsi.index("start AegisRemoteService")
    probe = nsi.index("--verify-ready")
    failure = nsi.index("readinessFailed:")
    success = nsi.index("readinessOk:")
    assert start < probe < failure < success < nsi.index("CreateShortcut")
    assert 'StrCmp $ScResult "0" readinessOk readinessFailed' in nsi[probe:failure]
    assert "Call RollbackOwnedService" in nsi[failure:success]
    assert "Call InstallFailure" in nsi[failure:success]


def test_check_transport_has_no_real_desktop_backend():
    probe = read("crates/aegis-attended/src/probe.rs")
    assert "TcpListener::bind((Ipv4Addr::LOCALHOST, 0))" in probe
    assert "Consent::ViewOnly" in probe
    assert "NoInput," in probe and "SyntheticDesktop," in probe
    assert "totals.input_commands != 0" in probe
    assert "WindowsDesktop" not in probe and "SendInput" not in probe


def test_windows_tests_require_a_bounded_transport_check():
    for name in ("Test-NSIS-OnWindows.ps1", "Test-M21-PortableQuickSupport.ps1"):
        script = read("installer/" + name)
        assert script.index("if (-not $ConfirmDisposableVm)") < script.index("--check-transport")
        assert "WaitForExit(30000)" in script
        assert script.index("$check.ExitCode -ne 0") < script.index("local_transport = 'PASS'")
