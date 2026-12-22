"""Cross-check the independently maintained Windows packaging and native launcher."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def test_launcher_and_isolated_kit_have_the_same_programs_in_pin_order():
    starter = read("crates/aegis-ui/src/bin/start.rs")
    script = read("installer/Build-Start.ps1")
    pin_targets = dict(re.findall(r"(AEGIS_[A-Z]+_SHA256) = '([^']+\.exe)'", script))
    pins = re.findall(r'option_env!\("(AEGIS_[A-Z]+_SHA256)"\)', starter)
    paths = re.findall(r'"((?:Full|Host|QuickSupport)/[^"]+\.exe)"',
                       read("crates/aegis-ui/src/welcome.rs"))
    assert len(set(pins)) == len(pin_targets) == len(paths) == 3
    assert [pin_targets[p] for p in pins] == paths
    assert script.index('Get-FileHash') < script.index('cargo.exe build') < script.index(
        "'--verify-only'") < script.index('[IO.Directory]::Move')
    assert all(path in read("tools/Verify-Package.ps1") for path in
               ["Start-AEGIS.exe", "START-HERE.html"])


def test_launcher_kit_exports_its_guide_and_uses_both_combined_builds():
    script = read("installer/Build-Start.ps1")
    wrapper = read("Build-Verified-Isolated.ps1")
    assert wrapper.index('installer/Build-Windows.ps1') < wrapper.index('installer/Build-Start.ps1')
    for mode in ["All", "Editions"]:
        rows = [line for line in wrapper.splitlines() if f"'{mode}'" in line and "@(" in line
                and "M25-Engineering-Editions" in line]
        assert len(rows) == 2 and all("M36-Start" in row for row in rows)
    guide = read("docs/M36-START.html")
    for dest in re.findall('href="([^"]+)"', guide):
        assert f"'{dest}'" in script or f"'{dest.split('/')[-1]}'" in script
    assert "Start-AEGIS.exe" in guide
    for asset in ["docs/M36-PILOT.md", "docs/M36-START.html",
                  "crates/aegis-ui/assets/inter/OFL.txt", "installer/License.rtf"]:
        assert (ROOT / asset).is_file()
        assert Path(asset).name in script
