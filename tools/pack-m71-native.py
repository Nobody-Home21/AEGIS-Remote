"""Assemble the unsigned GNU x64 native kits from a trusted, tested build on Linux."""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

project = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dump(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf8")


def copy(src, dest):
    require(
        src.is_file() and not src.is_symlink() and not dest.exists(),
        f"Invalid input or destination for {src.name}",
    )
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    dest.chmod(0o755 if src.stat().st_mode & 0o111 or src.suffix == ".sh" else 0o644)
    return dest


def members(root):
    return [p for p in sorted(root.rglob("*")) if p.is_file()]


def inventory(root, name="SHA256SUMS.txt"):
    files = members(root)
    require(
        len({p.relative_to(root).as_posix().casefold() for p in files}) == len(files),
        "Case-insensitive path collision",
    )
    (root / name).write_text(
        "".join(f"{sha(p)}  {p.relative_to(root).as_posix()}\n" for p in files),
        encoding="utf8",
    )


def notices(root):
    meta = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--offline", "--locked", "--format-version", "1"],
            cwd=project,
        )
    )
    packages = [p for p in meta["packages"] if p["source"]]
    require(len(packages) == 508, "Unexpected registry component count")
    subprocess.run(
        [
            sys.executable,
            "-B",
            str(project / "quality/locked_inventory.py"),
            str(root / "Cargo-components.json"),
        ],
        cwd=project,
        check=True,
    )
    with (root / "ThirdPartyNotices.txt").open("x", encoding="utf8") as out:
        out.write(
            "AEGIS M71 | Cargo.lock dependency notices\n\nThe inventory covers build, test and platform dependencies. Each entry includes the license declared by its package and the available root-level notice files. Redistribution review is pending.\n"
        )
        for p in sorted(packages, key=lambda x: (x["name"], x["version"])):
            out.write(f"\n\n=== {p['name']} {p['version']} ===\n{p['license']}\n")
            for f in sorted(Path(p["manifest_path"]).parent.iterdir()):
                if (
                    f.name.upper().startswith(
                        ("LICENSE", "LICENCE", "COPYRIGHT", "NOTICE", "COPYING")
                    )
                    and f.is_file()
                    and not f.is_symlink()
                    and f.stat().st_size < 500000
                ):
                    data = f.read_bytes()
                    if b"\x00" not in data:
                        out.write(
                            "\n" + f.name + "\n" + data.decode("utf8", "replace") + "\n"
                        )


def windows(kit, args):
    src = kit / "Source"
    for name in list(
        json.loads((project / "SOURCE_MANIFEST.json").read_bytes())["files"]
    ) + ["SOURCE_MANIFEST.json"]:
        copy(project / name, src / name)
    win = kit / "Windows"
    launcher = copy(
        args.windows / "aegis-start.exe", kit / "Start-AEGIS.exe"
    ).read_bytes()
    copy(project / "installer" / "New-PersonalSetup.ps1", kit / "New-PersonalSetup.ps1")
    capture = "Capture-UI-Visual-Acceptance.ps1"
    copy(project / "installer" / capture, kit / "Verification" / capture)
    for edition in ("Full", "Host"):
        path = copy(
            args.setups / f"AEGIS-M71-{edition}-Setup.exe",
            win / edition / f"AEGIS{edition}-3.6.0-Engineering-Setup.exe",
        )
        require(
            sha(path).encode() in launcher, f"Launcher digest missing for {edition}"
        )
    portable = copy(
        args.windows / "aegis-quicksupport.exe",
        win / "QuickSupport/AEGISQuickSupport-3.6.0.exe",
    )
    require(
        sha(portable).encode() in launcher, "Launcher digest missing for Quick Support"
    )
    with zipfile.ZipFile(
        portable.with_name(portable.stem + "-Portable.zip"), "x", zipfile.ZIP_DEFLATED
    ) as f:
        f.write(portable, portable.name)
    products = [
        {"path": p.relative_to(win).as_posix(), "sha256": sha(p)} for p in members(win)
    ]
    dump(
        win / "M25-Edition-Build-Evidence.json",
        {
            "schema": "aegis-m25-editions-engineering-v1",
            "editions": ["Full", "Host", "QuickSupport"],
            "production_approved": False,
            "signed": False,
            "secure_candidate": False,
            "products": products,
        },
    )
    for name in ("Check-This-PC.cmd", "Check-This-PC.ps1", "Verify-Package.ps1"):
        copy(project / "tools" / name, kit / name)
    for name, relative in (
        ("TRIAL.html", "Verification/Windows-trial.html"),
        ("SCREEN.html", "Verification/Display-check.html"),
        ("START.html", "START-HERE.html"),
        ("PILOT.md", "Windows/PILOT.md"),
        ("ACCESS.md", "Windows/ACCESS.md"),
    ):
        copy(project / "docs" / ("M36-" + name), kit / relative)
    return """# AEGIS M71 for Windows x64

**Unsigned engineering evaluation.** These applications were cross-built on Linux. Windows installation, capture and two-machine acceptance are pending. Compare the ZIP hash before extracting to a short private path on a clean lab machine. Run `pwsh -NoProfile -File .\\Check-This-PC.ps1 -VerifyOnly` with PowerShell 7.2 or newer for file checks. Use `Check-This-PC.cmd` on Windows for the local test. Keep endpoint protections enabled.

For account sign-in go to docs/M71-TEAM.md. Open Full → Settings → Account or Host overview → Managed Hub. For invitations or personal passwords, start with docs/M71-ACCESS.md. Use Full as helper. The receiving PC can run Host or Full. For managed enrollment, use Full on the technician PC and Host on the target PC.\n\nFor the attended test, read START-HERE.html and Windows/PILOT.md. Keep the entire folder together when using Start-AEGIS.exe. Install Full on the helper PC. Use portable Quick Support on the other PC for a view-only LAN trial. Full and Host are mutually exclusive on each PC. Save reports outside the extracted directory. Source contains the matching full project. The separate Assist installer provides the Python hub and browser practice workflow.
"""


def linux(kit):
    for name in ("setup.sh", "setup.py", "recovery.py", "traffic.py", "configure-cloudflare.py", "aegis-team.service", "country-access.sh"):
        target = copy(project / "deploy/team-linux" / name, kit / name)
        target.chmod(0o755 if name.endswith(".sh") else 0o644)
    service = kit / "Service"
    for name in ["aegis-hub", "aegis-link"]:
        copy(kit / "Hub" / name, service / "bin" / name).chmod(0o755)
    for name in ["codec.js", "codec_bg.wasm"]:
        copy(kit / "Web" / name, service / "web" / name)
    for name in (
        "provision.py",
        "install.py",
        "provision.sh",
        "install.sh",
        "check.sh",
        "disable.sh",
        "aegis-web.service",
    ):
        copy(project / "deploy/web-linux" / name, service / name)
    inventory(service, "SHA256SUMS")
    return """# AEGIS M71 native Linux x64 hub

**Unsigned engineering evaluation.** Use a private lab with x86-64 Linux, glibc 2.38 or newer, libgcc and libm. Check the external download digest and extract to a private directory. Run `sha256sum --strict --quiet -c SHA256SUMS.txt` there. The glibc version is available from `getconf GNU_LIBC_VERSION`.

Back up an existing installation and run `sudo ./setup.sh --upgrade` from this folder for M71. For a fresh installation run `sudo ./setup.sh` to install the Hub, team console and remote desk together. See docs/M71-TEAM.md for prerequisites, HTTPS options, testing, recovery and the PC sign-in flow. Use one origin and one database for accounts. Follow docs/M71-COUNTRY-ACCESS.md to import IP2Location DB1 data with country-access.sh.

See docs/M71-ACCESS.md for one-time Windows or Linux native invitations. Hub contains the foreground executables. Service contains a separate fresh-install path for the private technician web service. Use the unprivileged staging rehearsal in docs/M71-HUB.md first. Keep the issuing authority offline. No identities, private keys or test data are included. The separate Linux Assist kit supplies the foreground X11 desktop host and Python administration console.
"""


def prepare(kit, args, common, win):
    kit.mkdir()
    for name in ["aegis-hub", "aegis-link"]:
        exe = name + (".exe" if win else "")
        path = copy((args.windows if win else args.linux) / exe, kit / "Hub" / exe)
        if not win:
            path.chmod(0o755)
    data = (kit / "Hub" / ("aegis-hub.exe" if win else "aegis-hub")).read_bytes()
    for name in [
        "codec.js",
        "codec_bg.wasm",
        "index.html",
        "pkg/aegis_web.js",
        "pkg/aegis_web_bg.wasm",
        "pkg/aegis_web.d.ts",
        "pkg/aegis_web_bg.wasm.d.ts",
    ]:
        path = copy(args.web / name, kit / "Web" / name)
        if name in ("codec.js", "codec_bg.wasm"):
            require(sha(path).encode() in data, "Mismatched browser codec")
    for name in ("Cargo-components.json", "ThirdPartyNotices.txt"):
        copy(common / name, kit / name)
    for name in (
        "M71_RELEASE_GATES.json",
        "M71-VERIFICATION.md",
        "docs/M71-PILOT.md",
        "docs/M71-PORTAL.md",
        "docs/M71-OPERATIONS.md",
        "docs/M71-HUB.md",
        "docs/M71-ACCESS.md",
        "docs/M71-TEAM.md",
        "docs/M71-COUNTRY-ACCESS.md",
        "docs/M71-FEATURE-COVERAGE.md",
    ):
        copy(project / name, kit / name)
    copy(project / "installer/License.rtf", kit / "Engineering-Terms.rtf")
    copy(project / "assist/web/OFL.txt", kit / "Inter-OFL.txt")
    copy(project / "assist/web/PDFJS-LICENSE.txt", kit / "PDFJS-LICENSE.txt")
    copy(project / "installer/Test-AegisPortal.ps1", kit / "Test-AegisPortal.ps1")
    readme = windows(kit, args) if win else linux(kit)
    (kit / "README.md").write_text(
        readme
        + """
## Hub and browser

Read docs/M71-PILOT.md first. See docs/M71-TEAM.md for accounts. Use docs/M71-HUB.md for certificate enrollment and docs/M71-OPERATIONS.md for Assist pairing. Keep the Web directory with the matching hub. Choose one listener per address. The foreground `serve-assist` workflow serves both roles at `/assist/`. The `serve-web` workflow serves the technician at `/web/`. The account listener needs only the server certificate and provides its own member and device administration. The Assist journal is separate. See M71-VERIFICATION.md before starting any test.
""",
        encoding="utf8",
    )
    dump(
        kit / "Verification/Build.json",
        {
            "distribution": "AEGIS M71 engineering",
            "production_approved": False,
            "signed": False,
            "compiler": "x86_64-pc-windows-gnu" if win else "x86_64-unknown-linux-gnu",
            "source_manifest_sha256": sha(project / "SOURCE_MANIFEST.json"),
            "cargo_lock_sha256": sha(project / "Cargo.lock"),
        },
    )
    inventory(kit)


def tidy(info):
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("windows", "linux", "web", "setups", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    require(sys.platform == "linux", "Use the qualified Linux builder")
    require(
        not args.output.exists() and args.output.parent.is_dir(),
        "Use a new directory under an existing parent",
    )
    subprocess.run(
        [sys.executable, "-B", str(project / "tools/verify_m71.py")], check=True
    )
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        root = Path(tmp)
        dest = root / "artifacts"
        dest.mkdir()
        notices(root)
        win = root / "AEGIS-M71-Win"
        lin = root / "AEGIS-M71-Native-Linux-x64"
        prepare(win, args, root, True)
        prepare(lin, args, root, False)
        subprocess.run(
            [
                "pwsh",
                "-NoProfile",
                "-File",
                str(win / "Check-This-PC.ps1"),
                "-VerifyOnly",
            ],
            check=True,
        )
        subprocess.run(
            ["sha256sum", "--strict", "--quiet", "-c", "SHA256SUMS.txt"],
            cwd=lin,
            check=True,
        )
        with zipfile.ZipFile(
            dest / "AEGIS-M71-Native-Windows-x64.zip", "x", zipfile.ZIP_DEFLATED
        ) as z:
            for f in members(win):
                z.write(f, f.relative_to(root).as_posix())
        with tarfile.open(
            dest / (lin.name + ".tar.gz"), "x:gz", compresslevel=6
        ) as tar:
            tar.add(lin, arcname=lin.name, filter=tidy)
        dest.rename(args.output)


if __name__ == "__main__":
    main()
