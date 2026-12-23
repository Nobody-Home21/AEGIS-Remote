"""Build an unsigned x64 evaluation from the exact runtime and wheel inventory."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

project = Path(__file__).resolve().parents[1]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory(folder):
    return {
        p.relative_to(folder).as_posix(): sha(p)
        for p in sorted(folder.rglob("*"))
        if p.is_file() and not p.is_symlink()
    }


def copy_runtime(src, dst):
    for name in (
        "DLLs",
        "Lib",
        "tcl",
        "LICENSE.txt",
        "python.exe",
        "pythonw.exe",
        "python312.dll",
        "python3.dll",
        "vcruntime140.dll",
        "vcruntime140_1.dll",
    ):
        path = src / name
        if path.is_dir():
            shutil.copytree(
                path,
                dst / name,
                symlinks=True,
                ignore=shutil.ignore_patterns(
                    "__pycache__",
                    "*.pyc",
                    "*.pyo",
                    "site-packages",
                    "ensurepip",
                    "_test*",
                    "*_test.pyd",
                    "*.pdb",
                ),
            )
        else:
            shutil.copy2(path, dst / name)
    index = json.dumps(inventory(dst), sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(index).hexdigest()


def build(args):
    pins = json.loads((project / "installer" / "windows-inputs.json").read_text())
    if inventory(args.wheels) != pins["wheels"] or any(
        p.is_symlink() for p in args.wheels.rglob("*")
    ):
        raise SystemExit("Wheel directory differs from the Windows lock file")
    if args.output.exists():
        raise SystemExit("Choose a new output filename")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as parent:
        root = Path(parent)
        stage = root / "app"
        if copy_runtime(args.runtime, stage / "runtime") != pins["runtime_sha256"]:
            raise SystemExit(
                "The supplied Windows runtime differs from the locked input"
            )
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-m",
                "pip",
                "install",
                "--isolated",
                "--no-index",
                "--no-compile",
                "--no-deps",
                "--target",
                str(stage / "vendor"),
                "--find-links",
                str(args.wheels.resolve()),
                "--platform",
                "win_amd64",
                "--python-version",
                "312",
                "--implementation",
                "cp",
                "--abi",
                "cp312",
                "--only-binary=:all:",
                "-r",
                str(project / "assist" / "requirements.txt"),
            ],
            check=True,
        )
        for name in ["Scripts", "bin"]:
            scripts = stage / "vendor" / name
            if scripts.exists():
                shutil.rmtree(scripts)
        shutil.copytree(
            project / "assist",
            stage / "assist",
            ignore=shutil.ignore_patterns(
                "*.pyc", "__pycache__", "offline.py", "bootstrap.py"
            ),
        )
        shutil.copy2(project / "assist" / "offline.py", stage / "offline.py")
        shutil.copy2(project / "docs" / "M67-OPERATIONS.md", stage / "OPERATIONS.md")
        shutil.copy2(
            project / "M67_RELEASE_GATES.json", stage / "M67_RELEASE_GATES.json"
        )
        shutil.copy2(
            project / "crates" / "aegis-ui" / "assets" / "aegis.ico",
            stage / "aegis.ico",
        )
        for cmd, action in [("Start-AEGIS", ""), ("Start-Desktop-Host", "host ")]:
            command = (
                '@echo off\r\nsetlocal\r\n"%~dp0runtime\\python.exe" -I -B -S "%~dp0offline.py" '
                + action
                + "%*\r\nexit /b %errorlevel%\r\n"
            )
            (stage / (cmd + ".cmd")).write_bytes(command.encode("ascii"))
        files = inventory(stage)
        (stage / "SHA256.json").write_text(
            json.dumps(files, sort_keys=True, indent=2) + "\n", encoding="utf8"
        )
        entries = sorted(stage.rglob("*"), key=lambda q: len(q.parts), reverse=True)
        deletes = []
        for item in entries:
            rel = item.relative_to(stage).as_posix().replace("/", "\\")
            if (
                item.is_symlink()
                or len(rel) > 140
                or any(ch in rel for ch in '$"\n\r*:?#')
            ):
                raise SystemExit("Invalid installer input " + rel)
            if item.suffix.lower() in (".pfx", ".key", ".pem", ".p12"):
                raise SystemExit("Unexpected key or certificate " + rel)
            command = "RMDir" if item.is_dir() else "Delete"
            deletes.append(f'  {command} "$INSTDIR\\{rel}"')
        (root / "RemoveFiles.nsh").write_text(
            "\n".join(deletes) + "\n", encoding="utf-8-sig"
        )
        installer = root / "Assist.exe"
        prefix = "/" if os.name == "nt" else "-"
        subprocess.run(
            [
                args.nsis,
                prefix + "WX",
                prefix + "V3",
                prefix + "DSTAGE=" + str(stage),
                prefix + "DREMOVE_INCLUDE=" + str(root / "RemoveFiles.nsh"),
                prefix + "DOUTPUT_EXE=" + str(installer),
                str(project / "installer" / "Assist-Offline.nsi"),
            ],
            check=True,
        )
        if args.sevenzip:
            extract = root / "extracted"
            subprocess.run(
                [args.sevenzip, "x", "-o" + str(extract), str(installer)], check=True
            )
            for item in entries:
                if item.is_file() and sha(item) != sha(
                    extract / item.relative_to(stage)
                ):
                    raise SystemExit("Incorrect packaged file " + str(item))
            print("Compared", len(files) + 1, "files in the extracted NSIS payload")
        installer.rename(args.output)
        print(args.output, sha(args.output))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--wheels", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--nsis", default="makensis")
    parser.add_argument("--sevenzip")
    args = parser.parse_args()
    args.output = args.output.resolve()
    build(args)
