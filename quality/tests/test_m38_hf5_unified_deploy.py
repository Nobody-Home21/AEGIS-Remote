"""Guard the single-script Hub/Web deployment path against packaging regressions."""
from __future__ import annotations

import hashlib
import os
import pty
import tarfile
import time
import select
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
WIZARD = ROOT / "deploy/web-linux/AEGIS-Deploy.sh"
BUILD = ROOT / "deploy/web-linux/build.sh"
UNIT = ROOT / "deploy/web-linux/aegis-web.service"
DOC = ROOT / "docs/M38-HF5-UNIFIED-DEPLOYMENT.md"


def _kit(tmp_path: Path) -> Path:
    root = tmp_path / "compiled-kit"
    (root / "bin").mkdir(parents=True)
    (root / "web").mkdir()
    shutil.copy2(WIZARD, root / "AEGIS-Deploy.sh")
    for name in ["install.sh", "provision.sh", "install.py", "provision.py", "aegis-web.service"]:
        (root / name).write_text("# test fixture\n")
    for name in ["aegis-hub", "aegis-link"]:
        # A deliberately tiny, synthetic x86-64 ELF header, never executed.
        elf = bytearray(64)
        elf[:6] = b"\x7fELF\x02\x01"
        elf[18:20] = (62).to_bytes(2, "little")
        (root / "bin" / name).write_bytes(elf)
    (root / "web" / "codec.js").write_text("// placeholder for header checks only\n")
    (root / "web" / "codec_bg.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00")
    _rehash(root)
    return root


def _rehash(root: Path) -> None:
    rows = []
    for path in sorted(p for p in root.rglob("*") if p.is_file() and p.name != "SHA256SUMS"):
        rel = path.relative_to(root).as_posix()
        rows.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{rel}")
    (root / "SHA256SUMS").write_text("\n".join(rows) + "\n")


def _run(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", str(root / "AEGIS-Deploy.sh"), *args],
                          capture_output=True, text=True, timeout=12)


def test_packaged_installer_is_shipped_with_service_capability() -> None:
    assert WIZARD.exists() and DOC.exists()
    assert "AEGIS-Deploy.sh" in BUILD.read_text()
    assert "AEGIS-Deploy.sh" in (ROOT / "tools/verify_linux_kit.py").read_text()
    unit = UNIT.read_text()
    assert "CapabilityBoundingSet=CAP_NET_BIND_SERVICE" in unit
    assert "AmbientCapabilities=CAP_NET_BIND_SERVICE" in unit
    assert "User=aegis-web" in unit
    assert "NoNewPrivileges=yes" in unit


def test_installer_shell_parses() -> None:
    for script in (WIZARD, BUILD):
        subprocess.run(["bash", "-n", str(script)], check=True)


def test_installer_help_does_not_need_binaries() -> None:
    p = subprocess.run(["bash", str(WIZARD), "--help"],
                       capture_output=True, text=True, timeout=12)
    assert p.returncode == 0
    assert "--install" in p.stdout and "--fresh" in p.stdout


def test_valid_compiled_kit_passes_check(tmp_path: Path) -> None:
    root = _kit(tmp_path)
    p = _run(root, "--check")
    assert p.returncode == 0, p.stderr
    assert "PASS" in p.stdout


def test_tampered_compiled_file_fails_closed(tmp_path: Path) -> None:
    root = _kit(tmp_path)
    (root / "web/codec.js").write_text("// modified after checksum\n")
    p = _run(root, "--check")
    assert p.returncode != 0
    assert "integrity verification failed" in p.stderr


def test_modified_wasm_header_fails_after_inventory_refresh(tmp_path: Path) -> None:
    root = _kit(tmp_path)
    (root / "web/codec_bg.wasm").write_bytes(b"badWASM0")
    _rehash(root)
    p = _run(root, "--check")
    assert p.returncode != 0
    assert "Invalid WebAssembly" in p.stderr


def test_wrong_arch_elf_fails_after_inventory_refresh(tmp_path: Path) -> None:
    root = _kit(tmp_path)
    elf = bytearray((root / "bin/aegis-hub").read_bytes())
    elf[18:20] = (183).to_bytes(2, "little")  # AArch64, not x86-64.
    (root / "bin/aegis-hub").write_bytes(elf)
    _rehash(root)
    p = _run(root, "--check")
    assert p.returncode != 0
    assert "Invalid Linux x86-64 ELF" in p.stderr


def test_symlink_rejected_even_with_valid_inventory(tmp_path: Path) -> None:
    root = _kit(tmp_path)
    (root / "untracked-link").symlink_to(root / "web/codec.js")
    p = _run(root, "--check")
    assert p.returncode != 0
    assert "symbolic link" in p.stderr


def test_install_requires_root_and_never_modifies_system_for_unprivileged_user() -> None:
    # This verifies the guard as a source contract: CI may run as root.
    data = WIZARD.read_text()
    assert "require_root" in data and "check_new_install" in data
    assert "install_flow" in data
    assert "./install.sh" in data
    assert "./provision.sh" in data
    assert "0.0.0.0/0" in data  # specifically blocked for the optional UFW rule.
    assert "IMPORT_DIR" in data and "rm -rf" in data


def _interactive_check(standalone: Path, archive: Path) -> tuple[int, str]:
    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen(
            ["bash", str(standalone), "--check"],
            stdin=slave, stdout=slave, stderr=slave,
            start_new_session=True, close_fds=True,
        )
        os.close(slave)
        slave = -1
        os.write(master, (str(archive) + "\n").encode())
        data = bytearray()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try: data.extend(os.read(master, 65536))
                except OSError: break
            if proc.poll() is not None:break
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=2)
        return proc.returncode, data.decode(errors='replace')
    finally:
        if slave >= 0:os.close(slave)
        os.close(master)


def test_standalone_wizard_securely_extracts_compiled_tarball(tmp_path: Path) -> None:
    fixture = _kit(tmp_path)
    destination = tmp_path / 'standalone'
    destination.mkdir()
    script = destination / 'AEGIS-Deploy.sh'
    shutil.copy2(WIZARD, script)
    archive = destination / 'AEGIS-M38-Linux-x64.tar.gz'
    with tarfile.open(archive, 'w:gz') as fd:
        fd.add(fixture, arcname='AEGIS-M38-Linux-x64')
    code, output = _interactive_check(script, archive)
    assert code == 0, output
    assert 'safely extracted' in output and 'PASS' in output


def test_standalone_wizard_rejects_tar_traversal(tmp_path: Path) -> None:
    import io
    destination = tmp_path / 'standalone'
    destination.mkdir()
    script = destination / 'AEGIS-Deploy.sh'
    shutil.copy2(WIZARD, script)
    archive = destination / 'AEGIS-M38-Linux-x64.tar.gz'
    with tarfile.open(archive, 'w:gz') as fd:
        for i in range(10):
            name = '../../escape' if i == 5 else f'AEGIS-M38-Linux-x64/test{i}'
            data = b'x'
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            fd.addfile(info, io.BytesIO(data))
    code, output = _interactive_check(script, archive)
    assert code != 0
    assert 'Unsafe path/link/device' in output
    assert not (tmp_path / 'escape').exists()
