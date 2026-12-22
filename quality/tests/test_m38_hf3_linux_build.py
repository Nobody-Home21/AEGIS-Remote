"""Windows/WSL2 Linux-build contract and malicious-artifact rejection tests.

Synthetic binaries verify distribution gates only; not compilation or runtime.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile

import pytest

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def fake_elf(machine=62):
    data = bytearray(128)
    data[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<H', data, 18, machine)
    return bytes(data)


def kit(archive, source_manifest, overrides=None, extra=None):
    mod = load('verify_linux_kit')
    contents = {x: b'test asset' for x in mod.REQUIRED - {'SHA256SUMS'}}
    contents['bin/aegis-hub'] = fake_elf()
    contents['bin/aegis-link'] = fake_elf()
    contents['web/codec_bg.wasm'] = b'\0asm\1\0\0\0'
    contents['web/codec.js'] = b'export function create() {}'
    contents['BUILD_EVIDENCE.json'] = json.dumps({
        'schema': 'aegis.m38.linux-x64-engineering.v1',
        'native_target': 'x86_64-unknown-linux-musl',
        'browser_target': 'wasm32-unknown-unknown',
        'cargo_locked': True,
        'production_ready': False,
        'source_manifest_sha256': hashlib.sha256(source_manifest.read_bytes()).hexdigest(),
    }).encode()
    contents.update(overrides or {})
    content_checksums = '\n'.join(f'{hashlib.sha256(body).hexdigest()}  ./{name}' for name,body in sorted(contents.items())) + '\n'
    contents['SHA256SUMS'] = content_checksums.encode()
    with tarfile.open(archive, 'w:gz') as tar:
        for name, data in sorted(contents.items()):
            info = tarfile.TarInfo(f'{mod.ROOT}/{name}')
            info.mode = 0o755 if name.startswith('bin/') or name.endswith('.sh') else 0o644
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        if extra:
            for info, body in extra:
                tar.addfile(info, io.BytesIO(body) if body else None)
    return mod


def test_linux_build_is_integrated_and_wsl_is_preflighted_before_windows_build():
    outer = (ROOT/'Build-Verified-Isolated.ps1').read_text()
    inner = (ROOT/'Build-All-Engineering.ps1').read_text()
    runner = (ROOT/'installer/Build-Linux.ps1').read_text()
    native = (ROOT/'deploy/web-linux/build.sh').read_text()
    for token in ("'Linux'", "'Linux-x64'", 'LinuxDistro', '-Preflight', 'verify_linux_kit.py'):
        assert token in outer
    assert 'installer/Build-Linux.ps1' in inner
    assert "'[5/5] Compile and package" in inner
    assert 'wsl.exe' in runner and 'wslpath' in runner and 'source.tar.gz' in runner
    assert 'Verify-Full-Product.ps1' in runner
    assert 'cargo fmt --all -- --check' in native
    assert 'cargo test --locked -p aegis-hub --all-targets' in native
    assert 'x86_64-unknown-linux-musl' in native and 'wasm32-unknown-unknown' in native
    assert 'CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc' in native
    assert 'hardened_artifact_gate.py' in native
    assert 'AEGIS_CODEC_JS_SHA256' in native and 'AEGIS_CODEC_WASM_SHA256' in native
    assert (ROOT/'Build-Linux.cmd').read_text().count('-Component Linux') == 1


def test_shell_syntax():
    paths = [ROOT/'deploy/web-linux'/n for n in ('build.sh','preflight.sh','build-wsl.sh')]
    subprocess.run(['bash', '-n', *map(str, paths)], check=True)


def test_source_inventory_can_be_checked():
    mod = load('verify_linux_source')
    manifest = mod.source_files(ROOT)
    assert len(manifest) >= 460
    assert 'installer/Build-Linux.ps1' in manifest
    assert 'docs/history/m57/input/.github/workflows/linux-engineering.yml.original' in manifest


def test_linux_kit_accepts_complete_archived_outputs(tmp_path):
    archive = tmp_path/'test.tar.gz'
    mod = kit(archive, ROOT/'SOURCE_MANIFEST.json')
    assert mod.inspect(archive, ROOT/'SOURCE_MANIFEST.json')['files'] == len(mod.REQUIRED)


@pytest.mark.parametrize('name,body', [
    ('bin/aegis-hub', fake_elf(183)),  # arm64 is not x86_64
    ('web/codec_bg.wasm', b'not WASM'),
    ('bin/aegis-link', b'MZ' + b'0'*128), # Windows .exe is not ELF
])
def test_linux_kit_rejects_wrong_architecture_or_asset(tmp_path, name, body):
    archive=tmp_path/'bad.tar.gz'
    mod=kit(archive, ROOT/'SOURCE_MANIFEST.json', {name:body})
    with pytest.raises(ValueError):
        mod.inspect(archive, ROOT/'SOURCE_MANIFEST.json')


def test_linux_kit_rejects_tampered_archive_checksum(tmp_path):
    archive=tmp_path/'tamper.tar.gz'
    mod=kit(archive, ROOT/'SOURCE_MANIFEST.json')
    with tarfile.open(archive, 'r:gz') as source:
        items=[(m.name, m.mode, source.extractfile(m).read()) for m in source.getmembers()]
    with tarfile.open(archive, 'w:gz') as destination:
        for name,mode,data in items:
            if name.endswith('web/codec.js'):data+=b'// altered after hashing'
            info=tarfile.TarInfo(name)
            info.mode=mode
            info.size=len(data)
            destination.addfile(info, io.BytesIO(data))
    with pytest.raises(ValueError, match='checksum mismatch'):
        mod.inspect(archive, ROOT/'SOURCE_MANIFEST.json')


def test_linux_kit_rejects_wrong_source_manifest(tmp_path):
    archive=tmp_path/'test.tar.gz'
    mod=kit(archive, ROOT/'SOURCE_MANIFEST.json')
    alternate=tmp_path/'changed.json'
    alternate.write_text('{}')
    with pytest.raises(ValueError, match='source manifest mismatch'):
        mod.inspect(archive, alternate)


def test_linux_kit_rejects_link_or_path_escape(tmp_path):
    archive=tmp_path/'link.tar.gz'
    info=tarfile.TarInfo('AEGIS-M38-Linux-x64/bin/evil')
    info.type=tarfile.SYMTYPE
    info.linkname='/etc/passwd'
    mod=kit(archive, ROOT/'SOURCE_MANIFEST.json', extra=[(info,None)])
    with pytest.raises(ValueError, match='linked'):
        mod.inspect(archive)

    escape=tmp_path/'escape.tar.gz'
    info=tarfile.TarInfo('AEGIS-M38-Linux-x64/../../unsafe')
    info.mode=0o644
    info.size=3
    mod=kit(escape, ROOT/'SOURCE_MANIFEST.json', extra=[(info,b'bad')])
    with pytest.raises(ValueError, match='unsafe'):
        mod.inspect(escape)


def test_source_tar_rejects_symlinks_before_extract(tmp_path):
    mod=load('verify_linux_source')
    archive=tmp_path/'bad-source.tar.gz'
    with tarfile.open(archive, 'w:gz') as t:
        item=tarfile.TarInfo('Cargo.lock')
        item.type=tarfile.SYMTYPE
        item.linkname='/outside'
        t.addfile(item)
    with pytest.raises(ValueError):
        mod.extract_verified_source(archive, tmp_path/'extracted')
    assert not (tmp_path/'extracted').exists()
