"""M38 security-content and signed-staging regression tests.

Native Windows execution and Authenticode are not available on Linux. The
Windows code and DPAPI envelope also receive cross-source consistency tests.
"""
from __future__ import annotations

import importlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from hardened_artifact_gate import SecurityError, inspect_elf, inspect_pe, validate  # noqa: E402


def command(*args):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=45)


@pytest.fixture
def signed_tree(tmp_path):
    v = command('openssl', 'version')
    if v.returncode or not v.stdout.startswith('OpenSSL 3.5.'):
        pytest.skip('OpenSSL 3.5+ is required for signed release staging tests')
    tree = tmp_path / 'release'
    tree.mkdir()
    (tree / 'README.txt').write_bytes(b'AEGIS validated fixture\n')
    (tree / 'codec_bg.wasm').write_bytes(b'\0asm\1\0\0\0')
    if not shutil.which('cc') or not shutil.which('strip') or not shutil.which('readelf'):
        pytest.skip('Linux ELF toolchain required for signed staging fixture')
    sample = tmp_path / 'tiny.c'
    sample.write_text('int main(void) { return 0; }\n')
    built = tree / 'aegis-hub'
    assert command('cc', '-o', built, sample).returncode == 0
    assert command('strip', '--strip-all', built).returncode == 0
    pq = tmp_path / 'pq-private.pem'
    ec = tmp_path / 'ec-private.pem'
    for args in ([ 'genpkey', '-algorithm', 'ML-DSA-87', '-out', str(pq)],
                 ['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-out', str(ec)]):
        result = command('openssl', *args)
        assert result.returncode == 0, result.stderr
    pub_pq = tmp_path / 'pq-pub.pem'
    pub_ec = tmp_path / 'ec-pub.pem'
    for priv, pub in ((pq, pub_pq), (ec, pub_ec)):
        result = command('openssl', 'pkey', '-in', priv, '-pubout', '-out', pub)
        assert result.returncode == 0, result.stderr
    manifest = tmp_path / 'manifest.json'
    pq_sig = tmp_path / 'pq.sig'
    ec_sig = tmp_path / 'ec.sig'
    tool = ROOT / 'tools/release_integrity.py'
    assert command(sys.executable, tool, 'inventory', '--root', tree,
                   '--release-id', 'M38-security-fixture', '--out', manifest).returncode == 0
    assert command(sys.executable, tool, 'sign', '--manifest', manifest,
                   '--pq-private', pq, '--classical-private', ec,
                   '--pq-signature', pq_sig, '--classical-signature', ec_sig).returncode == 0
    args = ['--root', tree, '--manifest', manifest, '--pq-public', pub_pq,
            '--classical-public', pub_ec, '--pq-signature', pq_sig,
            '--classical-signature', ec_sig, '--native', 'linux']
    return tree, tmp_path, args


def test_hardened_scanner_rejects_secret_material_and_debug_files(tmp_path):
    tree = tmp_path / 'payload'
    tree.mkdir()
    (tree / 'app.bin').write_bytes(b'not a real binary')
    assert validate(tree, 'none')['files'] == 1
    (tree / 'program.pdb').write_bytes(b'private code symbols')
    with pytest.raises(SecurityError, match='debug artifact'):
        validate(tree, 'none')
    (tree / 'program.pdb').unlink()
    (tree / 'app.bin').write_bytes(
        b'-----BEGIN PRIVATE KEY-----\n' + b'A' * 80 + b'\n-----END PRIVATE KEY-----\n'
    )
    with pytest.raises(SecurityError, match='embedded private-key'):
        validate(tree, 'none')
    (tree / 'app.bin').write_bytes(b'no secret')
    (tree / 'client-key.pem').write_bytes(b'key placeholder')
    with pytest.raises(SecurityError, match='private credential'):
        validate(tree, 'none')


def test_hardened_scanner_rejects_symlink_and_invalid_pe(tmp_path):
    tree = tmp_path / 'payload'
    tree.mkdir()
    (tree / 'legit.txt').write_bytes(b'hello')
    (tree / 'symlink').symlink_to(tree / 'legit.txt')
    with pytest.raises(SecurityError, match='symlink'):
        validate(tree, 'none')
    (tree / 'symlink').unlink()
    (tree / 'aegis-host.exe').write_bytes(b'not a Windows executable')
    with pytest.raises(SecurityError, match='PE header'):
        validate(tree, 'windows')


def test_hardened_elf_debug_symbols_refused(tmp_path):
    if not shutil.which('cc') or not shutil.which('readelf') or not shutil.which('strip'):
        pytest.skip('C compiler, readelf and strip are required')
    binary = tmp_path / 'aegis-hub'
    source = tmp_path / 'tiny.c'
    source.write_text('int main(void) {return 0;}\n')
    assert command('cc', '-g', '-o', binary, source).returncode == 0
    with pytest.raises(SecurityError, match='unstripped ELF'):
        inspect_elf(binary)
    assert command('strip', '--strip-all', binary).returncode == 0
    inspect_elf(binary)


def test_dual_signed_verified_staging_is_private_and_byte_exact(signed_tree):
    tree, temp, args = signed_tree
    staging = temp / 'controlled'
    staging.mkdir(mode=0o700)
    dest = staging / 'release-001'
    result = command(sys.executable, ROOT / 'tools/secure_release_stage.py', 'stage',
                     *args, '--expected-release-id', 'M38-security-fixture', '--destination', dest)
    assert result.returncode == 0, result.stderr
    assert (dest / 'README.txt').read_bytes() == (tree / 'README.txt').read_bytes()
    assert dest.stat().st_mode & 0o077 == 0
    assert (dest / 'README.txt').stat().st_mode & 0o077 == 0
    # The same destination can NEVER be silently overwritten.
    assert command(sys.executable, ROOT / 'tools/secure_release_stage.py', 'stage',
                   *args, '--expected-release-id', 'M38-security-fixture', '--destination', dest).returncode != 0


def test_dual_signature_stage_rejects_content_modification(signed_tree):
    tree, temp, args = signed_tree
    (tree / 'README.txt').write_text('manipulated release')
    staging = temp / 'controlled'
    staging.mkdir(mode=0o700)
    dest = staging / 'release-001'
    result = command(sys.executable, ROOT / 'tools/secure_release_stage.py', 'stage',
                     *args, '--expected-release-id', 'M38-security-fixture', '--destination', dest)
    assert result.returncode != 0
    assert not dest.exists()


def test_stage_rejects_untrusted_keys_shipped_inside_release(signed_tree):
    tree, temp, args = signed_tree
    internal_key = tree / 'trusted-key.pem'
    internal_key.write_bytes((temp / 'pq-pub.pem').read_bytes())
    corrupted = list(args)
    corrupted[corrupted.index('--pq-public') + 1] = internal_key
    result = command(sys.executable, ROOT / 'tools/secure_release_stage.py', 'verify', *corrupted)
    assert result.returncode != 0
    assert 'OUTSIDE' in result.stderr


def test_stage_refuses_shared_writable_parent(signed_tree):
    _tree, temp, args = signed_tree
    shared = temp / 'shared'
    shared.mkdir(mode=0o777)
    shared.chmod(0o777)
    result = command(sys.executable, ROOT / 'tools/secure_release_stage.py', 'stage',
                     *args, '--expected-release-id', 'M38-security-fixture', '--destination', shared / 'candidate')
    assert result.returncode != 0
    assert 'inaccessible to other users' in result.stderr


def test_dpapi_native_loader_and_enrollment_contract_match():
    native = (ROOT / 'crates/aegis-hub/src/client_key.rs').read_text()
    rest = (ROOT / 'crates/aegis-hub/src/client.rs').read_text()
    ps = (ROOT / 'installer/Install-M26-ClientIdentity.ps1').read_text()
    assert 'AEGIS-DPAPI-CLIENTKEY-v1' in native and 'AEGIS-DPAPI-CLIENTKEY-v1' in ps
    assert 'AEGIS-CLIENT-KEY-DPAPI-v1' in native and 'AEGIS-CLIENT-KEY-DPAPI-v1' in ps
    assert 'DpapiCurrentUser' in ps and 'ProtectedData]::Protect' in ps
    assert 'load_client_key(&cfg.key)?' in rest and 'load_client_key(&self.cfg.key)?' in rest
    assert 'CryptUnprotectData' in native and 'CRYPTPROTECT_UI_FORBIDDEN' in native
    assert 'CurrentUser' in ps and 'Set-Acl -LiteralPath $file' in ps


def test_windows_candidate_requires_signing_and_no_package_only():
    editions = (ROOT / 'installer/Build-Editions.ps1').read_text()
    hub = (ROOT / 'installer/Build-M27-Rust-Hub.ps1').read_text()
    wrapper = (ROOT / 'Build-Verified-Isolated.ps1').read_text()
    auth = (ROOT / 'installer/Verify-ReleaseAuthenticode.ps1').read_text()
    for content in (editions, hub, wrapper, auth):
        assert 'SignThumbprint' in content or 'PublisherThumbprint' in content
    for token in ('PackageOnly -or $PreflightOnly', 'control-flow-guard=yes',
                  'Assert-TrustedAuthenticode', 'hardened_artifact_gate.py',
                  'Verify-Full-Product.ps1'):
        assert token in editions
    assert 'RequireTimestamp' in auth and 'ZipFile]::OpenRead' in auth
    assert 'SecureCandidate' in wrapper and 'Verify-ReleaseAuthenticode.ps1' in wrapper
    assert "Build-Start.ps1') -SecureCandidate:$SecureCandidate -SignThumbprint $SignThumbprint" in wrapper


def test_signed_older_release_id_refused_even_if_signatures_verify(signed_tree):
    _tree, temp, args = signed_tree
    staging = temp / 'controlled'
    staging.mkdir(mode=0o700)
    dest = staging / 'unexpected'
    result = command(sys.executable, ROOT / 'tools/secure_release_stage.py', 'stage',
                     *args, '--expected-release-id', 'M39-authorized', '--destination', dest)
    assert result.returncode != 0
    assert 'release identifier' in result.stderr
    assert not dest.exists()
