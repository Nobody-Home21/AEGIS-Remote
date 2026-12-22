"""M37 source and real OpenSSL 3.5 release-integrity regression gates.

These checks are not Rust compilation, penetration tests or formal crypto review.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
from quality.rust_hub_clippy_preflight import hybrid_group_filter_count
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / 'tools/release_integrity.py'


def run(*args):
    return subprocess.run([sys.executable, str(CLI), *map(str, args)],
                          capture_output=True, text=True, timeout=45)


@pytest.fixture
def bundle(tmp_path):
    ver = subprocess.run(['openssl', 'version'], capture_output=True, text=True)
    if ver.returncode or not ver.stdout.startswith('OpenSSL 3.5.'):
        pytest.skip('requires native ML-DSA in OpenSSL 3.5+')
    tree = tmp_path / 'build'
    tree.mkdir()
    (tree / 'aegis-hub').write_bytes(b'ELF test content, NOT a production executable')
    (tree / 'codec_bg.wasm').write_bytes(b'\x00asm\x01\x00\x00\x00')
    pq = tmp_path / 'pq.pem'
    ec = tmp_path / 'ec.pem'
    for cmd in ([ 'genpkey', '-algorithm', 'ML-DSA-87', '-out', str(pq)],
                ['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-out', str(ec)]):
        subprocess.run(['openssl', *cmd], check=True, capture_output=True)
    pq_pub, ec_pub = tmp_path / 'pq.pub', tmp_path / 'ec.pub'
    for private, public in ((pq, pq_pub), (ec, ec_pub)):
        subprocess.run(['openssl', 'pkey', '-in', str(private), '-pubout', '-out', str(public)],
                       check=True, capture_output=True)
    manifest, pq_sig, ec_sig = tmp_path / 'manifest.json', tmp_path / 'pq.sig', tmp_path / 'ec.sig'
    assert run('inventory', '--root', tree, '--release-id', 'M37-security-1',
               '--out', manifest).returncode == 0
    assert run('sign', '--manifest', manifest, '--pq-private', pq, '--classical-private', ec,
               '--pq-signature', pq_sig, '--classical-signature', ec_sig).returncode == 0
    args = ['verify', '--root', tree, '--manifest', manifest, '--pq-public', pq_pub,
            '--classical-public', ec_pub, '--pq-signature', pq_sig,
            '--classical-signature', ec_sig]
    return tree, manifest, pq_sig, ec_sig, args


def test_valid_dual_signature_and_bytes(bundle):
    *_, args = bundle
    result = run(*args)
    assert result.returncode == 0, result.stderr
    assert 'every artifact byte matches' in result.stdout


def test_tampered_file_and_added_file_are_rejected(bundle):
    tree, *_, args = bundle
    (tree / 'aegis-hub').write_bytes(b'EVIL')
    assert run(*args).returncode != 0
    (tree / 'aegis-hub').write_bytes(b'ELF test content, NOT a production executable')
    (tree / 'rogue.exe').write_bytes(b'extra executable')
    assert 'missing or added files' in run(*args).stderr


def test_pq_signature_and_manifest_tampering_fail(bundle):
    tree, manifest, pq_sig, ec_sig, args = bundle
    assert run(*args).returncode == 0
    sig = bytearray(pq_sig.read_bytes())
    sig[13] ^= 1
    pq_sig.write_bytes(sig)
    assert run(*args).returncode != 0
    orig = manifest.read_bytes()
    manifest.write_bytes(orig.replace(b'M37-security-1', b'M37-security-2'))
    assert run(*args).returncode != 0
    manifest.write_bytes(orig)
    # Duplicate keys must be rejected even if an operator supplies a malformed manifest.
    manifest.write_bytes(b'{"schema":"x","schema":"x"}')
    assert 'duplicate JSON key' in run(*args).stderr


def test_symlinks_are_refused_before_inventory(bundle):
    tree, *_, args = bundle
    (tree / 'hidden').symlink_to(tree / 'aegis-hub')
    result = run('inventory', '--root', tree, '--release-id', 'M37-check',
                 '--out', tree.parent / 'secondary.json')
    assert result.returncode != 0
    assert 'symlink' in result.stderr


def test_fail_closed_tls_config_in_every_native_connector():
    client = (ROOT / 'crates/aegis-hub/src/client.rs').read_text()
    server = (ROOT / 'crates/aegis-hub/src/server.rs').read_text()
    assert hybrid_group_filter_count(client) == 2
    assert hybrid_group_filter_count(server) == 1
    for content in (client, server):
        assert 'group.name() == rustls::NamedGroup::X25519MLKEM768' in content
        assert 'provider.kx_groups.len() == 1' in content
    assert 'active.kx_groups.len() == 1' in client
    assert 'rustls::NamedGroup::X25519)' not in server
    assert 'rustls::NamedGroup::X25519)' not in client


def test_api_rate_limit_and_primary_security_guards():
    server = (ROOT / 'crates/aegis-hub/src/server.rs').read_text()
    for text in ('admit_session_request(&p.fingerprint).await?',
                 'const LIMIT: usize = 20;',
                 'per_enrollment_api_request_rate_is_bounded',
                 'WebPkiClientVerifier', 'strict_request_body',
                 'validate_relay_origin', 'x-content-type-options',
                 'strict-transport-security'):
        assert text in server


def test_policy_updaters_require_mldsa87_and_classical_signatures():
    win = (ROOT / 'installer/Update-AegisEndpoints.ps1').read_text()
    linux = (ROOT / 'deploy/endpoint-policy/Update-HubOrigin.py').read_text()
    for text in ('pkeyutl', 'ML-DSA-87', 'pq-signature', 'trusted-public-key'):
        assert text in linux
    for text in ('PostQuantumSignature', 'PostQuantumPublicKey',
                 'ML-DSA-87', 'pkeyutl -verify', 'VerifyData'):
        assert text in win
    assert 'pkeyutl' in linux and "'dgst','-sha256','-verify'" in linux


def test_release_profiles_keep_symbols_absent_and_disable_debug():
    workspace = (ROOT / 'Cargo.toml').read_text()
    for setting in ('strip = "symbols"', 'debug = 0', 'lto = "fat"',
                    'codegen-units = 1', 'panic = "abort"', 'overflow-checks = true'):
        assert setting in workspace
