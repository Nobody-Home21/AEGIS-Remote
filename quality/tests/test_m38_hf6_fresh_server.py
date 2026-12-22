"""M38 HF6 new-server installer contracts and real offline encryption checks."""
from __future__ import annotations

import io
import os
from pathlib import Path
from quality.rust_contract import read_contract_text
import shutil
import stat
import subprocess
import tarfile

import pytest

ROOT = Path(__file__).resolve().parents[2]
WIZARD = ROOT / 'deploy/web-linux/AEGIS-Deploy.sh'
SERVER = ROOT / 'crates/aegis-hub/src/server.rs'
UNIT = ROOT / 'deploy/web-linux/aegis-web.service'
INSTALL = ROOT / 'deploy/web-linux/install.py'
BUILD = ROOT / 'deploy/web-linux/build.sh'
HF6_GUIDE = ROOT / 'docs/M38-HF6-FRESH-SERVER-DEPLOYMENT.md'


def test_hub_and_web_are_one_origin_and_one_process():
    code = read_contract_text(SERVER)
    unit = read_contract_text(UNIT)
    assert 'app.merge(web::router(hub.clone(), web)' in code
    assert '.layer(middleware::from_fn(require_legacy_certificate))' in code
    assert '"/healthz"' in code
    assert 'serve-web -config /etc/aegis-web/server.json -assets /opt/aegis-web/web' in unit
    assert 'AmbientCapabilities=CAP_NET_BIND_SERVICE' in unit
    assert 'User=aegis-web' in unit
    assert 'NoNewPrivileges=yes' in unit
    assert 'ProtectSystem=strict' in unit
    assert HF6_GUIDE.is_file()
    assert 'docs/M38-HF6-FRESH-SERVER-DEPLOYMENT.md' in read_contract_text(BUILD)


def test_fresh_server_creates_paths_and_rejects_permissive_permissions():
    text = read_contract_text(WIZARD)
    installer = read_contract_text(INSTALL)
    assert 'prepare_system_parents' in text
    assert 'verify_installed_layout "$bind_ip" "$config_host"' in text
    assert "'/etc/aegis-web/server-key.pem':(uid,gid,0o400,False)" in text
    assert "'/var/lib/aegis-web':(uid,gid,0o700,True)" in text
    assert "'/opt/aegis-web/web/codec_bg.wasm':(0,0,0o644,False)" in text
    assert "'https://'+host" in text
    assert 'unit must serve Hub and Web assets on one listener' in installer
    assert 'write(app/name,Path(name).read_bytes()' in installer
    assert 'aegis-web.service' in text


def test_first_run_no_removable_drive_required_but_requires_secure_recovery():
    text = read_contract_text(WIZARD)
    assert 'prepare_ephemeral_issuer' in text
    assert 'findmnt -n -o FSTYPE -T /dev/shm' in text
    assert 'tar -C "$ISSUER_STAGE" -cf -' in text
    assert 'gpg --quiet --batch --yes --pinentry-mode loopback' in text
    assert '--cipher-algo AES256' in text
    assert '--no-symkey-cache' in text
    assert '3<<< "$pass"' in text
    assert 'RECOVERY_FILE="$archive"' in text
    assert 'if [[ "$mode" == fresh ]]; then' in text
    assert 'rm -rf -- "$ISSUER_STAGE"' in text
    assert 'verify_installed_layout' in text
    assert 'probe_fresh_web' in text
    assert '--cacert "$ca" --cert "$cert" --key "$key"' in text
    assert 'sudo ./AEGIS-Deploy.sh --fresh' in text
    assert 'Fresh pilot: issue on encrypted removable storage' not in text


def test_bash_compat_and_help():
    subprocess.run(['bash', '-n', str(WIZARD)], check=True)
    out = subprocess.run(['bash', str(WIZARD), '--help'], text=True,
                         capture_output=True, check=True)
    assert 'New server' in out.stdout or 'New server'.lower() in out.stdout.lower()
    assert 'AES-256' in out.stdout
    assert '--install' in out.stdout


@pytest.mark.skipif(shutil.which('gpg') is None, reason='GnuPG unavailable')
def test_real_encrypted_recovery_archive_is_authenticated_and_private(tmp_path,request,monkeypatch):
    """Run actual GnuPG AES-256 roundtrip on synthetic sensitive files in a pty."""
    pexpect = pytest.importorskip('pexpect')
    script = read_contract_text(WIZARD)
    dest = tmp_path / 'recovery'
    # Test in a sandboxed directory; the production path remains /root/aegis-recovery.
    script = script.replace('recovery_dir="/root/aegis-recovery"',
                            f'recovery_dir="{dest}"')
    script = script[:script.rfind('\nmain "$@"')]
    # Mirror the owner/mode check using the nonroot test UID.
    assert 'install -d -o root -g root -m 0700 "$recovery_dir"' in script
    assert """$(stat -c '%u:%a' "$recovery_dir") == '0:700'""" in script
    script = script.replace('install -d -o root -g root -m 0700 "$recovery_dir"',
                            'install -d -m 0700 "$recovery_dir"').replace("== '0:700'",
                            f"== '{os.getuid()}:700'")
    import tempfile
    scratch = tempfile.TemporaryDirectory(prefix='agpg-')
    request.addfinalizer(scratch.cleanup)
    monkeypatch.setenv("GNUPGHOME",scratch.name)
    fixture = Path(scratch.name) / 'issuer-ram' 
    origin = fixture / 'initial-issue'
    (origin / 'pki').mkdir(parents=True)
    (origin / 'pki' / 'ca-key.pem').write_text('PRIVATE TEST FIXTURE KEY DO NOT DEPLOY')
    (origin / 'exports').mkdir()
    (origin / 'exports' / 'readme.txt').write_text('test export')
    staged = tmp_path / 'encrypt.sh'
    # Remove automatic exit cleanup from test process to inspect ciphertext.
    script = script.replace('  if [[ -n "$ISSUER_STAGE" && -d "$ISSUER_STAGE" ]]; then',
                            '  if [[ -n "$ISSUER_STAGE" && -d "$ISSUER_STAGE" && "$ISSUER_STAGE" == /dev/shm/* ]]; then')
    staged.write_text(script + f'\nISSUER_STAGE="{fixture}"\nencrypt_recovery "{origin}" "aegis.securegatewaylabs.com"\n')
    os.chmod(staged, 0o700)
    passphrase = 'Caution-Only-Fresh-Server-2026!'
    child = pexpect.spawn('bash', [str(staged)], timeout=35, encoding='utf-8')
    try:
        child.expect('Create recovery encryption passphrase')
        child.sendline(passphrase)
        child.expect('Confirm recovery encryption passphrase')
        child.sendline(passphrase)
        child.expect('Verified encrypted recovery bundle:')
        child.expect(pexpect.EOF)
        child.close()  # Reap the child; pexpect may not populate exitstatus at EOF alone.
        assert child.exitstatus == 0, child.before
    finally:
        if child.isalive():
            child.terminate(force=True)
    paths = list(dest.glob('*.tar.gpg'))
    assert len(paths) == 1
    archive = paths[0]
    assert stat.S_IMODE(dest.stat().st_mode) == 0o700
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600
    assert b'PRIVATE TEST FIXTURE KEY' not in archive.read_bytes()
    decrypted = subprocess.run(['gpg', '--quiet', '--batch', '--pinentry-mode', 'loopback',
                                '--no-symkey-cache', '--passphrase-fd', '0',
                                '--decrypt', str(archive)], input=(passphrase+'\n').encode(),
                               capture_output=True, timeout=30)
    assert decrypted.returncode == 0, decrypted.stderr.decode(errors='replace')
    with tarfile.open(fileobj=io.BytesIO(decrypted.stdout)) as tar:
        m = tar.extractfile('initial-issue/pki/ca-key.pem')
        assert m is not None and m.read() == b'PRIVATE TEST FIXTURE KEY DO NOT DEPLOY'
    altered = bytearray(archive.read_bytes())
    altered[-20] ^= 0xFF
    damaged = tmp_path / 'damaged.tar.gpg'
    damaged.write_bytes(altered)
    rejected = subprocess.run(['gpg', '--quiet', '--batch', '--pinentry-mode', 'loopback',
                               '--no-symkey-cache', '--passphrase-fd', '0',
                               '--decrypt', str(damaged)], input=(passphrase+'\n').encode(),
                              capture_output=True, timeout=30)
    assert rejected.returncode != 0

@pytest.mark.skipif(shutil.which('openssl') is None, reason='OpenSSL unavailable')
def test_native_installer_can_stage_combined_hub_and_web_with_new_directories(tmp_path):
    """Exercise install.py against real test certificates and synthetic binaries.

    --stage never creates a system service or writes to /etc or /opt.
    """
    kit = tmp_path / 'kit'
    (kit / 'bin').mkdir(parents=True)
    (kit / 'web').mkdir()
    (kit / 'bin/aegis-hub').write_text('#!/bin/sh\nexit 0\n')
    (kit / 'web/codec.js').write_text('class BrowserCrypto {}\n')
    (kit / 'web/codec_bg.wasm').write_bytes(b'\0asm\x01\0\0\0')
    shutil.copy2(UNIT, kit / 'aegis-web.service')
    os.chmod(kit / 'bin/aegis-hub', 0o755)

    source = tmp_path / 'server'
    (source / 'state').mkdir(parents=True)
    # Generate a temporary CA and a leaf with matching DNS SAN and EKU.
    ca_key = tmp_path / 'ca-key.pem'
    ca_cert = source / 'client-ca.pem'
    server_key = source / 'server-key.pem'
    csr = tmp_path / 'server.csr'
    ext = tmp_path / 'server.ext'
    ext.write_text('subjectAltName=DNS:aegis.securegatewaylabs.com\n'
                   'extendedKeyUsage=serverAuth\n')
    def openssl(*args):
        subprocess.run(['openssl', *map(str,args)], check=True, cwd=kit,
                       capture_output=True, timeout=15)
    openssl('ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', ca_key)
    openssl('req', '-new', '-x509', '-key', ca_key, '-days', '2',
            '-subj', '/CN=AEGIS-Only-Test-CA', '-out', ca_cert)
    openssl('ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', server_key)
    openssl('req', '-new', '-key', server_key, '-subj', '/CN=aegis.securegatewaylabs.com',
            '-out', csr)
    openssl('x509', '-req', '-in', csr, '-CA', ca_cert, '-CAkey', ca_key,
            '-set_serial', '1', '-out', source/'server-cert.pem', '-days', '2',
            '-extfile', ext)
    (source / 'state/ledger.json').write_text('{}')
    (source / 'server.json').write_text(__import__('json').dumps({
        'listen':'127.0.0.1:443',
        'public_url':'https://aegis.securegatewaylabs.com',
        'tls_cert':'/nonexistent/initial/cert.pem',
        'tls_key':'/nonexistent/initial/key.pem',
        'client_ca':'/nonexistent/initial/ca.pem',
        'state_file':'/nonexistent/initial/state.json',
    }))
    for path in [source, source/'state', *[x for x in source.rglob('*')]]:
        os.chmod(path, 0o700 if path.is_dir() else 0o600)
    stage=tmp_path/'new-server-stage'
    result=subprocess.run(['python3', '-I', str(INSTALL), str(source), '127.0.0.1',
                           '--stage', str(stage)], cwd=kit, text=True,
                          capture_output=True, timeout=20)
    assert result.returncode == 0, result.stdout+'\n'+result.stderr
    assert (stage/'opt/aegis-web/bin/aegis-hub').read_text().startswith('#!/bin/sh')
    assert (stage/'opt/aegis-web/web/codec.js').read_text()=='class BrowserCrypto {}\n'
    cfg=__import__('json').loads((stage/'etc/aegis-web/server.json').read_text())
    assert cfg['listen']=='127.0.0.1:443'
    assert cfg['public_url']=='https://aegis.securegatewaylabs.com'
    assert cfg['tls_key']==str(stage/'etc/aegis-web/server-key.pem')
    assert stat.S_IMODE((stage/'opt/aegis-web/web').stat().st_mode)==0o755
    assert stat.S_IMODE((stage/'opt/aegis-web/web/codec_bg.wasm').stat().st_mode)==0o644
    assert not (stage/'etc/aegis-web/ca-key.pem').exists()
