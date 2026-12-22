"""HF7: validate real Linux ELF launch before issuing any credentials."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[2]
WIZARD = ROOT / 'deploy/web-linux/AEGIS-Deploy.sh'


def make_kit(tmp: Path, *, working_binary: bool = True) -> Path:
    kit = tmp / 'kit'
    (kit / 'bin').mkdir(parents=True)
    (kit / 'web').mkdir()
    shutil.copy2(WIZARD, kit / 'AEGIS-Deploy.sh')
    for name in ('install.sh','provision.sh','install.py','provision.py','aegis-web.service'):
        (kit / name).write_text('# fixture\n')
    (kit / 'web/codec.js').write_text('class BrowserCrypto {}\n')
    (kit / 'web/codec_bg.wasm').write_bytes(b'\0asm\x01\0\0\0')
    for name, message in (('aegis-hub','AEGIS Rust Hub ERROR: usage:'),
                          ('aegis-link','AEGIS Rust Link ERROR: missing -config')):
        target = kit / 'bin' / name
        if working_binary:
            text = '#include <stdio.h>\nint main(void){fputs("'+message+'\\n",stderr);return 1;}\n'
            subprocess.run(['gcc','-x','c','-o',str(target),'-'],input=text,
                           text=True,capture_output=True,check=True)
        else:
            elf = bytearray(64)
            elf[:6] = b'\x7fELF\x02\x01'
            elf[18:20] = (62).to_bytes(2,'little')
            target.write_bytes(elf)
        os.chmod(target, 0o600)  # The original bug: metadata lost while transferring.
    checks = []
    for path in sorted(p for p in kit.rglob('*') if p.is_file() and p.name!='SHA256SUMS'):
        checks.append(f'{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(kit).as_posix()}')
    (kit/'SHA256SUMS').write_text('\n'.join(checks)+'\n')
    return kit


@pytest.mark.skipif(shutil.which('gcc') is None, reason='Compiler unavailable for synthetic ELF fixture')
def test_preflight_repairs_only_verified_staged_copy(tmp_path: Path) -> None:
    kit = make_kit(tmp_path)
    output = subprocess.run(['bash',str(kit/'AEGIS-Deploy.sh'),'--preflight'],
                            capture_output=True,text=True,timeout=30)
    assert output.returncode == 0, output.stdout+'\n'+output.stderr
    assert 'PASS: aegis-hub executed' in output.stdout
    assert 'PASS: aegis-link executed' in output.stdout
    assert 'No identities or system services were modified' in output.stdout
    for name in ('aegis-hub','aegis-link'):
        assert stat.S_IMODE((kit/'bin'/name).stat().st_mode) == 0o600


def test_preflight_refuses_false_elf_even_with_correct_hash(tmp_path: Path) -> None:
    kit = make_kit(tmp_path, working_binary=False)
    output = subprocess.run(['bash',str(kit/'AEGIS-Deploy.sh'),'--preflight'],
                            capture_output=True,text=True,timeout=25)
    assert output.returncode != 0
    assert 'Cannot launch Linux executable aegis-hub' in output.stderr
    assert 'No certificate was generated or service installed' in output.stderr


@pytest.mark.skipif(shutil.which('gcc') is None, reason='Compiler unavailable')
def test_preflight_fails_closed_on_checksum_change(tmp_path: Path) -> None:
    kit = make_kit(tmp_path)
    (kit/'bin/aegis-hub').write_bytes((kit/'bin/aegis-hub').read_bytes()+b'changed')
    output = subprocess.run(['bash',str(kit/'AEGIS-Deploy.sh'),'--preflight'],
                            capture_output=True,text=True,timeout=25)
    assert output.returncode != 0
    assert 'integrity verification failed' in output.stderr


def test_noexec_mount_rejected_without_changing_mount_settings(tmp_path: Path) -> None:
    # Only in a test harness: replace findmnt output without changing the OS.
    source = WIZARD.read_text().rsplit('\nmain "$@"',1)[0]
    script = tmp_path/'simulate-noexec.sh'
    script.write_text(source + '\nWORK_KIT="'+str(tmp_path/'staged')+'"\n'
                      'findmnt() { printf "rw,nosuid,noexec\\n"; }\n'
                      'probe_staged_executables\n')
    result = subprocess.run(['bash',str(script)],capture_output=True,text=True,timeout=15)
    assert result.returncode != 0
    assert 'mounted noexec' in result.stderr
    assert 'do not disable system security controls' in result.stderr


def test_preflight_before_issuance_and_offline_issuance_uses_staged_kit() -> None:
    content=WIZARD.read_text()
    assert '  prepare_privileged_kit\n  if [[ "$mode" == fresh ]]; then' in content
    assert '  chmod 0700 "$WORK_KIT/bin/aegis-hub" "$WORK_KIT/bin/aegis-link"' in content
    assert '(cd "$WORK_KIT" && ./provision.sh' in content
    assert 'probe_staged_executables' in content
    assert '    --preflight)' in content
    assert 'cp -a -- "$SCRIPT_DIR"/. "$stage"/' in content
