"""Regression: immutable verified source build and byte-exact guarded repair.

Source contracts are advisory; Windows PowerShell and Cargo must run for native acceptance.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
from zipfile import ZipFile

import pytest

ROOT = Path(__file__).resolve().parents[2]
REPAIR = ROOT / 'Repair-Verified-Source.py'


def module():
    spec = importlib.util.spec_from_file_location('aegis_repair_verified', REPAIR)
    assert spec and spec.loader
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def fixture(tmp_path):
    project = tmp_path / 'AEGIS_Remote_Rust_M18_v3.6.0'
    archive = tmp_path / 'aegis.zip'
    prefix = project.name + '/'
    manifest = json.loads((ROOT/'SOURCE_MANIFEST.json').read_bytes())
    files = {name:(ROOT/name).read_bytes() for name in manifest['files']}
    with ZipFile(archive, 'w') as z:
        for name, contents in files.items():
            z.writestr(prefix + name, contents)
            target = project / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(contents)
        z.writestr(prefix + 'SOURCE_MANIFEST.json', json.dumps(manifest))
    (project / 'SOURCE_MANIFEST.json').write_text(json.dumps(manifest))
    (project / 'local-data.txt').write_text('user-kept-lock')
    return project, archive


def test_unchanged_source_matches_trusted_archive(tmp_path):
    r = module()
    project, archive = fixture(tmp_path)
    manifest, contents = r.verified_archive(archive)
    assert len(manifest['files']) >= 280
    assert r.inspect(project, contents) == []
    assert r.main(['--project', str(project), '--zip', str(archive)]) == 0


def test_mutated_file_is_reported_but_never_implicitly_rewritten(tmp_path):
    r = module()
    project, archive = fixture(tmp_path)
    target = project / 'crates/aegis-attended/src/lib.rs'
    target.write_text('fn main(){println!("modified");}\n')
    previous = target.read_bytes()
    assert r.main(['--project', str(project), '--zip', str(archive)]) == 2
    assert target.read_bytes() == previous
    assert (project / 'local-data.txt').read_text() == 'user-kept-lock'
    assert (project/'Cargo.lock').read_bytes()==(ROOT/'Cargo.lock').read_bytes()


def test_explicit_restore_is_byte_exact_and_backed_up(tmp_path):
    r = module()
    project, archive = fixture(tmp_path)
    target = project / 'crates/aegis-attended/src/lib.rs'
    previous = b'// developer work\r\n'
    target.write_bytes(previous)
    assert r.main(['--project', str(project), '--zip', str(archive), '--restore']) == 0
    assert target.read_bytes() == (ROOT/'crates/aegis-attended/src/lib.rs').read_bytes()
    backups = list(project.parent.glob('AEGIS-INTEGRITY-BACKUP-*/crates/aegis-attended/src/lib.rs'))
    assert len(backups) == 1 and backups[0].read_bytes() == previous
    assert (project / 'local-data.txt').read_text() == 'user-kept-lock'
    assert (project/'Cargo.lock').read_bytes()==(ROOT/'Cargo.lock').read_bytes()
    assert r.main(['--project', str(project), '--zip', str(archive)]) == 0


def test_rejects_mismatched_source_manifest_and_untrusted_zip(tmp_path):
    r = module()
    project, archive = fixture(tmp_path)
    manifest_path = project / 'SOURCE_MANIFEST.json'
    edited = json.loads(manifest_path.read_text())
    edited['files']['Cargo.toml'] = '0' * 64
    manifest_path.write_text(json.dumps(edited))
    with pytest.raises(ValueError, match='Local SOURCE_MANIFEST.json differs'):
        r.main(['--project', str(project), '--zip', str(archive), '--restore'])
    assert (project / 'Cargo.toml').read_bytes() == (ROOT/'Cargo.toml').read_bytes()



def test_archive_refuses_modified_contents_even_with_a_valid_manifest_shape(tmp_path):
    r = module()
    project, archive = fixture(tmp_path)
    tampered = tmp_path / 'tampered.zip'
    with ZipFile(archive) as source, ZipFile(tampered, 'w') as target:
        for name in source.namelist():
            original = source.read(name)
            if name.endswith('/crates/aegis-attended/src/lib.rs'):
                original = b'// tampered\n'
            target.writestr(name, original)
    with pytest.raises(ValueError, match='inconsistent with manifest'):
        r.verified_archive(tampered)
    assert (project / 'crates/aegis-attended/src/lib.rs').read_bytes() == (ROOT/'crates/aegis-attended/src/lib.rs').read_bytes()


def test_only_restore_keeps_other_changes_and_preserves_unrelated_data(tmp_path):
    r = module()
    project, archive = fixture(tmp_path)
    (project / 'crates/aegis-attended/src/lib.rs').write_text('modified')
    (project / 'Cargo.toml').write_text('different')
    status = r.main(['--project', str(project), '--zip', str(archive), '--restore',
                     '--only', 'crates/aegis-attended/src/lib.rs'])
    assert status == 2
    assert (project / 'crates/aegis-attended/src/lib.rs').read_bytes() == (ROOT/'crates/aegis-attended/src/lib.rs').read_bytes()
    assert (project / 'Cargo.toml').read_text() == 'different'
    assert (project / 'local-data.txt').read_text() == 'user-kept-lock'
    assert (project/'Cargo.lock').read_bytes()==(ROOT/'Cargo.lock').read_bytes()


def test_archive_refuses_path_traversal():
    r = module()
    assert not r.safe_rel('../evil.rs')
    assert not r.safe_rel('/etc/passwd')
    assert not r.safe_rel('crates\\unsafe.rs')
    assert not r.safe_rel('a/./b')
    assert r.safe_rel('crates/aegis-hub/src/lib.rs')


def test_every_user_build_entrypoint_uses_verified_isolated_staging():
    wrapper = (ROOT / 'Build-Verified-Isolated.ps1').read_text()
    outer = (ROOT / 'Build-All-Engineering.ps1').read_text()
    for marker in ('Verify-Full-Product.ps1', 'SOURCE_MANIFEST.json', 'Cargo.lock',
                   'IsolatedWorkspace', 'BUILD_NOT_VALIDATED', 'GetEnumerator()',
                   '[IO.File]::Copy', 'Join-Path $stagedRoot'):
        assert marker in (wrapper + outer)
    assert 'Build-Verified-Isolated.ps1' in outer
    assert 'if (-not $IsolatedWorkspace)' in outer
    assert '.AEGIS-STAGING-MARKER' in outer
    for name, component in [('Hub','Hub'),('Full','Full'),('Host','Host'),
                            ('QuickSupport','QuickSupport'),('Web','Web')]:
        cmd = (ROOT / f'Build-{name}.cmd').read_text()
        assert 'Build-Verified-Isolated.ps1' in cmd
        assert f'-Component {component}' in cmd
        assert 'installer\\Build-' not in cmd


def test_manifest_includes_source_repair_and_isolated_builder():
    from quality.full_product_sanity import check
    assert check(ROOT) == []
