"""Package M13 immutable source distribution with verified file-level hashes.

Does NOT compile, execute Rust, or represent a production installer.
"""
from __future__ import annotations
import hashlib
import json
import shutil
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = Path('/mnt/data')
NAME = ROOT.name
EXCLUDE_DIRS = {'.pytest_cache', '__pycache__', '.git', 'target', 'dist', '.venv'}
EXCLUDE_SUFFIXES = {'.pyc', '.pyo'}

def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()

def included(path: Path) -> bool:
    parts = path.relative_to(ROOT).parts
    return path.name != 'SOURCE_MANIFEST.json' and all(p not in EXCLUDE_DIRS for p in parts) and path.suffix not in EXCLUDE_SUFFIXES

def package() -> None:
    report = json.loads((ROOT/'quality/validation-m13.json').read_text('utf-8'))
    if (report.get('native_source_contract_tests', {}).get('status') != 'PASS' or
        report.get('rust_source_lexical', {}).get('status') != 'PASS' or
        report.get('source_manifests') != 'PASS'):
        raise RuntimeError('M13 packaging blocked by source validation failure')
    source_files = sorted(p for p in ROOT.rglob('*') if p.is_file() and included(p))
    file_entries = [
        {'path': p.relative_to(ROOT).as_posix(), 'sha256':digest(p.read_bytes()), 'bytes':p.stat().st_size}
        for p in source_files
    ]
    manifest = {
        'name': NAME,
        'milestone': 'M13',
        'classification': 'EXPERIMENTAL_SOURCE_ONLY_NOT_PRODUCTION',
        'built_executables': False, 'windows_runtime_tested': False,
        'files': file_entries,
    }
    manifest_path = ROOT/'SOURCE_MANIFEST.json'
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True)+'\n', 'utf-8')
    package_files = source_files + [manifest_path]
    OUT.mkdir(parents=True, exist_ok=True)
    zip_path = OUT/(NAME+'_SOURCE.zip')
    tar_path = OUT/(NAME+'_SOURCE.tar.gz')
    with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for f in package_files:
            zi = zipfile.ZipInfo(f'{NAME}/{f.relative_to(ROOT).as_posix()}', date_time=(2026,12,9,0,0,0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (0o644 << 16)
            archive.writestr(zi, f.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    with tarfile.open(tar_path,'w:gz') as archive:
        for f in package_files:
            entry = archive.gettarinfo(str(f), arcname=f'{NAME}/{f.relative_to(ROOT).as_posix()}')
            entry.uid=0;entry.gid=0;entry.uname='';entry.gname='';entry.mtime=0
            with f.open('rb') as src:archive.addfile(entry, src)
    with zipfile.ZipFile(zip_path) as archive:
        assert archive.testzip() is None
        assert len(archive.namelist()) == len(package_files)
        for entry in file_entries:
            actual = archive.read(f'{NAME}/{entry["path"]}')
            assert len(actual)==entry['bytes'] and digest(actual)==entry['sha256'], entry['path']
        assert json.loads(archive.read(f'{NAME}/SOURCE_MANIFEST.json'))==manifest
    with tarfile.open(tar_path,'r:gz') as archive:
        members = [m for m in archive.getmembers() if m.isfile()]
        assert len(members)==len(package_files)
        for entry in file_entries:
            f=archive.extractfile(f'{NAME}/{entry["path"]}')
            assert f is not None
            contents=f.read()
            assert digest(contents)==entry['sha256'] and len(contents)==entry['bytes'], entry['path']
    report_path = OUT/(NAME+'_VALIDATION.json')
    shutil.copyfile(ROOT/'quality/validation-m13.json', report_path)
    acceptance_path=OUT/(NAME+'_WINDOWS_ACCEPTANCE.md')
    shutil.copyfile(ROOT/'docs/M13_WINDOWS_LAB_ACCEPTANCE.md', acceptance_path)
    checksum_paths=[zip_path,tar_path,report_path,acceptance_path]
    sums_path=OUT/(NAME+'_SHA256SUMS.txt')
    sums_path.write_text(''.join(f'{digest(f.read_bytes())}  {f.name}\n' for f in checksum_paths), 'ascii')
    verification={
        'milestone':'M13','classification':'EXPERIMENTAL_SOURCE_ONLY_NOT_PRODUCTION',
        'source_files':len(source_files),'rust_files':report['rust_source_lexical']['source_files_scanned'],
        'contract_tests_passed':report['native_source_contract_tests']['passed'],
        'rust_compiled':False,'windows_msi_built':False,'two_machine_accepted':False,
        'archive_content_hashes_verified':True,
        'outputs':{f.name:{'size_bytes':f.stat().st_size,'sha256':digest(f.read_bytes())}
                   for f in checksum_paths+[sums_path]},
    }
    verification_path=OUT/(NAME+'_PACKAGE_VERIFICATION.json')
    verification_path.write_text(json.dumps(verification,indent=2)+'\n','utf-8')
    print(json.dumps(verification,indent=2))

if __name__=='__main__':package()
