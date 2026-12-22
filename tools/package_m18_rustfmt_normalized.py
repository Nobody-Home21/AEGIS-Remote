"""Package the complete M18 consolidated development source with verifiable hashes.

Runs source-level verification only. It does not imply Cargo, Windows or production approval.
"""
from __future__ import annotations
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import time
import tomllib
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT.parent.parent
BASENAME = 'AEGIS_Remote_Rust_M18_v3.6.0_G0_STABILIZED_COMPLETE_SOURCE'
ZIP_PATH = OUT / f'{BASENAME}.zip'
TAR_PATH = OUT / f'{BASENAME}.tar.gz'
REPORT_PATH = OUT / f'{BASENAME}_VERIFICATION.json'
CHECKSUM_PATH = OUT / f'{BASENAME}_SHA256SUMS.txt'
MROOT = ROOT.name
EXCLUDE = {'.git', '.pytest_cache', '__pycache__', 'target', 'dist', 'consolidated-runs', '.venv'}

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def source_paths() -> list[Path]:
    files=[]
    for file in ROOT.rglob('*'):
        if not file.is_file() or file.name == 'SOURCE_MANIFEST.json':
            continue
        relative=file.relative_to(ROOT)
        if any(p in EXCLUDE for p in relative.parts) or file.suffix in {'.pyc', '.pyo'}:
            continue
        files.append(relative)
    return sorted(files, key=lambda p:p.as_posix())

def verify_source() -> dict:
    run=subprocess.run([sys.executable, '-m', 'pytest', '-q', 'quality/tests'],cwd=ROOT,
                        capture_output=True,text=True,timeout=120)
    result={'source_contract_tests_stdout':run.stdout[-1200:],
            'source_contract_exit_code':run.returncode,
            'rust_compilation':'NOT_EXECUTED_TOOLCHAIN_UNAVAILABLE',
            'clippy_execution':'NOT_EXECUTED_TOOLCHAIN_UNAVAILABLE',
            'windows_two_machine_acceptance':'NOT_EXECUTED',
            'G0_G7_production_release':'NO_GO'}
    if run.returncode: raise RuntimeError(run.stdout+'\n'+run.stderr)
    match=re.search(r'(\d+) passed',run.stdout)
    result['source_contract_tests_passed']=int(match.group(1)) if match else None
    paths=source_paths()
    result['rust_files']=len([p for p in paths if p.suffix=='.rs'])
    toml=[p for p in paths if p.suffix=='.toml']; jfiles=[p for p in paths if p.suffix=='.json']
    xml=[p for p in paths if p.suffix=='.wxs']
    for p in toml:tomllib.loads((ROOT/p).read_text())
    for p in jfiles:json.loads((ROOT/p).read_text())
    for p in xml:ET.parse(ROOT/p)
    result['parsed_formats']={'toml':len(toml),'json':len(jfiles),'wix_xml':len(xml)}
    result['cargo_lock_present']=(ROOT/'Cargo.lock').exists()
    result['rust_toolchain_present']=__import__('shutil').which('cargo') is not None
    result['no_clippy_suppressions']=all('#[allow(clippy::' not in (ROOT/p).read_text()
        for p in paths if p.suffix=='.rs')
    return result

def package():
    OUT.mkdir(parents=True,exist_ok=True)
    verification=verify_source()
    replay=json.loads((ROOT/'quality/windows-rustfmt-diff-replay.json').read_text())
    assert replay['hunks']==109 and len(replay['files'])==5
    for item in replay['files_sha256']:
        actual=sha256((ROOT/item['file']).read_bytes())
        assert actual==item['normalized_source_sha256'], item['file']
    verification['rustfmt_windows_log_hunks_applied']=109
    verification['rustfmt_windows_log_files']=5
    verification['rustfmt_toolchain_status']='NOT_EXECUTED_TOOLCHAIN_UNAVAILABLE'
    files=source_paths()
    manifest={
        'milestone':'M18', 'version':'3.6.0',
        'delivery':'COMPLETE_PRENORMALIZED_RUSTFMT_G0_SOURCE_NO_PATCHES',
        'classification':'EXPERIMENTAL_SOURCE_NOT_PRODUCTION',
        'source_count_excluding_manifest':len(files),
        'source_entries':[
            {'path':p.as_posix(),'size':(ROOT/p).stat().st_size,
             'sha256':sha256((ROOT/p).read_bytes())} for p in files],
    }
    # Retain historical `files` member for existing source-manifest consumers.
    manifest['files']=manifest['source_entries']
    (ROOT/'SOURCE_MANIFEST.json').write_text(json.dumps(manifest,indent=2)+'\n')
    all_files=[*files, Path('SOURCE_MANIFEST.json')]
    zip_data={f'{MROOT}/{p.as_posix()}':(ROOT/p).read_bytes() for p in all_files}
    with zipfile.ZipFile(ZIP_PATH,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for path,data in sorted(zip_data.items()):
            info=zipfile.ZipInfo(path, date_time=(2026,12,10,0,0,0))
            info.compress_type=zipfile.ZIP_DEFLATED
            info.external_attr=0o644 << 16
            z.writestr(info,data,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    with TAR_PATH.open('wb') as target:
        with gzip.GzipFile(filename='',fileobj=target,mode='wb',mtime=0,compresslevel=9) as compressed:
            with tarfile.open(fileobj=compressed,mode='w') as archive:
                for path,data in sorted(zip_data.items()):
                    info=tarfile.TarInfo(path)
                    info.size=len(data);info.mode=0o644;info.uid=0;info.gid=0;info.mtime=0
                    archive.addfile(info,io.BytesIO(data))
    with zipfile.ZipFile(ZIP_PATH) as z:
        actual={name:z.read(name) for name in z.namelist()}
        assert len(z.namelist())==len(set(z.namelist()))
        assert all(not name.startswith('/') and '..' not in name.split('/') for name in actual)
    assert actual==zip_data, 'ZIP entries do not match source bytes'
    with tarfile.open(TAR_PATH, 'r:gz') as tar:
        names=tar.getnames()
        assert len(names)==len(set(names))
        assert all(tar.getmember(name).isfile() for name in names)
        actual_tar={name:tar.extractfile(name).read() for name in names}
    assert actual_tar==zip_data, 'TAR.GZ entries do not match source bytes'
    manifest_in_archive=json.loads(zip_data[f'{MROOT}/SOURCE_MANIFEST.json'])
    for entry in manifest_in_archive['files']:
        key=f"{MROOT}/{entry['path']}"
        assert len(zip_data[key])==entry['size'] and sha256(zip_data[key])==entry['sha256']
    checksums={path.name:sha256(path.read_bytes()) for path in (ZIP_PATH,TAR_PATH)}
    CHECKSUM_PATH.write_text(''.join(f'{digest}  {name}\n' for name,digest in checksums.items()))
    report={
        'release':'M18 v3.6.0 G0 PRENORMALIZED COMPLETE SOURCE',
        'source_file_count_excluding_manifest':len(files),
        'archive_file_count':len(zip_data),
        'all_entries_identical_between_source_zip_and_tar':True,
        'source_manifest_entry_hashes_verified':True,
        'checksums_sha256':checksums,
        **verification
    }
    REPORT_PATH.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'zip':str(ZIP_PATH),'tar':str(TAR_PATH),
                      'report':str(REPORT_PATH),'source_tests':verification['source_contract_tests_passed'],
                      'rust_files':verification['rust_files'],'archive_entries':len(zip_data)},indent=2))

if __name__=='__main__':
    package()
