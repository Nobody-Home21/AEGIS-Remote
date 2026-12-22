"""Reproducible-ish M9 source packaging with SHA-256 manifest.

This packages SOURCE, not Windows binaries. Never label it an installed product.
"""
from __future__ import annotations
import hashlib
import io
import json
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT.parent
NAME=ROOT.name
SKIP_PARTS={'.pytest_cache','__pycache__','.git','.mypy_cache','target','dist'}

def digest(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        while buf:=f.read(1<<20):h.update(buf)
    return h.hexdigest()

def collect():
    result=[]
    for path in sorted(ROOT.rglob('*')):
        if not path.is_file():continue
        if any(part in SKIP_PARTS for part in path.relative_to(ROOT).parts):continue
        if path.suffix in ('.pyc','.pyo'):continue
        if path.name=='SOURCE_MANIFEST.json':continue
        result.append(path)
    return result

def package():
    files=collect()
    items=[{'path':p.relative_to(ROOT).as_posix(),'sha256':digest(p),'size':p.stat().st_size} for p in files]
    manifest={'package':NAME,'classification':'SOURCE_ONLY_NOT_COMPILED',
              'source_files':len(items),'files':items,
              'not_included':['compiled Rust executables','MSI installer','Setup EXE']}
    mf=ROOT/'SOURCE_MANIFEST.json'
    mf.write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    files=collect()+[mf]
    files=sorted(files,key=lambda p:p.relative_to(ROOT).as_posix())
    zip_path=OUT/f'{NAME}_SOURCE_AND_INSTALLER.zip'
    tar_path=OUT/f'{NAME}_SOURCE_AND_INSTALLER.tar.gz'
    with zipfile.ZipFile(zip_path,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as archive:
        for path in files:archive.write(path,arcname=f'{NAME}/{path.relative_to(ROOT).as_posix()}')
    with tarfile.open(tar_path,'w:gz') as archive:
        for path in files:archive.add(path,arcname=f'{NAME}/{path.relative_to(ROOT).as_posix()}',recursive=False)
    with zipfile.ZipFile(zip_path) as archive:
        if archive.testzip():raise RuntimeError('ZIP CRC verification failed')
        expected={f'{NAME}/{p.relative_to(ROOT).as_posix()}' for p in files}
        if set(archive.namelist())!=expected:raise RuntimeError('ZIP entries do not match source')
        # In-memory verification additionally checks each archived payload against the manifest.
        for item in items:
            payload=archive.read(f'{NAME}/{item["path"]}')
            if hashlib.sha256(payload).hexdigest()!=item['sha256']:
                raise RuntimeError(f'SHA mismatch inside ZIP: {item["path"]}')
    with tarfile.open(tar_path,'r:gz') as archive:
        expected={f'{NAME}/{p.relative_to(ROOT).as_posix()}' for p in files}
        if {m.name for m in archive.getmembers()}!=expected:raise RuntimeError('TAR entries do not match source')
    hashes=OUT/f'{NAME}_SHA256SUMS.txt'
    hashes.write_text(''.join(f'{digest(path)}  {path.name}\n' for path in (zip_path,tar_path)),encoding='ascii')
    stats={'zip':str(zip_path),'zip_size_bytes':zip_path.stat().st_size,
           'tar':str(tar_path),'tar_size_bytes':tar_path.stat().st_size,
           'source_files':len(items),'source_entries_with_manifest':len(files),
           'archive_integrity':'PASS','manifest_digest':digest(mf),'sha256sums':str(hashes)}
    (OUT/f'{NAME}_PACKAGE_VERIFICATION.json').write_text(json.dumps(stats,indent=2)+'\n')
    print(json.dumps(stats,indent=2))
    return 0

if __name__=='__main__':sys.exit(package())
