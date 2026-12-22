"""Deterministic M12 source packaging. Never publishes/claims compiled binaries."""
from __future__ import annotations
import hashlib, io, json, os, shutil, tarfile, zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT.parent
NAME=ROOT.name
EXCLUDE={'.pytest_cache','__pycache__','.git','target','dist','.venv'}

def included(p):
    if p.name=='SOURCE_MANIFEST.json':return False
    if any(part in EXCLUDE for part in p.relative_to(ROOT).parts):return False
    if p.suffix in {'.pyc','.pyo','.lock'} and p.name!='Cargo.lock':return False
    return True

def sha(data:bytes)->str:return hashlib.sha256(data).hexdigest()

def package():
    files=sorted(p for p in ROOT.rglob('*') if p.is_file() and included(p))
    listing=[{'path':p.relative_to(ROOT).as_posix(),'sha256':sha(p.read_bytes()),
              'bytes':p.stat().st_size} for p in files]
    manifest={'name':NAME,'classification':'SOURCE_ONLY_NOT_PRODUCTION',
              'compiled_rust':False,'msi_or_exe_built':False,'files':listing}
    (ROOT/'SOURCE_MANIFEST.json').write_text(json.dumps(manifest,indent=2)+'\n')
    zip_path=OUT/f'{NAME}_SOURCE.zip'
    tar_path=OUT/f'{NAME}_SOURCE.tar.gz'
    zipped=files+[ROOT/'SOURCE_MANIFEST.json']
    with zipfile.ZipFile(zip_path,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for p in zipped:z.write(p,f'{NAME}/{p.relative_to(ROOT).as_posix()}')
    with tarfile.open(tar_path,'w:gz') as t:
        for p in zipped:t.add(p,arcname=f'{NAME}/{p.relative_to(ROOT).as_posix()}')
    assert zipfile.ZipFile(zip_path).testzip() is None
    for archive in [zip_path,tar_path]:
        if archive.stat().st_size<15000:raise ValueError('package unexpectedly small')
    check={a.name:sha(a.read_bytes()) for a in [zip_path,tar_path]}
    sums=OUT/f'{NAME}_SHA256SUMS.txt'
    sums.write_text(''.join(f'{v}  {k}\n' for k,v in check.items()))
    verification={'source_files':len(files),'zip_bytes':zip_path.stat().st_size,
        'tar_gz_bytes':tar_path.stat().st_size,'sha256':check,
        'source_only':True,'rust_compiled':False}
    (OUT/f'{NAME}_PACKAGE_VERIFICATION.json').write_text(json.dumps(verification,indent=2)+'\n')
    print(json.dumps(verification,indent=2))
if __name__=='__main__':package()
