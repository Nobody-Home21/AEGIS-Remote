"""Complete, per-file SHA-256 verified M16 source distribution. Not a binary build."""
from __future__ import annotations
import hashlib
import json
import shutil
import tarfile
import zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OUT=Path('/mnt/data')
NAME=ROOT.name
EXCLUDED={'.pytest_cache','__pycache__','.git','target','dist','.venv'}

def digest(blob:bytes)->str:return hashlib.sha256(blob).hexdigest()
def included(p:Path)->bool:
    return p.is_file() and p.name != 'SOURCE_MANIFEST.json' and p.suffix not in {'.pyc','.pyo'} and not (set(p.relative_to(ROOT).parts)&EXCLUDED)
def run():
    validation=json.loads((ROOT/'quality/validation-m16.json').read_text())
    assert validation['source_contracts']['status']=='PASS', 'source contracts failed'
    assert validation['rust_source_lexical']['status']=='PASS', 'lexical source failed'
    assert validation['manifests_and_examples']['status']=='PASS', 'manifest checks failed'
    assert validation['release_decision']=='NO_GO'
    sources=sorted(p for p in ROOT.rglob('*') if included(p))
    entries=[{'path':p.relative_to(ROOT).as_posix(), 'sha256':digest(p.read_bytes()),
        'bytes':p.stat().st_size} for p in sources]
    manifest={'name':NAME,'milestone':'M16','classification':'EXPERIMENTAL_SOURCE_ONLY_NOT_PRODUCTION',
        'built_executables':False,'windows_runtime_tested':False,'files':entries}
    manifest_path=ROOT/'SOURCE_MANIFEST.json'
    manifest_path.write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    package_paths=sources+[manifest_path]
    zip_path=OUT/(NAME+'_SOURCE.zip')
    tar_path=OUT/(NAME+'_SOURCE.tar.gz')
    with zipfile.ZipFile(zip_path,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for path in package_paths:
            info=zipfile.ZipInfo(f'{NAME}/{path.relative_to(ROOT).as_posix()}',(2026,12,9,0,0,0))
            info.external_attr=0o644<<16
            info.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(info,path.read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    with tarfile.open(tar_path,'w:gz') as t:
        for path in package_paths:
            name=f'{NAME}/{path.relative_to(ROOT).as_posix()}'
            info=t.gettarinfo(str(path),arcname=name)
            info.uid=0;info.gid=0;info.uname='';info.gname='';info.mtime=0
            with path.open('rb') as source:t.addfile(info,source)
    with zipfile.ZipFile(zip_path) as z:
        assert z.testzip() is None and len(z.namelist())==len(package_paths)
        assert json.loads(z.read(f'{NAME}/SOURCE_MANIFEST.json'))==manifest
        for item in entries:
            data=z.read(f'{NAME}/{item["path"]}')
            assert len(data)==item['bytes'] and digest(data)==item['sha256'],item['path']
    with tarfile.open(tar_path,'r:gz') as t:
        members=[m for m in t.getmembers() if m.isfile()]
        assert len(members)==len(package_paths)
        for item in entries:
            obj=t.extractfile(f'{NAME}/{item["path"]}')
            assert obj is not None
            data=obj.read()
            assert len(data)==item['bytes'] and digest(data)==item['sha256'],item['path']
    val_path=OUT/(NAME+'_VALIDATION.json')
    acceptance=OUT/(NAME+'_GATES_AND_WINDOWS_ACCEPTANCE.md')
    shutil.copyfile(ROOT/'quality/validation-m16.json',val_path)
    shutil.copyfile(ROOT/'docs/M16_GATE_STATUS_AND_ACCEPTANCE.md',acceptance)
    source_out=[zip_path,tar_path,val_path,acceptance]
    sums=OUT/(NAME+'_SHA256SUMS.txt')
    sums.write_text(''.join(f'{digest(p.read_bytes())}  {p.name}\n' for p in source_out))
    summary={'milestone':'M16','classification':'SOURCE_ONLY_EXPERIMENTAL_NOT_PRODUCTION',
        'files_in_archive':len(package_paths),'rust_source_files':validation['rust_source_lexical']['source_files_scanned'],
        'source_contracts_passed':validation['source_contracts']['passed'],
        'rust_compilation_tested':False,'windows_release_built':False,
        'signed_msi_exe_built':False,'two_machine_accepted':False,
        'zip_per_file_hashes_verified':True,'tar_per_file_hashes_verified':True,
        'checksums':{p.name:{'sha256':digest(p.read_bytes()),'bytes':p.stat().st_size}
                     for p in source_out+[sums]}}
    package_report=OUT/(NAME+'_PACKAGE_VERIFICATION.json')
    package_report.write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary,indent=2))

if __name__=='__main__':run()
