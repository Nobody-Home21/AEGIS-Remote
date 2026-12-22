"""Package verified source only; no build or OS execution assertions."""
from pathlib import Path
import hashlib, json, tarfile, zipfile, shutil, tempfile, subprocess, sys
BASE=Path(__file__).resolve().parents[1]
OUT=BASE.parent
NAME=BASE.name
EXCLUDED_DIRS={'.pytest_cache','__pycache__','target','dist','.git'}
EXCLUDED_FILES={'SOURCE_MANIFEST.json'}

def source_files():
    files=[]
    for p in BASE.rglob('*'):
        if not p.is_file() or any(part in EXCLUDED_DIRS for part in p.relative_to(BASE).parts):continue
        if p.name in EXCLUDED_FILES or p.suffix == '.pyc':continue
        files.append(p)
    return sorted(files)

def sha(data):return hashlib.sha256(data).hexdigest()

def package():
    files=source_files()
    records=[{'path':f.relative_to(BASE).as_posix(),'bytes':f.stat().st_size,'sha256':sha(f.read_bytes())} for f in files]
    (BASE/'SOURCE_MANIFEST.json').write_text(json.dumps({'name':NAME,'classification':'SOURCE_ONLY',
        'files':records},indent=2)+'\n')
    files.append(BASE/'SOURCE_MANIFEST.json')
    zip_path=OUT/(NAME+'_SOURCE.zip'); tar_path=OUT/(NAME+'_SOURCE.tar.gz')
    with zipfile.ZipFile(zip_path,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for f in files:z.write(f,arcname=NAME+'/'+f.relative_to(BASE).as_posix())
    with tarfile.open(tar_path,'w:gz') as t:
        for f in files:t.add(f,arcname=NAME+'/'+f.relative_to(BASE).as_posix(),recursive=False)
    for archive in (zip_path,tar_path):
        if archive.suffix=='.zip':
            with zipfile.ZipFile(archive) as z:
                assert z.testzip() is None
                names=set(z.namelist())
                assert len(names)==len(files)
                for f in files:
                    assert z.read(NAME+'/'+f.relative_to(BASE).as_posix())==f.read_bytes()
        else:
            with tarfile.open(archive,'r:gz') as t:
                names=set(t.getnames())
                assert len(names)==len(files)
    sums=OUT/(NAME+'_SHA256SUMS.txt')
    sums.write_text(''.join(sha(p.read_bytes())+'  '+p.name+'\n' for p in [zip_path,tar_path]))
    with tempfile.TemporaryDirectory(prefix='aegis-m10-clean-') as tmp:
        with zipfile.ZipFile(zip_path) as z:z.extractall(tmp)
        src=Path(tmp)/NAME
        manifest=json.loads((src/'SOURCE_MANIFEST.json').read_text())
        for item in manifest['files']:
            f=src/item['path'];assert f.is_file() and f.stat().st_size==item['bytes'] and sha(f.read_bytes())==item['sha256']
        res=subprocess.run([sys.executable,str(src/'tools/run_m10_validation.py')],cwd=src,capture_output=True,text=True,timeout=100)
        assert res.returncode==0, res.stdout+'\n'+res.stderr
        print('Clean extraction and structural regression:',res.stdout.strip().splitlines()[-4:])
    summary={'name':NAME,'classification':'SOURCE_ONLY_NOT_COMPILED',
        'source_files_including_manifest':len(files),
        'zip_bytes':zip_path.stat().st_size,'tar_bytes':tar_path.stat().st_size,
        'zip_sha256':sha(zip_path.read_bytes()),'tar_sha256':sha(tar_path.read_bytes()),
        'clean_extract_and_source_checks':'PASS','rust_compiler_tests':'NOT_RUN',
        'real_remote_control':'NOT_IMPLEMENTED','windows_msi_or_exe':'NOT_BUILT'}
    (OUT/(NAME+'_PACKAGE_VERIFICATION.json')).write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary,indent=2))

if __name__=='__main__':package()
