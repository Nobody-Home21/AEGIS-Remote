"""Rehearse an offline lab runtime switch and state rollback. Use with M70 and M71 native kits."""
from pathlib import Path
import os,sys,tempfile,shutil,secrets,subprocess,time,json
sys.path[:0]=[str(Path.cwd()/d) for d in ['tools/tests','deploy/team-linux']]
import m67_accounts as x
import recovery as r
if not __debug__ or len(sys.argv)!=3:raise SystemExit('Run from Source. python3 -B Upgrade.py M70-KIT M71-KIT')
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix='aegis-rollback-') as td:
 p=Path(td);base=p/'hub';x.fresh(base)
 kit=Path(sys.argv[2]).resolve()
 assert 'M70' in str(x.kit) and 'M71' in str(kit)
 with x.serving(base,x.url):
  old=x.login();x.change(old,'add','retired',role='technician',password=secrets.token_urlsafe(24))
  x.change(old,'disable','retired')
  machine,_=x.bind(p/'pc','Early');before=x.directory(old)['machines'][0]['support']
 key=p/'cold.key';archive=p/'cold.age'
 subprocess.run(['age-keygen','-o',key],check=True,stderr=subprocess.DEVNULL)
 recipient=subprocess.check_output(['age-keygen','-y',key],text=True).strip()
 pin=r.seal(archive,recipient,base,base,None)
 original=r.digest(base/'team.json')
 for name in ['Hub/aegis-hub','Hub/aegis-link','Web/codec.js','Web/codec_bg.wasm']:
  shutil.copy2(kit/name,base/name)
 def verify(stale):
  assert x.req('/team/directory',cookie=stale)[0]==401
  current=x.login();directory=x.directory(current)
  assert next(u for u in directory['users'] if u['user']=='retired')['disabled']
  assert directory['machines'][0]['support']==before
  assert x.req('/v1/hosts/heartbeat/web',profile=machine,method='PUT')[0]==200
  return current
 with x.serving(base,x.url):
  current=verify(old)
  print('PASS M70 state opened in M71, same machine and disabled user, stale cookie refused')
 start=time.monotonic()
 base.rename(p/'isolated')
 out=p/'standby';r.unseal(archive,pin,key,out)
 (out/'app').rename(base)
 for f in (out/'state').iterdir():f.rename(base/f.name)
 assert r.digest(base/'team.json')==original
 assert r.digest(base/'Hub/aegis-hub')==r.digest(x.kit/'Hub/aegis-hub')
 with x.serving(base,x.url):
  verify(current)
  print('PASS M70 encrypted cold rollback to matching ledger and runtime in %.2f seconds, on same lab machine'%(time.monotonic()-start))
