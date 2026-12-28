"""Restore a new private loopback installation from a stopped server."""
import os, sys, time, tempfile, json, ssl, http.client, secrets
from pathlib import Path
import m67_accounts as h
import m67_geo as geo
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"deploy/team-linux"))
import recovery as r
import subprocess

if not __debug__:
    raise SystemExit("Assertions are required")


def run(tmp):
    base=tmp/'hub'
    target=tmp/'cold'
    standby=tmp/'standby'
    h.fresh(base)
    geo.install(tmp)
    key=tmp/'recovery.key'
    def newkey(name):
        subprocess.run(['age-keygen','-o',name],stderr=subprocess.DEVNULL,check=True)
        return subprocess.check_output(['age-keygen','-y',name],text=True).strip()
    recipient=newkey(key)
    def peer():
        c=http.client.HTTPSConnection('127.0.0.1',h.port,context=ssl.create_default_context(cafile=str(h.ca)),
                                     timeout=12,source_address=('127.0.0.2',0))
        c.request('POST','/team/login',json.dumps(dict(user='owner',password='incorrect')),{
            "Origin":h.url, "X-Aegis-Team":"1","Content-Type":"application/json"})
        res=c.getresponse()
        res.read()
        c.close()
        return res.status
    with h.serving(base,h.url):
        c=h.login()
        h.change(c,"add","retired",role="technician",password=secrets.token_urlsafe(20))
        h.change(c,"disable","retired")
        assert [peer() for _ in range(5)]==[401,401,401,401,429]
        try:
            r.seal(target,recipient,base,base,None)
            raise AssertionError('Writer lock missing')
        except BlockingIOError:
            pass
    before=json.loads((base/'team.json').read_bytes())['payload']
    start=time.monotonic()
    digest=r.seal(target,recipient,base,base,None)
    assert b'PRIVATE KEY' not in target.read_bytes() and b'team.json' not in target.read_bytes()
    assert r.unseal(target,digest,key,scratch=tmp)
    other=tmp/'other'
    rotated=tmp/'next.age'
    pin=r.seal(rotated,newkey(other),base,base,None)
    assert r.unseal(rotated,pin,other,scratch=tmp)
    for file,checksum,wrong in [(rotated,pin,key),(target,digest,other)]:
        try:
            r.unseal(file,checksum,wrong,tmp/'wrong')
            raise AssertionError('Incorrect identity accepted')
        except (r.tarfile.TarError,ValueError):assert not (tmp/'wrong').exists()
    r.unseal(target,digest,key,standby)
    print('PASS encrypted backup, key rotation and refusal of wrong key')
    assert (standby/'state/team.json').read_bytes()==(base/'team.json').read_bytes()
    with target.open('r+b') as f:
        f.seek(-1,2)
        v=f.read(1)[0]
        f.seek(-1,2)
        f.write(bytes([v^1]))
    try:
        r.unseal(target,r.digest(target),key,tmp/'forged')
        raise AssertionError('Forged digest accepted')
    except (ValueError,r.tarfile.TarError):assert not (tmp/'forged').exists()
    print('PASS corrupted ciphertext refused even with a recalculated transport hash')
    try:
        r.unseal(target,digest,key,tmp/'damaged')
        raise AssertionError('Tamper not detected')
    except ValueError:
        assert not (tmp/'damaged').exists()
    print('PASS writer exclusion, matching recovery files, damaged snapshot refused')
    base.rename(tmp/'quarantine')
    app=standby/'app'
    cfg=app/'server.json'
    config=json.loads(cfg.read_bytes())
    for field in ('tls_cert','tls_key','client_ca'):
        config[field]=str(app/Path(config[field]).name)
    state=standby/'state/team.json'
    config['state_file']=str(state)
    cfg.write_text(json.dumps(config))
    h.ca=app/'lab-ca.pem'
    with h.serving(app,h.url):
        assert h.req('/team/directory',cookie=c)[0]==401
        assert peer()==429
        d=h.directory(h.login())
        assert next(u for u in d['users'] if u['user']=='retired')['disabled']
        assert d['security']['geo']['admin']['ipv4']==3
        after=json.loads(state.read_bytes())['payload']
        assert before['ip_bans']==after['ip_bans'] and before['audit'] and before['audit']==after['audit'][:len(before['audit'])]
        print("PASS staged recovery, TLS login, stale cookie rejected, bans, audit, disabled grant and DB1 restored in %.2fs"%(time.monotonic()-start))

if __name__=="__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
