"""Local verification of operator staging, live direct LAN and fail-closed forwarded requests."""
import http.client,os,runpy,ssl,sys,tempfile,secrets
from pathlib import Path
import m67_accounts as x
if not __debug__:raise SystemExit("Run with assertions enabled")
stage=runpy.run_path(str(Path(__file__).resolve().parents[2]/'deploy/team-linux/configure-cloudflare.py'))['stage']
with tempfile.TemporaryDirectory() as tmp:
    top=Path(tmp)
    (top/'systemd/system').mkdir(parents=True)
    secret=secrets.token_hex(32)
    for bad in ('','a'*63,'x'*64):
        try:stage(top,bad)
        except ValueError:pass
        else:raise AssertionError('Bad key accepted')
    stage(top,secret)
    key=top/'aegis-team-edge/origin.key'
    unit=top/'systemd/system/aegis-team.service.d/71-aegis-origin.conf'
    assert key.stat().st_mode&0o777==0o600 and secret not in unit.read_text()
    try:stage(top,secrets.token_hex(32))
    except FileExistsError:pass
    else:raise AssertionError('Replaced existing credentials')
    assert key.read_text().strip()==secret
    print('PASS private staging, format and overwrite refusal')
    root=top/'team'
    x.fresh(root)
    os.environ['AEGIS_CLOUDFLARE_KEY_FILE']=str(key)
    x.env['AEGIS_CLOUDFLARE_KEY_FILE']=str(key)
    with x.serving(root,x.url):
        info=x.directory(x.login())['security']['connection']
        assert info['edge_mode'] and info['internal'] and not info['verified_edge']
        for header in [{'X-Forwarded-For':'192.168.10.51'},{'CF-Connecting-IP':'192.0.2.8','X-Aegis-Origin':secret},{}]:
            c=http.client.HTTPSConnection('127.0.0.1',x.port,timeout=8,context=ssl.create_default_context(cafile=str(x.ca)))
            c.request('GET','/',headers=header)
            r=c.getresponse()
            assert r.status==(403 if header else 200)
            assert secret.encode() not in r.read()
            c.close()
    print("PASS HTTPS direct sign-in, connection metadata and rejection of simulated forwarded loopback traffic")
