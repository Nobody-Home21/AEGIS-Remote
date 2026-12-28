"""Exercise the installed Team HTTPS listener in a disposable loopback lab."""
import http.client,json,socket,ssl,subprocess,sys,tempfile,time
from pathlib import Path
import m67_accounts as x
import m67_geo as geo

def get(path,agent='Browser',**headers):
    c=http.client.HTTPSConnection('127.0.0.1',x.port,timeout=6,context=ssl.create_default_context(cafile=str(x.ca)))
    c.request('GET',path,headers={'User-Agent':agent,**headers})
    res=c.getresponse()
    reply=res.status,res.getheader('X-Robots-Tag',''),res.read()
    c.close()
    return reply

if not __debug__:raise SystemExit('Assertions required')
with tempfile.TemporaryDirectory() as tmp:
    p=Path(tmp)
    root=p/'server'
    x.fresh(root)
    geo.install(p)
    capture=p/'journal'
    with capture.open('wb') as out:
        proc=subprocess.Popen([x.host,'serve-team','-config',x.conf,'-assets',root/'Web'],stderr=out,stdout=out)
        try:
            for attempt in range(80):
                try:
                    with socket.create_connection(('127.0.0.1',x.port),timeout=1) as s:
                        s.sendall(b'GET / HTTP/1.1\r\n\r\n')
                    break
                except OSError: time.sleep(.1)
            a=x.login()
            geo.apply(a)
            geo.check_peer(2,'/',403)
            for agent in ('Googlebot','Bingbot','DuckDuckBot','Applebot','Browser'):
                status,index,_=get('/',agent)
                assert status==200 and index.startswith('index,'),(agent,status,index)
                if agent!='Browser':
                    status,index,_=get('/web/',agent)
                    assert status==403 and index.startswith('noindex,'),(agent,status,index)
            status,index,body=get('/robots.txt','GPTBot')
            assert status==200 and 'noindex' in index and b'Allow: /$' in body and b'User-agent: *\nDisallow: /' in body
            assert get('/','GPTBot')[0]==403
            assert get('/team.js')[0]==200
            for url,h in [('/team.js',{}),('/',{'Cookie':a}),('/',{'Authorization':'Bearer sentinel-A'}),('/?token=sentinel-B',{}),('/sentinel-C',{'Referer':'sentinel-D'})]:
                status,index,_=get(url,'Browser sentinel-E',**h)
                assert index.startswith('noindex,'),(url,status,index)
            x.req('/team/login',dict(user='sentinel-F',password='sentinel-G'))
            time.sleep(.3)
        finally:
            proc.terminate()
            proc.wait(timeout=8)
    raw=capture.read_text()
    assert all(s not in raw for s in (x.adminpwd,a,a.split('=',1)[-1],'sentinel-'))
    viewer=Path(__file__).resolve().parents[2]/'deploy/team-linux/traffic.py'
    def read(*args):
        return subprocess.check_output([sys.executable,'-I','-B',viewer,'--stdin',*args],text=True,input=raw)
    rows=[json.loads(s) for s in read().splitlines()]
    assert {'tls_failed','ambiguous_proxy','crawler','served','unauthorized'}<={r['reason'] for r in rows}
    assert any(r.get('route')=='unmatched' for r in rows)
    assert any(r.get('route')=='/team/login' and r['status']==204 and r['method']=='POST' for r in rows)
    assert json.loads(read('--summary','--status','403'))['events']==6
    assert json.loads(read('--summary','--peer','127.0.0.2'))['events']==1
    print('PASS verified HTTPS, root-only indexing, declared crawler restrictions, TLS errors, proxy rejection, secret redaction, summary, IP and status filters')
