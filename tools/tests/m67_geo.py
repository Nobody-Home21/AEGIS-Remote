"""Isolated operational tests. Synthetic DB1 rows, no third-party data."""
import sys,os,ssl,http.client,tempfile,ipaddress,shutil,time
from pathlib import Path
from playwright.sync_api import sync_playwright,expect
import m67_accounts as x

def install(tmp):
    ipv4=tmp/'V4.csv'
    ipv6=tmp/'V6.csv'
    ipv4.write_text('"0","2130706432","-","-"\n"2130706433","2130706433","US","United States"\r\n"2130706434","2130706434","CA","Canada"\n"3221225984","3221226239","GB","United Kingdom"\n')
    n=int(ipaddress.ip_address("2001:db8::"))
    ipv6.write_text(f'1,1,US,Test\n281470681743360,281474976710655,MX,Mapped\n{n},{n+10},DE,Germany\n')
    base=[x.host,'geo-install','-config',x.conf,'-tenant','North','-user','owner','-ipv4',ipv4,'-ipv6',ipv6]
    print(x.cmd(*base).stdout.strip(),flush=True)
    return base

def proposal(cookie,**values):
    d=x.directory(cookie)
    opt=d["security"]["geo"].get("admin",{})
    result=dict(context=d['context'],revision=opt.get('revision',1),enforce=True,allow_only=True,countries=['US'],preview=False,current=x.adminpwd)
    result.update(values)
    return result

def apply(cookie):
    assert x.req('/team/geo',proposal(cookie),cookie)[0]==200
    cfg=x.directory(cookie)['security']['geo']
    assert cfg['allowed'] and cfg['enforce'] and cfg['admin']['countries']==['US']
    print("PASS active Hub country allow list. Direct loopback exempt.",flush=True)

def check_peer(last,path,expected,forwarded=True):
    c=http.client.HTTPSConnection("127.0.0.1",x.port,source_address=(f"127.0.0.{last}",0),context=ssl.create_default_context(cafile=str(x.ca)),timeout=10)
    c.request('GET',path,headers={'X-Forwarded-For':'127.0.0.1','X-Real-IP':'127.0.0.1','Forwarded':'for=127.0.0.1'} if forwarded else {})
    r=c.getresponse()
    assert r.status==expected,(last,path,r.status,expected)
    if expected==403:
        assert r.getheader("cache-control")=="no-store" and b'network policy' in r.read()
    c.close()

def test(tmp,shots=None):
    root=tmp/'server'
    x.fresh(root)
    x.cmd(x.host,'team-create','-config',x.conf,'-tenant','South','-user','owner',secret=x.adminpwd)
    cmd=install(tmp)
    contract=root/'team.json'
    before=contract.read_bytes()
    bad=tmp/"wrong.csv"
    bad.write_text("10,20,CA,Canada\n20,22,US,Test")
    assert x.cmd(*cmd[:-3],bad,ok=False).returncode and contract.read_bytes()==before
    assert x.cmd(*cmd[:-3],tmp/'missing.csv',ok=False).returncode and contract.read_bytes()==before
    print("PASS refused bad CSV without replacing the previous database")
    with x.serving(root,x.url):
        a=x.login('North')
        b=x.login('South')
        assert 'admin' not in x.directory(b)['security']['geo']
        assert x.req('/team/geo',proposal(b),b)[0]==403
        assert x.cmd(*cmd,ok=False).returncode
        assert x.req('/team/geo',proposal(a,countries=['CA'],preview=True,current=''),a)[1]['peer_exempt']
        for addr in ('10.4.5.6','172.16.1.2','172.31.255.255','192.168.2.1','::ffff:10.10.0.1','127.0.0.2','fc00::3','fdff::1'):
            reply=x.req('/team/geo',proposal(a,address=addr,preview=True,current=''),a)
            assert reply[0]==200 and reply[1]['allowed'], reply
        for addr in ('172.32.0.1','172.15.255.255','100.64.0.1','fe80::2'):
            reply=x.req('/team/geo',proposal(a,address=addr,preview=True,current=''),a)
            assert reply[0]==200 and not reply[1]['allowed'],reply
        assert x.req('/team/geo',proposal(a,countries=['QQ']),a)[0]==400
        assert x.req('/team/geo',proposal(a,current="incorrect password"),a)[0]==401
        assert x.req('/team/geo',proposal(a,context='old'),a)[0]==409
        check_peer(3,'/',200)
        assert x.directory(a)['security']['geo']['admin']['counts']['observed']==1
        print('PASS monitor, wrong company, stale context, invalid country, wrong password and internal exemption')
        for addr,cc,allowed in [('::1','US',True),('::ffff:127.0.0.1','US',True),('2001:db8::a','DE',False),('2001:db8::b',None,False),('192.0.2.0','GB',False),('192.0.2.255','GB',False)]:
            reply=x.req('/team/geo',proposal(a,address=addr,preview=True,current=''),a)
            assert reply[0]==200 and reply[1]['country']==cc and reply[1]['allowed']==allowed,reply
        print('PASS IPv6, mapped IPv4, both IPv4 boundaries and unknown-address checks')
        stale=proposal(a)
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
            page=browser.new_page(ignore_https_errors=True,viewport={'width':1240,'height':920})
            issues=[]
            page.on('pageerror',lambda e:issues.append(str(e)))
            page.set_default_timeout(9500)
            x.ui_login(page,'North')
            if shots:page.screenshot(path=str(shots/'directory-country.png'))
            page.click('#countryAccess')
            page.select_option('#geoRule','allow')
            page.select_option('#geoAction','enforce')
            page.fill('#geoSearch','Canada')
            page.check('#geoList input[value=CA]')
            page.click('#geoTry')
            expect(page.locator('#geoResult')).to_contain_text('Internal network · exempt')
            expect(page.locator('#geoSave')).to_be_enabled()
            page.uncheck('#geoList input[value=CA]')
            page.fill('#geoSearch','')
            page.check('#geoList input[value=US]')
            page.click('#geoOnly')
            assert page.locator('#geoList input').count()==1
            page.click('#geoOnly')
            page.fill('#geoIp','2001:db8::1')
            page.click('#geoTry')
            expect(page.locator('#geoResult')).to_contain_text('DE · block')
            expect(page.locator('#geoSave')).to_be_enabled()
            for w in [390,932,1240]:
                page.set_viewport_size({'width':w,'height':920})
                page.wait_for_timeout(140)
                assert page.evaluate("['geoDialog','geoForm','geoList'].every(id=>{const n=document.getElementById(id);return n.scrollWidth<=n.clientWidth+1})"),w
                if shots:page.screenshot(path=str(shots/f'geo-{w}.png'))
            page.fill('#geoPassword',x.adminpwd)
            page.click('#geoSave')
            page.wait_for_selector('#geoDialog',state='hidden')
            expect(page.locator('#countryMode')).to_contain_text('Enforcing')
            page.click('#security')
            expect(page.locator('#geoSummary')).to_contain_text('Enforced')
            assert not issues,issues
            browser.close()
        assert x.req('/team/geo',stale,a)[0]==409
        for path in ['/','/team.js','/team/login','/web/','/web/api/sessions','/v1/sessions','/team/directory','/team/geo']:
            check_peer(2,path,403)
        check_peer(3,'/',403)
        for peer in (1,2,3):check_peer(peer,'/',200,False)
        assert x.directory(a)['security']['geo']['admin']['counts']['blocked']>=9
        print('PASS browser search, preview, revision guard, allow list, ambiguous proxy denied, direct internal peers exempt, route coverage and three layouts')
    with x.serving(root,x.url):
        check_peer(2,'/',403)
        a=x.login('North')
        assert x.req('/team/geo',proposal(a,allow_only=False,countries=['CA']),a)[0]==200
        check_peer(2,'/',403)
        check_peer(3,'/',403)
        for peer in (1,2,3):check_peer(peer,'/',200,False)
        print('PASS persisted enforcement and exemptions under both rule modes')
    x.cmd(*cmd)
    with x.serving(root,x.url):
        check_peer(2,'/',403)
    index=next(root.glob('team.geo-*'))
    backup=tmp/'index'
    index.rename(backup)
    launch=[x.host,'serve-team','-config',x.conf,'-assets',root/'Web']
    assert x.cmd(*launch,ok=False).returncode
    shutil.copyfile(backup,index)
    index.chmod(0o600)
    index.write_bytes(index.read_bytes()[:-1]+b'Z')
    assert x.cmd(*launch,ok=False).returncode
    index.unlink()
    backup.rename(index)
    x.cmd(x.host,'geo-monitor','-config',x.conf)
    with x.serving(root,x.url):
        check_peer(2,'/',200)
    print('PASS reload retains policy, missing and corrupted index prevent startup, offline recovery returns to monitoring')

def scale(tmp):
    """Opt-in million-range synthetic DB1 check. No network data or API keys."""
    root=tmp/'service'
    x.fresh(root)
    source=tmp/'million.csv'
    with source.open('w') as out:
        for i in range(1_000_000):
            code,name=('US','United States') if i%2==0 else ('DE','Germany')
            print(f'"{i*4096}","{(i+1)*4096-1}","{code}","{name}"',file=out)
    start=time.monotonic()
    x.cmd(x.host,'geo-install','-config',x.conf,'-tenant','North','-user','owner','-ipv4',source)
    duration=time.monotonic()-start
    assert next(root.glob('team.geo-*')).stat().st_size==34_000_000
    with x.serving(root,x.url):
        operator=x.login()
        admin=x.directory(operator)['security']['geo']['admin']
        assert admin['ipv4']==1_000_000 and not admin['ipv6']
        for i in [0,1,2,37,55555,222222,499999,500000,999999,1000000]:
            request=proposal(operator,preview=True,current='',address=str(ipaddress.IPv4Address(i*4096+4095)))
            status,answer,_=x.req('/team/geo',request,operator)
            assert status==200 and answer['country']==(None if i==1000000 else 'DE' if i%2 else 'US')
    print(f'PASS million-row import in {duration:.2f}s, reload and sampled lookups')

def supplied(tmp,source,shots):
    import csv,hashlib
    root=tmp/'hub'
    x.fresh(root)
    codes=set()
    expected=0
    samples={}
    with source.open(encoding="utf-8-sig",newline="") as handle:
        for i,(lo,hi,code,name) in enumerate(csv.reader(handle)):
            if code!='-':
                codes.add(code)
                expected+=1
            if i in [0,1,2,250,19000,50000,170000,250000]:
                samples[int(lo)]=samples[int(hi)]=None if code=='-' else code
        samples[int(hi)]=None if code=='-' else code
    print("CSV SHA-256",hashlib.sha256(source.read_bytes()).hexdigest())
    print(x.cmd(x.kit/"country-access.sh","check",source).stdout.strip())
    print(x.cmd(x.host,"geo-install","-config",x.conf,"-tenant","North","-user","owner","-ipv4",source).stdout.strip())
    with x.serving(root,x.url):
        operator=x.login()
        g=x.directory(operator)['security']['geo']
        assert set(g['admin']['available'])==codes and g['admin']['ipv4']==expected and not g['enforce']
        for ip,code in samples.items():
            status,reply,_=x.req('/team/geo',proposal(operator,preview=True,current='',address=str(ipaddress.IPv4Address(ip))),operator)
            assert status==200 and reply['country']==code,(ip,code,status,reply)
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
            page=browser.new_page(ignore_https_errors=True,viewport={'width':1360,'height':960})
            page.set_default_timeout(12000)
            x.ui_login(page,'North')
            page.click('#countryAccess')
            assert page.locator('#geoList input').count()==len(codes)
            page.select_option('#geoRule','deny')
            page.fill('#geoSearch','Canada')
            page.check('#geoList input[value=CA]')
            page.click('#geoOnly')
            page.click('#geoClear')
            page.select_option('#geoRule','allow')
            page.fill('#geoSearch','United States')
            page.check('#geoList input[value=US]')
            page.fill('#geoIp','8.8.8.8')
            page.click('#geoTry')
            expect(page.locator('#geoSave')).to_be_enabled()
            if shots:page.screenshot(path=str(shots/'DB1-preview.png'))
            page.fill('#geoPassword',x.adminpwd)
            page.click('#geoSave')
            page.wait_for_selector('#geoDialog',state='hidden')
            expect(page.locator('#countrySummary')).to_contain_text('1 of '+str(len(codes)))
            if shots:page.screenshot(path=str(shots/'DB1-home.png'))
            browser.close()
    with x.serving(root,x.url):
        g=x.directory(x.login())['security']['geo']
        assert g['admin']['countries']==['US'] and not g['enforce']
    print("PASS supplied DB1 corpus,",expected,"assigned ranges,",len(codes),"countries,",len(samples),"sampled boundaries, UI selection, monitor save and restart")

if __name__=='__main__':
    if not __debug__:raise SystemExit('Assertions required')
    with tempfile.TemporaryDirectory() as folder:
        test(Path(folder),Path(sys.argv[2]) if len(sys.argv)>2 else None)
    if os.getenv('AEGIS_TEST_GEO_SCALE')=='1':
        with tempfile.TemporaryDirectory() as folder:
            scale(Path(folder))

    if os.environ.get("AEGIS_DB1_CSV"):
        with tempfile.TemporaryDirectory() as folder:
            supplied(Path(folder),Path(os.environ["AEGIS_DB1_CSV"]).resolve(),Path(sys.argv[2]) if len(sys.argv)>2 else None)
