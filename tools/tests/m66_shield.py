"""M66 local-only timing, UI and request-filter checks against the packaged Hub."""
import tempfile,time,os,sys,ssl,http.client,json
from pathlib import Path
from playwright.sync_api import sync_playwright
import m66_accounts as hub

def test(tmp):
    root=tmp/'hub'
    hub.fresh(root)
    ctx=ssl.create_default_context(cafile=str(hub.ca))
    def login(user='owner',password='wrong',path='/team/login',headers=None):
        h={'Content-Type':'application/json','X-Aegis-Team':'1','Origin':hub.url}
        h.update(headers or {})
        c=http.client.HTTPSConnection('127.0.0.1',hub.port,context=ctx,timeout=15)
        c.request('POST',path,headers=h,body=json.dumps(dict(user=user,password=password)))
        r=c.getresponse();raw=r.read()
        c.close()
        if r.status==429:
            assert r.getheader('Cache-Control')=='no-store'
            assert json.loads(raw)['retry_after']==int(r.getheader('Retry-After'))
        return r.status,int(r.getheader('Retry-After','0'))
    with hub.serving(root,hub.url):
        assert login(path='/team/login?x=1')[0] in (400,403)
        assert login(path='/team/login',headers={'X-HTTP-Method-Override':'PATCH'})[0]==400
        assert login(password=hub.adminpwd)[0]==204
        print('PASS protected route query and method override rejected, valid login accepted')
    with hub.serving(root,hub.url),sync_playwright() as pw:
        cookie=hub.login()
        for i in range(4):
            assert login(user='owner' if i%2 else 'owner@North')[0]==401
        assert login()==(429,600)
        assert login(password=hub.adminpwd,headers={'X-Forwarded-For':'192.0.2.33'})[0]==429
        assert 590<=hub.req('/team/directory',cookie=cookie)[1]['security']['retry_after']<=600
        assert hub.req('/web/api/sessions',hub.support_req('1'*16),cookie=cookie)[0]==429
        assert hub.req('/team/logout',{},cookie=cookie)[0]==204
        print('PASS login ban spans connection endpoints, spoofed forwarding ignored, logout available')
        browser=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
        page=browser.new_page(ignore_https_errors=True,viewport={'width':1280,'height':800})
        page.goto(hub.url)
        def attempt():
            page.fill('input[name=user]','owner')
            page.fill('input[name=password]',hub.adminpwd)
            with page.expect_response(lambda r:r.url.endswith('/team/login')) as result:page.click('#login button')
            page.wait_for_selector('#error:not(:empty)')
            assert result.value.status==429
            n=int(result.value.headers['retry-after'])
            assert f'{(n+59)//60} minutes' in page.inner_text('#error')
            return n
        t1=attempt()
        if len(sys.argv)>2:page.screenshot(path=str(Path(sys.argv[2])/'limit.png'))
        time.sleep(61 if os.environ.get('AEGIS_FULL_CLOCK') else 2)
        t2=attempt()
        assert 0<t2<t1<=600
        if os.environ.get('AEGIS_FULL_CLOCK'):assert t2<=540
        print(f'PASS live blocked browser countdown {t1} to {t2} seconds without resetting')
        browser.close()
if __name__=='__main__':
    if not __debug__:raise RuntimeError('Run with assertions')
    with tempfile.TemporaryDirectory() as folder:test(Path(folder))
