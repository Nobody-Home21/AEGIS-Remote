"""M71 tenant, web, session and administration acceptance. Disposable loopback only."""
import os, sys, time, json, tempfile, secrets, ssl, http.client
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
import m67_accounts as x
import m67_geo as geo

if not __debug__ or len(sys.argv) < 2:
    raise SystemExit("python3 -B tools/tests/m71_regression.py /path/to/linux/kit [shots-dir]")


def signout_all(cookie):
    c = http.client.HTTPSConnection("127.0.0.1", x.port, context=ssl.create_default_context(cafile=str(x.ca)), timeout=10)
    c.request('POST', '/team/logout', b'{}', {'Cookie':cookie, 'X-Aegis-Team':'1', 'Origin':x.url, 'X-Aegis-Signout':'all','Content-Type':'application/json'})
    res = c.getresponse()
    assert res.status == 204
    res.read()
    c.close()


def tenant(root):
    south = secrets.token_urlsafe(24)
    x.cmd(x.host, 'team-create', '-config', x.conf, '-tenant','South','-user','owner',secret=south)
    for who, other in [('North','South'), ('South','North')]:
        with x.serving(root, x.url):
            def signin(tenant):
                return x.req('/team/login', dict(tenant=tenant,user='owner',password=south if tenant=='South' else x.adminpwd))
            for _ in range(8):
                assert signin(who)[0] == 204
            assert signin(other)[0] == 204
            assert signin(who)[0] == 429
    print('PASS F01 independent qualified identities in both directions, same-account throttle retained')


def concurrency(root):
    with x.serving(root, x.url):
        a,b = x.login(),x.login()
        pc,_ = x.bind(root.parent/'pc','Desk')
        sid=x.req('/v1/hosts/heartbeat/web',profile=pc,method='PUT')[1]['support_id']
        route='/web/api/sessions'
        request=x.support_req(sid)
        status,session,_=x.req(route,request,cookie=a)
        assert status==201
        own=route+'/'+session['id']
        assert x.req(own,cookie=b)[0]==404
        assert x.req(own,cookie=b,method='DELETE')[0]==404
        assert x.req(route,request,cookie=b)[0]==404
        assert x.req(route,request,cookie=a)[0]==200
        assert x.req('/team/logout',{},cookie=b)[0]==204
        assert x.req(own,cookie=a)[1]['phase']=='pending'
        assert len(x.req('/v1/sessions/pending',profile=pc)[1]['sessions'])==1
        c=x.login()
        def rename(cookie,name):
            d=x.directory(cookie)
            return dict(context=d['context'],tenant=d['tenant'],action='rename',target=d['machines'][0]['id'],name=name)
        old,new=rename(a,'OlderDraft'),rename(c,'FreshName')
        assert x.req('/team/manage',new,cookie=c)[0]==204
        assert x.req('/team/manage',old,cookie=a)[0]==409
        assert x.directory(c)['machines'][0]['name']=='FreshName'
        stale=dict(context=x.directory(a)['context'],tenant='North',action='disable',target='tech')
        x.change(c,'add','tech',role='technician',password=secrets.token_urlsafe(22))
        assert x.req('/team/manage',stale,cookie=a)[0]==409
        print('PASS F03 stale machine and member operations rejected')
        signout_all(c)
        for cookie in [a,c]:
            assert x.req('/team/directory',cookie=cookie)[0]==401
        assert not x.req('/v1/sessions/pending',profile=pc)[1]['sessions']
        print('PASS F02 login ownership, retry isolation, peer logout and sign out all')


def browser_flow(root):
    geo.install(root.parent)
    with x.serving(root,x.url),sync_playwright() as pw:
        a=x.login()
        adminpw=secrets.token_urlsafe(24)
        userpw=secrets.token_urlsafe(24)
        x.change(a,'add','backupadmin',role='admin',password=adminpw)
        x.change(a,'add','tech',role='technician',password=userpw)
        pc,_=x.bind(root.parent/'pc','Field-Station-03')
        assert x.req('/v1/hosts/heartbeat/web',profile=pc,method='PUT')[0]==200
        browser=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
        page=browser.new_page(ignore_https_errors=True,viewport={'width':1366,'height':768})
        page.set_default_timeout(11000)
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.goto(x.url)
        page.fill('input[name=user]','tech')
        page.fill('input[name=password]',userpw)
        page.click('#login button')
        page.wait_for_selector('#rows button.primary:enabled')
        page.focus('#rows button.primary')
        start=time.monotonic()
        x.change(a,'disable','tech')
        page.wait_for_selector('#login:visible',timeout=15000)
        assert not page.is_visible('#directory') and not page.inner_text('#rows')
        elapsed=time.monotonic()-start
        assert elapsed < 15
        print('PASS F04 focused foreground revocation',round(elapsed,2),'seconds')
        x.ui_login(page,'North')
        for width,height in [(320,720),(390,844),(640,520),(768,850),(880,660),(881,650),(932,625),(1024,768),(1091,768),(1191,780),(1366,768),(1440,900)]:
            page.set_viewport_size(dict(width=width,height=height))
            page.wait_for_timeout(100)
            dims=page.evaluate("""()=>{
             const row=document.querySelector('#rows [data-device]').getBoundingClientRect();
             return {x:document.documentElement.scrollWidth-innerWidth,bottom:row.bottom,
                clip:[...document.querySelectorAll('#rows .row, .tools, #topline, #overview, .heading, .split')].filter(el=>el.scrollWidth>el.clientWidth+1).map(el=>el.className)};
            }""")
            print(width,dims)
            assert dims['x']<=1 and not dims['clip'] and dims['bottom']<=height
            if len(sys.argv)>2 and width in [390,932,1366]:
                page.screenshot(path=str(Path(sys.argv[2])/f'console-{width}.png'))
        page.click('#rows .star')
        page.select_option('#filter','Saved')
        assert page.locator('[data-device]').count()==1
        page.click('#activity')
        page.wait_for_selector('.event')
        with page.expect_download() as event:
            page.click('#export')
        events=json.loads(event.value.path().read_bytes())
        assert events and all(set(e)=={'id','at','user','action','correlation','tenant','outcome'} for e in events)
        page.click('#doneLog')
        print('PASS workspace, 12 viewports, favorites, audit export')
        page.click('#countryAccess')
        page.evaluate("""()=>{
            const orig=window.fetch;
            window.fetch=async (...args)=>{
                const result=await orig(...args);
                if(args[0]==='/team/geo'&&!window.testReply){
                    window.testReply=result.status;
                    await new Promise(resolve=>window.finishReply=resolve)
                }
                return result;
            };
        }""")
        page.click('#geoTry')
        # Poll via the browser test driver. Keep the production CSP intact.
        deadline=time.monotonic()+10
        while not page.evaluate('() => window.testReply===200 && typeof window.finishReply==="function"'):
            if time.monotonic()>=deadline: raise AssertionError("No successful preview response")
            page.wait_for_timeout(50)
        page.click('#geoCancel')
        page.click('#countryAccess')
        page.evaluate('window.finishReply()')
        page.wait_for_timeout(350)
        assert page.is_enabled('#geoTry') and page.is_disabled('#geoSave')
        page.click('#geoTry')
        expect(page.locator('#geoSave')).to_be_enabled()
        page.click('#geoCancel')
        print('PASS F05 reopened editor accepts a new preview and ignores old result')
        b=x.req('/team/login',dict(user='backupadmin',password=adminpw))[2]
        for action in ['disable','remove','reset']:
            x.change(b,action,'owner',expect=409,**({'password':secrets.token_urlsafe(22)} if action=='reset' else {}))
        assert 'admin' in x.directory(a)['security']['geo']
        page.click('#members')
        page.get_by_role('button',name='Delegate policy').click()
        page.fill('#content input[name=current]',x.adminpwd)
        page.click('#save')
        page.wait_for_selector('#dialog',state='hidden')
        assert 'admin' not in x.directory(a)['security']['geo']
        assert 'admin' in x.directory(b)['security']['geo']
        x.change(b,'disable','owner')
        assert x.req('/team/directory',cookie=a)[0]==401
        assert not errors,errors
        browser.close()
    with x.serving(root,x.url):
        b=x.req('/team/login',dict(user='backupadmin',password=adminpw))[2]
        assert 'admin' in x.directory(b)['security']['geo']
        print('PASS F06 sole operator protected and explicit delegation persists after restart')


if __name__=='__main__':
    for fn in [tenant,concurrency,browser_flow]:
        with tempfile.TemporaryDirectory(prefix='m71-regression-') as td:
            root=Path(td)/'hub'
            x.fresh(root)
            assert x.url.startswith('https://127.0.0.1:')
            fn(root)
