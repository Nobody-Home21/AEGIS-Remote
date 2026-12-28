"""M71 additional concurrency, foreground and login boundary checks. Local test accounts only."""
import os, sys, threading, tempfile, secrets, time, json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from playwright.sync_api import sync_playwright, expect
import m67_accounts as x
import m67_geo as geo

if not __debug__ or len(sys.argv)!=2:
    raise SystemExit("python3 -B tools/tests/m71_boundaries.py KIT")


def race(left,right):
    start=threading.Barrier(2,timeout=12)
    def go(fn):
        start.wait()
        return fn()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=[pool.submit(go,f) for f in (left,right)]
        return tuple(r.result(timeout=25) for r in results)


def collisions(tmp):
    base=tmp/'hub'
    x.fresh(base)
    geo.install(tmp)
    with x.serving(base,x.url):
        a=x.login()
        pc,_=x.bind(tmp/'pc','Lobby')
        sid=x.req('/v1/hosts/heartbeat/web',profile=pc,method='PUT')[1]['support_id']
        for _ in range(2):
            b=x.login()
            created,signed=race(lambda:x.req('/web/api/sessions',x.support_req(sid),cookie=b)[0],
                                lambda:x.req('/team/logout',{},cookie=b)[0])
            assert signed==204 and created in (201,401,403), (created,signed)
            assert not x.req('/v1/sessions/pending',profile=pc)[1]['sessions']
            assert x.req('/team/directory',cookie=b)[0]==401
        print("PASS simultaneous support request and sign-out leave no pending work")
        d=x.directory(a)
        update=dict(tenant='North',context=d['context'],action='rename',target=d['machines'][0]['id'],name='SouthHall')
        call=lambda:x.req('/team/manage',update,cookie=a)[0]
        replies=race(call,call)
        assert sorted(replies)==[204,409],replies
        assert x.directory(a)['machines'][0]['name']=='SouthHall'
        print("PASS simultaneous edits produced one commit and one conflict")
        x.change(a,'add','alternate',role='admin',password=secrets.token_urlsafe(24))
        d=x.directory(a)
        admin=d['security']['geo']['admin']
        grant=dict(context=d['context'],revision=admin['revision'],delegate='alternate',countries=admin['countries'],
            allow_only=admin['allow_only'],enforce=d['security']['geo']['enforce'],current=x.adminpwd,preview=False)
        disable=dict(context=d['context'],tenant='North',target='alternate',action='disable')
        transferred,disabled=race(lambda:x.req('/team/geo',grant,cookie=a)[0],lambda:x.req('/team/manage',disable,cookie=a)[0])
        assert (transferred,disabled) in ((200,409),(409,204)),(transferred,disabled)
        d=x.directory(a)
        assert ('admin' in d['security']['geo'])==(disabled==204)
        assert next(u['disabled'] for u in d['users'] if u['user']=='alternate')==(disabled==204)
    ledger=json.loads((base/'team.json').read_bytes())['payload']
    assert not ledger['team']['users'][ledger['geo']['owner']]['disabled']
    print("PASS country handoff and simultaneous disable leave an active owner")
    with x.serving(base,x.url):
        assert x.directory(x.login())['tenant']=='North'


def dialogs(tmp):
    base=tmp/'hub'
    x.fresh(base)
    geo.install(tmp)
    with x.serving(base,x.url),sync_playwright() as pw:
        b=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
        page=b.new_page(ignore_https_errors=True)
        page.set_default_timeout(15000)
        errors=[]
        page.on("pageerror",lambda e:errors.append(str(e)))
        x.ui_login(page,'')
        page.click('#countryAccess')
        page.evaluate("""()=>{
          let get=window.fetch;
          window.fetch=async (path,opts)=>{
           if(path==='/team/geo'&&!window.simulated){
             window.simulated=true;
             return new Promise((ok,no)=>opts.signal.addEventListener('abort',()=>no(opts.signal.reason)));
           }
           return get(path,opts)
          }
        }""")
        page.click('#geoTry')
        expect(page.locator('#geoTry')).to_be_disabled()
        page.click('#geoCancel')
        page.click('#countryAccess')
        page.click('#geoTry')
        expect(page.locator('#geoSave')).to_be_enabled()
        current=page.inner_text('#geoResult')
        page.wait_for_timeout(12400)
        assert current==page.inner_text('#geoResult') and page.is_enabled('#geoSave')
        page.fill('#geoIp','192.0.2.7')
        assert not page.is_enabled('#geoSave')
        page.click('#geoCancel')
        print('PASS late network timeout cannot overwrite a new preview, IP edit invalidates approval')
        page.click('#security')
        page.wait_for_selector('#defenses:visible')
        page.evaluate("""()=>{
          Object.defineProperty(document,'hidden',{value:true,configurable:true});
          document.dispatchEvent(new Event('visibilitychange'));
        }""")
        assert page.evaluate("()=>document.body.classList.contains('locked')")
        from m71_regression import signout_all
        signout_all(x.login())
        page.evaluate("""()=>{
          delete document.hidden;
          document.dispatchEvent(new Event('visibilitychange'));
        }""")
        page.wait_for_selector('#login:visible',timeout=15000)
        assert not page.is_visible('#directory') and not page.inner_text('#rows') and not page.is_visible('#defenses')
        assert not errors,errors
        print('PASS foreground recheck cleared an open dialog and all rows after global revocation')
        b.close()


if __name__=='__main__':
    for fn in (collisions,dialogs):
        with tempfile.TemporaryDirectory() as t:
            fn(Path(t))
