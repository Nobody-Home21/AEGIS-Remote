"""Run against the built Hub, an isolated synthetic Rust host and Chromium. No real input or capture."""
import argparse, http.client, json, os, queue, shutil, ssl, subprocess, threading, time
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright

parser = argparse.ArgumentParser()
for arg in ['fixture','hub','assets']:
    parser.add_argument('--'+arg, required=True, type=Path)
parser.add_argument('--screens',type=Path)
parser.add_argument('--soak',action='store_true',help='stay connected past the former limit, then verify chat, frames and explicit disconnect')
parser.add_argument('--managed',action='store_true',help='use a disposable owner-authorized access key')
parser.add_argument('--view',action='store_true',help='limit the disposable managed grant to view-only and exercise escalation rejection')
parser.add_argument('--delay',action='store_true')
parser.add_argument('--extra',action='store_true',help='exercise navigation, local controls, cancellation and a damaged response')
a=parser.parse_args()
if a.screens: a.screens.mkdir(exist_ok=True,parents=True)
q=queue.Queue()
def drain(proc):
    for line in proc.stdout:
        if line.startswith(('FIXTURE ', 'PAIR ', 'READY', 'CLOSED','TEST_INPUT')):
            q.put(line.strip())
def line(tag):
    data=q.get(timeout=15).split()
    assert data[0]==tag,(tag,data[0])
    return data[1:]
def check(condition,seconds=8):
    limit=time.monotonic()+seconds
    while not condition():
        assert time.monotonic()<limit, 'condition timed out'
        page.wait_for_timeout(80)
def snap(name):
    if a.screens: page.screenshot(path=a.screens/(name+'.png'),full_page=True)
def wait_screen():
    page.wait_for_selector('#screen:visible',timeout=16000)
    check(lambda:page.evaluate('document.querySelector("canvas").width===960'))
def join(control=False,bad=False):
    page.wait_for_selector('#ask:enabled')
    if control: page.click('#mode label:has(#pointer)')
    page.click('#ask')
    if a.managed:
        page.wait_for_selector('#code:enabled')
        assert line('PAIR')==['PREAUTHORIZED','NA']
        assert page.is_hidden('#match') and page.is_disabled('#connect')
        secret=(root/'synthetic.key').read_text()
        fields=secret.split('.')
        page.fill('#code','.'.join([fields[0],fields[1],'f'*64,fields[3]]))
        assert page.is_disabled('#connect')
        if bad:secret=secret[:-1]+('1' if secret[-1]=='0' else '0')
        page.fill('#code',secret)
    else:
        page.wait_for_selector('#pin:visible')
        pin,code=line('PAIR')
        assert page.inner_text('#pin').replace(' ','')==pin
        assert page.is_disabled('#connect') and page.is_disabled('#code')
        page.check('#match')
        page.fill('#code','ABCD-EFGH-JKLM-NPQR' if bad else code)
    page.click('#connect')
    if bad:
        page.wait_for_selector('#notice:visible')
        assert page.is_hidden('#screen')
        line('CLOSED')
    else:
        wait_screen()
def send(text):
    if page.is_hidden('#message'): page.click('#talk')
    page.fill('#message',text);page.press('#message','Enter')
def ctx(who):
    c=ssl.create_default_context(cafile=str(tech/'ca.pem'))
    if who: c.load_cert_chain(who/'client-cert.pem',who/'client-key.pem')
    return c
def req(path,context=None,method='GET',headers=None,body=None):
    client=http.client.HTTPSConnection('127.0.0.1',urlsplit(origin).port,context=context or ctx(tech),timeout=4)
    try:
        client.request(method,path,body=body,headers=headers if headers!=None else {'X-Aegis-Web':'36'})
        r=client.getresponse()
        return r.status,r.read(),r.headers
    finally:client.close()
def assertions():
    old=ctx(tech);old.maximum_version=ssl.TLSVersion.TLSv1_2
    for no in (ctx(None),old):
        try:r=req('/web/',no)
        except (ssl.SSLError,ConnectionError,http.client.RemoteDisconnected):continue
        raise AssertionError('TLS did not reject client')
    assert req('/web/',ctx(root/'clients/Demo-host-Design-Studio'))[0]==403
    assert req('/web/api/desk',headers={})[0]==403
    assert req('/web/api/desk',headers={'Host':'wrong.invalid','X-Aegis-Web':'36'})[0]==403
    assert req('/web/api/sessions',method='POST',headers={'Origin':'https://other.invalid','X-Aegis-Web':'36'})[0]==403
    assert req('/web/api/sessions',method='POST')[0]==403
    s,b,h=req('/web/');assert s==200 and 'no-store' in h['Cache-Control'] and h['X-Frame-Options']=='DENY'
    assert "frame-ancestors 'none'" in h['Content-Security-Policy'] and "'unsafe-eval'" not in h['Content-Security-Policy']
    assert b!=req('/web/')[1] and 'Set-Cookie' not in h
    assert subprocess.run(hubcmd,capture_output=True,timeout=8).returncode!=0
    print('PASS TLS/client identity, browser boundaries, nonce and exclusive writer')
def rss_ticks():
    stat=Path('/proc/'+str(hub.pid)+'/stat').read_text().split()
    return int(stat[23])*os.sysconf('SC_PAGE_SIZE'),(int(stat[13])+int(stat[14]))/os.sysconf('SC_CLK_TCK')
def measure(ms,name):
    n=sum(bytes_ws);t=time.monotonic();page.wait_for_timeout(ms)
    print(name,round((sum(bytes_ws)-n)/(time.monotonic()-t),1),'WebSocket payload B/s (both directions)')
def events(ws):
    assert ws.url.startswith(origin.replace('https:','wss:')+'/web/api/sessions/') and '?' not in ws.url
    for ev in ('framesent','framereceived'):ws.on(ev,lambda data:bytes_ws.append(len(data)))
fixture=hub=root=None
try:
    fixture=subprocess.Popen([a.fixture.resolve()]+(['--managed'] if a.managed else [])+(['--view'] if a.view else []),stdout=subprocess.PIPE,text=True)
    threading.Thread(target=drain,args=(fixture,),daemon=True).start()
    loc,origin=line('FIXTURE');root=Path(loc)
    assert root.name.startswith('aegis-synthetic-') and root.parent==Path(os.environ.get('TMPDIR','/tmp')).resolve()
    tech=root/'clients/Demo-technician-Alex.Rivera'
    os.environ['NODE_EXTRA_CA_CERTS']=str(tech/'ca.pem')
    hubcmd=[a.hub.resolve(),'serve-web','-config',root/'server/server.json','-assets',a.assets.resolve()]
    hub=subprocess.Popen(hubcmd,stdout=subprocess.DEVNULL)
    line('READY');assertions()
    with sync_playwright() as pw:
        browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM'),args=['--disable-dev-shm-usage'])
        browser_ctx=browser.new_context(client_certificates=[dict(origin=origin,certPath=tech/'client-cert.pem',keyPath=tech/'client-key.pem')],viewport=dict(width=1440,height=950))
        page=browser_ctx.new_page()
        errors=[];other=[];bytes_ws=[]
        page.on('websocket',events)
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.on('request',lambda r:other.append(r.url) if not r.url.startswith(origin+'/') else None)
        page.on('console',lambda msg:print('browser',msg.type,'connection diagnostic') if msg.type in ('error','warning') else None)
        if a.delay:
            page.add_init_script("""window.WebSocket=class extends WebSocket{
              set onmessage(f){this.addEventListener('message',({data})=>{
                const due=performance.now()+(window.stallNext||60+Math.random()*65);window.stallNext=0;
                this.tail=(this.tail||Promise.resolve()).then(()=>new Promise(r=>setTimeout(r,Math.max(0,due-performance.now())))).then(()=>{
                  if(this.readyState!==1)return;
                  let pos=0;for(let n of [1,6,997]){if(pos>=data.byteLength)break;f({data:data.slice(pos,pos+n)});pos+=n}
                  while(pos<data.byteLength){f({data:data.slice(pos,pos+997)});pos+=997}
                })
              })}
            }""")
        if a.extra and a.delay:
            raise ValueError('run --extra and --delay separately')
        if a.extra:
            page.add_init_script("""window.WebSocket=class extends WebSocket{
              set onmessage(f){this.addEventListener('message',event=>{
                if(window.damageNext){
                  window.damageNext=false;
                  const data=event.data.slice(0), bytes=new Uint8Array(data);
                  bytes[bytes.length-1]^=1;
                  f({data});
                }else f(event);
              })}
            }""")
        page.set_default_timeout(9000)
        try:
            page.goto(origin+'/web/')
            page.wait_for_selector('#ask:enabled')
            assert page.inner_text('#selected')=='Design-Studio'
            snap('Computers')
            for width in [320,390,768,980,1180,1440]:
                page.set_viewport_size(dict(width=width,height=920))
                page.wait_for_timeout(100)
                assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),width
                if width==390:snap('Mobile')
            page.click('#theme');snap('Dark');page.click('#theme')
            page.click('#next');page.click('#prev');page.click('#offline')
            assert page.is_disabled('#ask')
            page.click('#all');page.fill('#query','weston');assert page.is_disabled('#ask')
            page.fill('#query','reception');page.click('#ask')
            page.wait_for_selector('#notice:visible');assert 'declined' in page.inner_text('#notice')
            page.fill('#query','design')
            print('PASS directory, responsive widths, legacy disabled, host refusal')
            if a.managed:
                import uuid
                assert 'Unattended' in page.inner_text('#accessKind')
                devices=lambda who:json.loads(req('/web/api/desk',ctx(who))[1])['devices']
                target=next(d for d in devices(tech) if d['alias']=='Design-Studio')
                other_technician=root/'clients/Demo-technician-Other'
                blocked=next(d for d in devices(other_technician) if d['alias']=='Design-Studio')
                assert not blocked['web'] and not blocked['online'] and not blocked['access_id']
                def attempt(who,grant,pointer):
                    b=json.dumps(dict(request_id=uuid.uuid4().hex,support_id=target['support_id'],access_id=grant,allow_control=pointer))
                    return req('/web/api/sessions',ctx(who),'POST',{'Origin':origin,'Content-Type':'application/json','X-Aegis-Web':'36'},b)[0]
                assert attempt(other_technician,target['access_id'],False)==409
                assert attempt(tech,'',False)==409
                assert attempt(tech,'1'*64,False)==409
                print('PASS unattended identity isolation, access key scope and mode downgrade refusal')
                if a.view:
                    assert attempt(tech,target['access_id'],True)==409 and page.is_disabled('#pointer')
                    join()
                    assert page.is_disabled('#pan')
                    page.click('#end');line('CLOSED')
                    print('PASS owner view-only grant rejects click escalation')
                    raise SystemExit(0)
            if a.extra:
                page.click('#guide');page.keyboard.press('Escape')
                page.click('#account');page.click('#closeInfo')
                page.keyboard.press('/')
                assert page.evaluate("document.activeElement.id==='query'")
                page.fill('#query',page.inner_text('#support').replace('ID','').strip())
                assert page.inner_text('#selected')=='Design-Studio'
                page.fill('#query','design')
                page.click('#ask')
                page.wait_for_selector('#pair:visible');line('PAIR')
                page.click('#cancel');line('CLOSED')
                assert page.is_hidden('#session')
                join()
                page.evaluate("window.damageNext=true")
                page.wait_for_selector('#session',state='hidden')
                line('CLOSED')
                assert page.evaluate("document.querySelector('canvas').width===1")
                print('PASS help, identity, ID lookup, cancellation and damaged ciphertext shutdown')
            join(True)
            print('PASS paired')
            page.wait_for_timeout(1600)
            assert page.evaluate('Array.from(document.querySelector("canvas").getContext("2d").getImageData(14,14,1,1).data)')==[255,184,90,255]
            session=json.loads(req('/web/api/desk')[1])['recent'][0]['id']
            assert req('/web/api/sessions/'+session,ctx(root/'clients/Demo-technician-Other'))[0]==404
            assert page.inner_text('#scope')=='Clicks off'
            page.click('#pan');page.click('#screen');line('TEST_INPUT');line('TEST_INPUT')
            page.click('#stats');page.wait_for_timeout(650)
            print('Frame counters',page.inner_text('#metrics').split('Last 60')[0].splitlines())
            snap('Session')
            page.click('#closePanel')
            if a.extra:
                page.wait_for_timeout(450)
                page.click('#screen',button='right')
                line('TEST_INPUT');line('TEST_INPUT')
                page.click('#save')
                assert page.get_attribute('#save','aria-pressed')=='true'
                page.click('#actual');assert page.locator('#screen').bounding_box()['width']==960
                page.click('#plus');assert page.locator('#screen').bounding_box()['width']==1200
                page.click('#minus');page.click('#fit')
                page.click('#resync')
                wait_screen()
                assert page.inner_text('#scope')=='Clicks off'
                for width,height in [(390,844),(720,360),(320,680),(1440,920)]:
                    page.set_viewport_size(dict(width=width,height=height));page.wait_for_timeout(180)
                    assert page.evaluate("document.getElementById('session').scrollWidth<=innerWidth && document.getElementById('end').getBoundingClientRect().right<=innerWidth")
                    page.click('#talk')
                    assert page.is_visible('#message')
                    page.click('#closePanel')
                page.click('#save')
                assert page.evaluate("localStorage.length===0 && sessionStorage.length===0 && document.cookie===''")
                print('PASS right click, byte saver, resync, fit, zoom, mobile session, storage')
            start=time.monotonic();rss,cpu=rss_ticks()
            if a.delay:
                page.evaluate('window.stallNext=5250')
                page.wait_for_selector('#veil:visible')
                assert page.evaluate('document.querySelector("canvas").width===1')
                wait_screen();assert page.inner_text('#scope')=='Clicks off'
                print('PASS split packets and stall recovery')
            page.wait_for_timeout(10000);measure(6000,'Still')
            page.keyboard.press('Escape');assert page.is_hidden('#screen')
            assert page.evaluate('document.querySelector("canvas").width===1')
            measure(5700,'Hidden');page.click('#show');wait_screen()
            assert page.inner_text('#scope')=='Clicks off'
            send('test-pause');check(lambda:page.inner_text('#scope')=='Host paused')
            assert page.is_hidden('#screen') and page.is_disabled('#pan')
            send('test-resume');wait_screen()
            assert page.inner_text('#scope')=='View only' and page.is_disabled('#pan')
            send('hello');page.get_by_text('Received your message',exact=True).wait_for()
            print('PASS screen pixels, peer isolation, pointer consent, privacy, pause/resume, chat')
            if a.soak:
                peak=rss
                while page.is_visible('#session') and time.monotonic()-start<326:
                    page.wait_for_timeout(2000);peak=max(peak,rss_ticks()[0])
                duration=time.monotonic()-start
                assert duration>=326 and page.is_visible('#screen') and page.is_visible('#session')
                assert page.inner_text('#clock').startswith('05:')
                old=len(bytes_ws)
                send('still connected past 5 minutes')
                check(lambda:page.get_by_text('Received your message',exact=True).count()>=2)
                page.click('#closePanel')
                page.click('#resync')
                wait_screen()
                assert len(bytes_ws)>old and json.loads(req('/web/api/sessions/'+session)[1])['relay_started']
                print('PASS live after old limit',round(duration,2),'s, sampled Hub peak RSS MiB',round(peak/1048576,2),'CPU core %',round((rss_ticks()[1]-cpu)/duration*100,2),'WS bytes',sum(bytes_ws))
            send('test-stop');page.wait_for_selector('#session',state='hidden')
            line('CLOSED')
            assert page.inner_text('#notes')=='' and page.input_value('#code')==''
            # The fixture advertises a fresh invitation only after the previous
            # controller shuts down. After a long session its previous heartbeat
            # has expired. Wait for the new advertisement, then refresh explicitly.
            check(lambda:any(d['web'] and d['alias']=='Design-Studio'
                             for d in json.loads(req('/web/api/desk')[1])['devices']))
            page.click('#refresh')
            join(bad=True)
            page.click('#refresh')
            join(True);send('test-revoke');check(lambda:page.inner_text('#scope')=='View only')
            page.click('#end');line('CLOSED');page.click('#activity')
            page.wait_for_selector('.event b');snap('Activity');page.click('#computers')
            join();assert page.is_disabled('#pan')
            session=json.loads(req('/web/api/desk')[1])['recent'][0]['id']
            hub.kill();hub.wait()
            page.wait_for_selector('#session',state='hidden')
            assert page.evaluate('document.querySelector("canvas").width===1')
            hub=subprocess.Popen(hubcmd,stdout=subprocess.DEVNULL);page.wait_for_timeout(700)
            assert json.loads(req('/web/api/sessions/'+session)[1])['phase']=='revoked'
            assert not errors and not other,(errors,other)
            print('PASS wrong code, revocation, end, history, view only, Hub failure, restart and no foreign requests')
        except Exception:
            print('DIAG',errors,page.inner_text('#notice'),page.inner_text('#scope'))
            snap('Issue');raise
        finally:browser.close()
finally:
    for p in (hub,fixture):
        if p and p.poll() is None:p.terminate();p.wait(timeout=10)
    if root and root.is_dir() and root.name.startswith('aegis-synthetic-'):shutil.rmtree(root)
