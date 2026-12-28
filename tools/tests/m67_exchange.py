"""Loopback only. Exercise real HTTPS, WebAssembly and paired synthetic Host I/O."""
import json, os, sys, subprocess, tempfile, hashlib, secrets, time
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
from m71_link import browser_path
import m67_accounts as x

def test(tmp):
    root=tmp/'hub'
    x.fresh(root)
    pilot=os.getenv("AEGIS_TEST_JOURNEY")
    if pilot:
        assert pilot in ('suspend','all')
        southpwd=secrets.token_urlsafe(24)
        x.cmd(x.host,'team-create','-config',x.conf,'-tenant','South','-user','other',secret=southpwd)
    maximum = os.environ.get('AEGIS_TEST_FIVE_GB')=='1'
    reverse=bool(os.getenv("AEGIS_TEST_REVERSE"))
    assert not reverse or (maximum and not os.getenv("AEGIS_TEST_PERSONAL"))
    personal=bool(os.environ.get('AEGIS_TEST_PERSONAL'))
    if personal:
        result=subprocess.run(["cargo","test","--locked",*(["--release"] if maximum else []),"-p","aegis-attended","--lib","--no-run","--message-format=json"],check=True,stdout=subprocess.PIPE,text=True)
        binary=next(e["executable"] for line in result.stdout.splitlines() if (e:=json.loads(line)).get("executable") and e["target"]["name"]=="aegis_attended")
    examples=Path(os.environ.get('CARGO_TARGET_DIR','target')).resolve()/("release" if maximum else "debug")/"examples"
    if maximum:
        import m67_geo as geo
        geo.install(tmp)
        import shutil
        free=shutil.disk_usage(tmp).free
        assert free>=5_000_000_000+256*1024**2, "Insufficient temporary space for 5 GB and the receiver reserve"
        if reverse and free<8_000_000_000:
            print("Low headroom for browser storage. Use a larger temporary volume if Chromium refuses the write.")
        file=tmp/("capacity.v2.bin" if personal else "capacity.pdf")
        # Sparse source only. Write unique bytes across both sides of 32-bit boundaries.
        with file.open('xb') as out:
            out.write(b'%PDF-1.7')
            for offset in [*range(1048576,4_999_999_000,1048576),2**31-8,2**32-8]:
                out.seek(offset)
                out.write(hashlib.sha256(str(offset).encode()).digest())
            out.seek(5_000_000_000-5)
            out.write(b'%%EOF')
        def digest(path):
            with path.open('rb') as src:
                return hashlib.file_digest(src,'sha256').hexdigest()
        expected=digest(file)
        print("Source bytes",file.stat().st_size,"SHA-256",expected,flush=True)
        assert file.stat().st_size==5_000_000_000
    with x.serving(root,x.url), browser_path(x.url) as path_args, sync_playwright() as pw:
        if maximum:
            operator=x.login()
            geo.apply(operator)
            geo.check_peer(2,'/',403)
            assert x.req('/team/logout',{},operator)[0]==204
        if pilot:
            assert not maximum and not personal
            north=x.login()
            secret=secrets.token_urlsafe(24)
            x.change(north,'create_tenant','Blue',name='helper',password=secret)
            status,_,south=x.req('/team/login',dict(user='other',password=southpwd))
            assert status==204
            def enroll(folder,user,pw,name):
                x.cmd(x.link,"team-login","-destination",tmp/folder,"-hub",x.url,"-user",user,"-edition","host","-alias",name,secret=pw)
                return tmp/folder/'team.device'
            pc=enroll('pc','helper',secret,'Blue-Station')
            spare=enroll('other','other',southpwd,'South-Station')
            def ping(profile):
                result=x.req('/v1/hosts/heartbeat/web',profile=profile,method='PUT')
                assert result[0]==200
                return result[1]['support_id']
            otherid=ping(spare)
            status,_,blue=x.req('/team/login',dict(user='helper',password=secret))
            assert status==204
            assert not x.directory(north)['machines']
            assert [d['name'] for d in x.directory(blue)['machines']]==['Blue-Station']
            assert [d['name'] for d in x.directory(south)['machines']]==['South-Station']
        else:
            pc,_=x.bind(tmp/'pc','Studio')
        sid=x.req('/v1/hosts/heartbeat/password-control' if personal else '/v1/hosts/heartbeat/web',profile=pc,method='PUT')[1]['support_id']
        if reverse:
            browser=pw.chromium.launch_persistent_context(tmp/'browser-storage',executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage',*path_args],ignore_https_errors=True,viewport=dict(width=1400,height=850))
            a=browser.new_page()
            a.goto(x.url)
            print('OPFS initial',a.evaluate('async()=>await navigator.storage.estimate()'))
        else:
            browser=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage',*path_args])
            a=browser.new_page(ignore_https_errors=True,viewport=dict(width=1400,height=850),permissions=['clipboard-read','clipboard-write'])
        errors=[]
        a.on('pageerror',lambda e:errors.append(str(e)))
        a.set_default_timeout(12000)
        if pilot:
            a.goto(x.url)
            a.fill('#login input[name=user]','helper')
            a.fill('#login input[name=password]',secret)
            a.click('#login button')
            a.wait_for_selector('#directory:visible')
        else:
            x.ui_login(a,'')
        a.click('#security')
        expect(a.locator('#filterState')).to_contain_text('Active')
        if len(sys.argv)>2:a.screenshot(path=str(Path(sys.argv[2])/'protection.png'))
        a.click('#closeGuard')
        a.fill('#partner',sid)
        a.click('#direct button')
        a.wait_for_selector('#ask:enabled')
        with a.expect_response(lambda r:r.url.endswith('/web/api/sessions') and r.request.method=='POST') as start:
            a.click('#ask')
        assert start.value.status==201
        command=[binary,'--ignored','--nocapture','--exact','personal_browser_fixture::paired_transfer'] if personal else [examples/'exchange_fixture']
        env={**os.environ,**({"AEGIS_TEST_MAX_DIR":str(tmp)} if maximum else {})}
        if reverse:env.update(AEGIS_TEST_REVERSE_DIR=str(tmp))
        if personal:env.update(HOME=str(tmp),USERPROFILE=str(tmp),AEGIS_TEST_PROFILE=str(tmp))
        h=subprocess.Popen(command,env=env,text=True,stdout=subprocess.PIPE,stdin=subprocess.PIPE)
        addr,pin=next(line.partition('FIXTURE ')[2].split() for line in h.stdout if 'FIXTURE ' in line)
        relay=subprocess.Popen([examples/'exchange_relay',pc,addr,pin],env=x.env,text=True,stdout=subprocess.PIPE)
        try:
            _,rid,tech=relay.stdout.readline().split()
            code=''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(16))
            if pilot: login_secret=secret
            secret=hashlib.sha256(b'AEGIS-ATTENDED-LAN-CODE-V1\0'+code.encode()).hexdigest()
            if personal:
                assert start.value.json()['personal']
                secret=hashlib.pbkdf2_hmac('sha256',code.encode(),bytes.fromhex(pin),600000,32).hex()
            h.stdin.write(f'{rid} {tech} {secret}\n');h.stdin.flush()
            a.wait_for_selector('#pair:visible')
            a.check('#match')
            a.fill('#code',code)
            a.click('#connect')
            a.wait_for_selector('#screen:visible')
            if os.getenv("AEGIS_TEST_PEER_LOGOUT"):
                ticket=x.login()
                assert x.req('/team/logout',{},cookie=ticket)[0]==204
                assert x.req('/team/directory',cookie=ticket)[0]==401
                a.wait_for_timeout(2300)
                assert a.locator('#screen').is_visible()
                print('PASS sibling logout while the paired browser is active')
            a.click('#screen');a.keyboard.type('aAz42',delay=88)
            a.wait_for_timeout(330)
            a.wait_for_selector('#toolsButton:visible')
            assert a.evaluate("getComputedStyle(document.querySelector('#screen')).cursor")== 'default'
            if os.getenv('AEGIS_TEST_RACE'):
                a.click('#toolsButton')
                a.evaluate("""()=>Object.defineProperty(navigator.clipboard,'readText',{configurable:true,value:()=>new Promise(resolve=>window.unblock=resolve)})""")
                a.click('#clipRead')
                a.fill('#clipOut','typed edit')
                a.evaluate('()=>{window.unblock("delayed");delete navigator.clipboard.readText}')
                a.wait_for_timeout(100)
                assert a.input_value('#clipOut')=='typed edit'
                a.fill('#clipOut','')
                a.evaluate("""()=>{
                    const dt=new DataTransfer();dt.items.add(new File([new Uint8Array(17000123)],'review.bin'));
                    document.querySelector('#screen').dispatchEvent(new DragEvent('drop',{dataTransfer:dt,bubbles:true,cancelable:true}));
                    document.querySelector('#cancelFile').click();
                }""")
                expect(a.locator('#fileState')).to_contain_text("File check canceled")
                expect(a.locator('#pickFile')).to_be_enabled()
                a.click('#closePanel')
                print("PASS clipboard edit preserved after delayed read, canceled dropped file before sending")
            if pilot:
                assert ping(spare)==otherid
                status,pending,_=x.req('/web/api/sessions',x.support_req(otherid),cookie=south)
                assert status==201
                before=time.monotonic()
                if pilot=='suspend':
                    x.change(north,'suspend_tenant','Blue')
                else:
                    from m71_regression import signout_all
                    signout_all(blue)
                a.wait_for_selector('#session',state='hidden',timeout=5000)
                relay.wait(timeout=5)
                elapsed=time.monotonic()-before
                assert elapsed<5,elapsed
                assert x.req('/team/directory',cookie=blue)[0]==401
                assert x.req('/web/api/sessions/'+pending['id'],cookie=south)[1]['phase']=='pending'
                assert ping(spare)==otherid
                assert x.directory(north)['tenant']=='North'
                assert x.req('/web/api/sessions/'+pending['id'],cookie=south,method='DELETE')[0] in (200,204)
                print('PASS active relay closed within', round(elapsed,3),'seconds via',pilot,'other company session and parent survived')
                if pilot=='suspend':
                    assert x.req('/v1/hosts/heartbeat/web',profile=pc,method='PUT')[0] in (401,403)
                    x.change(north,'resume_tenant','Blue')
                    assert x.req('/v1/hosts/heartbeat/web',profile=pc,method='PUT')[0] in (401,403)
                    assert ping(enroll('fresh','helper',login_secret,'Reenrolled'))
                    print('PASS old device rejected, re-enrollment succeeded')
                assert not errors
                return
            if maximum:
                start=time.monotonic()
                def progress():
                    state=a.locator("#fileState").text_content()
                    n=a.locator("#fileProgress").evaluate("e=>e.value")
                    print(f"{time.monotonic()-start:.1f}s {100*n:.2f}% {state}",flush=True)
                    return state
                a.click('#toolsButton')
                if reverse:
                    # Replace only the interactive picker with an actual Chromium private file.
                    a.evaluate('''async()=>{
                     const dir=await navigator.storage.getDirectory();
                     window.showSaveFilePicker=async()=>window.fileHandle=await dir.getFileHandle("capacity.pdf",{create:true});
                    }''')
                    a.click('#acceptFile',timeout=150000)
                    while time.monotonic()-start<2350:
                        label=progress()
                        if 'verified and saved' in label:break
                        assert not errors and h.poll() is None and relay.poll() is None
                        assert not any(w in label.lower() for w in ['failed','declined','canceled','unavailable'])
                        a.wait_for_timeout(9500)
                    else:raise AssertionError('reverse delivery timeout')
                    assert a.evaluate('async()=>(await window.fileHandle.getFile()).size')==5_000_000_000
                    files=[f for f in (tmp/'browser-storage').rglob('*') if f.is_file() and f.stat().st_size==5_000_000_000]
                    assert len(files)==1,files
                    actual=digest(files[0])
                    assert actual==expected
                    a.click('#end')
                    assert h.wait(timeout=15)==0 and 'REVERSE_FINISHED' in h.stdout.read()
                    assert not errors
                    print('PASS 5,000,000,000 bytes Host to Chromium OPFS, SHA-256',actual)
                    return
                if personal:
                    # Give the browser a file handle without buffering the 5 GB in Python, then exercise the actual drop listener.
                    a.evaluate("""()=>{const src=document.createElement('input');src.type='file';src.id='fixtureSource';src.hidden=true;document.body.appendChild(src)}""")
                    a.locator("#fixtureSource").set_input_files(str(file))
                    a.evaluate("""()=>{
                        const dt=new DataTransfer();
                        dt.items.add(document.getElementById('fixtureSource').files[0]);
                        const target=document.getElementById('screen');
                        for(const type of ['dragenter','dragover','drop'])
                            target.dispatchEvent(new DragEvent(type,{dataTransfer:dt,bubbles:true,cancelable:true}));
                    }""")
                else:a.locator("#pickFile").set_input_files(str(file))
                while time.monotonic()-start<2350:
                    label=progress()
                    if "Delivered" in label:break
                    assert not errors and h.poll() is None and relay.poll() is None
                    assert a.locator("#session").is_visible()
                    assert not any(term in label.lower() for term in ["failed","canceled","could not","unavailable","upgrade","declined"])
                    a.wait_for_timeout(9000)
                else:raise AssertionError("end-to-end transfer timed out")
                destination=tmp/"Downloads"/"AEGIS Inbox"/file.name if personal else tmp/"received.pdf"
                assert destination.stat().st_size==file.stat().st_size
                actual=digest(destination)
                assert expected==actual
                assert not list(destination.parent.glob(".aegis-*.part"))
                a.click("#end")
                a.wait_for_selector("#session",state="hidden")
                assert h.wait(timeout=12)==0 and "CAPACITY_OK" in h.stdout.read()
                assert not errors
                print("PASS one encrypted 5,000,000,000-byte browser upload through the TLS Hub. Published file SHA-256",actual,flush=True)
                return
            if personal:
                large=bool(os.environ.get('AEGIS_TEST_LARGE'))
                name='large.txt' if large else 'résumé.v2.zip'
                with a.expect_download(timeout=120000) as receipt:
                    a.evaluate("""([large,name])=>{
                        const data=new DataTransfer();
                        data.items.add(new File([large?'Q'.repeat(17000123):new Uint8Array(131075).fill(255)],name));
                        document.querySelector('#session').dispatchEvent(new DragEvent('drop',{bubbles:true,cancelable:true,dataTransfer:data}));
                    }""",[large,name])
                    a.wait_for_timeout(100)
                    assert not a.locator('#acceptFile').is_visible()
                assert receipt.value.suggested_filename=='return.log'
                assert receipt.value.path().read_bytes()==(b'Q'*17000123 if large else b'B'*99999)
                assert not list((tmp/'Downloads'/'AEGIS Inbox').glob('*.part'))
                a.wait_for_timeout(600)
                a.click('#end')
                assert h.wait(timeout=12)==0 and 'AUTO_OK' in h.stdout.read() and not errors
                print('PASS personal proof, automatic verified inbox and return download, no prompt',name)
                return
            if os.environ.get("AEGIS_TEST_LARGE"):
                a.set_default_timeout(75000)
                a.evaluate("""()=>{
                    for (const n of [9000,20000001]) {
                        const data=new DataTransfer();
                        data.setData('text/plain','x'.repeat(n));
                        document.querySelector('#clipOut').dispatchEvent(new ClipboardEvent('paste',{clipboardData:data,cancelable:true}));
                    }
                }""")
                assert a.input_value('#clipOut')==''
                expect(a.locator('#clipState')).to_contain_text("20 MB")
                print("PASS oversized text clears the previous unsent preview")
                # Headless Chromium supplies a private file handle in place of a native chooser.
                a.evaluate("""async()=>{
                  const dir=await navigator.storage.getDirectory();
                  window.showSaveFilePicker=async ()=>window.fileHandle=await dir.getFileHandle("received.log",{create:true});
                  const d=new DataTransfer();d.items.add(new File(["Q".repeat(17000123)],"large.txt"));
                  document.querySelector("#screen").dispatchEvent(new DragEvent("drop",{bubbles:true,cancelable:true,dataTransfer:d}));
                }""")
                expect(a.locator("#fileState")).to_contain_text("Delivered",timeout=70000)
                print("PASS 17,000,123 byte encrypted upload verified and published by receiver")
                a.evaluate("""()=>{let transfer=new DataTransfer();transfer.setData('text/plain','A'.repeat(20000000));document.querySelector('#clipOut').dispatchEvent(new ClipboardEvent('paste',{clipboardData:transfer,cancelable:true}))}""")
                a.click('#clipSend')
                a.wait_for_selector('#clipIn:visible')
                a.click('#clipCopy')
                expect(a.locator("#clipState")).to_contain_text("Copied",timeout=12000)
                assert a.evaluate("async()=>await navigator.clipboard.readText()==='B'.repeat(20000000)")
                print("PASS 20,000,000 bytes each way with manual clipboard copy")
                a.click('#acceptFile')
                expect(a.locator("#fileState")).to_contain_text("verified and saved",timeout=70000)
                assert a.evaluate("async()=>{const file=await window.fileHandle.getFile();return file.size===17000123&&(await file.text())==='Q'.repeat(file.size)}")
                print("PASS streamed browser save with verified digest")
                assert not errors,errors
                a.wait_for_timeout(500)
                a.click('#end')
                assert h.wait(timeout=9)==0 and 'LARGE_OK' in h.stdout.read()
                return
            def drop(name):
                a.evaluate("""name=>{let d=new DataTransfer();d.items.add(new File([new Uint8Array(131075).fill(255)],name));document.querySelector('#session').dispatchEvent(new DragEvent('drop',{bubbles:true,cancelable:true,dataTransfer:d}))}""",name)
            drop('CON.txt')
            assert 'portable name' in a.inner_text('#fileState')
            drop('decline.bin')
            expect(a.locator('#fileState')).to_contain_text('declined or canceled')
            print('PASS one-time session decline before payload')
            drop('résumé.v2.zip')
            expect(a.locator("#fileState")).to_contain_text("Delivered")
            print("PASS browser drop, rejected reserved name, Unicode binary archive, 131075-byte delivery and checksum")
            a.evaluate("navigator.clipboard.writeText('from browser\\nπ')")
            a.click('#clipRead')
            expect(a.locator("#clipOut")).to_have_value("from browser\nπ")
            a.click('#clipSend')
            a.wait_for_selector('#clipIn:visible')
            assert a.input_value('#clipIn')=='from fixture\nπ'
            assert a.evaluate('navigator.clipboard.readText()')=='from browser\nπ'
            a.click('#clipCopy')
            expect(a.locator("#clipState")).to_contain_text("Copied")
            assert a.evaluate('navigator.clipboard.readText()')=='from fixture\nπ'
            print("PASS authenticated two-way text and manual clipboard writes")
            a.wait_for_selector('#acceptFile:visible')
            a.click('#acceptFile')
            a.wait_for_selector('#saveFile:visible')
            for w,hgt in [(1400,850),(390,810)]:
                a.set_viewport_size({'width':w,'height':hgt})
                a.wait_for_timeout(130)
                assert a.evaluate('document.documentElement.scrollWidth<=innerWidth')
                a.locator('#exchange').evaluate("el=>el.scrollTop=0")
                assert a.locator('#exchange button:visible').evaluate_all("els=>els.every(e=>e.scrollWidth<=e.clientWidth+1)")
                if len(sys.argv)>2:a.screenshot(path=str(Path(sys.argv[2])/f'exchange-{w}.png'))
            with a.expect_download() as download:
                a.click('#saveFile')
            assert download.value.suggested_filename=='return.log'
            assert download.value.path().read_bytes()==b'B'*99999
            a.set_viewport_size({'width':1400,'height':850})
            a.click('#end')
            a.wait_for_selector('#session',state='hidden')
            assert not a.input_value('#clipIn') and not a.input_value('#clipOut')
            assert not errors,errors
            assert h.wait(timeout=8)==0
            log=h.stdout.read()
            assert 'BOTH_OK' in log and 'Type' in log and 'DECLINED_EMPTY' in log
            print('PASS host offer, 99999-byte browser download, type, mobile and session cleanup')
        except Exception:
            print('browser',errors,a.text_content('#notice'),a.text_content('#fileState'),a.text_content('#clipState'))
            raise
        finally:
            browser.close()
            for proc in [h,relay]:
                if proc.poll() is None:proc.terminate()
                proc.wait(timeout=5)
if __name__=='__main__':
    if not __debug__:raise RuntimeError('Run with assertions')
    with tempfile.TemporaryDirectory() as d:test(Path(d))
