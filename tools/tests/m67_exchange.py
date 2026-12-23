"""Loopback only. Exercise real HTTPS, WebAssembly and paired synthetic Host I/O."""
import os, sys, subprocess, tempfile, hashlib, secrets, time
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
import m67_accounts as x

def test(tmp):
    root=tmp/'hub'
    x.fresh(root)
    maximum = os.environ.get("AEGIS_TEST_FIVE_GB")=="1"
    examples=Path(os.environ.get('CARGO_TARGET_DIR','target')).resolve()/("release" if maximum else "debug")/"examples"
    if maximum:
        import m67_geo as geo
        geo.install(tmp)
        import shutil
        assert shutil.disk_usage(tmp).free>5_200_000_000, "Provide at least 5.2 GB free temporary space"
        file=tmp/"capacity.pdf"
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
    with x.serving(root,x.url), sync_playwright() as pw:
        if maximum:
            operator=x.login()
            geo.apply(operator)
            geo.check_peer(2,'/',403)
            assert x.req('/team/logout',{},operator)[0]==204
        pc,_=x.bind(tmp/'pc','Studio')
        sid=x.req('/v1/hosts/heartbeat/web',profile=pc,method='PUT')[1]['support_id']
        browser=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
        a=browser.new_page(ignore_https_errors=True,viewport=dict(width=1400,height=850),permissions=['clipboard-read','clipboard-write'])
        errors=[]
        a.on('pageerror',lambda e:errors.append(str(e)))
        a.set_default_timeout(12000)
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
        h=subprocess.Popen([examples/'exchange_fixture'],env={**os.environ,**({"AEGIS_TEST_MAX_DIR":str(tmp)} if maximum else {})},text=True,stdout=subprocess.PIPE,stdin=subprocess.PIPE)
        _,addr,pin=h.stdout.readline().split()
        relay=subprocess.Popen([examples/'exchange_relay',pc,addr,pin],env=x.env,text=True,stdout=subprocess.PIPE)
        try:
            _,rid,tech=relay.stdout.readline().split()
            code=''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(16))
            secret=hashlib.sha256(b'AEGIS-ATTENDED-LAN-CODE-V1\0'+code.encode()).hexdigest()
            h.stdin.write(f'{rid} {tech} {secret}\n');h.stdin.flush()
            a.wait_for_selector('#pair:visible')
            a.check('#match')
            a.fill('#code',code)
            a.click('#connect')
            a.wait_for_selector('#screen:visible')
            a.click('#screen');a.keyboard.type('aAz42',delay=88)
            a.wait_for_timeout(330)
            a.wait_for_selector('#toolsButton:visible')
            assert a.evaluate("getComputedStyle(document.querySelector('#screen')).cursor")== 'default'
            if maximum:
                start=time.monotonic()
                def progress():
                    state=a.locator("#fileState").text_content()
                    n=a.locator("#fileProgress").evaluate("e=>e.value")
                    print(f"{time.monotonic()-start:.1f}s {100*n:.2f}% {state}",flush=True)
                    return state
                a.click('#toolsButton')
                a.locator("#pickFile").set_input_files(str(file))
                while time.monotonic()-start<2350:
                    label=progress()
                    if "Delivered" in label:break
                    assert not errors and h.poll() is None and relay.poll() is None
                    assert a.locator("#session").is_visible()
                    assert not any(term in label.lower() for term in ["failed","canceled","could not","unavailable","upgrade","declined"])
                    a.wait_for_timeout(9000)
                else:raise AssertionError("end-to-end transfer timed out")
                destination=tmp/"received.pdf"
                assert destination.stat().st_size==file.stat().st_size
                actual=digest(destination)
                assert expected==actual
                assert not list(tmp.glob(".aegis-*.part"))
                a.click("#end")
                a.wait_for_selector("#session",state="hidden")
                assert h.wait(timeout=12)==0 and "CAPACITY_OK" in h.stdout.read()
                assert not errors
                print("PASS one encrypted 5,000,000,000-byte browser upload through the TLS Hub. Published file SHA-256",actual,flush=True)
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
                a.evaluate("""name=>{let d=new DataTransfer();d.items.add(new File(['Q'.repeat(131075)],name));document.querySelector('#screen').dispatchEvent(new DragEvent('drop',{bubbles:true,cancelable:true,dataTransfer:d}))}""",name)
            drop('bad.exe')
            assert 'supported' in a.inner_text('#fileState')
            drop('check.txt')
            expect(a.locator("#fileState")).to_contain_text("Delivered")
            print("PASS browser drop, rejected extension, 131075-byte delivery and checksum")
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
            assert 'BOTH_OK' in log and 'Type' in log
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
