"""M61 integration on two fresh Chromium profiles. Uses only synthetic lab data."""
import hashlib
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
from contextlib import ExitStack

from playwright.sync_api import sync_playwright,expect

if not __debug__:
    raise SystemExit("Enable assertions")
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root))
import provision

with tempfile.TemporaryDirectory() as temp, ExitStack() as cleanup:
    lab=Path(temp)/'lab'
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        port=sock.getsockname()[1]
    base=f'https://127.0.0.1:{port}'
    ca=secrets.token_hex(24).encode()
    pwd=secrets.token_hex(24)
    provision.init(lab,'127.0.0.1','127.0.0.1',port,ca)
    client={}
    for role in ('host','technician'):
        path,_=provision.issue(lab,'Lab',role,role,ca,pwd.encode())
        client[role]=dict(pfxPath=path/'identity.pfx',passphrase=pwd,origin=base)
    server=subprocess.Popen([sys.executable,'-B',str(root/'hub.py'),'--server',str(lab/'server')])
    cleanup.callback(server.wait,8)
    cleanup.callback(server.terminate)
    browser=cleanup.enter_context(sync_playwright()).chromium.launch(executable_path=os.getenv('AEGIS_CHROMIUM'))
    cleanup.callback(browser.close)
    errors=[]
    def desk(role,mobile):
        ctx=browser.new_context(ignore_https_errors=True,client_certificates=[client[role]],
                viewport=dict(width=390 if mobile else 1280,height=844 if mobile else 860),
                has_touch=mobile,is_mobile=mobile,accept_downloads=True)
        p=ctx.new_page()
        p.set_default_timeout(18000)
        p.on('pageerror',lambda e:errors.append(str(e)))
        p.on('console',lambda m:print('Browser:',m.text[:170],flush=True) if m.type in ('warning','error') else None)
        p.goto(base+'/assist/')
        expect(p.locator('#health')).to_have_text('Hub connected')
        return p
    a=desk('host',False)
    b=desk('technician',True)
    def join():
        b.fill('#remote',a.inner_text('#myid'))
        b.tap('#request')
        a.click('#approve')
        expect(a.locator('#displayCode')).to_be_visible()
        expect(b.locator('#unlock')).to_be_visible()
        assert a.inner_text('#finger')==b.inner_text('#finger')
        b.check('#match')
        b.fill('#pass',a.inner_text('#secret'))
        b.tap('#unlock button')
        expect(b.locator('#live')).to_be_visible()
        expect(a.locator('#live')).to_be_visible()
        b.tap('#tools')
        expect(b.locator('#printRequest')).to_be_visible()
        b.tap('#closeTools')
    def output(tag):
        if os.getenv("AEGIS_GUI_TEST_DIR"):
            b.screenshot(path=Path(os.environ['AEGIS_GUI_TEST_DIR'])/(tag+'.png'))
    try:
        for w,h in ((320,640),(390,844),(844,390),(430,932)):
            b.set_viewport_size(dict(width=w,height=h))
            assert b.evaluate('document.documentElement.scrollWidth<=innerWidth'),w
        b.set_viewport_size(dict(width=390,height=844))
        output('mobile-home')
        join()
        print('PASS mobile touch pairing and home layouts',flush=True)
        name='archive.bin'
        f=Path(temp)/name
        with f.open('wb') as file:
            for i in range(65):
                file.write(bytes([i])*1048576)
            file.write(b'M61')
        a.set_input_files('#file',f)
        b.tap('#transfer button.primary')
        for _ in range(100):
            if b.evaluate("document.querySelector('#transfer progress')?.value>=1048576"):break
            b.wait_for_timeout(25)
        else:raise AssertionError('No progress')
        b.tap('#transfer button:has-text("Pause")')
        expect(a.locator('#transfer')).to_be_hidden()
        b.tap('#stop')
        expect(a.locator('#live')).to_be_hidden()
        a.reload();b.reload()
        expect(a.locator('#health')).to_have_text('Hub connected')
        expect(b.locator('#health')).to_have_text('Hub connected')
        join()
        a.set_input_files('#file',f)
        expect(b.locator('#transfer')).to_contain_text('Resume this file')
        offset=b.locator('#transfer progress').evaluate('e=>e.value')
        assert 1048576<=offset<f.stat().st_size
        output('mobile-resume')
        b.tap('#transfer button.primary')
        link=b.get_by_role('link',name='Download '+name)
        expect(link).to_be_visible(timeout=65000)
        with b.expect_download() as event:link.tap()
        with event.value.path().open("rb") as stream, f.open("rb") as source:
            assert hashlib.file_digest(stream,'sha256').digest()==hashlib.file_digest(source,'sha256').digest()
        expect(a.locator('#transfer')).to_be_hidden()
        print('PASS resume after new pairing',int(offset),'of',f.stat().st_size,'bytes with matching SHA-256',flush=True)
        b.tap('#hideChat')
        doc=browser.new_page()
        doc.set_content('<div style="break-after:page;font:44px sans-serif">Test page 1</div><p style="font:44px sans-serif">Test page 2</p>')
        pdf=Path(temp)/'invoice.pdf'
        doc.pdf(path=pdf,format='A4');doc.close()
        a.click('#tools')
        a.set_input_files('#printFile',pdf)
        expect(a.locator('#printDialog')).to_be_visible(timeout=20000)
        assert a.locator('#printPages img').count()==2
        a.click('#printNow')
        expect(b.locator('#transfer')).to_contain_text('Review print request')
        assert not b.locator('#printDialog').is_visible()
        b.tap('#transfer button.primary')
        expect(b.locator('#printDialog')).to_be_visible()
        assert b.locator('#printPages img').count()==2
        output('mobile-print')
        # Observe print dispatch and raster-only CSS in a desktop print context.
        b.evaluate("() => {window.print=()=>{window.printCalls=(window.printCalls||0)+1;window.isolated=document.body.classList.contains('printing')}}")
        assert b.evaluate("!window.printCalls")
        b.tap('#printNow')
        assert b.evaluate("window.printCalls===1&&window.isolated&&!document.body.classList.contains('printing')")
        b.evaluate("document.body.classList.add('printing')")
        report=b.pdf(format="A4",print_background=True)
        if os.getenv('AEGIS_GUI_TEST_DIR'):
            (Path(os.environ['AEGIS_GUI_TEST_DIR'])/'output.pdf').write_bytes(report)
        assert report.startswith(b'%PDF-')
        b.evaluate("document.body.classList.remove('printing')")
        b.tap('#printClose')
        assert b.locator('#printPages img').count()==0
        print("PASS two-page PDF rendering, approved delivery, manual print dispatch and preview cleanup",flush=True)
        b.tap('#stop')
        expect(a.locator('#live')).to_be_hidden()
        assert not errors,errors
    except BaseException:
        for p in [a,b]:
            print('Debug',p.locator('#toast').text_content(),p.locator('#transfer').text_content(),errors,flush=True)
        output('failed')
        raise
    finally:
        a.context.close()
        b.context.close()

    # Simulate native user agent strings only. KeyChain, iOS identity import,
    # navigation delegates and the OS print UIs still require real devices.
    for agent in ("AEGISAndroid/61", "AEGISiOS/61"):
        a=desk('host',False)
        ctx=browser.new_context(ignore_https_errors=True, client_certificates=[client['technician']],
                viewport=dict(width=390,height=844),has_touch=True,is_mobile=True,
                user_agent="Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) "+agent)
        b=ctx.new_page()
        b.set_default_timeout(15000)
        b.on('pageerror',lambda e:errors.append(str(e)))
        b.goto(base+'/assist/')
        expect(b.locator('#health')).to_have_text('Hub connected')
        expect(b.locator('#practice')).to_be_hidden()
        join()
        b.tap('#tools')
        for sel in ('#inviteCall','#saveChat','#saveReport','#record'):
            expect(b.locator(sel)).to_be_hidden()
        b.tap('#closeTools')
        b.tap('#showChat')
        expect(b.locator('#attach')).to_be_hidden()
        a.set_input_files('#file',dict(name='small.txt',mimeType='text/plain',buffer=b'example'))
        expect(a.locator('#messages')).to_contain_text('Transfer declined')
        a.set_input_files('#printFile',pdf)
        expect(a.locator('#printDialog')).to_be_visible(timeout=20000)
        a.click('#printNow')
        b.tap('#transfer button.primary')
        expect(b.locator('#printDialog')).to_be_visible()
        expect(b.locator('#printNow')).to_be_hidden()
        expect(b.locator('#printHint')).to_contain_text('app toolbar')
        b.tap('#printClose')
        b.tap('#stop')
        expect(a.locator('#live')).to_be_hidden()
        assert not errors,errors
        print('PASS embedded client UI for',agent,'with incoming download blocked and print review enabled',flush=True)
        ctx.close()
        a.context.close()
