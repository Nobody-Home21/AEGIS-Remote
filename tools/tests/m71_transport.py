"""TLS diagnostics against an isolated local lab. Never addresses a deployed site."""
from pathlib import Path
import json,os,ssl,socket,tempfile,subprocess,sys,time
from playwright.sync_api import sync_playwright,expect
import m67_accounts as x

if not __debug__:raise SystemExit('Assertions required')
def check(root):
    server=root/'test'
    x.fresh(server)
    target=('127.0.0.1',x.port)
    capture=root/'journal'
    with capture.open('wb') as out:
        proc=subprocess.Popen([x.host,'serve-team','-config',x.conf,'-assets',server/'Web'],stderr=out,stdout=out)
        try:
            for _ in range(120):
                try:
                    socket.create_connection(target,2).close()
                    break
                except OSError:time.sleep(.05)
            def connect(ctx,success=False):
                try:
                    with socket.create_connection(target,5) as sock:
                        with ctx.wrap_socket(sock,server_hostname=target[0]) as tls:
                            assert success and tls.version()=='TLSv1.3'
                            assert tls.selected_alpn_protocol()=='http/1.1'
                except ssl.SSLError:
                    assert not success
            trusted=lambda:ssl.create_default_context(cafile=str(x.ca))
            old=trusted()
            old.maximum_version=ssl.TLSVersion.TLSv1_2
            connect(old)
            mismatch=trusted()
            mismatch.set_alpn_protocols(['h2'])
            connect(mismatch)
            connect(ssl.create_default_context())
            ctx=trusted()
            ctx.set_alpn_protocols(['h2','http/1.1'])
            connect(ctx,True)
            with socket.create_connection(target,2) as stalled:
                stalled.settimeout(11)
                assert stalled.recv(1)==b''
            with sync_playwright() as pw:
                b=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
                a=b.new_page(ignore_https_errors=True,permissions=['clipboard-read','clipboard-write'])
                x.ui_login(a,'North')
                a.click('#security')
                expect(a.locator('#routePeer')).to_have_text('127.0.0.1')
                a.click('#routeCopy')
                expect(a.locator('#routeReply')).to_contain_text('copied')
                summary=a.evaluate('navigator.clipboard.readText()')
                assert 'Hub peer 127.0.0.1' in summary and x.adminpwd not in summary
                for w in [320,390,932,1366]:
                    a.set_viewport_size(dict(width=w,height=810))
                    assert a.locator('#defenses').evaluate('n=>n.scrollWidth<=n.clientWidth+1')
                    if len(sys.argv)>2:a.screenshot(path=str(Path(sys.argv[2])/f'security-{w}.png'))
                a.click('#closeGuard')
                a.click('#logout')
                a.wait_for_selector('#login:visible')
                expect(a.locator('#routePeer')).to_have_text('')
                print('PASS Chromium',b.version,'connected, security summary and copy, four widths and logout cleanup')
                b.close()
            time.sleep(.3)
        finally:
            proc.terminate()
            proc.wait(timeout=9)
    raw=capture.read_text()
    entries=[json.loads(s) for s in raw.splitlines() if s.startswith('{')]
    failures=[e for e in entries if e.get('reason') in ('tls_failed','tls_timeout')]
    groups={e['detail'] for e in failures}
    print('Observed',sorted(groups))
    assert {'peer_closed','version_mismatch','alpn_mismatch','peer_unknown_ca','handshake_timeout'}<=groups
    assert all(e['internal'] and e['elapsed_ms']>=0 for e in failures)
    assert not any(s in raw for s in [x.adminpwd,str(server),'BEGIN CERTIFICATE'])
    viewer=Path(__file__).resolve().parents[2]/'deploy/team-linux/traffic.py'
    counts=json.loads(subprocess.check_output([sys.executable,'-I','-B',viewer,'--stdin','--summary','--detail','version_mismatch'],input=raw,text=True))
    assert counts['events']==1
    print('PASS real TLS listener classified early close, unsupported version, unsupported protocol, unknown CA and timeout. Detail filter verified.')
with tempfile.TemporaryDirectory() as tmp:check(Path(tmp))
