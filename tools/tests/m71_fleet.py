"""Measure a packaged server with 5000 synthetic devices and 25 independent accounts.
This is a laboratory directory workload. No externally supplied service URL is accepted."""
import os,sys,ssl,secrets,subprocess,time,tempfile,json,http.client,threading,math,statistics
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import m67_accounts as x

if not __debug__ or len(sys.argv)!=3:
    raise SystemExit('python3 -B tools/tests/m71_fleet.py KIT FLEET_SETUP')
if __name__=='__main__':
    with tempfile.TemporaryDirectory(prefix='aegis-benchmark-') as tmp:
        p=Path(tmp)
        x.fresh(p/'hub')
        assert x.url.startswith('https://127.0.0.1:')
        secret=secrets.token_urlsafe(22)
        writes=subprocess.check_output([Path(sys.argv[2]).resolve(),'5000'],cwd=p,input=secret+'\n',text=True)
        print("Single-ledger write median ms",round(statistics.median(float(t) for t in writes.splitlines()),1))
        with x.serving(p/'hub',x.url):
            tickets=[]
            for i in range(25):
                status,_,cookie=x.req('/team/login',dict(user=f'op{i:02}',password=secret))
                assert status==204,status
                tickets.append(cookie)
            assert len(set(tickets))==25
            full=x.directory(tickets[0])
            assert len(full['machines'])==50 and full['stats']['total']==5000
            submitted=dict(page=0,query='',filter='',saved=[])
            first=x.req('/team/directory',submitted,cookie=tickets[0])[1]
            assert len(first['machines'])==50 and first['stats']['matches']==5000
            code,desk,_=x.req('/web/api/desk',cookie=tickets[0]);assert code==200;print('Desk devices, JSON bytes, console page bytes',len(desk['devices']),*[len(json.dumps(d,separators=(',',':')).encode()) for d in [desk,first]])
            assert len(desk['devices'])==50 and desk['stats']['total']==5000
            def page(**params):
                status,data,_=x.req('/web/api/desk',params,cookie=tickets[0])
                assert status==200,status
                return data
            a=page(limit=7)
            b=page(limit=7,page=1,cursor=a['stats']['cursor'])
            assert b['stats']['page']==1 and not b['stats']['reset']
            assert len({v['support_id'] for v in a['devices']+b['devices']})==14
            assert page(limit=7,page=1,cursor='stale')['stats']['reset']
            assert x.req('/web/api/desk',dict(limit=51),cookie=tickets[0])[0]==400
            assert page(query='Studio-04876',limit=7)['stats']['matches']==1
            assert x.req('/team/directory',dict(submitted,cursor='stale',page=1),cookie=tickets[0])[1]['reset']
            print('PASS desk and directory page bounds, search and stale resets')
            mixed=bool(os.getenv('AEGIS_MIXED'))
            writes=bool(os.getenv('AEGIS_WRITES'))
            if writes:admin=x.login()
            follow=dict(submitted,etag=first['etag'])
            assert x.req('/team/directory',follow,cookie=tickets[0])[0]==204
            follow['page']=1
            second=x.req('/team/directory',follow,cookie=tickets[0])[1]
            assert not {v['id'] for v in first['machines']} & {v['id'] for v in second['machines']}
            search=x.req('/team/directory',dict(submitted,query='Studio-04876'),cookie=tickets[0])[1]
            assert len(search['machines'])==1 and search['machines'][0]['name']=='Studio-04876'
            print("PASS 5000 linked PCs, server filter, paging and unchanged body suppression")
            ctx=ssl.create_default_context(cafile=str(x.ca))
            barrier=threading.Barrier(26 if writes else 25,timeout=30)
            rounds=int(os.environ.get('AEGIS_LOAD_ROUNDS','5'))
            assert 1<=rounds<=9600
            def run(i):
                c=http.client.HTTPSConnection('127.0.0.1',x.port,context=ctx,timeout=20)
                c.connect()
                headers={'Cookie':tickets[i],'X-Aegis-Team':'1','Origin':x.url,'Content-Type':'application/json'}
                samples=[]
                start=time.monotonic()
                for r in range(rounds):
                    # Keep the test under the shared-network abuse threshold.
                    if r:time.sleep(max(0,start+3*r-time.monotonic()))
                    data=json.dumps(dict(submitted,page=(r+i)%100))
                    barrier.wait()
                    before=time.monotonic()
                    desk=mixed and i>=15
                    if desk:
                        c.request('POST','/web/api/desk',json.dumps(dict(limit=50,page=(r+i)%100)),{'Cookie':tickets[i],'X-Aegis-Web':'36','Origin':x.url,'Content-Type':'application/json'})
                    else:
                        c.request('POST','/team/directory',data,headers)
                    reply=c.getresponse()
                    raw=reply.read()
                    samples.append(((time.monotonic()-before)*1000,len(raw)))
                    assert reply.status==200,(reply.status,r)
                    payload=json.loads(raw)
                    if desk:
                        assert payload['tenant']=='North' and len(payload['devices'])==50 and payload['stats']['page']==(r+i)%100
                        continue
                    assert payload['user']==f'op{i:02}' and payload['tenant']=='North'
                    assert len(payload['machines'])==50 and payload['stats']['page']==(r+i)%100
                c.close()
                return samples
            def writer():
                start=time.monotonic()
                samples=[]
                commits=[]
                target=full['machines'][0]['id']
                for r in range(rounds):
                    if r:time.sleep(max(0,start+3*r-time.monotonic()))
                    body=dict(tenant='North',context=x.directory(admin)['context'],action='rename',target=target,name='Fleet-'+str(r))
                    barrier.wait()
                    before=time.monotonic()
                    code=x.req('/team/manage',body,cookie=admin,timing=commits)[0]
                    assert code==204,(code,r)
                    samples.append((time.monotonic()-before)*1000)
                assert x.req('/team/directory',dict(submitted,query='Fleet-'+str(rounds-1)),cookie=admin)[1]['machines'][0]['id']==target
                print('WRITE_TIMING',json.dumps(dict(http_ms=[round(v,2) for v in samples],commit_ms=commits)))
                print("PASS durable rename operations",len(samples),"p95 ms",round(sorted(samples)[math.ceil(.95*len(samples))-1],2))
            with ThreadPoolExecutor(max_workers=26) as pool:
                if writes:commit=pool.submit(writer)
                results=[sample for group in pool.map(run,range(25)) for sample in group]
                if writes:commit.result()
            latencies=sorted(t for t,_ in results)
            def pct(v):return round(latencies[math.ceil(len(latencies)*v/100)-1],2)
            stats=dict(mixed=mixed,accounts=25,devices=5000,reads=len(results),errors=0,max_bytes=max(n for _,n in results),p50_ms=pct(50),p95_ms=pct(95),p99_ms=pct(99))
            print(json.dumps(stats))
            assert stats['max_bytes']<65536
            if os.getenv('AEGIS_FLEET_UI'):
                from playwright.sync_api import sync_playwright,expect
                shots=Path(os.environ['AEGIS_FLEET_UI'])
                shots.mkdir(parents=True,exist_ok=True)
                with sync_playwright() as pw:
                    browser=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
                    a=browser.new_page(ignore_https_errors=True,viewport=dict(width=1366,height=850))
                    a.set_default_timeout(12000)
                    errors=[]
                    a.on('pageerror',lambda e:errors.append(str(e)))
                    x.ui_login(a,'North')
                    rows=a.locator('[data-device]')
                    expect(rows).to_have_count(50)
                    expect(a.locator('#count')).to_have_text('1–50 of 5000')
                    ids=lambda:set(rows.evaluate_all('els=>els.map(e=>e.dataset.device)'))
                    first_ids=ids()
                    assert len(first_ids)==50
                    for w,h in [(1366,850),(932,625),(390,844),(320,600)]:
                        a.set_viewport_size(dict(width=w,height=h))
                        a.wait_for_timeout(120)
                        assert a.evaluate('document.documentElement.scrollWidth<=innerWidth')
                        assert rows.first.bounding_box()['y']<h
                        if w!=320:a.screenshot(path=str(shots/('fleet-%d.png'%w)))
                    a.set_viewport_size(dict(width=1366,height=850))
                    if not os.getenv('AEGIS_SKIP_FAULT_INJECTION'):
                        a.route('**/team/directory',lambda r:r.fulfill(status=503,body=''),times=1)
                        a.evaluate("()=>{document.getElementById('next').click();document.getElementById('next').click()}")
                        expect(a.locator('#quality')).to_have_text('Offline')
                        expect(a.locator('#count')).to_have_text('1–50 of 5000')
                        assert ids()==first_ids
                        a.screenshot(path=str(shots/'offline.png'))
                        a.click('#refresh')
                        expect(a.locator('#quality')).to_have_text('Connected')
                        expect(a.locator('#notice')).to_be_empty()
                        expect(a.locator('#next')).to_be_enabled()
                        print('PASS transient paging failure restored original results and online recovery')
                    a.locator('#next').focus()
                    a.keyboard.press('Enter')
                    expect(a.locator('#count')).to_have_text('51–100 of 5000')
                    assert len(ids())==50 and not ids()&first_ids
                    if not os.getenv('AEGIS_SKIP_FAULT_INJECTION'):
                        a.evaluate("()=>{document.getElementById('prev').click();document.getElementById('prev').click()}")
                    else:a.click('#prev')
                    expect(a.locator('#count')).to_have_text('1–50 of 5000')
                    assert ids()==first_ids
                    a.locator('#rows .pcChoice').nth(2).focus()
                    a.keyboard.press('Enter')
                    assert 'Studio-00002' in a.inner_text('#details')
                    immediate=a.evaluate("""()=>{
                        let q=document.getElementById('query'),t=performance.now();
                        q.value='Studio-04876';
                        q.dispatchEvent(new Event('input',{bubbles:true}));
                        if(document.getElementById('quality').textContent!=='Searching…')throw Error('feedback missing');
                        return performance.now()-t;
                    }""")
                    expect(rows).to_have_count(1)
                    assert 'Studio-04876' in rows.first.inner_text()
                    if not os.getenv('AEGIS_SKIP_FAULT_INJECTION'):
                        a.route('**/team/directory',lambda r:r.fulfill(status=503,body=''),times=1)
                        a.fill('#query','Studio-00051')
                        expect(a.locator('#quality')).to_have_text('Offline')
                        expect(a.locator('#query')).to_have_value('Studio-04876')
                        expect(rows).to_have_count(1)
                        assert 'Studio-04876' in rows.first.inner_text()
                        print('PASS failed search rolled back to previous query and matching computer')
                    a.fill('#query','No such PC')
                    expect(a.locator('#count')).to_have_text('0 results')
                    assert not a.locator('#details').is_visible()
                    assert not errors,errors
                    browser.close()
                    print('PASS Chromium 5000 devices, keyboard paging, long name, viewport, search and empty state. Synchronous feedback ms',round(immediate,2))
