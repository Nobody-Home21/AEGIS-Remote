"""Local behavioral checks against a disposable M67 loopback evaluation, using test-only names."""
import subprocess, os, sys, secrets, socket, ssl, http.client, json, tempfile, time
from pathlib import Path
from contextlib import contextmanager
from playwright.sync_api import sync_playwright
base=Path(__file__).resolve().parent
kit=Path(sys.argv[1]).resolve()

from team_accounts import serving
def cmd(*args,secret=None,ok=True):
 r=subprocess.run(args,text=True,capture_output=True,timeout=20,input=secret,env=env)
 if ok and r.returncode!=0: raise ValueError(args[1],r.stderr[:180])
 return r
def fresh(root):
 global env, url, port,host,link,conf,ca,adminpwd
 adminpwd=secrets.token_urlsafe(22)
 with socket.socket() as s:
  s.bind(('127.0.0.1',0));port=s.getsockname()[1]
 url=f"https://127.0.0.1:{port}"
 ca=root/"lab-ca.pem"
 env=dict(os.environ,SSL_CERT_FILE=str(ca))
 host=root/"Hub/aegis-hub";link=root/"Hub/aegis-link";conf=root/"server.json"
 cmd(kit/"setup.sh","--lab",root,"--port",str(port),"--check-only","--tenant","North","--admin","owner","--password-stdin",secret=adminpwd)
def req(path,payload=None,cookie=None,profile=None,side="host",method=None,timing=None):
 h={"Content-Type":"application/json"}
 if cookie:h['Cookie']=cookie
 if profile:
  b=json.loads(profile.read_bytes())['binding']
  h.update({'Authorization':'Bearer '+b['token'],'X-Aegis-Device':b['device'],'X-Aegis-Side':side})
 elif path.startswith('/web/'):
  h.update({'X-Aegis-Web':'36','Origin':url})
 else:h.update({'X-Aegis-Team':'1','Origin':url})
 c=http.client.HTTPSConnection("127.0.0.1",port,context=ssl.create_default_context(cafile=str(ca)),timeout=12)
 c.request(method or ('POST' if payload is not None else 'GET'),path,body=json.dumps(payload) if payload is not None else None,headers=h)
 r=c.getresponse();raw=r.read();c.close()
 if timing is not None:timing.append(float(r.getheader("server-timing").split("dur=")[1].split(",")[0]))
 token=r.getheader("Set-Cookie","").split(";")[0]
 return r.status,(json.loads(raw) if raw and r.status<300 and raw[:1] in (b'{',b'[') else {}),token
def login(tenant=""):
 s,_,cookie=req("/team/login",dict(tenant=tenant,user="owner",password=adminpwd))
 assert s==204
 return cookie
def bind(dest,name,ed="host",ok=True):
 p=cmd(link,"team-login","-destination",dest,"-hub",url,"-user","owner","-edition",ed,"-alias",name,secret=adminpwd,ok=ok)
 return dest/"team.device",p
def ui_login(page,tenant):
 page.goto(url);page.wait_for_selector('#login:visible')
 assert not page.locator("#login input[name=tenant]").count()
 page.fill("input[name=user]","owner"+("@"+tenant if tenant else ""));page.fill("input[name=password]",adminpwd)
 page.click("#login button");page.wait_for_selector("#directory:visible")
def directory(c):
 r,page,_=req("/team/directory",cookie=c)
 assert r==200
 return page
def support_req(sid):return {'request_id':secrets.token_hex(16),'support_id':sid,'allow_control':False}
def change(cookie,action,target,client='',expect=204,**kwargs):
 current=directory(cookie)
 payload=dict(context=current['context'],tenant=current['tenant'],action=action,target=target,client=client,**kwargs)
 status=req('/team/manage',payload,cookie)[0]
 assert status==expect,(action,target,status)

def normal(tmp):
 root=tmp/'server'
 fresh(root)
 cmd(host,'team-create','-config',conf,'-tenant','South','-user','owner',secret=adminpwd)
 with serving(root,url):
  assert req('/team/login',dict(user='owner',password=adminpwd))[0]==401
  north=login('North');south=login('South')
  for c in [north,south]:
   change(c,'add','support',role='host',password=secrets.token_urlsafe(20))
  stale=dict(tenant='North',context=directory(north)['context'],action='disable',target='support')
  assert req('/team/manage',stale,south)[0]==412
  # Even the same account, logged in again, must not inherit a stale form.
  assert req('/team/manage',stale,login('North'))[0]==412
  alt=secrets.token_urlsafe(20)
  change(north,'add','deputy',role='admin',password=alt)
  status,_,second=req('/team/login',dict(user='deputy',password=alt))
  assert status==204
  for action in ('disable','enable','reset','add','rename','revoke','remove','create_tenant'):
   assert req('/team/manage',dict(stale,action=action),second)[0]==412
  assert not next(u['disabled'] for u in directory(second)['users'] if u['user']=='support')
  def enrolled(path,edition,name):
   cmd(link,'team-login','-destination',tmp/path,'-hub',url,'-user','owner@North','-edition',edition,'-alias',name,secret=adminpwd)
   return tmp/path/'team.device'
  pc=enrolled('pc','host','Front-Desk')
  helper=enrolled('helper','full','Support')
  def beat():return req('/v1/hosts/heartbeat/web',profile=pc,method='PUT')[1]['support_id']
  sid=beat()
  def device():return next(d for d in directory(north)['machines'] if d['support']==sid)
  assert device()['ready']
  with sync_playwright() as pw:
   browser=pw.chromium.launch(executable_path=os.environ["AEGIS_CHROMIUM"],headless=True,args=['--disable-dev-shm-usage'])
   ctx=browser.new_context(ignore_https_errors=True)
   ctx.set_default_timeout(9500)
   a=ctx.new_page()
   ui_login(a,'North')
   a.select_option('#filter','Online')
   assert 'Front-Desk' in a.inner_text('#rows')
   a.fill('#query','-'.join(sid[i:i+4] for i in range(0,len(sid),4)))
   assert 'Front-Desk' in a.inner_text('#rows') and 'No matches' not in a.inner_text('#rows')
   a.click('#members')
   a.locator('.row.user').filter(has_text='support').get_by_role('button',name='Disable',exact=True).click()
   assert a.is_visible('#dialog')
   b=ctx.new_page();b.goto(url);b.click('#logout');b.wait_for_selector('#login:visible')
   a.wait_for_selector('#dialog',state='hidden')
   ui_login(b,'South')
   a.wait_for_function("document.querySelector('#tenant').textContent.includes('South')")
   for c in [north,south]:
    assert not next(u['disabled'] for u in directory(c)['users'] if u['user']=='support')
   browser.close()
  print('PASS scoped forms, same-account re-login, cross-tab changes, ambiguous login, Online filter and copied IDs')
  assert beat()==sid
  assert req('/v1/hosts/heartbeat/personal',profile=pc,method='PUT')[0]==200
  def native_entry():
   items=req('/v1/devices',profile=helper,side='technician')[1]['devices']
   return next(d for d in items if d['support_id']==sid)
  assert native_entry()['personal'] and native_entry()['online']
  assert beat()==sid and not native_entry()['personal']
  first=req('/web/api/sessions',support_req(sid),cookie=north)
  assert first[0]==201,first[0]
  assert device()['busy'] and not device()['ready']
  assert native_entry()['busy'] and not native_entry()['online']
  assert req('/web/api/sessions',support_req(sid),cookie=north)[0]==409
  assert req('/v1/sessions',support_req(sid),profile=helper,side='technician')[0]==409
  assert len(req('/v1/sessions/pending',profile=pc)[1]['sessions'])==1
  assert req('/team/logout',{},cookie=north)[0]==204
  assert not req('/v1/sessions/pending',profile=pc)[1]['sessions']
  assert not directory(south)['machines']
  print('PASS busy rejection across web and native requests, logout release and tenant isolation')
  broken=tmp/'broken'
  broken.mkdir(mode=0o700)
  bad=broken/'team.device';bad.write_bytes(b'{}');bad.chmod(0o600)
  assert cmd(link,'team-logout','-config',bad,ok=False).returncode and bad.exists()
  assert cmd(link,'team-forget','-config',bad,ok=False).returncode and bad.exists()
  cmd(link,'team-forget','-config',bad,'-confirm','local-only')
  assert not bad.exists()
 assert cmd(link,'team-logout','-config',pc,ok=False).returncode and pc.exists()
 saved=(pc.parent/'team.id').read_bytes()
 cmd(link,'team-forget','-config',pc,'-confirm','local-only')
 assert not pc.exists() and (pc.parent/'team.id').read_bytes()==saved
 with serving(root,url):
  pc=enrolled('pc','host','Reception')
  assert beat()==sid
  assert json.loads(pc.read_bytes())['binding']['name']=='Reception'
 print('PASS offline and corrupt credential recovery, corrected alias and stable ID')

def companies(tmp):
 root=tmp/'enterprise'
 fresh(root)
 clientpw=secrets.token_urlsafe(20)
 with serving(root,url):
  me=login()
  pc,_=bind(tmp/'our-pc','Dispatch')
  sid=req('/v1/hosts/heartbeat/web',profile=pc,method='PUT')[1]['support_id']
  with sync_playwright() as pw:
   browser=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
   a=browser.new_page(ignore_https_errors=True,viewport=dict(width=1340,height=830))
   a.set_default_timeout(11000)
   ui_login(a,'')
   a.click('#clients')
   def submit(**values):
    for k,v in values.items():a.fill('#content input[name='+k+']',v)
    with a.expect_response(lambda r:r.url.endswith('/team/manage')) as result:a.click('#save')
    assert result.value.status==204,result.value.status
    a.wait_for_selector('#dialog',state='hidden')
   a.click('#add')
   submit(target='Blue',name='clara',password=clientpw,repeat=clientpw)
   row=a.locator('.row.user').filter(has_text='Blue')
   row.get_by_role('button',name='Members').wait_for()
   if len(sys.argv)>2:
    shots=Path(sys.argv[2]);shots.mkdir(exist_ok=True,parents=True);a.screenshot(path=str(shots/'clients.png'))
   row.get_by_role('button',name='Members').click()
   a.click('#add')
   secret=secrets.token_urlsafe(20)
   submit(target='guest',password=secret,repeat=secret)
   guest=a.locator('.row.user').filter(has_text='guest')
   guest.get_by_role('button',name='Disable').click()
   submit()
   guest.get_by_role('button',name='Enable').wait_for()
   a.click('#computers')
   assert 'Dispatch' in a.inner_text('#rows')
   browser.close()
  def client_login():
   status,_,c=req('/team/login',dict(user='clara',password=clientpw))
   assert status==204,status
   return c
  client=client_login()
  d=directory(client)
  assert d['tenant']=='Blue' and not d['company'] and not d['clients'] and not d['machines']
  change(client,'suspend_tenant','North',expect=403)
  change(client,'create_tenant','Child',name='test',password=secret,expect=403)
  change(client,'disable','owner','North',expect=403)
  change(me,'add','operator','Blue',role='technician',password=secret)
  change(me,'remove','operator','Blue')
  cmd(link,'team-login','-destination',tmp/'remote','-hub',url,'-user','clara','-edition','host','-alias','Remote',secret=clientpw)
  remote=tmp/'remote/team.device'
  rsid=req('/v1/hosts/heartbeat/personal',profile=remote,method='PUT')[1]['support_id']
  assert directory(client)['machines'][0]['personal']
  def outside():
   return req('/web/api/sessions',dict(support_req(rsid),by_id=True,allow_control=True),cookie=me)
  assert outside()[0]==404
  assert req('/v1/hosts/heartbeat/password-control',profile=remote,method='PUT')[0]==200
  assert next(v for v in req('/web/api/desk',cookie=client)[1]['devices'] if v['support_id']==rsid)['personal_control']
  assert outside()[0]==404
  assert req('/v1/hosts/heartbeat/web',profile=remote,method='PUT')[0]==200
  assert outside()[0]==404
  assert req('/v1/hosts/heartbeat/dual-control',profile=remote,method='PUT')[0]==200
  desc=next(v for v in req('/web/api/desk',cookie=client)[1]['devices'] if v['support_id']==rsid)
  assert desc['one_time'] and desc['personal_control'] and desc['personal']
  status,alt_session,_=req('/web/api/sessions',dict(support_req(rsid),by_id=True),cookie=client)
  assert status==201 and not alt_session.get('personal') and not alt_session.get('external')
  deny=dict(approve=False,allow_control=False,host_identity_sec1='')
  assert req('/v1/sessions/'+alt_session['id']+'/decision',deny,profile=remote)[0]==200
  print("PASS password and one-time options remain separate on the same permanent ID")
  assert rsid not in [v['support_id'] for v in req('/web/api/desk',cookie=me)[1]['devices']]
  assert req('/web/api/sessions',support_req(rsid),cookie=me)[0]==404
  with sync_playwright() as pw:
   browser=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
   a=browser.new_page(ignore_https_errors=True,viewport=dict(width=1360,height=850));a.set_default_timeout(8000)
   ui_login(a,'')
   a.goto(url+'/web/')
   a.fill('#query',rsid)
   a.wait_for_selector('#ask:enabled')
   assert a.inner_text('#selected')=='Request by ID' and a.is_checked('#pointer')
   if len(sys.argv)>2:a.screenshot(path=str(Path(sys.argv[2])/'by-id.png'))
   with a.expect_response(lambda r:r.request.method=='POST' and r.url.endswith('api/sessions')) as result:a.click('#ask')
   assert result.value.status==201,result.value.status
   pending=req('/v1/sessions/pending',profile=remote)[1]
   one=pending['sessions'][0];assert one['external'] and not one.get('personal') and one['requested_control'] and one['id'] in pending['requesters']
   assert outside()[0]==409
   url_decide='/v1/sessions/'+one['id']+'/decision'
   deny=dict(approve=False,allow_control=False,host_identity_sec1='')
   assert req(url_decide,deny,profile=pc)[0]>=400
   assert req(url_decide,deny,profile=remote)[0]==200
   a.wait_for_selector('#join',state='hidden')
   browser.close()
  assert req('/v1/hosts/heartbeat/invitations',profile=remote,method='PUT')[0]==200
  for _ in range(2):
   r,out,_=outside()
   assert r==201,r
   assert req('/v1/sessions/'+out['id']+'/decision',deny,profile=remote)[0]==200
  assert outside()[0]==429
  assert req('/v1/hosts/heartbeat/personal',profile=remote,method='PUT')[0]==200
  print('PASS exact-ID web request, password isolation, approval identity, directory privacy and destination throttle')
  assert req('/web/api/sessions',support_req(rsid),cookie=me)[0] in (403,404)
  status,session,_=req('/web/api/sessions',support_req(rsid),cookie=client)
  assert status==201 and session.get('personal'),(status,session.keys())
  change(me,'suspend_tenant','Blue')
  assert req('/team/directory',cookie=client)[0]==401
  assert req('/team/login',dict(user='clara',password=clientpw))[0]==401
  assert req('/v1/hosts/heartbeat/personal',profile=remote,method='PUT')[0] in (401,403)
  assert directory(me)['clients'][0]['suspended']
  assert req('/v1/hosts/heartbeat/web',profile=pc,method='PUT')[1]['support_id']==sid
  assert req('/web/api/sessions',support_req(sid),cookie=me)[0]==201
  change(me,'resume_tenant','Blue')
  d=directory(client_login())
  assert not d['machines']
  assert {u['user']:u['disabled'] for u in d['users']}=={'guest':True,'clara':False}
  change(me,'enable','guest','Blue')
  change(me,'remove','guest','Blue')
  change(me,'remove_tenant','Blue')
  assert not directory(me)['clients']
  assert req('/team/login',dict(user='clara',password=clientpw))[0]==401
  change(me,'create_tenant','Blue',name='again',password=secret,expect=409)
 with serving(root,url):
  d=directory(login())
  assert not d['clients'] and d['machines'][0]['support']==sid
 print('PASS company console, automatic tenant lookup, client and user lifecycle, personal mode, parent continuity and restart')

def failed_storage(tmp):
 root=tmp/'storage'
 fresh(root)
 with serving(root,url):
  c=login()
  pc,_=bind(tmp/'labpc','Dispatch')
  sid=req('/v1/hosts/heartbeat/web',profile=pc,method='PUT')[1]['support_id']
  status,session,_=req('/web/api/sessions',support_req(sid),cookie=c)
  assert status==201
  for endpoint in ('livez','healthz','readyz'):
   assert req('/'+endpoint)[0]==200
  ledger=root/'team.json'
  previous=root/'saved'
  ledger.rename(previous)
  try:
   status,_,expired=req('/team/logout',{},cookie=c)
   assert status==503 and expired=='__Host-aegis='
   assert req('/livez')[0]==200 and req('/readyz')[0]==503 and req('/healthz')[0]==503
   assert req('/web/api/sessions/'+session['id'],cookie=c)[0] in (401,503)
   assert req('/team/login',dict(user='owner',password=adminpwd))[0]==503
  finally:
   previous.rename(ledger)
 with serving(root,url):
  assert req('/readyz')[0]==200
  assert req('/v1/sessions/pending',profile=pc)[1]['sessions']==[]
  assert not directory(login())['machines'][0]['busy']
 print('PASS failed commit, sign-out status, distinct liveness and readiness, restored ledger restart')

if __name__=='__main__':
 if not __debug__:raise RuntimeError('Run without -O')
 for check in [failed_storage,normal,companies]:
  with tempfile.TemporaryDirectory() as folder:check(Path(folder))
