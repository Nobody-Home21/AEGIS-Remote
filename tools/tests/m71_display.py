"""Local M68 comparison and M71 acceptance. Usage in README."""
from pathlib import Path
import sys,os,time,tempfile
sys.path.insert(0,str(Path.cwd()/'tools/tests'))
import m67_accounts as x
from m71_regression import signout_all
from playwright.sync_api import sync_playwright,expect
assert __debug__
old=sys.argv[2]=='before'
out=Path(sys.argv[3]);out.mkdir(exist_ok=True,parents=True)
with tempfile.TemporaryDirectory() as td,sync_playwright() as pw:
 p=Path(td)
 x.fresh(p/'hub')
 assert x.url.startswith('https://127.0.0.1:')
 with x.serving(p/'hub',x.url):
  admin=x.login()
  ids=[]
  for i,name in enumerate(['Studio-Workstation','Design-North','Front-Office','Operations-02','Build-Station','Lobby-Display']):
   pc,_=x.bind(p/str(i),name,'full' if i%2==0 else 'host')
   if i<4:ids.append(x.req('/v1/hosts/heartbeat/web',profile=pc,method='PUT')[1]['support_id'])
  status,session,_=x.req('/web/api/sessions',x.support_req(ids[2]),cookie=admin)
  assert status==201,status
  browser=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
  c=browser.new_context(ignore_https_errors=True,viewport=dict(width=1440,height=910))
  a=c.new_page();a.set_default_timeout(10000)
  errors=[]
  a.on('pageerror',lambda err:errors.append(str(err)))
  x.ui_login(a,'')
  a.wait_for_selector('[data-device]')
  a.locator('.star').nth(1).click();a.locator('#title').click()
  for w,h in [(1440,910),(390,844),(1024,740),(932,625),(320,640)]:
   a.set_viewport_size(dict(width=w,height=h));a.wait_for_timeout(120)
   a.screenshot(path=out/f'web-{w}.png')
   assert a.evaluate('document.documentElement.scrollWidth-innerWidth')<=1
  if not old:
   a.set_viewport_size(dict(width=390,height=844))
   a.locator('.pcChoice').nth(1).click()
   expect(a.locator('#inspector')).to_be_visible()
   expect(a.locator('#deviceName')).to_have_text('Operations-02')
   a.screenshot(path=out/'inspector.png')
   a.keyboard.press('Escape')
   expect(a.locator('#inspector')).to_be_hidden()
   expect(a.locator('.pcChoice').nth(1)).to_be_focused()
   a.keyboard.press('/')
   expect(a.locator('#query')).to_be_focused()
   print('Mobile inspect, selection, focus return and search shortcut PASS')
   a.locator('.pcChoice').first.click()
   a.click('#dismiss')
  a.set_viewport_size(dict(width=1440,height=910))
  d=c.new_page();d.set_default_timeout(10000)
  d.on('pageerror',lambda err:errors.append(str(err)))
  d.goto(x.url+'/web/');d.wait_for_selector('#list .computer')
  d.screenshot(path=out/'desk.png')
  d.click('#activity');d.wait_for_selector('#entries .event')
  controls=d.locator('#entries .event button').count()
  print('Sibling Close controls',controls)
  cookie='; '.join(v['name']+'='+v['value'] for v in c.cookies())
  assert x.req('/web/api/sessions/'+session['id'],cookie=cookie,method='DELETE')[0]==404
  assert x.req('/web/api/desk',cookie=admin)[1]['recent'][0].get('closeable',True)
  assert controls==int(old)
  d.click('#computers');d.wait_for_selector('#list .computer')
  a.evaluate("""() => {
    const f=window.fetch;window.fetch=async (...args)=>{
     const reply=await f(...args);
     if(args[0]==='/team/identity'){window.fetch=f;await new Promise(res=>window.releaseCheck=res)}
     return reply
    };checkAccess();
  }""")
  for _ in range(50):
   if a.evaluate('!!window.releaseCheck'):break
   a.wait_for_timeout(100)
  assert a.evaluate('!!window.releaseCheck')
  a.evaluate("""()=>{Object.defineProperty(document,'hidden',{configurable:true,value:true});document.dispatchEvent(new Event('visibilitychange'));window.releaseCheck()}""")
  a.wait_for_timeout(500)
  covered=a.evaluate("document.body.classList.contains('locked')")
  print('Private screen stays covered after late response',covered)
  assert covered!=old
  a.evaluate("""()=>{delete document.hidden;document.dispatchEvent(new Event('visibilitychange'))}""")
  expect(a.locator('#directory')).to_be_visible()
  signout_all(admin)
  assert x.req('/web/api/desk',cookie=cookie)[0]==401
  start=time.monotonic()
  while time.monotonic()-start < 13 and d.url.startswith(x.url+'/web/'):d.wait_for_timeout(200)
  print('Seconds observed',round(time.monotonic()-start,2),'remaining desk rows',d.locator('#list .computer').count())
  if old:assert d.locator('#list .computer').count()==6
  else:
   expect(d.locator('#login')).to_be_visible()
   expect(d.locator('#list .computer')).to_have_count(0)
  assert not errors,errors
  browser.close()
