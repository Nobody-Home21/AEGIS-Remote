"""Exercise a server outage on an idle desk. Only a disposable loopback lab."""
import sys,os,tempfile
from pathlib import Path
sys.path.insert(0,str(Path.cwd()/'tools/tests'))
import m67_accounts as x
import m67_geo as geo
from playwright.sync_api import sync_playwright,expect
assert __debug__
with tempfile.TemporaryDirectory() as folder,sync_playwright() as pw:
 p=Path(folder)
 x.fresh(p/'hub')
 assert x.url.startswith('https://127.0.0.1:')
 geo.install(p)
 with x.serving(p/'hub',x.url):
  pc,_=x.bind(p/'pc','Review-01')
  x.req('/v1/hosts/heartbeat/web',profile=pc,method='PUT')
  browser=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
  c=browser.new_context(ignore_https_errors=True)
  a=c.new_page();x.ui_login(a,'')
  expect(a.locator('#countryMode')).to_be_visible()
  expect(a.locator('#countryMode')).to_have_text('Monitor only')
  a.click('#countryAccess');expect(a.locator('#geoDialog')).to_be_visible()
  if len(sys.argv)>2:a.screenshot(path=Path(sys.argv[2])/'policy.png')
  a.click('#geoCancel')
  print('PASS active country editor with visible monitor mode')
  for case in ['outage','new-login','sign-out']:
   d=c.new_page()
   d.goto(x.url+'/web/')
   d.wait_for_selector('#list .computer')
   if case=='outage':
    d.route('**/team/identity',lambda r:r.abort())
    d.evaluate("""()=>{Object.defineProperty(document,'hidden',{configurable:true,value:true});document.dispatchEvent(new Event('visibilitychange'))}""")
    expect(d.locator('#list')).to_be_hidden()
    d.evaluate("""()=>{delete document.hidden;document.dispatchEvent(new Event('visibilitychange'))}""")
   elif case=='new-login':
    cookie=x.login().split('=',1)
    c.add_cookies([dict(name=cookie[0],value=cookie[1],url=x.url+'/',secure=True,httpOnly=True)])
   else:a.click('#logout')
   d.wait_for_url(x.url+'/',timeout=15000)
   expect(d.locator('#list')).to_have_count(0)
   if case=='sign-out':expect(d.locator('#login')).to_be_visible()
   else:expect(d.locator('#directory')).to_be_visible()
   print('PASS',case,'cleared desk and returned to console')
   d.close()
  browser.close()
