"""Run from source root with an extracted native Linux kit, fleet_setup and output directory."""
import sys, tempfile, subprocess, secrets, os, json
from pathlib import Path
sys.path.insert(0,str(Path.cwd()/'tools/tests'))
import m67_accounts as x
from playwright.sync_api import sync_playwright,expect
if not __debug__ or len(sys.argv)!=4:raise SystemExit('python3 -B Activity.py KIT FLEET_SETUP OUTPUT')
with tempfile.TemporaryDirectory(prefix='aegis-benchmark-') as td:
 p=Path(td);x.fresh(p/'hub');secret=secrets.token_urlsafe(24)
 subprocess.run([Path(sys.argv[2]).resolve(),'1000'],cwd=p,check=True,input=secret+'\n',text=True,stdout=subprocess.DEVNULL)
 x.cmd(x.host,'team-create','-config',x.conf,'-tenant','South','-user','southadmin',secret=secret)
 with x.serving(p/'hub',x.url):
  admin=x.login();tech=x.req('/team/login',dict(user='op01',password=secret))[2];south=x.req('/team/login',dict(user='southadmin',password=secret))[2]
  host,_=x.bind(p/'pc','Studio');sid=x.req('/v1/hosts/heartbeat/web',profile=host,method='PUT')[1]['support_id']
  status,req,_=x.req('/web/api/sessions',x.support_req(sid),cookie=tech)
  deny=dict(approve=False,allow_control=False,host_identity_sec1='')
  assert x.req('/v1/sessions/'+req['id']+'/decision',deny,profile=host)[0]==200
  x.change(admin,'disable','op01')
  assert x.req('/team/activity',{},cookie=tech)[0]==401
  x.change(admin,'remove','op01')
  result=x.req('/team/activity',{},cookie=admin)[1];first=result['events']
  second=x.req('/team/activity',dict(after=result["next"]),cookie=admin)[1]['events']
  assert len({e['id'] for e in first+second})==200
  linkage=next(e['correlation'] for e in first if e['outcome']=='declined')
  assert linkage and any(e['user']=='op01' and e['correlation']==linkage for e in first)
  southEvents=x.req('/team/activity',{},cookie=south)[1]['events']
  assert southEvents and all(e['user']=='southadmin' for e in southEvents)
  print('PASS paging, disabled account revocation, historical correlation after removal and tenant separation')
  with sync_playwright() as pw:
   b=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'])
   a=b.new_page(ignore_https_errors=True,viewport=dict(width=1366,height=830))
   a.set_default_timeout(12000)
   x.ui_login(a,'');a.click('#activity')
   expect(a.locator('#pageLabel')).to_have_text('Page 1')
   a.screenshot(path=str(Path(sys.argv[3])/'activity.png'))
   a.click('#older');expect(a.locator('#pageLabel')).to_have_text('Page 2')
   a.click('#newer');expect(a.locator('#pageLabel')).to_have_text('Page 1')
   with a.expect_download() as d:a.click('#exportRange')
   data=json.loads(d.value.path().read_bytes())
   assert len(data)>=1000 and len(data)==len({e['id'] for e in data}) and all(e['user']!='southadmin' for e in data)
   print('PASS complete export',len(data),'unique events')
   a.fill('#through','2001-01-01');a.click('#period button')
   expect(a.locator('#logRows')).to_have_text('No events in this period.')
   expect(a.locator('#exportRange')).to_be_disabled()
   print('PASS empty date filter and disabled export')
   b.close()
