"""Exercise keyboard selection and out-of-order saves using a disposable local Hub."""
import os,sys,tempfile
from pathlib import Path
import m67_accounts as x
from playwright.sync_api import sync_playwright,expect
if not __debug__ or len(sys.argv)!=3:raise SystemExit('Specify a kit and output directory')
with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
 p=Path(tmp);out=Path(sys.argv[2]);out.mkdir(exist_ok=True,parents=True)
 x.fresh(p/'hub')
 assert x.url.startswith('https://127.0.0.1:')
 with x.serving(p/'hub',x.url):
  for name in ['Studio','Front-Desk','Meeting-Room']:x.bind(p/name,name)
  b=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'])
  a=b.new_page(ignore_https_errors=True,viewport=dict(width=1366,height=805))
  errors=[];a.on("pageerror",lambda e:errors.append(str(e)))
  x.ui_login(a,'');rows=a.locator('.pcChoice')
  expect(rows).to_have_count(3)
  a.keyboard.press('Control+k');expect(a.locator('#query')).to_be_focused()
  a.fill('#query','front');expect(rows).to_have_count(1)
  a.keyboard.press('Escape');expect(rows).to_have_count(3)
  rows.first.focus()
  for key,index in [('End',2),('ArrowUp',1),('ArrowDown',2),('Home',0)]:
   a.keyboard.press(key);expect(rows.nth(index)).to_be_focused()
  a.keyboard.press('Enter');expect(rows.first).to_have_attribute('aria-pressed','true')
  print('PASS keyboard search, clear, Home, End, arrow focus and deliberate selection')
  pending=[]
  a.route('**/team/manage',lambda r:pending.append(r),times=1)
  a.locator('.more').first.click();a.fill('#action [name=name]','First-Rename');a.click('#save')
  expect(a.locator('#save')).to_have_text('Saving…')
  expect(a.locator('#save')).to_be_disabled()
  a.wait_for_timeout(120)
  assert len(pending)==1
  a.screenshot(path=out/'save.png')
  a.click('#cancel')
  a.locator('.more').nth(1).click()
  a.fill('#action [name=name]','Second-Draft')
  pending.pop().fulfill(status=409,body='')
  a.wait_for_timeout(400)
  expect(a.locator('#problem')).to_be_empty()
  expect(a.locator('#action [name=name]')).to_have_value('Second-Draft')
  expect(a.locator('#save')).to_be_enabled()
  a.click('#save')
  expect(a.locator('#dialog')).not_to_be_visible()
  expect(a.locator('#rows')).to_contain_text('Second-Draft')
  assert 'First-Rename' not in a.inner_text('#rows')
  print('PASS delayed conflict did not mutate a reopened editor, second save persisted')
  assert not errors,errors
  b.close()
