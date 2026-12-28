"""Verify that the offline Windows operator pages still run under the embedded CSP."""
from pathlib import Path
import json,os,sys
from playwright.sync_api import sync_playwright,expect

if not __debug__:
    raise SystemExit("Assertions are required")
pages=Path(__file__).resolve().parents[2]/'docs'
if len(sys.argv)==2:
    pages=Path(sys.argv[1]).resolve()
    display,trial='Display-check.html','Windows-trial.html'
else:
    display,trial='M36-SCREEN.html','M36-TRIAL.html'
with sync_playwright() as pw:
    b=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True)
    a=b.new_page(viewport=dict(width=1152,height=768))
    a.set_default_timeout(8000)
    errors=[]
    a.on('pageerror',lambda e:errors.append(str(e)))
    a.on('console',lambda c:errors.append(c.text) if c.type=='error' else None)
    a.goto((pages/display).as_uri())
    a.click('#motion')
    expect(a.locator('#motion')).to_have_attribute('aria-pressed','true')
    a.click('#reset')
    expect(a.locator('#motion')).to_have_attribute('aria-pressed','false')
    a.goto((pages/trial).as_uri())
    first=a.locator('#steps select').first
    first.select_option('Fail')
    with a.expect_download() as d:
        a.click('#export')
    data=json.loads(d.value.path().read_bytes())
    assert data['release']=='3.6.0.72' and data['production_approved'] is False and data['counts']['Fail']==1
    a.click('#clear')
    a.click('#clear')
    expect(first).to_have_value('Untested')
    with a.expect_file_chooser() as fc:
        a.click('#resume')
    fc.value.set_files(dict(name='Test.json',mimeType='application/json',buffer=json.dumps(data).encode()))
    a.click('#apply')
    expect(first).to_have_value('Fail')
    assert not errors,errors
    print('PASS offline display controls and trial checklist, CSP, export, reset, resume and preserved failure')
    b.close()
