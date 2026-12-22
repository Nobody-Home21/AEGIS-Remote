"""Validate the extracted Linux kit as a normal user, without writing to system paths.
Requires port 8443 on loopback, systemd-analyze, OpenSSL, curl and pexpect.
"""
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import pexpect

os.umask(0o077)
kit=Path(sys.argv[1]).resolve(strict=True)
os.chdir(kit)
def run(*cmd,fail=False):
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=12)
    assert (r.returncode!=0)==fail,(cmd,r.stdout,r.stderr)
    return r.stdout
def interactive(cmd,args,replies):
    c=pexpect.spawn(cmd,[str(arg) for arg in args],timeout=20,encoding='utf-8')
    for pattern,text in replies:
        c.expect(pattern)
        c.sendline(text)
    c.expect(pexpect.EOF)
    c.close()
    assert c.exitstatus==0,"interactive command failed: "+cmd
    return c.before

with tempfile.TemporaryDirectory(prefix='aegis-kit-') as temp:
    root=Path(temp)
    issued=root/'issued'
    stage=root/'tree'
    password=secrets.token_urlsafe(24)
    interactive('./provision.sh',[issued,'127.0.0.1','Pilot','Desk01','Alex'],[('password .*: ',password),('Confirm password: ',password)])
    exports=issued/'exports'
    server=exports/'server'
    tech=exports/'technician'
    assert {f.name for f in tech.iterdir()}=={'ca.pem','technician.pfx'}
    assert not (exports/'host'/'client.json').exists()
    assert not any(f.name=='ca-key.pem' or f.stat().st_mode & 0o077 for f in exports.rglob('*'))
    print('PASS isolated exports and private modes')
    def install(address='127.0.0.1',fail=True):
        run('./install.sh',server,address,'--stage',stage,fail=fail)
    install('0.0.0.0');install('8.8.8.8')
    key=server/'server-key.pem'
    key.chmod(0o640);install();key.chmod(0o600)
    (server/'extra').symlink_to(key);install();(server/'extra').unlink()
    saved=key.read_bytes()
    key.write_bytes((exports/'host/client-key.pem').read_bytes());install();key.write_bytes(saved)
    install(fail=False);install()
    print('PASS private bind, link/permissions, key correspondence, staged install and no overwrite')
    unit=stage/'etc/systemd/system/aegis-web.service'
    checkunit=root/'aegis-web.service'
    text=unit.read_text().replace('/opt/aegis-web/bin/aegis-hub',str(stage/'opt/aegis-web/bin/aegis-hub'))
    checkunit.write_text(text)
    run('systemd-analyze','verify',checkunit)
    print('PASS unit verification with staged executable')
    cfg=stage/'etc/aegis-web/server.json'
    assets=stage/'opt/aegis-web/web'
    cmd=[stage/'opt/aegis-web/bin/aegis-hub','serve-web','-config',cfg,'-assets',assets]
    for filename in ['codec.js','codec_bg.wasm']:
        f=assets/filename
        old=f.read_bytes();f.write_bytes(old+b' ')
        run(*cmd,fail=True)
        f.write_bytes(old)
    print('PASS modified JS and WASM refused')
    hub=subprocess.Popen(cmd,stdout=subprocess.DEVNULL)
    try:
        time.sleep(.6)
        assert hub.poll() is None
        interactive('./check.sh',[tech,'127.0.0.1'],[('(?i)password.*:',password)])
        status=run('bin/aegis-link','status','-config',issued/'clients/Pilot-host-Desk01/client.json')
        assert 'Desk01' in status,status
        print('PASS PFX TLS 1.3 Web check and native host identity')
    finally:
        hub.terminate();hub.wait(timeout=6)
    offline=root/'maintenance'
    (offline/'server').mkdir(parents=True)
    (offline/'server/server.json').write_bytes(cfg.read_bytes())
    pin=run('openssl','x509','-pubkey','-noout','-in',issued/'clients/Pilot-technician-Alex/client-cert.pem')
    import hashlib
    digest=hashlib.sha256(subprocess.check_output(['openssl','pkey','-pubin','-outform','DER'],input=pin.encode())).hexdigest()
    run('bin/aegis-hub','disable','-dir',offline,'-pin',digest)
    hub=subprocess.Popen(cmd,stdout=subprocess.DEVNULL)
    try:
        time.sleep(.6)
        bundle=issued/'clients/Pilot-technician-Alex'
        context=ssl.create_default_context(cafile=str(bundle/'ca.pem'))
        context.load_cert_chain(bundle/'client-cert.pem',bundle/'client-key.pem')
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
        try:opener.open('https://127.0.0.1:8443/web/',timeout=4)
        except urllib.error.HTTPError as e:assert e.code in (401,403),e.code
        else:raise AssertionError('disabled credential was accepted')
        print('PASS disabled technician rejected after restart')
    finally:hub.terminate();hub.wait(timeout=6)
