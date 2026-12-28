"""Exercise the strict web profile against a disposable, local TLS identity provider."""
from pathlib import Path
import base64, json, hashlib, os, sys, tempfile, threading, time, ssl, secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, urlencode
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from playwright.sync_api import sync_playwright
sys.path.insert(0,str(Path.cwd()/'tools/tests'))
import m67_accounts as x

if not __debug__ or len(sys.argv)!=2:
    raise SystemExit('python3 -B tools/tests/m71_federation.py /path/to/kit')

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')

def encode(value):
    return b64(json.dumps(value,separators=(',',':')).encode())

class LocalIdentity(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_GET(self):
        args=parse_qs(urlparse(self.path).query)
        assert args['code_challenge_method']==['S256'] and args['acr_values']==['lab-mfa']
        assert args['client_id']==['console'] and args['redirect_uri']==[x.url+'/']
        code=secrets.token_hex(24)
        pending[code]=args
        self.send_response(302)
        self.send_header('location',x.url+'/#'+urlencode(dict(state=args['state'][0],code=code)))
        self.end_headers()

    def do_POST(self):
        assert self.path=='/token'
        args=parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
        challenge=pending.pop(args['code'][0])
        assert b64(hashlib.sha256(args['code_verifier'][0].encode()).digest())==challenge['code_challenge'][0]
        now=int(time.time())
        claims=dict(aud='console',iss=origin,nonce=challenge['nonce'][0],iat=now,auth_time=now,exp=now+120,acr='lab-mfa',sub='person-1')
        claims.update(changes)
        raw=(encode(dict(alg='RS256',kid=active))+'.'+encode(claims)).encode()
        jwt=raw.decode()+'.'+b64(signing.sign(raw,padding.PKCS1v15(),hashes.SHA256()))
        data=json.dumps(dict(id_token=jwt)).encode()
        self.send_response(200)
        self.send_header('content-type','application/json')
        self.send_header('content-length',str(len(data)))
        self.end_headers()
        self.wfile.write(data)

with tempfile.TemporaryDirectory(prefix='aegis-federation-') as temp:
    p=Path(temp)
    root=p/'hub'
    x.fresh(root)
    assert x.url.startswith("https://127.0.0.1:")
    with x.serving(root,x.url):
        a=x.login()
        x.change(a,'add','standby',role='admin',password=secrets.token_urlsafe(24))
        allowed,_=x.bind(p/'one','Allowed')
        hidden,_=x.bind(p/'two','Hidden')
        sids={d['name']:d['support'] for d in x.directory(a)['machines']}
    signer=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    signing=signer
    active="lab"
    pending={}
    changes={}
    server=ThreadingHTTPServer(('127.0.0.1',0),LocalIdentity)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(root/'server.pem',root/'server.key')
    server.socket=ctx.wrap_socket(server.socket,server_side=True)
    origin='https://127.0.0.1:'+str(server.server_port)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    policy=dict(issuer=origin,client_id='console',authorization_endpoint=origin+'/login',token_endpoint=origin+'/token',
      required_acr='lab-mfa',tls_ca_pem=x.ca.read_text(),keys={'lab':{'n':b64(signer.public_key().public_numbers().n.to_bytes(256,'big')),'e':'AQAB'}},
      sites={'Office':[sids['Allowed']]},memberships=[dict(user='owner',tenant='North',sub='person-1',devices=[],sites=['Office'],until=int(time.time())+900)])
    cfg=p/'identity.json'
    cfg.write_text(json.dumps(policy))
    cfg.chmod(0o600)
    command=lambda mode,ok=True:x.cmd(x.host,mode,'-config',x.conf,'-policy',cfg,ok=ok)
    assert command('team-federate',False).returncode!=0
    policy['memberships'].append(dict(user='standby',tenant='North',sub='person-2',devices=[],sites=[],until=int(time.time())+86400*35))
    cfg.write_text(json.dumps(policy))
    assert command('team-check-federation',False).returncode!=0
    policy['memberships'][0]['until']=int(time.time())+3*86400
    cfg.write_text(json.dumps(policy))
    command('team-check-federation')
    command('team-federate')
    print('PASS one admin and imminent expiry rejected, two independent subjects installed')
    with x.serving(root,x.url),sync_playwright() as pw:
        assert x.req('/team/login',dict(user='owner',password=x.adminpwd))[0]==403
        for peer in [allowed,hidden]:
            assert x.req('/v1/hosts/heartbeat/web',profile=peer,method='PUT')[0]==200
        browser=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'],headless=True,args=['--disable-dev-shm-usage'])
        a=browser.new_page(ignore_https_errors=True)
        a.set_default_timeout(8500)
        a.goto(x.url)
        a.click('#sso')
        a.wait_for_selector('#rows .pcChoice')
        assert 'Allowed' in a.inner_text('#rows') and 'Hidden' not in a.inner_text('#rows')
        assert not urlparse(a.url).fragment
        cookie=next(c for c in a.context.cookies() if c['name']=='__Host-aegis')
        cookie=cookie['name']+'='+cookie['value']
        assert len(x.directory(cookie)['machines'])==1
        assert x.directory(cookie)['security']['recovery']['warning']
        assert a.locator('#recoveryAlert').is_visible()
        x.change(cookie,'disable','standby',expect=409)
        print('PASS expiry notice and independent administrator protection')
        assert len(x.req('/web/api/desk',cookie=cookie)[1]['devices'])==1
        assert x.req('/web/api/sessions',x.support_req(sids['Hidden']),cookie=cookie)[0]==404
        assert x.req('/web/api/sessions',x.support_req(sids['Allowed']),cookie=cookie)[0]==201
        print('PASS OIDC code flow, PKCE, scoped inventory, direct ID enforcement and password fallback denial')
        a.click('#logout')
        a.wait_for_selector('#sso:visible')
        for changes in [dict(acr='password'),dict(nonce='wrong'),dict(aud='unrelated'),dict(sub='unknown')]:
            with a.expect_response(lambda r:r.url.endswith('/team/sso') and 'code' in (r.request.post_data or '')) as completed:
                a.click('#sso')
            assert completed.value.status==401,completed.value.status
            a.wait_for_selector('#sso:visible')
            assert not a.is_visible('#directory')
        print('PASS rejects wrong assurance, nonce, audience and unmapped subject')
        browser.close()
    changes.clear()
    rotated=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    policy['keys']['replacement']={'n':b64(rotated.public_key().public_numbers().n.to_bytes(256,'big')),'e':'AQAB'}
    policy['memberships'][0]['until']=int(time.time())+86400*42
    def try_login(who,success):
        changes.update(sub=who)
        with sync_playwright() as pw:
            b=pw.chromium.launch(executable_path=os.environ['AEGIS_CHROMIUM'])
            a=b.new_page(ignore_https_errors=True)
            a.set_default_timeout(8000)
            a.goto(x.url)
            with a.expect_response(lambda r:r.url.endswith('/team/sso') and 'code' in (r.request.post_data or '')) as completed:
                a.click('#sso')
            if success:
                assert completed.value.status in [200,204]
                a.wait_for_selector('#directory:visible')
                assert not a.locator('#recoveryAlert').is_visible()
                if who=='person-2':assert not a.locator('#rows .pcChoice').count()
                a.click('#logout');a.wait_for_selector('#sso:visible')
            else:
                assert completed.value.status==401
                assert not a.is_visible('#directory')
            b.close()
    cfg.write_text(json.dumps(policy))
    command('team-check-federation')
    command('team-federate')
    with x.serving(root,x.url):
        try_login('person-1',True)
        active='replacement';signing=rotated
        try_login('person-2',True)
        print('PASS renewed grants, key overlap, alternate admin login with no devices')
    del policy['keys']['lab']
    cfg.write_text(json.dumps(policy))
    command('team-check-federation')
    command('team-federate')
    with x.serving(root,x.url):
        active='lab';signing=signer
        try_login('person-1',False)
        active='replacement';signing=rotated
        try_login('person-1',True)
        print('PASS retired key refused, new key accepted')
    server.shutdown()
    server.server_close()
