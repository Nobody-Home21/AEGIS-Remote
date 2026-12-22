"""Real account Hub, command-line clients and Chromium. Uses a private loopback test tenant."""
from contextlib import contextmanager
from pathlib import Path
import argparse
import http.client
import json
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
from playwright.sync_api import sync_playwright

if not __debug__:
    raise SystemExit("Enable assertions")

def run(*cmd,pw=None,ok=True,env=None):
    p=subprocess.run(cmd,input=pw,text=True,capture_output=True,timeout=32,env=env)
    assert (p.returncode==0)==ok,(cmd[1],p.stderr[-300:])
    return p.stdout

@contextmanager
def serving(root,url):
    p=subprocess.Popen([root/"Hub/aegis-hub","serve-team","-config",root/"server.json","-assets",root/"Web"])
    try:
        for _ in range(100):
            if p.poll() is not None:
                raise RuntimeError("Server exited")
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1",int(url.rsplit(":",1)[1])))==0:
                    break
            time.sleep(.05)
        yield p
    finally:
        p.terminate()
        p.wait(timeout=12)

def test(kit,tmp,shots):
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        port=s.getsockname()[1]
    root=tmp/"instance"
    pw=secrets.token_urlsafe(24)
    newpw=secrets.token_urlsafe(26)
    run(kit/"setup.sh","--lab",root,"--port",str(port),"--check-only","--tenant","North","--admin","alice","--password-stdin",pw=pw)
    url=f"https://127.0.0.1:{port}"
    hub=root/"Hub/aegis-hub"
    link=root/"Hub/aegis-link"
    env=dict(os.environ,SSL_CERT_FILE=str(root/"lab-ca.pem"))
    cfg=root/"server.json"
    for tenant,ok in (("North",False),("South",True)):
        run(hub,"team-create","-config",cfg,"-tenant",tenant,"-user","alice",pw=pw,ok=ok)
    def bind(folder,tenant,role,user="alice",ok=True):
        dest=tmp/folder
        run(link,"team-login","-destination",dest,"-hub",url,"-tenant",tenant,"-user",user,"-edition",role,"-alias",folder,pw=pw,env=env,ok=ok)
        return dest/"team.device"
    def api(path,method="GET",body=None,ticket=None,device=None,side="host",want=200,origin=None):
        h={"X-Aegis-Team":"1","Content-Type":"application/json"}
        if ticket:
            h["cookie"]=ticket
        if origin is not None:
            h["Origin"]=origin
        elif not device and method=="POST":
            h["Origin"]=url
        if device:
            item=json.loads(device.read_text())["binding"]
            h.update({"X-Aegis-Device":item["device"],"X-Aegis-Side":side,"Authorization":"Bearer "+item["token"]})
        conn=http.client.HTTPSConnection("127.0.0.1",port,context=ssl.create_default_context(cafile=env["SSL_CERT_FILE"]),timeout=12)
        conn.request(method,path,body=json.dumps(body) if body else None,headers=h)
        resp=conn.getresponse()
        raw=resp.read()
        conn.close()
        assert resp.status==want,(path,resp.status,want,raw[:90])
        if path=="/team/login" and want==204:
            c=resp.getheader("Set-Cookie")
            assert "HttpOnly" in c and "SameSite=Strict" in c and "Secure" in c
            return c.split(";")[0]
        return json.loads(raw) if raw and want<300 else None
    def login(tenant,user="alice",pwd=pw,want=204):
        return api("/team/login","POST",{"tenant":tenant,"user":user,"password":pwd},want=want)
    with serving(root,url):
        run(link,"team-health","-hub",url,env=env)
        run(link,"team-health","-hub",url,env=dict(os.environ,SSL_CERT_FILE="/etc/ssl/certs/ca-certificates.crt"),ok=False)
        api("/v1/self",want=401)
        api("/team/directory",want=401)
        api("/web/",want=401)
        login("North",pwd="wrong",want=401)
        north=login("North")
        south=login("South")
        def edit(action,target,token=north,code=204,**options):
            scope=api("/team/directory",ticket=token)
            api("/team/manage","POST",dict(context=scope["context"],tenant=scope["tenant"],action=action,target=target,**options),ticket=token,want=code)
        api("/team/manage","POST",{"action":"disable","target":"alice"},ticket=north,want=403,origin="https://other.invalid")
        edit("add","desk",password=pw,role="technician")
        tech=login("North","desk")
        edit("add","extra",tech,403,password=pw,role="admin")
        edit("disable","alice",code=409)
        full=bind("Desktop","North","full","desk")
        other=bind("Remote","South","host")
        api("/v1/devices",device=other,side="technician",want=403)
        print("PASS private HTTPS, two tenants, invalid login, origin checks and role boundaries",flush=True)
        with sync_playwright() as engine:
            browser=engine.chromium.launch(executable_path=os.getenv("AEGIS_CHROMIUM") or None,headless=True,args=["--disable-dev-shm-usage"])
            context=browser.new_context(ignore_https_errors=True,viewport={"width":1280,"height":820})
            page=context.new_page()
            page.set_default_timeout(9000)
            errors=[]
            page.on("pageerror",lambda e:errors.append(e.message))
            page.on("response",lambda r:print("Browser",r.status,r.url.split("/")[-1][:18],flush=True) if r.status>=400 else None)
            page.goto(url)
            page.locator("#login").wait_for()
            if shots:
                page.screenshot(path=shots/"login.png")
            assert page.locator("input[name=tenant]").count()==0
            page.fill("input[name=user]","alice@North")
            page.fill("input[name=password]",pw)
            page.click("#login button")
            page.click("#members")
            page.click("#add")
            page.fill("#content input[name=target]","onsite")
            page.fill("#content input[name=password]",pw)
            page.fill("#content input[name=repeat]",pw)
            page.click("#save")
            page.locator("#rows").get_by_text("onsite",exact=True).wait_for()
            login("North","onsite",want=403)
            bind("NoFull","North","full","onsite",ok=False)
            host=bind("Reception","North","host","onsite")
            host_id=api("/v1/self",device=host)["support_id"]
            assert host_id in run(link,"devices","-config",full,env=env)
            assert "Remote" not in run(link,"devices","-config",full,env=env)
            assert (host.stat().st_mode & 0o077)==0 and pw not in host.read_text()
            assert len(api("/team/directory",ticket=south)["machines"])==1
            k=json.loads(host.read_text())["binding"]["device"]
            edit("revoke",k,south,409)
            api("/v1/hosts/heartbeat/web","PUT",device=host)
            page.click("#computers")
            page.click("#refresh")
            page.locator("#rows").get_by_text("Reception",exact=True).wait_for()
            page.click('[aria-label="Manage Reception"]')
            page.fill("#content input[name=name]","Front-Desk")
            page.click("#save")
            page.locator("#rows").get_by_text("Front-Desk",exact=True).wait_for()
            if shots:
                page.screenshot(path=shots/"directory.png")
            page.set_viewport_size({"width":390,"height":844})
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            if shots:
                page.screenshot(path=shots/"phone.png")
            page.set_viewport_size({"width":1280,"height":820})
            page.fill("#query","Front")
            page.get_by_role("button",name="Connect",exact=True).click()
            page.wait_for_url("**/web/#"+host_id)
            page.locator("#ask:enabled").wait_for()
            assert page.input_value("#query")==host_id
            page.click("#ask")
            for _ in range(50):
                pending=api("/v1/sessions/pending",device=host)["sessions"]
                if pending:
                    break
                time.sleep(.08)
            assert len(pending)==1 and pending[0]["web_client"] and pending[0]["phase"]=="pending"
            sid=pending[0]["id"]
            assert api("/v1/sessions/pending",device=host)["requesters"][sid]=="alice"
            assert sid in run(link,"pending","-config",host,env=env)
            run(link,"deny","-config",host,"-session",sid,env=env)
            assert not api("/v1/sessions/pending",device=host)["sessions"]
            print("PASS Chromium sign-in, add user, native bindings, rename, mobile width, web request and local denial",flush=True)
            page.goto(url)
            page.click("#logout")
            page.locator("#login").wait_for()
            assert not errors,errors
            browser.close()
        if os.environ.get("AEGIS_TEAM_TEST_RELAY"):
            print(run(os.environ["AEGIS_TEAM_TEST_RELAY"],host,full,env=env).strip(),flush=True)
        payload=dict(request_id=secrets.token_hex(16),support_id=host_id,allow_control=False)
        req=api("/v1/sessions","POST",payload,device=full,side="technician",want=201)
        assert req["phase"]=="pending"
        assert api("/v1/sessions/pending",device=host)["requesters"][req["id"]]=="desk"
        edit("disable","onsite")
        api("/v1/self",device=host,want=401)
        assert api("/v1/sessions/"+req["id"],device=full,side="technician")["phase"]=="revoked"
        edit("enable","onsite")
        api("/v1/self",device=host,want=401)
        assert pw not in (root/"team.json").read_text()
        run(link,"team-logout","-config",host,env=env)
        host=bind("Reception","North","host","onsite")
        assert api("/v1/self",device=host)["support_id"]==host_id
        edit("reset","desk",password=newpw)
        api("/team/directory",ticket=tech,want=401)
        api("/v1/self",device=full,side="technician",want=401)
        login("North","desk",want=401)
        login("North","desk",newpw)
        print("PASS cross-tenant isolation, native requests, disable, session revocation, credential rotation and stable ID",flush=True)
    run(hub,"team-reset-admin","-config",cfg,"-tenant","North","-user","desk",pw=newpw,ok=False)
    run(hub,"team-reset-admin","-config",cfg,"-tenant","North","-user","alice",pw=newpw)
    with serving(root,url):
        api("/team/directory",ticket=north,want=401)
        login("North",want=401)
        fresh=login("North",pwd=newpw)
        items=api("/team/directory",ticket=fresh)["machines"]
        assert len(items)==1 and items[0]["name"]=="Reception" and items[0]["support"]==host_id
        assert api("/v1/self",device=host)["support_id"]==host_id
        run(link,"team-logout","-config",host,env=env)
        assert not host.exists() and not api("/team/directory",ticket=fresh)["machines"]
        edit("change","alice",fresh,current=newpw,password=pw)
        api("/team/directory",ticket=fresh,want=401)
        login("North")
        # One stale password above, three further failures and a ten-minute lock on the fifth.
        for _ in range(3):
            login("North",user="unknown",want=401)
        login("North",user="unknown",want=429)
        print("PASS restart persistence, expired cookies, logout, unlink, administrator recovery, password change and throttling",flush=True)

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("kit",type=Path)
    parser.add_argument("--shots",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        test(args.kit.resolve(),Path(tmp),args.shots)
