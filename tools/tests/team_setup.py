"""Stage the packaged systemd installer unprivileged. Substitute the service manager and OS identity only."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import secrets
import socket
import subprocess
import tempfile
from unittest.mock import patch

def stage(kit, work):
    assert os.geteuid()!=0 and __debug__, "Run as an ordinary user"
    spec=importlib.util.spec_from_file_location("team_setup",kit/"setup.py")
    setup=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(setup)
    setup.verify()
    app=setup.APP=work/"opt"
    state=setup.STATE=work/"state"
    unit=setup.UNIT=work/"aegis-team.service"
    setup.HOOK=work/"hook"
    setup.USER=pwd.getpwuid(os.geteuid()).pw_name
    svc=None
    def stop():
        nonlocal svc
        if svc:
            svc.terminate()
            svc.wait(timeout=10)
            svc=None
    def start():
        nonlocal svc
        if svc is None:
            config=json.loads((app/"server.json").read_text())
            config["listen"]=config["listen"].replace("0.0.0.0:","127.0.0.1:")
            local=app/"loopback.json"
            local.write_text(json.dumps(config))
            svc=subprocess.Popen([app/"Hub/aegis-hub","serve-team","-config",local,"-assets",app/"Web"])
    real=setup.run
    def dispatch(*cmd,**kwargs):
        if cmd[0]=="systemctl":
            if cmd[1] in ("stop","restart"):
                stop()
            if cmd[1] in ("start","restart"):
                start()
            return
        if cmd[0]=="useradd":
            return
        for k in ("user","group","extra_groups"):
            kwargs.pop(k,None)
        return real(*cmd,**kwargs)
    def cert(index):
        path=work/f"cert{index}.pem"
        key=work/f"key{index}.pem"
        csr=work/"request"
        ext=work/"ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:hub.example.test\n")
        real("openssl","req","-new","-nodes","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-subj","/CN=hub.example.test","-keyout",key,"-out",csr)
        real("openssl","x509","-req","-in",csr,"-CA",work/"ca.pem","-CAkey",work/"ca.key","-set_serial",index,"-days","1","-extfile",ext,"-out",path)
        return path,key
    real("openssl","req","-new","-x509","-nodes","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-subj","/CN=Test issuer","-addext","basicConstraints=critical,CA:TRUE","-days","1","-keyout",work/"ca.key","-out",work/"ca.pem")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    a=argparse.Namespace(domain="hub.example.test",tenant="Lab",admin="owner",password_stdin=True,
                         port=port,change_port=False,upgrade=False,acme=False,rotate=False,new_tenant=False,renew=False,reset_admin=False)
    a.cert,a.key=cert(1)
    original_probe=setup.probe
    def probe(root, conf):
        # The private CA exists only inside this temporary directory.
        assert svc is not None and svc.poll() is None
        original_probe(root,conf,lab=True)
    setup.run=dispatch
    setup.probe=probe
    setup.account=lambda opts:(opts.tenant,opts.admin,secrets.token_urlsafe(25).encode())
    isdir=Path.is_dir
    who=pwd.getpwuid(os.geteuid())
    lookup=pwd.getpwnam
    def find_user(user):
        if not app.exists():
            raise KeyError(user)
        return lookup(user)
    def validate_system_unit():
        staged=unit.read_text().replace("/opt/aegis-team",str(app)).replace("/var/lib/aegis-team",str(state))
        assert "NoNewPrivileges=yes" in staged and "serve-team" in staged
        unit.write_text(staged)
        real("systemd-analyze","verify",unit)
    setup.check(os.geteuid()!=0,"Never run this fixture as root")
    mkdir=Path.mkdir
    def prepare(path,*args,**kwargs):
        mkdir(path,*args,**kwargs)
        if path==app:
            (app/"lab-ca.pem").write_bytes((work/"ca.pem").read_bytes())
    os.environ["SSL_CERT_FILE"]=str(work/"ca.pem")
    import types
    setup.os=types.SimpleNamespace(**{**vars(os),"geteuid":lambda:0,"chown":lambda path,uid,gid:None})
    setup.pwd=types.SimpleNamespace(getpwnam=find_user)
    # The root installer's rollback must never invoke the operating system's userdel.
    setup.subprocess=types.SimpleNamespace(**{**vars(subprocess),"run":lambda cmd,**kw: None if cmd[0]=="userdel" else subprocess.run(cmd,**kw)})
    def bounded_run(*cmd,**kw):
        if cmd[0]=="useradd":
            setup.pwd=types.SimpleNamespace(getpwnam=lambda _:who)
            return
        return dispatch(*cmd,**kw)
    setup.run=bounded_run
    try:
        with patch.object(Path,"is_dir",lambda path:path==Path("/run/systemd/system") or isdir(path)),patch.object(Path,"mkdir",prepare):
            def fail_probe(*args):
                raise SystemExit("simulated readiness failure")
            setup.probe=fail_probe
            try:
                setup.install(a)
                raise AssertionError("failed readiness was ignored")
            except SystemExit as exc:
                assert "simulated readiness" in str(exc)
            setup.probe=probe
            setup.install(a)
            assert json.loads((app/"server.json").read_text())["listen"]==f"0.0.0.0:{port}"
            validate_system_unit()
            data=state/"team.json"
            checksum=hashlib.sha256(data.read_bytes()).hexdigest()
            setup.install(a)
            assert hashlib.sha256(data.read_bytes()).hexdigest()==checksum
            stop()
            sample=work/"DB1.csv"
            sample.write_text('0,1,-,\n2,3,US,"United States"\n')
            real(app/"Hub/aegis-hub","geo-install","-config",app/"server.json","-tenant","Lab","-user","owner","-ipv4",sample)
            index=next(state.glob('team.geo-*'))
            checksum=hashlib.sha256(data.read_bytes()).hexdigest()
            start()
            a.upgrade=True
            marker=app/"Hub/previous-runtime"
            marker.write_text("previous")
            setup.probe=fail_probe
            try:
                setup.install(a)
                raise AssertionError("failed upgrade was ignored")
            except SystemExit as exc:
                assert "simulated readiness" in str(exc)
            assert marker.read_text()=="previous"
            assert hashlib.sha256(data.read_bytes()).hexdigest()==checksum
            setup.probe=probe
            setup.probe(app,json.loads((app/"server.json").read_text()))
            print("PASS upgrade preflight, failed-readiness runtime rollback and state preservation")
            setup.install(a)
            assert (app/"Hub/aegis-hub").read_bytes()==(kit/"Hub/aegis-hub").read_bytes()
            assert next(work.glob("aegis-before-m71-*/team.json")).read_bytes()==data.read_bytes()
            for snapshot in work.glob("aegis-before-m71-*"):
                assert (snapshot/index.name).read_bytes()==index.read_bytes()
            print("PASS active DB1 index preserved in upgrade and rollback snapshots")
            a.upgrade=False
            with socket.socket() as probe_socket:
                probe_socket.bind(("127.0.0.1",0))
                a.port=probe_socket.getsockname()[1]
            try:
                setup.install(a)
                raise AssertionError("port was silently ignored")
            except SystemExit as exc:
                assert "--change-port" in str(exc)
            a.change_port=True
            setup.probe=fail_probe
            try:
                setup.install(a)
                raise AssertionError("wrong port committed")
            except SystemExit as exc:
                assert "simulated readiness" in str(exc)
            assert json.loads((app/"server.json").read_text())["listen"].endswith(f":{port}")
            setup.probe=probe
            setup.install(a)
            assert json.loads((app/"server.json").read_text())["listen"].endswith(f":{a.port}")
            assert hashlib.sha256(data.read_bytes()).hexdigest()==checksum
            print("PASS first start retry, port conflict, rollback, explicit change and version upgrade")
            a.change_port=False
            a.new_tenant=True
            a.tenant="Remote"
            setup.install(a)
            assert b'"Remote"' in data.read_bytes() and b'"Lab"' in data.read_bytes()
            a.new_tenant=False
            a.rotate=True
            prev=(app/"server.pem").read_bytes()
            a.cert,newkey=cert(2)
            try:
                setup.install(a)
                raise AssertionError("mismatched key accepted")
            except SystemExit as err:
                assert "do not match" in str(err)
            assert (app/"server.pem").read_bytes()==prev
            a.key=newkey
            setup.install(a)
            assert (app/"server.pem").read_bytes()==a.cert.read_bytes()
            a.rotate=False
            a.reset_admin=True
            setup.install(a)
            assert data.stat().st_mode&0o077==0
    finally:
        stop()
    print("PASS staged systemd unit, real DNS-name TLS, preserved database on rerun, second tenant, key mismatch, rotation and recovery")

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("kit",type=Path)
    with tempfile.TemporaryDirectory() as work:
        stage(parser.parse_args().kit.resolve(),Path(work))
