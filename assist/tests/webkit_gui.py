"""Optional WebKitGTK check. Use on an isolated display. Only a generated canvas is shared."""
import os,time,ctypes as c,sys,traceback,subprocess,tempfile,atexit
from pathlib import Path
from urllib.request import urlopen
if not __debug__: raise SystemExit('Run without -O for test assertions.')
root=Path(__file__).resolve().parents[1]
tmp=tempfile.TemporaryDirectory()
os.environ['XDG_DATA_HOME']=tmp.name
os.environ['XDG_CACHE_HOME']=tmp.name
os.environ['XDG_CONFIG_HOME']=tmp.name
import socket
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
secure='--mtls' in sys.argv
url=('https' if secure else 'http')+f'://127.0.0.1:{port}/assist/'
options=['--port',str(port)]
context=None
if secure:
    import ssl,secrets
    sys.path[:0]=[str(root),str(root.parent/'vendor')]
    import provision
    from cryptography.hazmat.primitives.serialization import pkcs12,Encoding,PrivateFormat,NoEncryption
    lab=Path(tmp.name)/'lab'
    ca,pwd=secrets.token_hex(24).encode(),secrets.token_hex(24).encode()
    provision.init(lab,'127.0.0.1','127.0.0.1',port,ca)
    for role in ['host','technician']:
        folder,_=provision.issue(lab,'Browser',role,role,ca,pwd)
        key,cert,_=pkcs12.load_key_and_certificates((folder/'identity.pfx').read_bytes(),pwd)
        (lab/(role+'.crt')).write_bytes(cert.public_bytes(Encoding.PEM))
        (lab/(role+'.key')).write_bytes(key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()))
    context=ssl.create_default_context(cafile=str(lab/'server'/'ca.pem'))
    context.load_cert_chain(lab/'host.crt',lab/'host.key')
    options=['--server',str(lab/'server')]
environment=os.environ.copy()
if (root.parent/'vendor').is_dir():
    environment['PYTHONPATH']=str(root.parent/'vendor')
server=subprocess.Popen([sys.executable,'-B',str(root/'hub.py'),*options],env=environment)
def finish():
    server.terminate();server.wait(timeout=8);tmp.cleanup()
atexit.register(finish)
for _ in range(100):
    if server.poll() is not None: raise SystemExit('Test server failed to start')
    try:
        with urlopen(url,timeout=1,context=context) as response:
            if response.status==200: break
    except OSError: time.sleep(.05)
else: raise SystemExit('Test server did not start')
gtk=c.CDLL('libgtk-3.so.0');wk=c.CDLL('libwebkit2gtk-4.1.so.0')
P=c.c_void_p;I=c.c_int;S=c.c_char_p;L=c.c_long
def fn(obj,name,args,ret=None):
 f=getattr(obj,name);f.argtypes=args;f.restype=ret;return f
fn(gtk,'gtk_init',[P,P])(None,None)
new=fn(gtk,'gtk_window_new',[I],P); add=fn(gtk,'gtk_container_add',[P,P]);display=fn(gtk,'gtk_widget_show_all',[P])
size=fn(gtk,'gtk_window_resize',[P,I,I]);focus=fn(gtk,'gtk_window_present',[P]);spin=fn(gtk,'gtk_main_iteration_do',[I],I)
view=fn(wk,'webkit_web_view_new',[],P);load=fn(wk,'webkit_web_view_load_uri',[P,S]);title=fn(wk,'webkit_web_view_get_title',[P],S)
js=fn(wk,'webkit_web_view_evaluate_javascript',[P,S,L,S,S,P,P,P])
def pump(t):
 stop=time.monotonic()+t
 while time.monotonic()<stop:spin(0);time.sleep(.001)
class Desk:
 def __init__(self,role):
    self.w=new(0)
    if secure:
        self.ctx=ephemeral()
        allow(self.ctx,leaf,b'127.0.0.1')
        self.v=newctx(self.ctx)
        self.cert=certfiles(bytes(lab/(role+'.crt')),bytes(lab/(role+'.key')),None)
        assert self.cert
        signal(self.v,b'authenticate',authenticate,self.cert,None,0)
    else:self.v=view()
    settings=fn(wk,'webkit_web_view_get_settings',[P],P)(self.v)
    fn(wk,'webkit_settings_set_media_playback_requires_user_gesture',[P,I])(settings,0)
    size(self.w,1310,900);add(self.w,self.v);display(self.w)
    load(self.v,url.encode())
 def test(self,cmd):
    js(self.v,cmd.encode(),-1,None,None,None,None,None)
 def read(self,cmd):
    self.test('try{document.title=JSON.stringify('+cmd+')}catch(e){document.title="ERROR "+e.message}')
    pump(.065)
    return (title(self.v) or b'').decode()
 def check_layout(self,n,w=1310,h=900):
    focus(self.w);size(self.w,w,h);pump(.5)
    self.ok('document.documentElement.scrollWidth<=window.innerWidth')
 def ok(self,expr,seconds=8):
    for _ in range(seconds*6):
       if self.read(expr)=='true':return
       pump(.13)
    raise RuntimeError('Timed out waiting for '+expr)
 def setup(self):
    self.test('''window.errors=[];window.onerror=(a,b,c,d)=>errors.push(String(a)+":"+c);window.onunhandledrejection=e=>errors.push(String(e.reason));window.by=id=>document.getElementById(id);window.click=id=>by(id).click();window.txt=id=>by(id).textContent;window.fill=(id,s)=>{by(id).value=s;by(id).dispatchEvent(new Event("input"))}''')
    self.ok('txt("health")==="Hub connected"')
destination=Path(tmp.name)/"download.txt"
glib=c.CDLL("libgobject-2.0.so.0")
signal=fn(glib,'g_signal_connect_data',[P,S,P,P,P,I],c.c_ulong)
getctx=fn(wk,'webkit_web_view_get_context',[P],P)
setdest=fn(wk,'webkit_download_set_destination',[P,S])
@c.CFUNCTYPE(I,P,S,P)
def decide(download,basename,u):
 setdest(download,destination.as_uri().encode());return 1
@c.CFUNCTYPE(None,P,P,P)
def begin(ctx,download,u):
 signal(download,b'decide-destination',decide,None,None,0)
if secure:
    # Pin only the ephemeral server certificate in two isolated WebKit contexts.
    gio=c.CDLL('libgio-2.0.so.0')
    certfiles=fn(gio,'g_tls_certificate_new_from_files',[S,S,P],P)
    leaf=fn(gio,'g_tls_certificate_new_from_file',[S,P],P)(bytes(lab/'server'/'server.pem'),None)
    assert leaf
    ephemeral=fn(wk,'webkit_web_context_new_ephemeral',[],P)
    allow=fn(wk,'webkit_web_context_allow_tls_certificate_for_host',[P,P,S])
    newctx=fn(wk,'webkit_web_view_new_with_context',[P],P)
    credential=fn(wk,'webkit_credential_new_for_certificate',[P,I],P)
    applycred=fn(wk,'webkit_authentication_request_authenticate',[P,P])
    freecred=fn(wk,'webkit_credential_free',[P])
    hostname=fn(wk,'webkit_authentication_request_get_host',[P],S)
    serverport=fn(wk,'webkit_authentication_request_get_port',[P],c.c_uint)
    @c.CFUNCTYPE(I,P,P,P)
    def authenticate(view,request,cert):
        if hostname(request)!=b'127.0.0.1' or serverport(request)!=port:return 0
        cred=credential(cert,1)
        applycred(request,cred)
        freecred(cred)
        return 1
a=Desk('host');pump(.95);a.setup()
b=Desk('technician');pump(2);b.setup()
signal(getctx(b.v),b'download-started',begin,None,None,0)
if secure:
    a.ok('by("connect").hidden && !by("receive").hidden && by("practice").hidden')
    b.ok('!by("connect").hidden && by("receive").hidden && txt("practice").includes("New session tab")')
try:
 a.check_layout('desk-wide')
 b.check_layout('phone',390,844)
 b.check_layout('compact',320,700)
 b.check_layout('tablet',768,900)
 b.check_layout('laptop',1024,768)
 b.check_layout('desk2')
 b.test("click('theme')");b.check_layout('desk-dark');b.test("click('theme')")
 id=a.read('txt("myid")')
 b.test("fill('remote',"+id+");click('request')")
 a.ok('by("pairing").open&&!by("approve").hidden');a.check_layout('incoming')
 a.test("click('approve')")
 a.ok('!by("displayCode").hidden')
 secret=a.read('txt("secret")')
 b.ok('!by("unlock").hidden')
 assert b.read('txt("finger")')==a.read('txt("finger")')
 b.test("by('match').checked=true;fill('pass',"+secret+");by('unlock').requestSubmit()")
 a.ok('!by("live").hidden');b.ok('!by("live").hidden')
 b.test("fill('message','WebKit sent a message');by('talk').requestSubmit()")
 a.ok('txt("messages").includes("WebKit sent a message")')
 a.test("""Object.defineProperty(navigator.mediaDevices,'getDisplayMedia',{value:async()=>{let canvas=document.createElement('canvas');canvas.width=864;canvas.height=540;let ctx=canvas.getContext('2d');let stream=canvas.captureStream(6);setInterval(()=>{ctx.fillStyle='#1b3b81';ctx.fillRect(0,0,864,540);ctx.fillStyle='#fafafa';ctx.font='24px sans-serif';ctx.fillText('Synthetic test window '+Math.round(performance.now()),100,180)},120);return stream},configurable:true});by('share').hidden=false;click('share')""")
 pump(1)
 b.ok('!by("picture").hidden');b.check_layout('session')
 a.test("click('pause')");b.ok('by("picture").hidden');a.test("click('pause')");b.ok('!by("picture").hidden')
 a.test("window.dt=new DataTransfer();dt.items.add(new File(['test payload'],'interop.txt',{type:'text/plain'}));dt.items.add(new File(['more'],'second.txt'));by('file').files=dt.files;by('file').dispatchEvent(new Event('change'))")
 b.ok('!by("transfer").hidden');b.test("by('transfer').querySelector('button').click()")
 b.ok('!!by("messages").querySelector("a")')
 b.test("by('messages').querySelector('a').click()");pump(.7)
 if not destination.exists():pump(1)
 assert destination.read_bytes()==b'test payload' 
 a.ok('txt("messages").includes("Received and verified")')
 b.ok("!by('transfer').hidden&&txt('transfer').includes('second.txt')")
 b.test("by('transfer').querySelectorAll('button')[1].click()");a.ok("txt('messages').includes('declined')")
 print('PASS sharing, chat, queued transfer, verified download and decline',flush=True)
 b.test("click('tools')")
 b.ok('!by("toolbox").hidden && !by("inviteCall").hidden && !by("record").disabled')
 b.check_layout('tools')
 b.test("click('sendText');by('clipboardText').value='Reviewed sample';click('grantPermission')")
 a.ok("txt('messages').includes('Reviewed sample')")
 b.test("""click('annotate');click('boxTool');
 const x=by('ink');const r=x.getBoundingClientRect();
 const mock=(u,v)=>({clientX:r.left+r.width*u,clientY:r.top+r.height*v,button:0,pointerId:42});
 const hold=x.setPointerCapture;x.setPointerCapture=()=>{};x.onpointerdown(mock(.35,.35));
 x.onpointermove(mock(.6,.6));x.onpointerup(mock(.6,.6));x.setPointerCapture=hold;""")
 painted="""by('ink').getContext('2d').getImageData(0,0,by('ink').width,by('ink').height).data.some(v=>v>0)"""
 a.ok(painted);b.test("click('undo');click('finishInk')");a.ok('!'+painted)
 print('PASS shared text and synchronized drawing with undo',flush=True)
 if '--media' in sys.argv:
    b.test("click('tools');click('record')");a.ok('by("permission").open')
    a.test("click('declinePermission')");b.ok("txt('toast').includes('declined') && by('recordFlag').hidden")
    b.test("click('tools');click('record')");a.ok('by("permission").open')
    a.test("click('grantPermission')")
    a.ok("!by('recordFlag').hidden");b.ok("!by('recordFlag').hidden")
    pump(2.5)
    a.test("click('pause')")
    a.ok("by('recordFlag').hidden");b.ok("by('saveRecording').open")
    destination=Path(tmp.name)/'clip.video'
    b.test("click('downloadRecording')")
    for _ in range(40):
       pump(.12)
       if destination.exists() and destination.stat().st_size>1000:break
    assert destination.stat().st_size>1000
    import shutil
    if shutil.which('ffprobe'):
        out=subprocess.check_output(['ffprobe','-v','error','-select_streams','v:0','-show_entries','stream=width,height','-of','csv=p=0',str(destination)])
        assert b'864,540' in out, out
    print('PASS declined recording, approval, automatic stop and video download',destination.stat().st_size,flush=True)
    a.test("click('pause')");b.ok("!by('picture').hidden")
    a.test("""window.AudioContext=class extends window.AudioContext{constructor(...opts){super(...opts);window.generator=this}};
    Object.defineProperty(navigator,'mediaDevices',{configurable:true,value:{getUserMedia:async params=>{
     if(params.video){let v=window.cameraCanvas=document.createElement('canvas');v.width=320;v.height=180;let c=v.getContext('2d');c.fillStyle='#137677';c.fillRect(0,0,320,180);window.mockCamera=v.captureStream(8);
     setInterval(()=>{c.fillStyle='#137677';c.fillRect(0,0,320,180);c.fillStyle='#ffffff';c.fillText('Generated camera '+Date.now(),25,70)},100);return window.mockCamera}
     let osc=generator.createOscillator();osc.frequency.value=365;
     let sink=generator.createMediaStreamDestination();osc.connect(sink);osc.start();window.mockMic=sink.stream;return sink.stream
    }}})""")
    a.ok("String(navigator.mediaDevices.getUserMedia).includes('mockCamera')")
    b.test("window.AudioContext=class extends window.AudioContext{constructor(...opts){super(...opts);window.generator=this}}; click('tools');click('inviteCall')")
    a.ok('by("permission").open');a.test("click('grantPermission')")
    for d in [a,b]:d.ok("!by('hangup').hidden && by('camera').getAttribute('aria-pressed')==='false' && by('mic').getAttribute('aria-pressed')==='false'")
    focus(a.w);pump(.35)
    a.test("click('mic')");a.ok("by('mic').getAttribute('aria-pressed')==='true'")
    b.ok("Number(by('hangup').dataset.incoming)>2")
    focus(b.w);pump(.2)
    b.test("if(txt('speaker')==='Enable sound')click('speaker')")
    b.ok("Number(by('hangup').dataset.played)>2")
    focus(a.w);pump(.3)
    print('PASS generated speech received',flush=True)
    a.test("click('camera')");a.ok("by('camera').getAttribute('aria-pressed')==='true'");a.ok("by('cameraSource')?.readyState>=2 && by('cameraSource').getBoundingClientRect().width>30")
    b.ok("!by('guestVideo').hidden")
    b.ok("by('guestVideo').getContext('2d').getImageData(25,15,1,1).data[1]>90")
    b.test("click('hangup')");a.ok("by('hangup').hidden&&mockCamera.getVideoTracks()[0].readyState==='ended'&&mockMic.getAudioTracks()[0].readyState==='ended'")
    print('PASS generated camera and audio, call indication and full teardown',flush=True)
 a.test("click('tools');click('offerSwap')")
 b.ok('by("permission").open')
 b.test("click('grantPermission')");b.ok("!by('share').hidden")
 a.ok("by('picture').hidden && by('pause').hidden")
 focus(b.w);pump(.35)
 b.test("""Object.defineProperty(navigator.mediaDevices,'getDisplayMedia',{value:async()=>{let canvas=document.createElement('canvas');canvas.width=1024;canvas.height=600;let ctx=canvas.getContext('2d');let stream=canvas.captureStream(6);setInterval(()=>{ctx.fillStyle='#184758';ctx.fillRect(0,0,1024,600);ctx.fillText(Date.now(),100,100)},140);return stream},configurable:true});click('share')""")
 b.ok("!by('pause').hidden && by('picture').width===1024",11)
 a.ok("!by('picture').hidden&&by('picture').width===1024")
 print('PASS presenter switch, original source stopped, reverse picture received',flush=True)
 b.test("click('stop')");a.ok('by("live").hidden')
 b.test("document.querySelector('[data-page=history]').click()")
 b.ok('txt("events").includes("Closed")')
 b.test("click('reports')")
 b.ok("by('reportModal').open && txt('connectedCount')==='1'")
 b.test("fill('reportSearch','xxxxx')");b.ok("txt('recordCount')==='0'")
 b.test("fill('reportSearch','');by('recordRows').querySelector('summary').click()")
 b.ok("txt('recordCount')==='1'&&txt('recordRows').includes('Connected')")
 b.test("document.querySelector('.workButton').click()")
 b.ok("by('workModal').open")
 b.test("fill('workTicket','INC-593');fill('workSummary','Reset the layout');click('saveWork')")
 b.ok("!by('workModal').open&&txt('recordRows').includes('INC-593')")
 b.test("click('closeReports');click('reports')")
 b.ok("by('reportModal').open&&!by('withWork').checked")
 b.test("fill('reportSearch','reset the layout')");b.ok("txt('recordCount')==='1'")
 b.test("fill('reportSearch','inc-593')");b.ok("txt('recordCount')==='1'")
 destination=Path(tmp.name)/'sessions.csv'
 b.test("click('downloadCSV')");pump(.65)
 if not destination.exists():pump(1)
 assert 'support_id' in destination.read_text('utf8') and 'revoked' in destination.read_text('utf8')
 assert 'INC-593' not in destination.read_text('utf8')
 destination=Path(tmp.name)/'sessions-with-work.csv'
 b.test("click('withWork');click('downloadCSV')");pump(.65)
 if not destination.exists():pump(1)
 assert 'INC-593' in destination.read_text('utf8') and 'Reset the layout' in destination.read_text('utf8')
 print('PASS session notes, ticket search and explicit export opt-in',flush=True)
 b.test("click('closeReports');document.querySelector('[data-page=devices]').click();document.querySelector('.deviceDetails').click()")
 b.ok("by('deviceModal').open")
 b.test("fill('label','South Reception');fill('team','Customer Support');fill('memo','Ticket 5898');click('updateDevice')")
 b.ok("!by('deviceModal').open&&txt('rows').includes('South Reception')")
 b.test("by('groupFilter').value='Customer Support';by('groupFilter').dispatchEvent(new Event('change'));fill('search','Ticket 5898')")
 b.ok("txt('rows').includes('South Reception')")
 b.test("fill('search','no match')");b.ok("txt('rows').includes('No devices match')")
 b.test("fill('search','')");b.ok("!!document.querySelector('.star')")
 print('PASS report filtering, CSV export, device details and group search',flush=True)
 b.test("document.querySelector('[data-page=devices]').click();document.querySelector('.star').click();by('filter').value='star';by('filter').dispatchEvent(new Event('change'))")
 b.ok('document.querySelector(".star")?.getAttribute("aria-pressed")==="true"')
 b.test("document.querySelector('[data-page=settings]').click();by('appearance').value='dark';by('appearance').dispatchEvent(new Event('change'))")
 b.ok('document.documentElement.classList.contains("dark")')
 for d in [a,b]:assert d.read('window.errors.length')=='0'
 print('Real WebKit integration passed', 'with client certificates' if secure else 'in practice mode')
except Exception:
 for d in [a,b]:print(d.read("[window.errors,txt('toast'),txt('stats'),txt('permitTitle'),txt('health'),txt('liveName'),by('mic').title,window.generator?.state,window.generator?.currentTime,typeof window.mockMic,by('mic').dataset.frames,by('hangup').dataset.incoming,by('hangup').dataset.played,by('camera').getAttribute('aria-pressed'),typeof window.mockCamera,by('cameraSource')?.srcObject?.getVideoTracks()[0]?.readyState]"))
 traceback.print_exc();sys.exit(1)
finally:
 for d in [a,b]:fn(gtk,'gtk_widget_destroy',[P])(d.w)
