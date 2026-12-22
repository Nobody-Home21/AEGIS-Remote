"""Visible, user-initiated attended host for AEGIS Assist on Windows and X11."""
from __future__ import annotations

import argparse
import asyncio
import ctypes as ct
from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import secrets
import ssl
import struct
import subprocess
import sys
import time
import tkinter as tk
from urllib.parse import urlsplit
import webbrowser

import bulk
import gestures
from exchange import Exchange
from displays import enumerate_regions
from tkinter import ttk
import aiohttp
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from PIL import ImageGrab, Image

ABC='ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
STAMP=('id','request_id','tenant','support_id','host_key','technician_key')
def require(value, message='The session could not be verified.'):
    if not value:
        raise ValueError(message)

def groups(s):
    return ' '.join(s[i:i+4] for i in range(0,len(s),4))

def check_request(me,s):
    require(s['tenant']==me['tenant'] and s['support_id']==me['support_id'] and
            s['host_key']==me['fingerprint'] and s['host_key']!=s['technician_key'] and
            type(s['requested_control']) is bool and s['web_client'] is True and not s.get('access_id'))
    require(all(re.fullmatch('[a-f0-9]{32}',s[k]) for k in STAMP[:2]))
    require(all(re.fullmatch('[a-f0-9]{64}',s[k]) for k in STAMP[4:]))
    require(re.fullmatch('[0-9]{16}',s['support_id']) and re.fullmatch('[A-Za-z0-9_.-]{1,64}',s['tenant']))
    require(datetime.fromisoformat(s['expires_at'].replace('Z','+00:00'))>datetime.now(timezone.utc),'Request expired.')

class Keys:
    def __init__(self):
        self.key=ec.generate_private_key(ec.SECP384R1())
        raw=self.key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)
        self.public=raw.hex()
        self.pin=hashlib.sha256(raw).hexdigest()[:20].upper()
        self.code=''.join(secrets.choice(ABC) for _ in range(16))
        self.sent=self.received=0

    def establish(self,s,raw):
        require(len(raw)==97 and raw[0]==4 and s['attended_public_key']==self.public and s['attended_fingerprint']==self.pin)
        tech=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(),raw)
        shared=self.key.exchange(ec.ECDH(),tech)
        transcript=['AEGIS58',*(s[k] for k in STAMP),'click' if s['requested_control'] else 'view',
                    s['expires_at'],self.public,raw.hex()]
        self.aad=hashlib.sha384('\n'.join(transcript).encode()).digest()
        keys=HKDF(algorithm=hashes.SHA384(),length=64,salt=self.code.encode(),info=self.aad).derive(shared)
        self.tx=AESGCM(keys[:32]);self.rx=AESGCM(keys[32:])
        self.key=None;self.code=''

    def encode(self,record):
        require(self.sent<0xffffffff and len(record)<=262128)
        ciphertext=self.tx.encrypt(self.sent.to_bytes(12,'big'),record,self.aad)
        self.sent+=1
        return ciphertext

    def decode(self,record):
        require(self.received<0xffffffff and 16<len(record)<=65569)
        plain=self.rx.decrypt(self.received.to_bytes(12,'big'),record,self.aad)
        self.received+=1
        if plain[0]==3:
            require(17<len(plain)<=65553)
            return dict(type='bytes',id=plain[1:17].hex(),data=plain[17:])
        require(plain[0]==1 and len(plain)<=8192)
        m=json.loads(plain[1:].decode())
        require(type(m) is dict and type(m.get('type')) is str)
        return m

def picture_packets(seq,w,h,data):
    if len(data)<=250000:
        yield struct.pack('>BIHH',2,seq,w,h)+data
    else:
        require(len(data)<=2097152)
        for offset in range(0,len(data),196608):
            yield struct.pack('>BIHHII',4,seq,w,h,len(data),offset)+data[offset:offset+196608]

def jpeg(image,quality='normal'):
    limit=250000 if quality in ('low','normal') else 2097152
    profiles={'low':[((960,600),62)],'normal':[((1600,900),77)],
              'high':[((1920,1080),86)],'ultra':[((3840,2160),88),((3840,2160),72),((2560,1440),78)]}
    image=image.convert('RGB')
    for size,quality in profiles[quality]+[((1280,720),64),((960,540),50),((640,360),40)]:
        image.thumbnail(size,Image.Resampling.BILINEAR)
        buf=io.BytesIO()
        image.save(buf,'JPEG',quality=quality)
        if buf.tell()<=limit:return image.width,image.height,buf.getvalue()
    raise ValueError('Screen cannot be encoded within the channel limit.')

def position(msg,seq,age,size,bounds):
    if msg.get('seq')!=seq or type(msg.get('seq')) is not int or seq<1 or not 0<=age<=1.1:return None
    xy=msg.get('x'),msg.get('y')
    if any(type(n) not in (int,float) or not 0<=n<1 or not math.isfinite(n) for n in xy):return None
    if msg.get('button') not in ('left','right','up','down','double'):return None
    x,y=int(xy[0]*size[0]),int(xy[1]*size[1])
    l,t,r,b=bounds
    if l-15<=x<r+15 and t-55<=y<b+15:return None
    return x,y,msg['button']

class Desktop:
    def __init__(self):
        self.region=None
        self.windows=sys.platform=='win32'
        if self.windows:
            self.user=ct.windll.user32
            require(not ct.windll.shell32.IsUserAnAdmin(),'Start as a standard user.')
            try:
                if not self.user.SetProcessDpiAwarenessContext(ct.c_void_p(-4)):self.user.SetProcessDPIAware()
            except AttributeError:self.user.SetProcessDPIAware()
            self.user.OpenInputDesktop.restype=ct.c_void_p
            self.user.CloseDesktop.argtypes=[ct.c_void_p]
            self.user.GetUserObjectInformationW.argtypes=[ct.c_void_p,ct.c_int,ct.c_void_p,ct.c_ulong,ct.c_void_p]
        else:
            require(sys.platform.startswith('linux') and os.geteuid()!=0 and os.environ.get('DISPLAY')
                    and not os.environ.get('WAYLAND_DISPLAY') and os.environ.get('XDG_SESSION_TYPE','x11')=='x11',
                    'A standard-user X11 desktop is required. Use browser sharing on Wayland.')
            self.session=os.environ.get('XDG_SESSION_ID','self')
            require(re.fullmatch('[A-Za-z0-9]+',self.session),'Invalid logind session.')
            self.x=ct.CDLL('libX11.so.6')
            self.xt=ct.CDLL('libXtst.so.6')
            self.x.XOpenDisplay.restype=ct.c_void_p
            self.d=ct.c_void_p(self.x.XOpenDisplay(None))
            require(self.d.value,'Cannot open the interactive display.')
            self.x.XDefaultScreen.argtypes=[ct.c_void_p]
            self.screen=self.x.XDefaultScreen(self.d)
            self.xt.XTestFakeMotionEvent.argtypes=[ct.c_void_p,ct.c_int,ct.c_int,ct.c_int,ct.c_ulong]
            self.xt.XTestFakeButtonEvent.argtypes=[ct.c_void_p,ct.c_uint,ct.c_int,ct.c_ulong]
            self.x.XFlush.argtypes=[ct.c_void_p]

    def unlocked(self):
        if self.windows:
            handle=self.user.OpenInputDesktop(0,False,0x0001)
            if not handle:return False
            try:
                name=ct.create_unicode_buffer(256)
                return bool(self.user.GetUserObjectInformationW(handle,2,name,ct.sizeof(name),None)
                            and name.value.casefold()=='default')
            finally:self.user.CloseDesktop(handle)
        try:
            status=subprocess.run(['/usr/bin/loginctl','show-session',self.session,'-p','LockedHint','-p','Active','-p','Remote','-p','Type','-p','User','-p','Display'],
                                  timeout=1,check=True,capture_output=True,text=True)
            p=dict(line.split('=',1) for line in status.stdout.splitlines() if '=' in line)
            return (p.get('LockedHint')=='no' and p.get('Active')=='yes' and p.get('Remote')=='no'
                    and p.get('Type')=='x11' and p.get('User')==str(os.getuid())
                    and p.get('Display')==os.environ.get('DISPLAY','').removesuffix('.0'))
        except (OSError,subprocess.SubprocessError):return False

    def select(self,region):
        require(region in enumerate_regions(),'Screen list changed. Request a new session.')
        self.region=region

    def capture(self):
        require(self.region and self.region in enumerate_regions(),'Selected screen is no longer available.')
        if self.windows:
            image=ImageGrab.grab(bbox=self.region.bbox,all_screens=True)
        else:
            image=ImageGrab.grab(bbox=self.region.bbox,xdisplay=os.environ['DISPLAY'])
        require(image.size==(self.region.width,self.region.height),'Display changed.')
        return image

    def click(self,x,y,button):
        require(self.region and 0<=x<self.region.width and 0<=y<self.region.height)
        x+=self.region.x
        y+=self.region.y
        if self.windows:
            require(self.user.SetCursorPos(x,y))
            if button in ('up','down'):
                self.user.mouse_event(0x800,0,0,120 if button=='up' else -120,0)
                return
            flags=(2,4,2,4) if button=='double' else (2,4) if button=='left' else (8,16)
            for f in flags:self.user.mouse_event(f,0,0,0,0)
        else:
            require(self.xt.XTestFakeMotionEvent(self.d,self.screen,x,y,0))
            key={'left':1,'right':3,'up':4,'down':5,'double':1}[button]
            for _ in range(2 if button=='double' else 1):
                require(self.xt.XTestFakeButtonEvent(self.d,key,1,0))
                require(self.xt.XTestFakeButtonEvent(self.d,key,0,0))
            self.x.XFlush(self.d)

class Client:
    def __init__(self,origin,folder=None):
        u=urlsplit(origin)
        local=folder is None
        if local:
            require(re.fullmatch(r'http://127\.0\.0\.1:[0-9]{1,5}',origin),'A client certificate is required off loopback.')
            self.ssl=True
        else:
            require(u.scheme=='https' and u.hostname and not u.username and not u.password and origin=='https://'+u.netloc,
                    'Enter the HTTPS hub origin with no trailing slash.')
            self.ssl=ssl.create_default_context(cafile=str(folder/'ca.pem'))
            self.ssl.minimum_version=ssl.TLSVersion.TLSv1_3
            self.ssl.load_cert_chain(folder/'client-cert.pem',folder/'client-key.pem')
        self.origin=origin
        self.base=origin+'/assist/api/'
        self.headers={'Origin':origin,'X-Aegis-Web':'58','X-Aegis-Local':secrets.token_hex(32)}

    async def start(self):
        async def redirect(*_):
            raise ValueError('Hub redirects are not allowed.')
        trace=aiohttp.TraceConfig()
        trace.on_request_redirect.append(redirect)
        self.http=aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=6),trace_configs=[trace],
                    cookie_jar=aiohttp.DummyCookieJar(),trust_env=False)

    async def call(self,path,method='GET',data=None):
        async with self.http.request(method,self.base+path,headers=self.headers,ssl=self.ssl,
                                     json=data,allow_redirects=False) as r:
            require(r.status in (200,201),f'Hub returned {r.status}.')
            return await r.json()

    async def socket(self,s):
        path='sessions/'+s['id']
        ticket=(await self.call(path+'/ticket','POST'))['ticket']
        require(re.fullmatch('[a-f0-9]{64}',ticket))
        # aiohttp's bound is exclusive. A full chunk includes its tag and 17-byte header.
        # The authenticated decoder separately enforces the inclusive 65569-byte bound.
        return await self.http.ws_connect(self.base.replace('http','ws',1)+path+'/stream',
                    origin=self.origin,protocols=('aegis.v58',ticket),ssl=self.ssl,
                    max_msg_size=65570,compress=0,autoclose=True)

class Session:
    def __init__(self,client,ui,desktop,me,request):
        self.client,self.ui,self.desktop,self.me,self.request=client,ui,desktop,me,request
        self.seq=0;self.frame_time=0;self.previous_frame=0;self.size=None;self.last_click=0
        self.control=False;self.live=False;self.paused=False;self.generation=0
        self.quality='normal'
        self.enhanced=False
        self.v61=False
        self.actions=gestures.Actions(self)
        self.lock=asyncio.Lock()
        self.keys=Keys()
        # Never display a file chooser in a click-enabled session.
        self.files=None if request['requested_control'] else Exchange(self)

    async def send(self,data):
        async with self.lock:
            if isinstance(data,dict):data=b'\x01'+json.dumps(data,ensure_ascii=False,separators=(',',':')).encode()
            await asyncio.wait_for(self.ws.send_bytes(self.keys.encode(data)),4)

    async def receive(self,timeout=30):
        msg=await asyncio.wait_for(self.ws.receive(),timeout)
        require(msg.type==aiohttp.WSMsgType.BINARY,'Connection closed.')
        return msg.data

    async def run(self):
        initial=self.request
        check_request(self.me,initial)
        require(initial['phase']=='pending' and self.desktop.unlocked(),'Unlock the local interactive desktop first.')
        self.control=initial['requested_control']
        path='sessions/'+initial['id']
        s=await self.client.call(path+'/decision','POST',dict(approve=True,allow_control=self.control,host_identity_sec1=self.keys.public))
        check_request(self.me,s)
        require(all(s[k]==initial[k] for k in (*STAMP,'requested_control','created_at')) and
                s['phase']=='host_approved_transport_only' and s['approved_control']==self.control)
        self.ui.pairing(self.keys)
        self.ws=await self.client.socket(s)
        async with self.ws:
            require(self.ws.protocol=='aegis.v58')
            self.keys.establish(s,await self.receive(45))
            proof=self.keys.decode(await self.receive(6))
            require(proof.get('type')=='confirm' and set(proof)<={'type','desk'})
            self.enhanced=proof.get('desk')==59
            require(self.desktop.unlocked() and self.ui.visible(),'Desktop no longer available.')
            self.actions.enabled=bool(self.control and self.enhanced and getattr(self.ui,'extended',False))
            self.ui.connected(self.control)
            self.live=True
            await self.send({'type':'welcome','files':self.files is not None,'desktop':59,'features':61,'advanced':self.actions.enabled,
                             'wheel':self.control and self.enhanced,'double':self.control and self.enhanced,
                             'clipboard':self.enhanced and self.files is not None})
            tasks=[asyncio.create_task(coro()) for coro in (self.stream,self.commands,self.heartbeat)]
            try:
                done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
                for t in done:t.result()
            finally:
                self.live=False;self.control=False;self.actions.clear()
                for t in tasks:t.cancel()
                if self.files:await self.files.close()
                await asyncio.gather(*tasks,return_exceptions=True)

    async def heartbeat(self):
        while self.live:
            await asyncio.sleep(6)
            await self.send(dict(type='ping',at=int(time.time()*1000)))

    def input_stamp(self,seq,now):
        """Accept one immediately preceding picture only across a short, same-size refresh."""
        if not self.frame_time or type(seq) is not int or seq<1:return None
        if seq==self.seq and 0<=now-self.frame_time<1.1:return self.frame_time
        if seq==self.seq-1 and self.previous_frame and 0<=now-self.previous_frame<.45:
            return self.previous_frame
        return None

    async def stream(self):
        while self.live:
            require(self.ui.visible() and self.desktop.unlocked(),'Desktop hidden or locked.')
            if not self.paused:
                gen=self.generation
                image=self.desktop.capture()
                w,h,data=await asyncio.to_thread(jpeg,image,self.quality)
                if not self.live or self.paused or gen!=self.generation:continue
                require(self.ui.visible() and self.desktop.unlocked(),'Desktop changed.')
                self.previous_frame=self.frame_time if self.size==image.size else 0
                self.size=image.size
                self.seq+=1;self.frame_time=time.monotonic()
                for packet in picture_packets(self.seq,w,h,data):
                    if not self.live or self.paused or gen!=self.generation:break
                    await self.send(packet)
            await asyncio.sleep(.16 if not self.paused else .5)

    async def commands(self):
        while self.live:
            m=self.keys.decode(await self.receive())
            if m['type']=='ping' and type(m.get('at')) is int:await self.send(dict(type='pong',at=m['at']))
            elif m['type']=='pong':continue
            elif m['type']=='chat' and isinstance(m.get('content'),str) and len(m['content'])<=800:
                self.ui.note('Helper',m['content'])
            elif m['type']=='features' and self.enhanced and not self.v61 and m.get('version')==61:
                self.v61=True
            elif m['type'] in ('navigate','type-request','drag') and self.v61:
                await self.actions.handle(m)
            elif self.files and m['type'] in ('bulk-offer','bulk-ack','offer','accept','reject','received','bytes','abort'):
                await self.files.handle(m)
            elif self.enhanced and self.files and m['type']=='shared-text':
                text=m.get('value')
                require(type(text) is str and 0<len(text)<=1200 and '\x00' not in text)
                self.ui.shared_text(text)
            elif self.enhanced and m['type']=='quality' and m.get('level') in ('low','normal','high','ultra'):
                self.quality=m['level']
            elif m['type']=='click':
                now=time.monotonic()
                stamp=self.input_stamp(m.get('seq'),now)
                target=position(m,m['seq'],now-stamp,self.size,self.ui.bounds()) if self.size and stamp else None
                if (target and not self.actions.pending and (self.enhanced or target[2] in ('left','right')) and self.control and not self.paused and self.live and not self.ws.closed
                    and now-self.last_click>.12 and self.ui.visible() and self.desktop.unlocked()
                    and time.monotonic()-self.frame_time<1.1 and self.desktop.capture().size==self.size):
                    self.last_click=now
                    self.desktop.click(*target)
                    self.frame_time=0
                else:await self.send({'type':'rejected'})
            else:raise ValueError('Unsupported session message.')

    def pause(self):
        # Drop local permission before control returns to the UI event loop.
        self.actions.clear()
        self.generation+=1
        self.paused=not self.paused
        self.frame_time=0
        paused=self.paused
        revoked=paused and self.control
        if paused:self.control=False
        async def notify():
            if revoked:await self.send(dict(type='revoke-click'))
            if paused:await self.send(dict(type='pause'))
        return notify()

    def disable_clicks(self):
        self.actions.clear()
        revoked=self.control
        self.control=False
        self.frame_time=0
        async def notify():
            if revoked:await self.send(dict(type='revoke-click'))
        return notify()

class Window:
    def __init__(self,client,desktop):
        self.client,self.desktop=client,desktop
        # Web fonts in the system font index can cause Tk/Xft to abort on startup.
        # Limit filtering to this process and its chooser, keeping explicit user overrides.
        if sys.platform.startswith('linux') and Path('/etc/fonts/fonts.conf').is_file():
            os.environ.setdefault('FONTCONFIG_FILE',str(Path(__file__).resolve().with_name('tk-fonts.conf')))
        self.root=r=tk.Tk()
        r.title('AEGIS  ·  Desktop host');r.configure(bg='#f3f6fb')
        scale=max(1.0,min(2.5,r.winfo_fpixels('1i')/96))
        w=min(int(450*scale),r.winfo_screenwidth()-30)
        h=min(int(620*scale),r.winfo_screenheight()-95)
        r.geometry(f'{w}x{h}+14+34')
        r.minsize(w,h);r.protocol('WM_DELETE_WINDOW',self.quit)
        self.extended=False;self.review_timer=None;self.review_box=None
        self.done=False;self.session=None;self.offer=None;self.me=None;self.active=None;self.busy=False;self.online=False
        head=tk.Frame(r,bg='#102443',padx=21,pady=15);head.pack(fill='x')
        tk.Label(head,text='AEGIS    /    Desktop host',bg='#102443',fg='white',font=('Segoe UI',14,'bold')).pack(side='left')
        self.state=tk.Label(head,text='Starting',bg='#102443',fg='#91dbfc',font=('Segoe UI',10));self.state.pack(side='right')
        self.frame=tk.Frame(r,bg='white',padx=22,pady=14)
        self.exit_button=self.button('Close host',self.quit,'#425879',r)
        self.exit_button.pack(side='bottom',fill='x',padx=14,pady=(0,14))
        self.frame.pack(fill='both',expand=True,padx=14,pady=14)
        r.bind('<Escape>',lambda e:self.stop())
        self.text('Connecting to the hub…',15,True)

    def visible(self):
        return not self.done and self.root.state()=='normal' and bool(self.root.winfo_viewable())

    def bounds(self):
        r=self.root;x,y=r.winfo_rootx(),r.winfo_rooty()
        if self.desktop.region:
            x-=self.desktop.region.x
            y-=self.desktop.region.y
        return x,y,x+r.winfo_width(),y+r.winfo_height()

    def clear(self,state):
        self.state.configure(text=state)
        for w in self.frame.winfo_children():w.destroy()

    def text(self,content,size=11,bold=False,color='#152945'):
        w=tk.Label(self.frame,text=content,bg='white',fg=color,justify='left',anchor='w',wraplength=355,
                   font=('Segoe UI',size,'bold' if bold else 'normal'))
        w.pack(fill='x',pady=4);return w

    def button(self,label,fn,bg='#1558d9',root=None):
        return tk.Button(root or self.frame,text=label,command=fn,bg=bg,fg='white',activebackground='#143c85',
                         activeforeground='white',relief='flat',borderwidth=0,cursor='hand2',padx=10,pady=8,font=('Segoe UI',10,'bold'))

    def home(self,msg=''):
        self.offer=None
        self.extended=False
        self.received_text=None
        self.root.attributes('-topmost',False)
        self.exit_button.configure(text='Close host',bg='#425879')
        self.clear('Online' if self.online else 'Offline')
        if self.me:
            self.text('Get support',17,True)
            self.text('Your support ID',10,True,'#526586')
            self.text(groups(self.me['support_id']),17,True,'#1558d9')
            self.text('Share this ID over a trusted call. Keep this window open. You approve every request.')
            self.button('Copy support ID',self.copy_id).pack(fill='x',pady=5)
            self.text('Hub',10,True,'#526586')
            self.text(self.client.origin,10)
            self.text('Local practice' if self.me.get('local') else 'Certificate authenticated',10,True,'#087554')
            if self.me.get('local'):
                self.button('Open helper workspace',lambda:webbrowser.open(self.client.origin+'/assist/'),'#425879').pack(fill='x',pady=4)
        if self.me:
            self.button('Clear partial downloads',self.clear_parts,'#425879').pack(fill='x',pady=3)
        if msg:self.text(msg,10,False,'#425879' if self.online else '#8c2b45')

    def clear_parts(self):
        if self.busy or self.offer:return
        from tkinter import messagebox
        if messagebox.askyesno('Clear saved progress','Remove all partial transfers in this account?',parent=self.root):
            try:self.home('Cleared '+str(bulk.cleanup(True))+' partial files.')
            except (OSError,KeyError,ValueError):self.home('Could not clear the private cache.')

    def copy_id(self):
        self.root.clipboard_clear();self.root.clipboard_append(groups(self.me['support_id']))
        self.state.configure(text='ID copied')
        self.root.after(1800,lambda:self.state.configure(text='Online') if self.online and not self.busy and not self.offer else None)

    def review(self,s):
        self.offer=s;self.clear('Request')
        self.root.lift();self.root.bell()
        self.text('Incoming request',16,True);self.text(s['peer'][:48],13,True,'#1558d9')
        self.text('Only the selected monitor is shared. Close private information first.',10)
        try:self.regions=enumerate_regions()
        except (ValueError,OSError) as e:
            self.text(str(e),10,True,'#9d2440')
            self.button('Decline',lambda:self.start(s,False),'#425879').pack(fill='x')
            return
        self.source=ttk.Combobox(self.frame,state='readonly',values=[r.label for r in self.regions])
        self.source.current(0)
        self.source.pack(fill='x',ipady=5,pady=4)
        self.extended=False
        if s['requested_control']:
            self.text('Only allow a trusted helper to click and scroll.',10,True,'#9d2440')
            self.opt_in=tk.BooleanVar(value=False)
            tk.Checkbutton(self.frame,text='Also allow drag, navigation and reviewed typing',
                variable=self.opt_in,bg='white',justify='left',anchor='w',wraplength=340).pack(fill='x',pady=3)
        label='Allow sharing and clicks' if s['requested_control'] else 'Allow view only'
        self.button(label,lambda:self.start(s)).pack(fill='x',pady=10)
        self.button('Decline',lambda:self.start(s,False),'#425879').pack(fill='x')

    def pairing(self,keys):
        self.clear('Verify')
        self.exit_button.configure(text='End session and close',bg='#b62745')
        self.root.attributes('-topmost',True)
        self.text('Confirm your helper',16,True)
        self.text('Compare all five fingerprint groups by phone. Only then read your helper the one-time code.')
        self.text(groups(keys.pin),12,True)
        self.text('One-time code');self.text(groups(keys.code),15,True,'#1558d9')
        self.text('Sharing starts after verification. Press Esc to cancel.',10)
        self.button('Cancel',self.stop,'#425879').pack(fill='x',pady=9)

    def connected(self,control):
        self.clear('Sharing')
        self.title=self.text('Sharing with '+self.offer['peer'][:45],12,True)
        self.access=self.text(('Extended input' if self.session.actions.enabled else 'View and click' if control else 'View only')+'  ·  '+self.desktop.region.label,10,True,'#087554')
        self.chat=tk.Text(self.frame,height=4,wrap='word',bg='#eff4fc',borderwidth=0,font=('Segoe UI',10),state='disabled')
        self.chat.pack(fill='both',expand=True,pady=5)
        row=tk.Frame(self.frame,bg='white');row.pack(fill='x')
        self.entry=tk.Entry(row,font=('Segoe UI',11),width=18)
        self.entry.pack(side='left',fill='x',expand=True,ipady=5)
        self.entry.bind('<Return>',lambda e:self.message())
        self.button('Send',self.message,root=row).pack(side='right',padx=3)
        if not control:
            if self.session.enhanced:
                self.copy_text=self.button('Copy shared text',self.copy_shared,'#425879',row)
                self.copy_text.configure(state='disabled',text='Copy text')
                self.copy_text.pack(side='right')
                self.entry.configure(width=11)
                self.button('Offer text',self.offer_text,'#425879',row).pack(side='right',padx=(3,0))
            self.filebar=tk.Frame(self.frame,bg='white');self.filebar.pack(fill='x',pady=(6,0))
            self.files(None,False)
        pause_row=tk.Frame(self.frame,bg='white')
        pause_row.pack(fill='x',pady=6)
        self.pausebutton=self.button('Pause sharing',self.pause,root=pause_row)
        self.pausebutton.pack(side='left',fill='x',expand=True)
        self.select_screen=None
        if len(self.regions)>1:
            self.select_screen=ttk.Combobox(pause_row,state='disabled',width=14,values=[r.label for r in self.regions])
            self.select_screen.current(self.regions.index(self.desktop.region))
            self.select_screen.pack(side='right',padx=(5,0),ipady=5)
        if control:
            self.disable=self.button('Switch to view only',self.revoke,'#425879');self.disable.pack(fill='x',pady=2)
        self.button('End session  ·  Esc',self.stop,'#b62745').pack(fill='x',pady=4)
        self.root.update_idletasks()

    def clear_review(self):
        if self.review_timer:
            self.root.after_cancel(self.review_timer);self.review_timer=None
        if self.review_box:
            self.review_box.destroy();self.review_box=None
            if self.session and self.session.live and self.chat.winfo_exists():
                self.chat.pack(fill='both',expand=True,pady=5,after=self.access)

    def review_text(self,actions):
        self.clear_review()
        self.chat.pack_forget()
        box=self.review_box=tk.Frame(self.frame,bg='#eff4fc')
        box.pack(fill='x',after=self.access,pady=5)
        expected=actions.pending
        tk.Label(box,text='Type in the previously focused window?',bg='#eff4fc',fg='#142945',font=('Segoe UI',10,'bold')).pack()
        value=tk.Label(box,text=expected[0],bg='#eff4fc',fg='#142945',font=('Segoe UI',10),wraplength=350)
        value.pack()
        def deny():
            if actions.pending is expected:
                actions.pending=None;self.clear_review();self.dispatch(actions.reply('refused'))
        def accept():
            if actions.pending is not expected:return
            approve.destroy()
            self.root.after_cancel(self.review_timer)
            value.configure(text='Return to the same field within 4 seconds. Decline to cancel.')
            self.review_timer=self.root.after(4000,lambda:self.dispatch(actions.apply(expected)))
        self.button('Decline',deny,'#425879',box).pack(side='left')
        approve=self.button('Approve once',accept,root=box)
        approve.pack(side='right')
        self.review_timer=self.root.after(30000,deny)

    def shared_text(self,text):
        self.received_text=text
        self.copy_text.configure(state='normal')
        self.note('Shared text',text)
        self.note('AEGIS','Read the text, then use Copy text to put it on your clipboard.')

    def copy_shared(self):
        s=self.session
        if self.received_text and s and s.live and s.files and s.enhanced and self.desktop.unlocked():
            self.root.clipboard_clear();self.root.clipboard_append(self.received_text)
            self.received_text=None
            self.copy_text.configure(state='disabled')
            self.note('AEGIS','Shared text copied.')

    def offer_text(self):
        s=self.session
        if not s or not s.live or not s.files or not s.enhanced:return
        text=self.entry.get()
        if not text or len(text)>1200:
            self.note('AEGIS','Paste up to 1,200 characters in the message box before selecting Offer text.')
            return
        self.entry.delete(0,'end')
        self.dispatch(s.send({'type':'shared-text','value':text}))
        self.note('You shared',text)

    def files(self,f,picking):
        bar=self.filebar
        for widget in bar.winfo_children():widget.destroy()
        exchange=self.session.files
        def action(label,command,color='#1558d9'):
            self.button(label,command,color,bar).pack(side='left',padx=(0,5))
        def caption(text):
            tk.Label(bar,text=text,fg='#24436b',bg='white',font=('Segoe UI',10),anchor='w',
                     justify='left',wraplength=345).pack(fill='x')
        def pick(mode):
            if not self.session or not self.session.live or exchange.picking:return
            if not self.session.paused:self.pause()
            exchange.launch(lambda:exchange.pick(mode))
        if picking:
            self.pausebutton.configure(state='disabled')
            caption('Sharing paused for the local file chooser.')
            return
        if hasattr(self,'pausebutton') and self.pausebutton.winfo_exists():self.pausebutton.configure(state='normal')
        if not f:
            action('Send a file',lambda:pick('send'),'#425879')
            return
        if isinstance(f,bulk.Large):
            status={'offer':'Keep partials locally for 24 h?','verified':'Verified','receiving':'Receiving','offered':'Awaiting approval',
                    'sending':'Sending','sent':'Verifying','ack':'Sending','checking':'Checking','index':'Indexing'}
            caption(f'{status[f.state]} · {f.name[:32]} · {f.offset//bulk.BLOCK} / {f.size/bulk.BLOCK:.1f} MiB')
            if f.state=='offer':
                action('Resume' if f.offset else 'Accept',lambda:exchange.launch(lambda:exchange.accept(f)))
                action('Decline',lambda:exchange.launch(lambda:exchange.cancel(f)),'#425879')
                if not f.offset:return
            elif f.state=='verified':action('Save a copy',lambda:pick('save'))
            elif f.state in ('receiving','sending','ack'):
                action('Pause',lambda:exchange.launch(lambda:exchange.cancel(f,'Paused. Reoffer the same file to resume.')))
            action('Discard' if f.path else 'Cancel',lambda:exchange.launch(lambda:exchange.cancel(f,discard=True)),'#425879')
            return
        status={'offer':'Incoming file','verified':'Verified file','receiving':'Receiving',
                'offered':'Awaiting approval','sending':'Sending','sent':'Awaiting verification'}
        display=f.name if len(f.name)<35 else f.name[:15]+'…'+f.name[-17:]
        caption(status[f.state]+'  ·  '+display+'  ·  '+str(f.size)+' B')
        if f.state=='offer':action('Accept',lambda:exchange.launch(lambda:exchange.accept(f)))
        if f.state=='verified':action('Save a copy',lambda:pick('save'))
        cancel={'offer':'Decline','verified':'Discard'}.get(f.state,'Cancel')
        action(cancel,lambda:exchange.launch(lambda:exchange.cancel(f)),'#425879')

    def note(self,who,text):
        self.chat.configure(state='normal')
        self.chat.insert('end',who+'   '+text+'\n')
        if int(self.chat.index('end-1c').split('.')[0])>180:self.chat.delete('1.0','21.0')
        self.chat.see('end');self.chat.configure(state='disabled')

    def dispatch(self,coro):
        async def perform(session):
            try:await coro
            except Exception:
                if self.session==session:self.stop()
        asyncio.create_task(perform(self.session))

    def message(self):
        text=self.entry.get().strip()
        if text and len(text)<=800 and self.session and self.session.live:
            self.entry.delete(0,'end');self.note('You',text)
            self.dispatch(self.session.send({'type':'chat','content':text}))

    def pause(self):
        if not self.session or not self.session.live:return
        if self.session.files and self.session.files.picking:return
        paused=not self.session.paused
        if self.select_screen:
            if not paused:
                try:self.desktop.select(self.regions[self.select_screen.current()])
                except (ValueError,OSError):
                    self.stop();return
            self.select_screen.configure(state='readonly' if paused else 'disabled')
        if self.session.control:self.disable.pack_forget()
        self.dispatch(self.session.pause())
        self.state.configure(text='Paused' if paused else 'Sharing')
        self.access.configure(text='Screen paused' if paused else 'View only  ·  '+self.desktop.region.label)
        self.pausebutton.configure(text='Resume view only' if paused else 'Pause sharing')

    def revoke(self):
        if self.session:
            self.disable.pack_forget();self.dispatch(self.session.disable_clicks());self.access.configure(text='View only')

    def start(self,s,approve=True):
        if self.busy or self.offer is not s:return
        if approve:
            self.extended=bool(s['requested_control'] and self.opt_in.get())
            try:self.desktop.select(self.regions[self.source.current()])
            except (OSError,ValueError):
                self.state.configure(text='Display unavailable')
                approve=False
        self.busy=True
        self.active=asyncio.create_task(self.handle(s,approve))

    async def handle(self,s,approve):
        result='Session ended.'
        try:
            self.clear('Connecting')
            if approve:
                self.session=Session(self.client,self,self.desktop,self.me,s)
                await self.session.run()
            else:
                await self.client.call('sessions/'+s['id']+'/decision','POST',dict(approve=False,allow_control=False,host_identity_sec1=''))
                result='Request declined.'
        except asyncio.CancelledError:result='Session stopped.'
        except Exception as e:result=str(e) if isinstance(e,ValueError) else 'Pairing failed, timed out or disconnected.'
        finally:
            self.session=None
            if not self.done:self.home(result)
            try:await self.client.call('sessions/'+s['id'],'DELETE')
            except Exception:pass
            self.busy=False;self.active=None

    def stop(self):
        if self.session:self.session.live=False;self.session.control=False
        if self.active:self.active.cancel()
        elif self.offer:self.start(self.offer,False)

    def quit(self):
        self.done=True;self.stop();self.root.withdraw()

    async def poll(self):
        pulse=0
        while not self.done:
            try:
                if not self.busy:
                    data=await self.client.call('desk')
                    if self.done or self.busy:continue
                    me=data['me']
                    require(me['role'] in ('host','both'),'A host identity is required.')
                    if self.me:require(self.me['fingerprint']==me['fingerprint'],'Device changed. Restart the host.')
                    self.me=me
                    if time.monotonic()>=pulse:
                        await self.client.call('online','PUT');pulse=time.monotonic()+14
                    if self.done or self.busy:continue
                    if not self.online:self.online=True;self.home()
                    item=next((s for s in data['recent'] if s['host_key']==me['fingerprint'] and s['phase']=='pending'),None)
                    if item and (self.offer or {}).get('id')!=item['id']:self.review(item)
                    elif self.offer and not item:self.home('Request expired or closed.')
            except Exception as e:
                self.online=False;pulse=0
                if not self.done and not self.busy:self.home(str(e) if isinstance(e,ValueError) else 'Cannot reach the hub. Retrying…')
            await asyncio.sleep(1.5)

    async def run(self):
        await self.client.start();poll=asyncio.create_task(self.poll())
        try:
            while not self.done:
                self.root.update()
                await asyncio.sleep(.016)
        finally:
            self.stop();poll.cancel()
            await asyncio.gather(poll,*([self.active] if self.active else []),return_exceptions=True)
            if self.me:
                try:await self.client.call('offline','PUT')
                except Exception:pass
            await self.client.http.close();self.root.destroy()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--origin')
    parser.add_argument('--client',type=Path,help='Directory containing the host certificate, key and CA')
    args=parser.parse_args()
    if args.client and not args.origin:
        saved=args.client/'origin.txt'
        if not saved.is_file():parser.error('Provide --origin https://your-isolated-hub:8443 with this client folder.')
        args.origin=saved.read_text('utf8').strip()
    try:asyncio.run(Window(Client(args.origin or 'http://127.0.0.1:8765',args.client),Desktop()).run())
    except (ValueError,OSError,tk.TclError) as error:parser.exit(1,'Desktop host unavailable. '+str(error)+'\n')

if __name__ == '__main__':
    main()
