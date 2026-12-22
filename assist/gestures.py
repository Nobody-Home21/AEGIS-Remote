"""Foreground actions for an attended session. No background, raw or shortcut events."""
from __future__ import annotations

import ctypes as ct
import os
import time

KEYS = {
    "left":(0x25,0xFF51), "up":(0x26,0xFF52), "right":(0x27,0xFF53),
    "down":(0x28,0xFF54), "home":(0x24,0xFF50), "end":(0x23,0xFF57),
    "pageup":(0x21,0xFF55), "pagedown":(0x22,0xFF56)
}

def valid_text(value):
    return type(value) is str and 1<=len(value)<=80 and all(32<=ord(c)<=126 for c in value)

def points(m,seq,age,size,bounds,position):
    """Reject the entire gesture if any part of its bounding box meets the host UI."""
    if not size or set(m)!={'type','seq','x','y','toX','toY'}:return None
    start=position({**m,'button':'left'},seq,age,size,bounds)
    end=position({**m,'x':m['toX'],'y':m['toY'],'button':'left'},seq,age,size,bounds)
    if not start or not end:return None
    x,y=start[:2];u,v=end[:2]
    l,t,r,b=bounds
    if not (max(x,u)<l-15 or min(x,u)>=r+15 or max(y,v)<t-55 or min(y,v)>=b+15):return None
    if (x-u)**2+(y-v)**2<16:return None
    return [(round(x+(u-x)*i/16),round(y+(v-y)*i/16)) for i in range(17)]

def require(v):
    if not v:raise ValueError('The input target is no longer available.')

def drag(d,path):
    require(d.region and path and d.unlocked())
    for x,y in path:require(0<=x<d.region.width and 0<=y<d.region.height)
    if d.windows:
        require(no_modifiers(d))
        def move(x,y):require(d.user.SetCursorPos(x+d.region.x,y+d.region.y))
        def press(on):d.user.mouse_event(2 if on else 4,0,0,0,0)
    else:
        require(no_modifiers(d))
        def move(x,y):require(d.xt.XTestFakeMotionEvent(d.d,d.screen,x+d.region.x,y+d.region.y,0))
        def press(on):require(d.xt.XTestFakeButtonEvent(d.d,1,int(on),0))
    move(*path[0])
    try:
        press(True)
        for xy in path[1:]:move(*xy)
    finally:
        try:press(False)
        finally:
            if not d.windows:d.x.XFlush(d.d)

def no_modifiers(d):
    if d.windows:
        return not any(d.user.GetAsyncKeyState(v)&0x8000 for v in (1,2,4,16,17,18,91,92))
    root=ct.c_ulong();child=ct.c_ulong()
    xs=[ct.c_int() for _ in range(4)]
    mask=ct.c_uint()
    d.x.XDefaultRootWindow.restype=ct.c_ulong
    screen=d.x.XDefaultRootWindow(d.d)
    ok=d.x.XQueryPointer(d.d,ct.c_ulong(screen),ct.byref(root),ct.byref(child),
                          *(ct.byref(v) for v in xs),ct.byref(mask))
    return bool(ok) and not mask.value&0x1fef

def target(d,ui):
    """Only a window inside the shared display may receive navigation or reviewed text."""
    if not d.region or not d.unlocked() or not no_modifiers(d):return None
    region=d.region
    if d.windows:
        user=d.user
        user.GetForegroundWindow.restype=ct.c_void_p
        hwnd=user.GetForegroundWindow()
        if not hwnd:return None
        pid=ct.c_ulong()
        user.GetWindowThreadProcessId(ct.c_void_p(hwnd),ct.byref(pid))
        if not pid.value or pid.value==os.getpid():return None
        rect=(ct.c_long*4)()
        if not user.GetWindowRect(ct.c_void_p(hwnd),ct.byref(rect)):return None
        l,t,r,b=rect
        # The frame of a maximized Windows application includes an invisible border.
        if not (region.x-12<=l<r<=region.x+region.width+12 and region.y-12<=t<b<=region.y+region.height+12):return None
        return hwnd,pid.value
    # A disappearing X11 window can raise an asynchronous X error during
    # XGetGeometry. Restrict keyboard actions to a single-display session.
    from displays import enumerate_regions
    if len(enumerate_regions())!=1:return None
    win=ct.c_ulong();revert=ct.c_int()
    d.x.XGetInputFocus(d.d,ct.byref(win),ct.byref(revert))
    if win.value<=1 or ui.root.focus_displayof() is not None:return None
    return win.value

def keyboard(d,ui,focus,key=None,text=None):
    require(focus and (key in KEYS if text is None else key is None and valid_text(text)))
    if d.windows:
        from ctypes import wintypes as w
        class K(ct.Structure):
            _fields_=[('vk',w.WORD),('scan',w.WORD),('flags',w.DWORD),('time',w.DWORD),('extra',ct.c_size_t)]
        class U(ct.Union):
            _fields_=[('kb',K),('padding',ct.c_byte*(32 if ct.sizeof(ct.c_void_p)==8 else 24))]
        class Input(ct.Structure):
            _fields_=[('kind',w.DWORD),('u',U)]
        events=[]
        for ch in text or [None]:
            vk,code,flags=(0,ord(ch),4) if ch else (KEYS[key][0],0,1)
            for up in (0,2):events.append(Input(1,U(kb=K(vk,code,flags|up,0,0))))
        items=(Input*len(events))(*events)
        require(target(d,ui)==focus)
        require(d.user.SendInput(len(events),items,ct.sizeof(Input))==len(events))
        return
    # Use only symbols actually present in the current X keyboard layout.
    x=d.x
    x.XKeysymToKeycode.restype=ct.c_ubyte
    x.XkbKeycodeToKeysym.restype=ct.c_ulong
    shift=x.XKeysymToKeycode(d.d,ct.c_ulong(0xffe1))
    sequence=[]
    for ch in text or [None]:
        sym=ord(ch) if ch else KEYS[key][1]
        code=x.XKeysymToKeycode(d.d,ct.c_ulong(sym))
        require(code)
        level=next((n for n in (0,1) if x.XkbKeycodeToKeysym(d.d,code,0,n)==sym),None)
        require(level is not None and (not level or shift))
        sequence.append((code,level))
    require(target(d,ui)==focus)
    def event(code,on):require(d.xt.XTestFakeKeyEvent(d.d,code,int(on),0))
    try:
        for code,upper in sequence:
            try:
                if upper:event(shift,True)
                try:event(code,True)
                finally:event(code,False)
            finally:
                if upper:event(shift,False)
    finally:x.XFlush(d.d)

class Actions:
    """A fresh local opt-in is required in addition to the click permission."""
    def __init__(self,session):
        self.s=session
        self.pending=None
        self.last_text=-60
        self.last_input=0
        self.enabled=False

    def clear(self):
        self.enabled=False
        self.pending=None
        if hasattr(self.s.ui,'clear_review'):self.s.ui.clear_review()

    def ready(self):
        s=self.s
        return (self.enabled and s.v61 and s.request.get('requested_control') is True and s.control and s.files is None and s.live and not s.paused
                and not s.ws.closed and s.ui.visible() and s.desktop.unlocked())

    async def reply(self,outcome):
        if self.s.live:await self.s.send(dict(type='input-status',result=outcome))

    async def handle(self,m):
        s=self.s
        now=time.monotonic()
        stamp=s.input_stamp(m.get('seq'),now) if hasattr(s,'input_stamp') else (s.frame_time if type(m.get('seq')) is int and m['seq']==s.seq and s.seq else None)
        if (not self.ready() or self.pending or not s.size or not stamp or
                not 0<=now-stamp<1.1 or now-max(self.last_input,s.last_click)<.12):
            return await self.reply('refused')
        self.last_input=now
        try:
            from desktop import position
            require(s.desktop.capture().size==s.size and time.monotonic()-s.frame_time<1.1)
            if m['type']=='drag':
                path=points(m,m['seq'],now-stamp,s.size,s.ui.bounds(),position)
                require(path)
                drag(s.desktop,path)
            elif m['type']=='navigate':
                require(set(m)=={'type','seq','key'} and type(m['key']) is str and m['key'] in KEYS)
                keyboard(s.desktop,s.ui,target(s.desktop,s.ui),key=m['key'])
            else:
                require(m['type']=='type-request' and set(m)=={'type','seq','text'} and valid_text(m['text']))
                require(now-self.last_text>10)
                focus=target(s.desktop,s.ui)
                require(focus)
                self.last_text=now
                self.pending=(m['text'],focus,now)
                s.ui.review_text(self)
                return await self.reply('review')
            s.last_click=now
            s.frame_time=0
        except (ValueError,OSError):return await self.reply('refused')
        await self.reply('done')

    async def apply(self,expected):
        if not expected or self.pending is not expected:return
        self.pending=None
        s=self.s
        s.ui.clear_review()
        text,focus,stamp=expected
        if not self.ready() or time.monotonic()-stamp>35:return await self.reply('refused')
        try:
            require(s.size and time.monotonic()-s.frame_time<1.1 and s.desktop.capture().size==s.size)
            keyboard(s.desktop,s.ui,focus,text=text)
            s.frame_time=0
        except (ValueError,OSError):return await self.reply('refused')
        await self.reply('typed')
