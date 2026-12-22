"""Enumerate physical desktop regions. The local user picks one before approving."""
from dataclasses import dataclass
import ctypes as ct
from ctypes import wintypes
import re
import subprocess
import sys

@dataclass(frozen=True)
class Region:
    name:str
    x:int
    y:int
    width:int
    height:int
    primary:bool
    @property
    def bbox(self):
        return self.x,self.y,self.x+self.width,self.y+self.height
    @property
    def label(self):
        area=f'{self.width} × {self.height}'
        return f'{self.name}   ·   {area}'+('   ·   Primary' if self.primary else '')

def parse_xrandr(text):
    rows=[]
    for line in text.splitlines()[1:]:
        found=re.fullmatch(r'\s*\d+:\s+([+*]*)(\S+)\s+(\d+)(?:/\d+)?x(\d+)(?:/\d+)?([+-]\d+)([+-]\d+)(?:\s+.*)?',line)
        if not found:raise ValueError('Cannot read the active X11 display regions.')
        flags,name,w,h,x,y=found.groups()
        rows.append(Region(name[:28],int(x),int(y),int(w),int(h),'*' in flags))
    return rows

def windows():
    user=ct.windll.user32
    class Info(ct.Structure):
        _fields_=[('size',wintypes.DWORD),('bounds',wintypes.RECT),('work',wintypes.RECT),
                  ('flags',wintypes.DWORD),('device',ct.c_wchar*32)]
    get=user.GetMonitorInfoW
    get.argtypes=[ct.c_void_p,ct.POINTER(Info)]
    rows=[]
    @ct.WINFUNCTYPE(wintypes.BOOL,ct.c_void_p,ct.c_void_p,ct.POINTER(wintypes.RECT),ct.c_ssize_t)
    def collect(monitor,dc,rect,data):
        info=Info()
        info.size=ct.sizeof(info)
        if not get(monitor,ct.byref(info)):return False
        r=info.bounds
        rows.append(Region(info.device.rsplit('\\',1)[-1],r.left,r.top,
                           r.right-r.left,r.bottom-r.top,bool(info.flags&1)))
        return True
    if not user.EnumDisplayMonitors(None,None,collect,0):
        raise ValueError('Windows could not identify the active displays.')
    return rows

def enumerate_regions():
    if sys.platform=='win32':
        regions=windows()
    else:
        try:
            reply=subprocess.run(['/usr/bin/xrandr','--listactivemonitors'],timeout=1,check=True,
                                 capture_output=True,text=True)
            regions=parse_xrandr(reply.stdout)
        except (OSError,subprocess.SubprocessError) as exc:
            raise ValueError('Install xrandr to select an X11 monitor. Browser sharing is also available.') from exc
    if not regions or len(regions)>32 or any(not 1<=r.width<=16384 or not 1<=r.height<=16384 or
                                           r.width*r.height>40000000 for r in regions):
        raise ValueError('No supported physical display found.')
    return sorted(regions,key=lambda r:(not r.primary,r.x,r.y,r.name))
