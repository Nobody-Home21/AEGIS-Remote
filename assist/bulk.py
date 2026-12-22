"""Large attended transfers. No peer-supplied string is used as a local path."""
from __future__ import annotations
import asyncio
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from dataclasses import dataclass, field

BLOCK = 1048576
LIMIT = 4096 * BLOCK
SMALL = 16 * BLOCK
WINDOW = 65536
TTL = 86400

def require(condition):
    if not condition:
        raise ValueError("The file or transfer state changed.")

def digest(b):
    return hashlib.sha256(b).digest()

def proof(tags):
    return digest(b"".join(tags)).hex() if tags else ""

def regular(path):
    info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and not getattr(info,"st_file_attributes",0)&0x400)
    return info

def source_part(f,offset):
    info=regular(f.source)
    require(info.st_size==f.size)
    with f.source.open("rb") as source:
        require(os.path.samestat(info,os.fstat(source.fileno())))
        source.seek(offset)
        buf=source.read(BLOCK)
    require(len(buf)==min(f.size-offset,BLOCK))
    return buf

def cache():
    base = Path(os.environ['LOCALAPPDATA']) if os.name=='nt' else Path.home()/'.local'/'share'
    root=base/'AEGIS-Assist-61-parts'
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    info=root.lstat()
    require(stat.S_ISDIR(info.st_mode) and not getattr(info,'st_file_attributes',0)&0x400)
    if os.name!='nt':
        require(info.st_uid==os.getuid() and info.st_mode & 0o077 == 0)
    return root

def cleanup(all_parts=False):
    n=0
    for file in cache().iterdir():
        if not re.fullmatch(r'[a-f0-9]{64}\.part',file.name):continue
        info=regular(file)
        if all_parts or info.st_mtime<time.time()-TTL:
            file.unlink()
            n+=1
    return n

def checkpoint(s,tag,n):
    root=cache()
    key=json.dumps([s['tenant'],s['host_key'],s['technician_key'],tag,n]).encode()
    return root/(digest(key).hex()+'.part')

def inspect(path,size):
    if not path.exists():return 0
    info=regular(path)
    require(info.st_nlink==1 and info.st_size<=size)
    return info.st_size if info.st_size==size else (info.st_size//BLOCK)*BLOCK

def open_partial(f):
    path=f.path
    info=regular(path) if path.exists() else None
    flags=os.O_RDWR|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)
    if info is None: flags|=os.O_CREAT|os.O_EXCL
    fd=os.open(path,flags,0o600)
    try:
        current=os.fstat(fd)
        require(current.st_nlink==1 and stat.S_ISREG(current.st_mode) and (info is None or os.path.samestat(info,current)))
        if os.name=='nt':
            import msvcrt
            msvcrt.locking(fd,msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            require(current.st_uid==os.getuid() and current.st_mode & 0o077 == 0)
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(inspect(path,f.size)==f.offset)
        os.ftruncate(fd,f.offset)
        return os.fdopen(fd,'r+b',buffering=0)
    except BaseException:
        os.close(fd)
        raise

def write_block(f,data):
    require(f.stream.seek(0,2)==f.offset and f.offset+len(data)<=f.size)
    require(f.stream.write(data)==len(data))
    os.fsync(f.stream.fileno())

def read_block(f,i):
    f.stream.seek(i*BLOCK)
    data=f.stream.read(BLOCK)
    require(len(data)==min(BLOCK,f.size-i*BLOCK))
    return data

def save_verified(f,path):
    # Keep verified partials until the selected destination has been flushed.
    # A local save may finish after the session closes. Keep a duplicate
    # descriptor and verify every byte again before reporting success.
    stream=f.stream
    require(stream is not None and not stream.closed)
    with os.fdopen(os.dup(stream.fileno()),"rb") as source:
        source.seek(0)
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_BINARY",0),0o600)
        created=os.fstat(fd)
        try:
            with os.fdopen(fd,"wb") as out:
                for tag in f.tags:
                    data=source.read(BLOCK)
                    require(digest(data)==tag)
                    require(out.write(data)==len(data))
                require(out.tell()==f.size and not source.read(1) and proof(f.tags)==f.digest)
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            try:
                if os.path.samestat(created,os.lstat(path)):os.unlink(path)
            except OSError:pass
            raise

@dataclass
class Large:
    name: str
    size: int
    state: str
    id: str=field(default_factory=lambda:secrets.token_hex(16))
    digest: str=''
    tags: list=field(default_factory=list)
    source: Path|None=None
    path: Path|None=None
    stream: object=None
    offset: int=0
    buf: bytearray=field(default_factory=bytearray)
    last: float=0

    def close(self,discard=False):
        if self.stream:
            self.stream.close()
            self.stream=None
        if discard and self.path:
            try:self.path.unlink(missing_ok=True)
            except OSError:pass

    def active(self,x):
        return x.current is self and x.session.live

    def update(self,x,force=False):
        if not self.active(x):return
        if x.timer:x.timer.cancel()
        x.timer=asyncio.get_running_loop().call_later(120,x.expire,self)
        if force or time.monotonic()-self.last>.25:
            self.last=time.monotonic()
            x.redraw()

    async def guarded(self,x,work):
        try: await work()
        except (ValueError,OSError,KeyError):
            if self.active(x):
                await x.cancel(self,'File validation or disk operation failed. Check disk space and retry.')

    async def prepare(self,x):
        for offset in range(0,self.size,BLOCK):
            if not self.active(x):return
            data=await asyncio.to_thread(source_part,self,offset)
            self.tags.append(digest(data))
            self.offset+=len(data)
            self.update(x)
        if not self.active(x):return
        self.digest=proof(self.tags)
        self.offset=0
        self.state='offered'
        self.update(x,True)
        await x.session.send(dict(type='bulk-offer',id=self.id,name=self.name,size=self.size,digest=self.digest))

    async def begin(self,x):
        self.state='checking'
        self.update(x,True)
        self.stream=open_partial(self)
        for i in range((self.offset+BLOCK-1)//BLOCK):
            if not self.active(x):return
            self.tags.append(digest(read_block(self,i)))
            self.update(x)
            await asyncio.sleep(0)
        if not self.active(x):return
        self.state='receiving'
        self.update(x,True)
        await x.session.send(dict(type='bulk-ack',id=self.id,offset=self.offset,proof=proof(self.tags)))
        if self.offset==self.size:await self.complete(x)

    async def complete(self,x):
        if not self.active(x):return
        require(proof(self.tags)==self.digest)
        self.state='verified'
        if x.timer:x.timer.cancel()
        x.redraw()
        await x.session.send(dict(type='received',id=self.id))

    async def dispatch(self,x,m):
        if m['type']=='bulk-ack':
            n=m.get('offset')
            require(self.source and self.state in ('offered','ack') and type(n) is int and 0<=n<=self.size and (n==self.size or n%BLOCK==0))
            i=(n+BLOCK-1)//BLOCK
            if self.state=='ack':
                require(n==self.offset and i>0 and m.get('proof')==self.tags[i-1].hex())
            else:
                require(m.get('proof')==proof(self.tags[:i]))
            self.offset=n
            self.state='sending' if n<self.size else 'sent'
            self.update(x)
            if n==self.size:return
            data=await asyncio.to_thread(source_part,self,n)
            require(digest(data)==self.tags[i])
            for pos in range(0,len(data),WINDOW):
                if not self.active(x):return
                await x.session.send(b'\x03'+bytes.fromhex(self.id)+data[pos:pos+WINDOW])
                await asyncio.sleep(0)
            self.offset+=len(data)
            self.state='ack'
            return
        require(m['type']=='bytes' and self.state=='receiving')
        part=m.get('data')
        require(type(part) is bytes and 0<len(part)==min(WINDOW,self.size-self.offset-len(self.buf)))
        self.buf.extend(part)
        if len(self.buf)<BLOCK and self.offset+len(self.buf)<self.size:return
        block=bytes(self.buf)
        self.buf.clear()
        tag=digest(block)
        write_block(self,block)
        self.tags.append(tag)
        self.offset+=len(block)
        self.update(x)
        await x.session.send(dict(type='bulk-ack',id=self.id,offset=self.offset,proof=tag.hex()))
        if self.offset==self.size:await self.complete(x)
