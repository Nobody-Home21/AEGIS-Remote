"""One attended transfer at a time. All filesystem paths come from local user actions."""
import asyncio
import bulk
from dataclasses import dataclass,field
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys

MAX=16*1024*1024
CHUNK=65536
INVALID=re.compile(r'[\x00-\x1f\x7f/\\:*?"<>|\u202a-\u202e\u2066-\u2069]')

def simple(name):
    return (isinstance(name,str) and not re.search(r'[\ud800-\udfff]',name) and 0<len(name.encode('utf-16-le'))<=240 and
            not INVALID.search(name) and bool(name.strip('. ')) and not name.endswith((' ','.')) and
            not re.match(r'(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)',name))

def read_local(path):
    if not simple(path.name) or path.is_symlink() or not path.is_file():
        raise ValueError('Choose a regular file with a simple name.')
    with path.open('rb') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 1<=info.st_size<=MAX:
            raise ValueError('Choose a file between 1 byte and 16 MB.')
        data=stream.read(MAX+1)
        if len(data)!=info.st_size:
            raise ValueError('File changed while being read.')
    return data

def save_new(path,data):
    if not simple(path.name) or not 1<=len(data)<=MAX:
        raise ValueError('Choose a new filename.')
    # Never overwrite an existing file or follow a link at the destination.
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0),0o600)
    try:
        with os.fdopen(fd,'wb') as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
    except OSError:
        raise OSError('Write failed. Inspect the incomplete destination file.') from None

async def choose(mode):
    args=[sys.executable]
    if getattr(sys,'frozen',False):
        args.append('_local_picker')
    else:
        args.extend(['-I','-B','-S',str(Path(__file__).with_name('local_picker.py'))])
    options={'creationflags':subprocess.CREATE_NO_WINDOW} if os.name=='nt' else {}
    process=await asyncio.create_subprocess_exec(*args,mode,stdout=asyncio.subprocess.PIPE,**options)
    try:
        output,_=await asyncio.wait_for(process.communicate(),100)
        if process.returncode:raise ValueError('Cannot open the local file chooser.')
        if not output:return None
        path=Path(output.decode('utf8'))
        if not path.is_absolute():raise ValueError('Invalid destination.')
        return path
    finally:
        if process.returncode is None:
            try:process.kill()
            except ProcessLookupError:pass
            await process.wait()

@dataclass
class Transfer:
    id:str
    name:str
    size:int
    digest:str
    state:str
    data:bytearray=field(default_factory=bytearray)

class Exchange:
    def __init__(self,session):
        self.session=session
        self.current=None
        self.timer=None
        self.tasks=set()
        self.picking=False

    def redraw(self):
        if self.session.live:
            self.session.ui.files(self.current,self.picking)

    def finish(self,notice='',discard=False):
        if isinstance(self.current,bulk.Large):self.current.close(discard)
        if self.timer:self.timer.cancel()
        self.timer=None
        self.current=None
        if self.session.live and notice:self.session.ui.note('AEGIS',notice)
        self.redraw()

    def launch(self,work):
        async def run():
            try:await work()
            except Exception:
                if self.session.live:self.session.ui.stop()
        task=asyncio.create_task(run())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    def track(self,f):
        self.current=f
        self.timer=asyncio.get_running_loop().call_later(120,self.expire,f)
        self.redraw()

    def expire(self,f):
        if self.current is f and self.session.live:
            self.launch(lambda:self.cancel(f,'Transfer expired.'))

    async def close(self):
        if isinstance(self.current,bulk.Large):self.current.close()
        if self.timer:self.timer.cancel()
        self.current=None
        for task in list(self.tasks):task.cancel()
        await asyncio.gather(*self.tasks,return_exceptions=True)

    async def cancel(self,f,notice='Transfer cancelled.',discard=False):
        if self.current is not f:return
        self.finish(notice,discard)
        if f.state!='verified':
            await self.session.send(dict(type='reject' if f.state=='offer' else 'abort',id=f.id))

    async def accept(self,f):
        if self.current is not f or f.state!='offer' or not self.session.live:return
        if isinstance(f,bulk.Large):
            await f.guarded(self,lambda:f.begin(self))
            return
        f.state='receiving'
        self.redraw()
        await self.session.send(dict(type='accept',id=f.id))

    async def pick(self,mode):
        f=self.current
        if self.picking or not self.session.live or not self.session.paused:return
        if mode=='send' and f is not None:return
        if mode=='save' and (f is None or f.state!='verified'):return
        self.picking=True
        self.redraw()
        try:
            path=await choose(mode)
            if (not path or not self.session.live or not self.session.paused or self.current is not f
                    or not self.session.ui.visible() or not self.session.desktop.unlocked()):return
            if mode=='save':
                if isinstance(f,bulk.Large):
                    if not simple(path.name):raise ValueError('Choose a simple filename.')
                    await asyncio.to_thread(bulk.save_verified,f,path)
                else:await asyncio.to_thread(save_new,path,f.data)
                if self.session.live and self.current is f:self.finish('Saved a new copy. Check it before opening.',True)
            else:
                size=bulk.regular(path).st_size
                if size>MAX and getattr(self.session,'v61',False):
                    if size>bulk.LIMIT or not simple(path.name):raise ValueError('Choose a simple filename up to 4 GiB.')
                    large=bulk.Large(path.name,size,'index',source=path)
                    self.track(large)
                    self.launch(lambda:large.guarded(self,lambda:large.prepare(self)))
                    return
                data=await asyncio.to_thread(read_local,path)
                if not self.session.live or not self.session.paused or self.current is not None:return
                await self.offer(path.name,data)
        except (OSError,ValueError,TimeoutError) as error:
            if self.session.live:
                msg=str(error) if isinstance(error,ValueError) else 'The file operation failed. Choose a new local path.'
                self.session.ui.note('AEGIS',msg)
        finally:
            self.picking=False
            self.redraw()

    async def offer(self,name,data):
        if self.current or not simple(name) or not 1<=len(data)<=MAX:raise ValueError('Invalid file offer.')
        f=Transfer(secrets.token_hex(16),name,len(data),hashlib.sha256(data).hexdigest(),'offered',bytearray(data))
        self.track(f)
        await self.session.send(dict(type='offer',id=f.id,name=name,size=f.size,digest=f.digest))

    async def transmit(self,f):
        for offset in range(0,f.size,CHUNK):
            if self.current is not f or not self.session.live:return
            part=f.data[offset:offset+CHUNK]
            if offset+len(part)==f.size:f.state='sent'
            await self.session.send(b'\x03'+bytes.fromhex(f.id)+part)
            await asyncio.sleep(.008)

    async def handle(self,m):
        kind=m['type']
        key=m.get('id')
        if not isinstance(key,str) or not re.fullmatch(r'[0-9a-f]{32}',key):raise ValueError('Invalid file ID.')
        f=self.current
        if kind=='bulk-offer':
            n=m.get('size')
            tag=m.get('digest')
            if (not getattr(self.session,'v61',False) or f or self.picking or type(n) is not int
                or not MAX<n<=bulk.LIMIT or not simple(m.get('name')) or type(tag) is not str
                or not re.fullmatch('[0-9a-f]{64}',tag)):
                await self.session.send(dict(type='reject',id=key))
                return
            try:
                bulk.cleanup()
                path=bulk.checkpoint(self.session.request,tag,n)
                self.track(bulk.Large(m['name'],n,'offer',id=key,digest=tag,path=path,offset=bulk.inspect(path,n)))
            except (OSError,ValueError,KeyError):
                await self.session.send(dict(type='reject',id=key))
            return
        if kind=='offer':
            n=m.get('size')
            digest=m.get('digest')
            if ('printPages' in m or f or self.picking or type(n) is not int or not 1<=n<=MAX or not simple(m.get('name'))
                    or not isinstance(digest,str) or not re.fullmatch(r'[0-9a-f]{64}',digest)):
                await self.session.send(dict(type='reject',id=key))
                return
            self.track(Transfer(key,m['name'],n,digest,'offer'))
            return
        if not f or key!=f.id:return
        if kind in ('reject','abort'):
            if f.state!='verified':self.finish('Transfer declined or cancelled.')
            return
        if isinstance(f,bulk.Large) and kind!='received':
            await f.guarded(self,lambda:f.dispatch(self,m))
            return
        if kind=='accept' and f.state=='offered':
            f.state='sending'
            self.redraw()
            self.launch(lambda:self.transmit(f))
            return
        if kind=='received' and f.state=='sent':
            self.finish('The other device verified the file.')
            return
        if kind!='bytes' or f.state!='receiving':raise ValueError('Unexpected file record.')
        data=m.get('data')
        if not isinstance(data,bytes) or not 1<=len(data)<=CHUNK or len(f.data)+len(data)>f.size:
            raise ValueError('Invalid transfer length.')
        f.data.extend(data)
        if len(f.data)==f.size:
            if hashlib.sha256(f.data).hexdigest()!=f.digest:raise ValueError('File verification failed.')
            f.state='verified'
            self.timer.cancel()
            self.redraw()
            await self.session.send(dict(type='received',id=f.id))
