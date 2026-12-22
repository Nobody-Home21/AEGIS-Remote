"""Interop test with the actual desktop transport and web module. No real screen or input required."""
import asyncio
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch
import unittest

from PIL import Image
from aiohttp import web
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import desktop
import exchange
import hub

class Surface:
    def __init__(self):
        self.clicks=[]
        self.pictures=0
    def capture(self):
        self.pictures+=1
        return Image.new('RGB',(1200,850),(self.pictures%255,50,150))
    def click(self,*point):self.clicks.append(point)
    def unlocked(self):return True

class UI:
    def __init__(self):self.notes=[]
    def visible(self):return True
    def bounds(self):return 0,0,390,400
    def connected(self,control):assert control
    def pairing(self,keys):self.code=keys.code
    def note(self,who,text):self.notes.append(text)

class FilesUI(UI):
    def shared_text(self,text):self.received=text
    def connected(self,control):assert not control
    def files(self,f,picking):self.last=f
    def stop(self):raise AssertionError('Unexpected transfer interruption')

async def interop(surface,ui,files=False):
    state=hub.Hub('http://127.0.0.1:0')
    runner=web.AppRunner(state.app())
    await runner.setup()
    await web.TCPSite(runner,'127.0.0.1',0).start()
    state.origin=f'http://127.0.0.1:{runner.addresses[0][1]}'
    host=desktop.Client(state.origin)
    await host.start()
    peer=await asyncio.create_subprocess_exec('node',str(Path(__file__).with_name('desktop_peer.mjs')),
                stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE)
    async def read():
        line=await asyncio.wait_for(peer.stdout.readline(),12)
        if not line:raise RuntimeError('Web peer exited before completing interop.')
        return line.decode().strip()
    def send(**kwargs):peer.stdin.write(json.dumps(kwargs).encode()+b'\n')
    live=None
    try:
        me=(await host.call('desk'))['me']
        await host.call('online','PUT')
        send(origin=state.origin,support_id=me['support_id'],files=files)
        path='sessions/'+json.loads(await read())['id']
        s=await host.call(path)
        session=desktop.Session(host,ui,surface,me,s)
        live=asyncio.create_task(session.run())
        while not hasattr(ui,'code'):
            if live.done():live.result()
            await asyncio.sleep(.01)
        send(code=ui.code)
        if files:
            x=session.files
            for _ in range(400):
                if x.current:break
                if live.done():live.result()
                await asyncio.sleep(.01)
            assert x.current.state=='offer' and not x.current.data and not session.control
            assert ui.received=='Manual review only' and session.quality=='low'
            await x.accept(x.current)
            assert await read()=='verified'
            expected=bytes(i%251 for i in range(150013))
            assert x.current.state=='verified' and x.current.data==expected
            await session.pause()
            with tempfile.TemporaryDirectory() as folder:
                dest=Path(folder)/'owned.bin'
                with patch.object(exchange,'choose',return_value=dest):
                    await x.pick('save')
                    assert dest.read_bytes()==expected and x.current is None
                    await x.pick('send')
                assert await read()=='received'
                for _ in range(50):
                    if x.current is None:break
                    await asyncio.sleep(.02)
                assert x.current is None and not surface.clicks
                send(done=True)
                assert await peer.wait()==0
            return
        for _ in range(400):
            if ui.notes and surface.clicks:break
            if live.done():live.result()
            await asyncio.sleep(.01)
        assert ui.notes==['hello from browser'] and len(surface.clicks)==1,(ui.notes,surface.clicks)
        await session.send(dict(type='chat',content='hello from host'))
        assert await read()=='pause'
        update=session.pause()
        assert session.paused and not session.control
        await update
        assert await read()=='resume'
        await session.pause()
        assert await read()=='closed'
        assert await peer.wait()==0
        try:await asyncio.wait_for(live,3)
        except (ValueError,ConnectionError):pass
        assert len(surface.clicks)==1 and not session.live and not session.control
        assert (await host.call(path))['phase']=='revoked'
    finally:
        if live:
            live.cancel();await asyncio.gather(live,return_exceptions=True)
        if peer.returncode is None:
            peer.kill();await peer.wait()
        await host.http.close();await runner.cleanup()

class Interop(unittest.IsolatedAsyncioTestCase):
    async def test_desktop_interop(self):
        await asyncio.wait_for(interop(Surface(),UI()),22)

    async def test_encrypted_desktop_files(self):
        await asyncio.wait_for(interop(Surface(),FilesUI(),True),25)

    async def test_file_permissions_and_integrity(self):
        for name in ['../test',r'C:\temp','a:b','bad\x00','..','', 'a'*121]:
            self.assertFalse(exchange.simple(name))
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'old.txt'
            path.write_bytes(b'original')
            with self.assertRaises(FileExistsError):exchange.save_new(path,b'other')
            self.assertEqual(path.read_bytes(),b'original')
        session=type('S',(),{'live':True,'ui':FilesUI()})()
        x=exchange.Exchange(session)
        bad=exchange.Transfer('a'*32,'test.txt',4,'b'*64,'receiving')
        x.track(bad)
        try:
            with self.assertRaises(ValueError):
                await x.handle(dict(type='bytes',id=bad.id,data=b'test'))
            self.assertNotEqual(bad.state,'verified')
        finally:await x.close()

if __name__=='__main__':unittest.main()
