"""Synthetic path for the local browser fixture only. No TLS termination or outside routing.
The configured stall probability applies to 64 KiB reads, not IP packets."""
import asyncio, contextlib, os, random, threading
from urllib.parse import urlsplit

@contextlib.contextmanager
def browser_path(url):
    profile=os.getenv('AEGIS_LINK_PROFILE','direct')
    if profile=='direct':
        yield []
        return
    delay,mbps,prob={'metro':(0.006,250,0),'regional':(.030,60,0),'stalls':(.030,60,.01)}[profile]
    target=urlsplit(url)
    if target.hostname!='127.0.0.1' or target.scheme!='https' or not target.port:
        raise ValueError('Only a disposable loopback Hub can be used')
    event=threading.Event()
    stats=[0,0,0,0];services=[]
    async def relay(reader,writer,index):
        q=asyncio.Queue(32)
        rng=random.Random(7181+stats[2]*2+index)
        async def collect():
            due=0
            while data:=await reader.read(65536):
                due=max(due,asyncio.get_running_loop().time()+delay)+len(data)*8/(mbps*1e6)
                if rng.random()<prob:
                    stats[3]+=1;due+=delay*2
                await q.put((due,data))
            await q.put(None)
        producer=asyncio.create_task(collect())
        try:
            while pair:=await q.get():
                due,data=pair
                await asyncio.sleep(max(0,due-asyncio.get_running_loop().time()))
                writer.write(data);await writer.drain();stats[index]+=len(data)
        finally:
            producer.cancel()
            await asyncio.gather(producer,return_exceptions=True)
            writer.close()
    async def path(reader,writer):
        remote=None
        try:
            head=await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),8)
            if head.split(b'\r\n',1)[0]!=f'CONNECT 127.0.0.1:{target.port} HTTP/1.1'.encode():
                writer.write(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
                await writer.drain()
                return
            rx,remote=await asyncio.open_connection('127.0.0.1',target.port)
            stats[2]+=1
            writer.write(b'HTTP/1.1 200 Connection established\r\n\r\n');await writer.drain()
            await asyncio.gather(relay(reader,remote,0),relay(rx,writer,1),return_exceptions=True)
        except (OSError,TimeoutError,asyncio.IncompleteReadError,asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()
            if remote:remote.close()
    async def serve():
        async with await asyncio.start_server(path,'127.0.0.1',0) as server:
            stop=asyncio.Event()
            services.extend([asyncio.get_running_loop(),stop,server.sockets[0].getsockname()[1]])
            event.set()
            await stop.wait()
    worker=threading.Thread(target=asyncio.run,args=(serve(),),daemon=True)
    worker.start()
    if not event.wait(5):raise RuntimeError('No fixture listener')
    try:
        yield [f'--proxy-server=http://127.0.0.1:{services[2]}','--proxy-bypass-list=<-loopback>']
        if min(stats[:3])<=0: raise RuntimeError('Test traffic bypassed the synthetic link')
        if os.getenv('AEGIS_TEST_FIVE_GB') and max(stats[:2])<5000000000: raise RuntimeError('Transfer missed test link')
    finally:
        services[0].call_soon_threadsafe(services[1].set);worker.join(5)
        print('Path',profile,'nominal RTT ms',int(2000*delay),'Mbps per tunnel',mbps,'TLS sent/received bytes, connections, injected stalls',stats)
