"""Exercise actual HTTP, WebSocket and application records with temporary identities."""
import asyncio
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from aiohttp import web
import hub

ROOT=Path(__file__).resolve().parent
async def channel():
    state=hub.Hub('http://127.0.0.1:0')
    runner=web.AppRunner(state.app())
    await runner.setup()
    try:
        await web.TCPSite(runner,'127.0.0.1',0).start()
        state.origin=f'http://127.0.0.1:{runner.addresses[0][1]}'
        proc=await asyncio.create_subprocess_exec('node',str(ROOT/'tests'/'channel.test.mjs'),
                            env={**os.environ,'AEGIS_TEST_URL':state.origin})
        try:
            if await asyncio.wait_for(proc.wait(),45):raise SystemExit('Browser protocol tests failed.')
        finally:
            if proc.returncode is None:proc.kill();await proc.wait()
    finally:await runner.cleanup()

def main():
    if not shutil.which('node') or int(subprocess.check_output(['node','-p','process.versions.node.split(".")[0]']))<24:
        raise SystemExit('Use Node.js 24+ for the browser protocol tests.')
    if not __debug__:raise SystemExit('Tests require normal Python assertions.')
    for module in ['bulk','input','print','channel','app','admin','room','sound','library']:
        subprocess.run(['node','--check',str(ROOT/'web'/(module+'.mjs'))],check=True)
    suite=unittest.defaultTestLoader.discover(str(ROOT/'tests'))
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():sys.exit(1)
    subprocess.run(['node',str(ROOT/'tests'/'wide.test.mjs')],check=True)
    asyncio.run(channel())
    print('PASS reference transport and client checks. Native Rust and physical endpoints are separate.')

if __name__=='__main__':main()
