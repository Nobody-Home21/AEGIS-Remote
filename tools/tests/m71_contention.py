"""Fixed-rate synthetic storage pressure, a single disposable file, no service targets."""
import tempfile, time, subprocess, sys, os, pathlib
if len(sys.argv)!=3 or not __debug__:raise SystemExit('Usage: python3 m71_contention.py KIT FLEET_SETUP')
with tempfile.TemporaryFile() as f:
 data=os.urandom(2**20)
 worker=subprocess.Popen([sys.executable,'-Bu',str(pathlib.Path(__file__).with_name('m71_fleet.py')),*sys.argv[1:]],env=dict(os.environ,AEGIS_LOAD_ROUNDS='30',AEGIS_MIXED='1',AEGIS_WRITES='1'))
 start=time.monotonic();n=0
 try:
  while worker.poll() is None:
   if n%64==0:f.seek(0)
   f.write(data);n+=1
   if n%8==0:f.flush();os.fsync(f.fileno())
   time.sleep(max(0,start+n/32-time.monotonic()))
 finally:
  if worker.poll() is None:worker.terminate()
  worker.wait()
 print('Pressure writer MiB',n,'wall seconds',round(time.monotonic()-start,2))
 sys.exit(worker.returncode)
