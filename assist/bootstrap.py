"""Set up an isolated environment for the source release. No system Python changes."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import venv

def main():
    here=Path(__file__).resolve().parent
    if sys.version_info<(3,11):raise SystemExit('AEGIS Assist requires Python 3.11 or newer. Python 3.12 is recommended.')
    version=f'{sys.version_info.major}.{sys.version_info.minor}'
    requirements=here/'requirements.txt'
    tag=hashlib.sha256(requirements.read_bytes()).hexdigest()[:12]
    base=Path(os.environ.get('LOCALAPPDATA',Path.home())) if os.name=='nt' else Path(os.environ.get('XDG_DATA_HOME',Path.home()/'.local'/'share'))
    target=base/'AEGIS-Assist'/'environments'/f'm66-{version}-{tag}'
    python=target/('Scripts/python.exe' if os.name=='nt' else 'bin/python')
    ready=target/'.installed'
    ok=python.is_file() and ready.is_file()
    if not ok:
        print('Preparing AEGIS Assist in your user profile. Initial setup uses pip.',flush=True)
        venv.EnvBuilder(with_pip=True).create(str(target))
        subprocess.run([str(python),'-I','-m','pip','install','--only-binary=:all:','--disable-pip-version-check','-r',str(requirements)],check=True)
        subprocess.run([str(python),'-I','-m','pip','check'],check=True)
        ready.write_text(tag)
    args=[str(python),'-B','-E','-s',str(here/'application.py'),*sys.argv[1:]]
    if os.name=='nt':
        try:return subprocess.call(args)
        except KeyboardInterrupt:return 0
    os.execv(args[0],args)

if __name__=='__main__':
    try:sys.exit(main())
    except subprocess.CalledProcessError as error:sys.exit(error.returncode)
    except OSError as error:sys.exit(str(error))
