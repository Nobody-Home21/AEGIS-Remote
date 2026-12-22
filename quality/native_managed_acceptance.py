"""Validate two separate native viewer connections to an isolated, synthetic host."""
import argparse
from pathlib import Path
import shutil
import subprocess

parser = argparse.ArgumentParser()
for name in ['fixture', 'hub', 'assets']:
    parser.add_argument('--' + name, type=Path, required=True)
args = parser.parse_args()
fixture = subprocess.Popen([args.fixture.resolve(), '--managed', '--native'],
                           stdout=subprocess.PIPE, text=True)
root = None
hub = None
try:
    kind, folder, origin = fixture.stdout.readline().split()
    assert kind == 'FIXTURE' and origin.startswith('https://127.0.0.1:')
    import tempfile
    candidate = Path(folder).resolve()
    assert candidate.parent == Path(tempfile.gettempdir()).resolve()
    assert candidate.name.startswith('aegis-synthetic-')
    root = candidate
    hub = subprocess.Popen([args.hub.resolve(), 'serve-web', '-config',
                            root/'server/server.json', '-assets', args.assets.resolve()])
    output, _ = fixture.communicate(timeout=45)
    print(output)
    assert fixture.returncode == 0 and 'PASS managed native' in output
finally:
    if fixture.poll() is None:
        fixture.kill()
        fixture.wait()
    if hub is not None and hub.poll() is None:
        hub.terminate()
        hub.wait(timeout=10)
    if root is not None:
        shutil.rmtree(root)
