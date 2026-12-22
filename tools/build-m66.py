"""Run the M66 source and native checks, without publishing or signing."""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--all', action='store_true', help='Add the full workspace, WASM, lint and relay checks.')
args = parser.parse_args()
check = [sys.executable, '-B', str(root / 'tools' / 'verify_m66.py')]
subprocess.run(check, cwd=root, check=True)
if not all(shutil.which(v) for v in ['cargo', 'rustc']):
    print('Native build blocked. Install the Rust toolchain with Cargo.', file=sys.stderr)
    sys.exit(20)
commands = [
    'test --locked -p aegis-hub --all-targets',
    'build --release --locked -p aegis-hub --bins',
    'test --locked -p aegis-hub --features attended-assist --all-targets',
    'build --release --locked -p aegis-hub --features attended-assist --bin aegis-hub --bin aegis-link',
]
if args.all:
    commands.extend([
        'test --locked --workspace --all-targets --no-fail-fast',
        'build --locked --release --workspace --bins --target-dir target/m66-workspace',
        'test --locked -p aegis-hub --features experimental-managed-relay --all-targets',
        'check --locked -p aegis-web -p aegis-browser-session --target wasm32-unknown-unknown --all-targets',
        'clippy --locked -p aegis-web -p aegis-browser-session --target wasm32-unknown-unknown --all-targets -- -D warnings',
        'build --locked --release -p aegis-web -p aegis-browser-session --target wasm32-unknown-unknown',
        'clippy --locked --workspace --all-targets -- -D warnings',
        'clippy --locked -p aegis-hub --features attended-assist --all-targets -- -D warnings',
        'clippy --locked -p aegis-hub --features experimental-managed-relay --all-targets -- -D warnings',
        'fmt --all -- --check',
    ])
failures = []
for line in commands:
    print('cargo', line, flush=True)
    if subprocess.run(['cargo', *line.split()], cwd=root).returncode:
        failures.append(line)
subprocess.run(check, cwd=root, check=True)
if failures:
    print('Native checks failed', *failures, sep='\n', file=sys.stderr)
    sys.exit(1)
print('Native checks completed. Production approval is separate.')
