#!/usr/bin/env bash
# Read-only Linux x86-64 toolchain preflight for the private Hub/Web server kit.
set -euo pipefail
# wsl.exe --exec bash does not start an interactive/login shell. Rustup's
# per-user cargo bin directory must be on PATH here and in both build parents.
export PATH="$HOME/.cargo/bin:$PATH"
if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
  echo 'ERROR: Linux server kit requires Linux x86-64 (native, VM, or WSL2).' >&2
  exit 2
fi
missing=0
for exe in cargo rustc rustup cmake make perl python3 musl-gcc readelf sha256sum wasm-bindgen tar; do
  if ! command -v "$exe" >/dev/null 2>&1; then
    echo "ERROR: Missing Linux build prerequisite: $exe" >&2
    missing=1
  fi
done
if [[ $missing -ne 0 ]]; then
  echo 'REMEDIATION: From Windows run Setup-Linux.cmd -LinuxDistro Debian' >&2
  echo 'Debian 12 may require explicit -AllowUpstreamRustup after approval.' >&2
  echo 'The Windows Rust installation does not install the Linux toolchain.' >&2
  exit 2
fi
if ! python3 -c 'import tomllib' >/dev/null 2>&1; then
  echo 'ERROR: Python 3.11 or later is required for Cargo.lock TOML parsing.' >&2
  exit 2
fi
for target in x86_64-unknown-linux-musl wasm32-unknown-unknown; do
  if ! rustup target list --installed | grep -Fxq "$target"; then
    echo "ERROR: Rust target $target not installed. Run: rustup target add $target" >&2
    exit 2
  fi
done
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
required=$(python3 - "$repo/Cargo.lock" <<'PY'
import sys, tomllib
with open(sys.argv[1], 'rb') as stream:
    lock = tomllib.load(stream)
versions = [p['version'] for p in lock['package'] if p['name'] == 'wasm-bindgen']
if len(versions) != 1:
    raise SystemExit('ERROR: Expected one wasm-bindgen version in Cargo.lock')
print(versions[0])
PY
)
installed=$(wasm-bindgen --version)
if [[ "$installed" != "wasm-bindgen $required" ]]; then
  echo "ERROR: wasm-bindgen CLI must be $required (found: $installed)." >&2
  echo "Run: cargo install wasm-bindgen-cli --version $required --locked" >&2
  exit 2
fi
printf 'LINUX BUILD PREFLIGHT PASS: Linux x86-64; native musl + WASM targets; wasm-bindgen %s; %s\n' "$required" "$(rustc --version)"
