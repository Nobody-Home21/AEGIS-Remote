#!/usr/bin/env bash
# Engineering-only. Passing this script never grants production approval.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1 || ! command -v rustfmt >/dev/null 2>&1; then
  echo 'M56 NATIVE GATE BLOCKED: cargo, rustc, and rustfmt are required.' >&2
  exit 20
fi
python3 -B tools/m56_release_gate.py --root .
cargo fmt --all -- --check
cargo test --locked -p aegis-hub -p aegis-attended -p aegis-ui -p aegis-session --all-targets
cargo clippy --locked -p aegis-hub -p aegis-attended -p aegis-ui -p aegis-session --all-targets -- -D warnings
cargo test --locked -p aegis-hub --all-targets --features experimental-managed-relay
cargo clippy --locked -p aegis-hub --all-targets --features experimental-managed-relay -- -D warnings
cargo build --locked --release -p aegis-hub --bin aegis-hub --bin aegis-link --features experimental-managed-relay
cargo build --locked --release -p aegis-attended --bin aegis-attended-lab
cargo build --locked --release -p aegis-ui --bin aegis-viewer-lab
python3 -B tools/m56_release_gate.py --root .
set +e
python3 -B tools/m56_release_gate.py --root . --require-production
result=$?
set -e
if [ "$result" -ne 3 ]; then echo 'M56 negative production gate FAILED' >&2; exit 9; fi
echo 'M56 NATIVE SOURCE AND RUST BUILD GATES PASS; DEPLOYMENT STILL NO-GO'
