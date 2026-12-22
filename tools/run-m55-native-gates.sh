#!/usr/bin/env bash
# Strict executable M55 Rust acceptance. No build tool -> BLOCKED, not PASS.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"
for binary in cargo rustc rustfmt clippy-driver python3; do
    if ! command -v "$binary" >/dev/null 2>&1; then
        printf 'M55 BLOCKED: missing native toolchain component: %s\n' "$binary" >&2
        exit 20
    fi
done
if [[ ! -f Cargo.lock ]]; then
    echo 'M55 BLOCKED: Cargo.lock missing' >&2
    exit 21
fi
python3 -B tools/m55_release_gate.py --root .
python3 -B -m pytest -q -p no:cacheprovider quality/tests/test_m55_native_attended_handoff.py
cargo fmt --all -- --check
cargo test --locked -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
cargo test --locked -p aegis-hub --all-targets --features experimental-managed-relay
cargo clippy --locked -p aegis-hub --all-targets --features experimental-managed-relay -- -D warnings
cargo test --locked -p aegis-attended --all-targets
cargo clippy --locked -p aegis-attended --all-targets -- -D warnings
cargo build --locked --release -p aegis-hub --bin aegis-hub --bin aegis-link --features experimental-managed-relay
cargo build --locked --release -p aegis-attended --bin aegis-attended-lab
cargo check --locked -p aegis-ui -p aegis-service --all-targets
# Success is not proof of two-machine E2EE or commercial authorization.
echo 'M55 native gates PASSED on this machine; Windows two-device E2EE STILL UNVERIFIED; PRODUCTION NO-GO'
