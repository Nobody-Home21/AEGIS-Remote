#!/usr/bin/env bash
# Native M54 verification: refusal is an explicit failure, never a fallback pass.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"
for command in cargo rustc rustfmt clippy-driver python3; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "BLOCKED: native toolchain executable not found: $command" >&2
        exit 20
    fi
done
if [[ ! -f Cargo.lock ]]; then
    echo 'BLOCKED: Cargo.lock missing; locked reproducible build unavailable' >&2
    exit 21
fi
python3 -B tools/m54_release_gate.py --root .
python3 -B -m pytest -q -p no:cacheprovider quality/tests/test_m54_attended_workflows.py
cargo fmt --all -- --check
cargo test --locked -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
cargo test --locked -p aegis-hub --all-targets --features experimental-managed-relay
cargo clippy --locked -p aegis-hub --all-targets --features experimental-managed-relay -- -D warnings
cargo check --locked -p aegis-ui -p aegis-service --all-targets
# Even a successful native compile cannot certify E2EE Windows desktop control.
echo 'M54 native Rust gates passed locally. Commercial deployment remains NO-GO.'
