#!/usr/bin/env bash
# Build the Debian/Ubuntu x64 private Hub + pinned Web Client kit.
# All work is performed in a native Linux filesystem and only a complete,
# content-checked kit is moved into the caller's new output path.
set -euo pipefail
# WSL invokes Bash without login/profile scripts; honor the user's rustup install.
export PATH="$HOME/.cargo/bin:$PATH"
if [[ $# -ne 1 || "$1" != /* || -e "$1" || -L "$1" ]]; then
  echo 'ERROR: Supply one NEW absolute Linux output directory.' >&2
  exit 2
fi
output=$1
parent=$(dirname -- "$output")
if [[ ! -d "$parent" || -L "$parent" ]]; then
  echo 'ERROR: Output parent must be an existing regular directory.' >&2
  exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
bash "$root/deploy/web-linux/preflight.sh"
cd -- "$root"
python3 -B tools/verify_linux_source.py --root "$root"
# Build checked-out source only. Never reuse stale native or WASM artifacts from
# another platform, or a mismatched wasm-bindgen/Hub asset pair.
umask 077
stage=$(mktemp -d -- "${output}.pending.XXXXXXXX")
finished=0
cleanup() {
  if [[ $finished -ne 1 && -d "$stage" ]]; then
    rm -rf -- "$stage"
  fi
}
trap cleanup EXIT
mkdir -p -- "$stage/web" "$stage/bin"
export CARGO_TARGET_DIR="$root/target"
export CC_x86_64_unknown_linux_musl=musl-gcc
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc
printf '%s\n' '[1/7] Rustfmt and native Hub unit/integration tests'
cargo fmt --all -- --check
cargo test --locked -p aegis-hub --all-targets
printf '%s\n' '[2/7] Strict Linux MUSL Clippy, including Hub test targets'
cargo clippy --locked -p aegis-hub --all-targets --target x86_64-unknown-linux-musl -- -D warnings
printf '%s\n' '[3/7] Strict browser codec WASM Clippy'
cargo clippy --locked -p aegis-browser-session --all-targets --target wasm32-unknown-unknown -- -D warnings
printf '%s\n' '[4/7] Compile and bind WASM codec'
CARGO_PROFILE_RELEASE_STRIP=none cargo build --locked --release -p aegis-browser-session --target wasm32-unknown-unknown
wasm-bindgen --target web --no-typescript --out-name codec --out-dir "$stage/web" \
  "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/aegis_browser_session.wasm"
[[ -s "$stage/web/codec.js" && -s "$stage/web/codec_bg.wasm" ]] || {
  echo 'ERROR: Browser codec outputs are missing.' >&2; exit 1;
}
export AEGIS_CODEC_JS_SHA256
AEGIS_CODEC_JS_SHA256=$(sha256sum "$stage/web/codec.js" | cut -d ' ' -f1)
export AEGIS_CODEC_WASM_SHA256
AEGIS_CODEC_WASM_SHA256=$(sha256sum "$stage/web/codec_bg.wasm" | cut -d ' ' -f1)
printf '%s\n' '[5/7] Compile both x86-64 musl Linux native executables with pinned browser hashes'
cargo build --locked -p aegis-hub --release --target x86_64-unknown-linux-musl \
  --bin aegis-hub --bin aegis-link
for name in aegis-hub aegis-link; do
  exe="$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/$name"
  [[ -s "$exe" ]] || { echo "ERROR: Missing Linux executable: $name" >&2; exit 1; }
  cp -- "$exe" "$stage/bin/$name"
  if ! readelf -h "$stage/bin/$name" | grep -Eq 'Machine:.*Advanced Micro Devices X86-64'; then
    echo "ERROR: Incorrect Linux executable architecture: $name" >&2; exit 1
  fi
  if readelf -l "$stage/bin/$name" | grep -Eq 'INTERP|Requesting program interpreter'; then
    echo "ERROR: $name unexpectedly needs a dynamic executable interpreter (not static musl)." >&2; exit 1
  fi
done
printf '%s\n' '[6/7] Assemble private Linux deployment kit and hardening evidence'
cp -- deploy/web-linux/{provision.py,install.py,install.sh,provision.sh,check.sh,disable.sh,upgrade.sh,upgrade.py,aegis-web.service,AEGIS-Deploy.sh,README.md} "$stage/"
cp -- docs/M38-HF6-FRESH-SERVER-DEPLOYMENT.md "$stage/DEPLOYMENT.md"
cp -- docs/M38-HF7-NATIVE-EXEC-PREFLIGHT.md "$stage/EXECUTION_PREFLIGHT.md"
cp -- docs/M43-NATIVE-MANAGED-ENROLLMENT.md "$stage/MANAGED_ENROLLMENT.md"
cp -- docs/M36-ACCESS.md "$stage/ACCESS.md"
cp -- docs/M36-CARGO.cdx.json "$stage/"
cp -- installer/License.rtf "$stage/"
cp -- crates/aegis-ui/assets/inter/OFL.txt "$stage/Inter-OFL.txt"
chmod 755 "$stage"/*.sh "$stage/bin/aegis-hub" "$stage/bin/aegis-link"
# Fail the Linux build before publication if executable bits were lost.
for executable in "$stage/bin/aegis-hub" "$stage/bin/aegis-link" "$stage"/*.sh; do
  [[ -x "$executable" ]] || { echo "ERROR: Linux executable mode missing: $executable" >&2; exit 1; }
done
chmod 644 "$stage/web/codec.js" "$stage/web/codec_bg.wasm"
python3 - "$stage" "$root/SOURCE_MANIFEST.json" <<'PY'
import datetime, hashlib, json, pathlib, subprocess, sys
stage, manifest = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
hashfile=lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
evidence={
  'schema':'aegis.m38.linux-x64-engineering.v1',
  'built_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
  'source_manifest_sha256':hashfile(manifest),
  'cargo_locked':True,
  'native_target':'x86_64-unknown-linux-musl',
  'browser_target':'wasm32-unknown-unknown',
  'wasm_bindgen_cli':subprocess.check_output(['wasm-bindgen','--version'],text=True).strip(),
  'rustc':subprocess.check_output(['rustc','--version'],text=True).strip(),
  'native_rustfmt_test_clippy_and_browser_clippy':'passed_on_builder',
  'server_url':'https://aegis.securegatewaylabs.com',
  'native_managed_enrollment':'M43-native-v1-compiled',
  'production_ready':False,
  'signatures_applied':False,
  'warning':'UNSIGNED ENGINEERING KIT. No live Windows/Linux installation or independent security approval claimed.'
}
(stage/'BUILD_EVIDENCE.json').write_text(json.dumps(evidence,sort_keys=True,indent=2)+'\n')
PY
python3 -B tools/hardened_artifact_gate.py --root "$stage" --native linux
printf '%s\n' '[7/7] Inventory, verify and atomically publish Linux kit'
(cd -- "$stage" && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS)
(cd -- "$stage" && sha256sum --strict --quiet -c SHA256SUMS)
[[ ! -e "$output" && ! -L "$output" ]] || { echo 'ERROR: Output appeared while building.' >&2; exit 1; }
mv -T -- "$stage" "$output"
finished=1
printf 'LINUX KIT PASS: %s\n' "$output"
