#!/usr/bin/env bash
# Explicit, opt-in preparation for a dedicated Debian/Ubuntu Linux build user.
# Installs OS build dependencies, Rust targets and the exact Cargo.lock WASM CLI.
# No changes to the Windows toolchain, no source compilation, no CA/private keys.
set -euo pipefail
umask 077
export PATH="$HOME/.cargo/bin:$PATH"
allow_upstream=0
case "${1:-}" in
  --help)
    cat <<'USAGE'
Usage: bash setup-ubuntu-debian.sh [--allow-upstream-rustup]
Installs Linux build prerequisites using apt and rustup for the current Linux user.
The upstream option permits downloading and executing the official HTTPS Rustup
installer only when the distro does not provide a rustup package (e.g. Debian 12).
Always review the external installer and obtain software through trusted channels.
USAGE
    exit 0;;
  '') ;;
  --allow-upstream-rustup) allow_upstream=1;;
  *) echo 'ERROR: Unknown setup argument.' >&2; exit 2;;
esac
if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
  echo 'ERROR: The Linux build environment must be x86-64 Linux.' >&2; exit 2
fi
if [[ $(id -u) -eq 0 ]]; then
  echo 'ERROR: Do not run setup as root. Use a normal Debian/Ubuntu account with sudo privileges.' >&2; exit 2
fi
if [[ ! -r /etc/os-release ]]; then
  echo 'ERROR: Cannot identify Linux distribution.' >&2; exit 2
fi
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}" in
  debian|ubuntu) ;;
  *) echo 'ERROR: This setup helper supports Debian and Ubuntu only.' >&2; exit 2;;
esac
if ! command -v sudo >/dev/null 2>&1; then
  echo 'ERROR: sudo is missing. Configure a non-root sudo user before provisioning.' >&2; exit 2
fi
if [[ -L "$HOME/.cargo" || -L "$HOME/.rustup" ]]; then
  echo 'ERROR: Refusing linked Rust credential/toolchain directories.' >&2; exit 2
fi
printf 'AEGIS Linux setup: %s %s, user %s\n' "${ID}" "${VERSION_ID:-unknown}" "$(id -un)"
# Explicit setup only: never run apt or a downloaded installer from build preflight.
sudo -v
sudo apt-get update
sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  build-essential cmake perl musl-tools binutils pkg-config python3 \
  curl ca-certificates libssl-dev tar
if ! command -v rustup >/dev/null 2>&1; then
  if apt-cache show rustup 2>/dev/null | grep -q '^Package: rustup$'; then
    echo 'Installing distribution-packaged rustup.'
    sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends rustup
  elif [[ "$allow_upstream" == 1 ]]; then
    echo 'NOTICE: Distribution does not package rustup. HTTPS download from official rustup.rs explicitly authorized.'
    scratch=$(mktemp -d)
    trap 'rm -rf -- "$scratch"' EXIT
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
      'https://sh.rustup.rs' --output "$scratch/rustup-init.sh"
    [[ -s "$scratch/rustup-init.sh" ]] || { echo 'ERROR: Empty Rustup installer.' >&2; exit 2; }
    sh "$scratch/rustup-init.sh" -y --no-modify-path --profile minimal
  else
    echo 'ERROR: rustup is not packaged for this distro version.' >&2
    echo 'Review https://rust-lang.org/install and retry Setup-Linux.cmd -AllowUpstreamRustup' >&2
    echo 'Only use the upstream flag after approving that external software source.' >&2
    exit 2
  fi
fi
export PATH="$HOME/.cargo/bin:$PATH"
command -v rustup >/dev/null || { echo 'ERROR: rustup installed but not visible in Linux PATH.' >&2; exit 2; }
rustup toolchain install stable --profile minimal --component rustfmt --component clippy
rustup default stable
rustup target add x86_64-unknown-linux-musl wasm32-unknown-unknown
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
required=$(python3 - "$repo/Cargo.lock" <<'PYCODE'
import sys,tomllib
with open(sys.argv[1],'rb') as f:
    lock=tomllib.load(f)
versions=[p['version'] for p in lock['package'] if p['name']=='wasm-bindgen']
if len(versions)!=1:raise SystemExit('ERROR: Cargo.lock does not pin exactly one wasm-bindgen version')
print(versions[0])
PYCODE
)
installed=$(wasm-bindgen --version 2>/dev/null || true)
if [[ "$installed" != "wasm-bindgen $required" ]]; then
  echo "Installing exact wasm-bindgen-cli $required from Cargo.lock (previous: ${installed:-not installed})."
  cargo install wasm-bindgen-cli --version "$required" --locked --force
fi
# Execute the exact gate used by subsequent builds.
bash "$repo/deploy/web-linux/preflight.sh"
echo 'PASS: Linux build prerequisites installed; rerun Build-Linux.cmd -LinuxDistro Debian from Windows.'
