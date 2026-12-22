#!/usr/bin/env bash
# Windows PowerShell invokes this inside WSL2. Compile on native Linux storage,
# export only the verified ELF64 Linux kit to the mounted Windows build stage.
set -euo pipefail
# WSL invokes Bash without login/profile scripts; honor the user's rustup install.
export PATH="$HOME/.cargo/bin:$PATH"
# WSL1 is not supported; builds must use the real Linux kernel in WSL2.
if ! grep -Eqi 'wsl2' /proc/sys/kernel/osrelease; then
  echo 'ERROR: This Windows-driven build requires WSL2 (not WSL1). For native Linux use build.sh.' >&2
  exit 2
fi
if [[ $# -eq 1 && "$1" == --preflight ]]; then
  bash "$(dirname -- "$0")/preflight.sh"
  exit 0
fi
if [[ $# -ne 2 || "$1" != /* || "$2" != /* || ! -f "$1" || -e "$2" || -L "$2" ]]; then
  echo 'ERROR: Usage: build-wsl.sh /absolute/source.tar.gz /absolute/NEW/output.tar.gz' >&2
  exit 2
fi
source_tar=$1
output_tar=$2
# The script and source archives on /mnt/<drive> are only staging inputs.
# Rust source, Cargo registry, target/, and all scratch data live on ext4.
bash "$(dirname -- "$0")/preflight.sh"
umask 077
scratch=$(mktemp -d /tmp/aegis-m38-linux.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
python3 -B "$(dirname -- "$0")/../../tools/verify_linux_source.py" \
  --extract-tar "$source_tar" --output "$scratch/source"
mkdir -m 700 "$scratch/pack"
cd -- "$scratch/source"
# Extracted regular files deliberately have non-executable modes; invoke via bash.
bash deploy/web-linux/build.sh "$scratch/pack/AEGIS-M38-Linux-x64"
(cd "$scratch/pack" && tar -czf "$scratch/AEGIS-M38-Linux-x64.tar.gz" AEGIS-M38-Linux-x64)
python3 -B tools/verify_linux_kit.py --archive "$scratch/AEGIS-M38-Linux-x64.tar.gz" \
  --source-manifest "$scratch/source/SOURCE_MANIFEST.json"
# This export is to a newly allocated, private Windows .pending directory.
cp -- "$scratch/AEGIS-M38-Linux-x64.tar.gz" "$output_tar"
echo "WSL LINUX BUILD PASS: $output_tar"
