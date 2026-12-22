# AEGIS M38 HF3 | Linux x64 Hub + Web Client build integration

**Build classification:** unsigned engineering artifacts only. Linux compilation still requires execution on a configured x86-64 Linux environment. No Linux ELF binary is included in the source ZIP.

## Why it was absent

The prior Windows `All` build compiled the Windows editions, Hub `.exe` files, Start launcher and browser WASM but never called `deploy/web-linux/build.sh`. That script generates a *different* Linux server distribution. Copying or renaming `aegis-hub.exe` will not produce Linux executables.

HF4 setup shortcut: run `Setup-Linux.cmd -LinuxDistro Debian` first; on Debian 12 opt into the vetted upstream Rustup installer with `-AllowUpstreamRustup` if needed. See `docs/M38-HF4-DEBIAN-SETUP.md` for details.

## Windows 11 / Windows Server with WSL2 (recommended)

1. Install WSL2 and an x86-64 Ubuntu/Debian distribution using your approved deployment process (`wsl --install -d Ubuntu` on systems where supported). Confirm `wsl --list --verbose` reports **VERSION 2**. For Windows Server environments where WSL2 is unavailable, run the native Linux builder on a separate Ubuntu/Debian host or Linux CI instead.
2. Open the Linux distribution once, create its standard user and install the prerequisites below from approved repositories. Keep the Rust source and Cargo build outputs on **WSL's ext4 Linux filesystem**, not Windows DrvFs. The orchestrator performs this staging automatically.

   ```bash
   sudo apt-get update
   sudo apt-get install --no-install-recommends build-essential cmake perl musl-tools binutils pkg-config python3 curl ca-certificates
   # Install the approved Rust toolchain using a verified rustup distribution.
   rustup toolchain install stable --component clippy rustfmt
   # The source rust-toolchain.toml selects stable; record rustc --version for audit.
   rustup target add x86_64-unknown-linux-musl wasm32-unknown-unknown
   cargo install wasm-bindgen-cli --version 0.2.130 --locked
   ```

3. Extract this **HF3 complete source ZIP** in a fresh Windows folder. To build only the missing Linux server while keeping your already built Windows artifacts, run the following in Windows PowerShell or PowerShell 7:

   ```powershell
   .\Build-Linux.cmd -LinuxDistro Ubuntu
   # Or: pwsh.exe -NoProfile -File .\Build-Verified-Isolated.ps1 -Component Linux -LinuxDistro Ubuntu
   ```

   Omit `-LinuxDistro` to use the default WSL distribution, or set `$env:AEGIS_LINUX_DISTRO = 'Ubuntu'`. The `All` command (`.\Build-Verified-Isolated.cmd`) now includes the Linux server kit and fails *before* Windows compilation if the Linux prerequisites are missing. It never silently omits the Linux output.

4. A successful Linux-only build writes:

   ```text
   dist\Linux-x64\AEGIS-M38-Linux-x64.tar.gz
   dist\Linux-x64\AEGIS-M38-Linux-x64.sha256
   dist\Linux-x64\Linux-Build-Evidence.json
   ```

   The tarball contains `bin/aegis-hub`, `bin/aegis-link`, `web/codec.js`, `web/codec_bg.wasm`, `install.sh`, `provision.sh`, `upgrade.sh`, `check.sh`, `disable.sh`, the service unit, deployment docs, `BUILD_EVIDENCE.json` and `SHA256SUMS`. Preserve the tarball for correct Unix permission bits. This package hosts the Web Client; it is not a Linux desktop screen-sharing Host.

5. Verify the kit before moving it to a Linux server:

   ```powershell
   python -B .\tools\verify_linux_kit.py `
     --archive .\dist\Linux-x64\AEGIS-M38-Linux-x64.tar.gz `
     --source-manifest .\SOURCE_MANIFEST.json
   ```

   On the target Linux server (after separately authenticating the release publisher):

   ```bash
   sha256sum -c AEGIS-M38-Linux-x64.sha256
   tar -xzf AEGIS-M38-Linux-x64.tar.gz
   cd AEGIS-M38-Linux-x64
   sha256sum --strict -c SHA256SUMS
   file bin/aegis-hub bin/aegis-link
   ./bin/aegis-hub --help
   ```

   Follow `README.md` in the server kit for initial offline credentials, service installation, and acceptance. The configured public endpoint is **https://aegis.securegatewaylabs.com** on **TCP 443**; the build never embeds private signing or server keys.

## Native Linux build without WSL

On an x86-64 Ubuntu/Debian build host with the same prerequisites, from a verified complete source checkout:

```bash
mkdir -p "$PWD/dist"
bash deploy/web-linux/build.sh "$PWD/dist/AEGIS-M38-Linux-x64"
tar -czf "$PWD/dist/AEGIS-M38-Linux-x64.tar.gz" -C dist AEGIS-M38-Linux-x64
python3 -B tools/verify_linux_kit.py --archive dist/AEGIS-M38-Linux-x64.tar.gz --source-manifest SOURCE_MANIFEST.json
```

The `.github/workflows/linux-engineering.yml` workflow can perform the Linux compilation on an Ubuntu x64 CI runner. It uploads unsigned engineering binaries only after the build and content checks pass.

## Strict gates and limitations

- `cargo fmt --all -- --check`; Linux `aegis-hub` tests; strict MUSL Hub and WASM codec Clippy (`-D warnings`); `cargo build --locked --release` for the Linux Hub/Link and browser codec; exact `wasm-bindgen-cli` compatibility; stripped x86-64 ELF, no `PT_INTERP`; static-file hash-pinned Web assets; content/secret checks; complete SHA-256 inventory; archive verifier with symlink, wrong-architecture, missing-file, stale-manifest and tamper detection.
- Uses `x86_64-unknown-linux-musl`, not `aarch64`, and does not build desktop Host or Quick Support for Linux. This source tracks the stable Rust toolchain, not a fixed compiler patch release; record the actual `rustc --version` and pin/review the toolchain before a signed production release.
- A successful cross-target build is not a server acceptance test. Exercise fresh installation, port-443 TLS, mutual certificate authentication, real Windows clients, revocation, systemd startup/reboot, rollback and Ubuntu/Debian compatibility. The customized cryptographic protocol and dependencies require independent review.
- `SOURCE_MANIFEST.json` and `SHA256SUMS` detect accidental or malicious alterations **relative to an authentic source package**. Neither is a publisher signature. Require independently trusted dual-signed release metadata before any production installation. `cargo_lock_reviewed` remains false in this engineering source candidate.
