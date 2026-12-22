# AEGIS M38 HF4 — Debian WSL2 prerequisite repair

The Windows `cargo.exe` and `rustc.exe` tools do **not** supply the Debian/Linux toolchain. `wsl --list --verbose` showing Debian VERSION 2 proves that WSL2 is present, not that Debian has Rustup or Rust targets installed.

## Recommended setup for this build

From the **verified extracted HF4 source root** in Windows PowerShell:

```powershell
.\Setup-Linux.cmd -LinuxDistro Debian
.\Setup-Linux.cmd -LinuxDistro Debian -CheckOnly
.\Build-Linux.cmd -LinuxDistro Debian
```

`Setup-Linux.cmd` is an **explicit** package/toolchain installation action. It installs OS prerequisites with `sudo apt-get`, installs the distro Rustup package where available (Debian 13), provisions the Rust stable toolchain, installs the Linux MUSL and WASM Rust targets, and pins the wasm-bindgen CLI to the version in `Cargo.lock`. It makes no changes to the Windows Rust toolchain. It does not execute when you run `Build-Linux.cmd` unless setup is invoked separately.

**Debian 12** does not have the `rustup` apt package in the stable repository. After inspecting the official installer and approving upstream distribution, run:

```powershell
.\Setup-Linux.cmd -LinuxDistro Debian -AllowUpstreamRustup
.\Setup-Linux.cmd -LinuxDistro Debian -CheckOnly
.\Build-Linux.cmd -LinuxDistro Debian
```

`-AllowUpstreamRustup` explicitly authorizes an HTTPS download and execution of the official upstream Rustup installer from `https://sh.rustup.rs` **only if apt does not provide rustup**. This is a supply-chain trust decision; review the fetched script or provide a vetted internal mirror before deploying to managed build infrastructure. The default setup does not execute remote installer scripts.

The setup helper requires a **non-root Debian/Ubuntu account with sudo**. It uses the account's `~/.cargo/bin` and `~/.rustup`. The build uses a private WSL Linux filesystem for source, compilation output and Rust caches. If the WSL default user is root, configure a normal account rather than using Rustup as root.

**Manual alternative:** Enter Debian using `wsl -d Debian`, install distro build prerequisites and official Rustup from approved sources, then run:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
rustup toolchain install stable --profile minimal --component rustfmt --component clippy
rustup default stable
rustup target add x86_64-unknown-linux-musl wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
```

Linux startup is non-login when invoked using `wsl.exe --exec bash`: HF4 explicitly prepends `~/.cargo/bin` in all three Linux build/preflight entry points. Therefore reinstalling the Windows Rust toolchain or editing Windows PATH is unnecessary.

For the expected Linux outputs and security acceptance requirements, see `docs/M38-HF3-LINUX-BUILD.md`. The source archive is **not** precompiled or publisher-signed and is not a production Linux release.
