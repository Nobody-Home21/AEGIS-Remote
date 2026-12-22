# AEGIS M27 HF1 — Rust-only application and backend source

**Requested architectural decision:** All AEGIS executable/application runtime and network-service implementation is in Rust, including Hub, enrollment control plane, signaling, enrolled connector, attended Host, Full client, relay and Rust/WASM browser session engine. The previous standalone Go Hub and Go signaling source were removed; **Go is not a build dependency**.

The repository retains PowerShell/CMD/NSIS **Windows packaging infrastructure**, Python **legacy source regression/packaging tooling**, project manifests, HTML/CSS/Markdown and configuration. These are not an alternative product runtime. A literal every-file-in-Rust-only repository would require replacing these auxiliary build/test tools, which has **not** been completed. No claim of a 100%-Rust file extension inventory is made.

## Current implementation map

| Purpose | Rust source / binary |
|---|---|
| Certificate-bound Hub, HTTPS/mTLS, sessions and signaling | `crates/aegis-hub/src/server.rs` — `aegis-hub` |
| Offline certificate enrollment/rotation/revocation | `crates/aegis-hub/src/pki.rs` |
| Persistent identity, Support ID, session and replay ledger | `crates/aegis-hub/src/model.rs`, `ledger.rs` |
| Authenticated WebSocket ciphertext relay | `crates/aegis-hub/src/server.rs` |
| Foreground Host/technician connector | `crates/aegis-hub/src/client.rs`, `src/bin/aegis-link.rs` |
| Attended endpoint discovery | `crates/aegis-lan` |
| Rust encrypted interactive engine | `crates/aegis-attended`, `aegis-crypto`, `aegis-wire`, `aegis-session` |
| Full / Host / QuickSupport interfaces | `crates/aegis-ui`, `aegis-tray`, `aegis-host-engine` |
| Browser WASM application | `crates/aegis-web`, `aegis-browser-session` |
| Legacy isolated Rust research coordinator/relay | `crates/aegis-coordinator`, `crates/aegis-relay` — NOT an alternative authority in production |

The browser-based Hub dashboard is read-only and rendered by Rust. **This is not a live browser remote desktop viewer.**

## Build all editions on a Windows engineering workstation

Prerequisites: 64-bit Rust/Cargo MSVC toolchain, C++ linker/build tools, PowerShell 7; NSIS for Windows installer packaging. For Web, add WASM target and wasm-bindgen CLI. **No Go installation needed.**

Run these in the extracted project root:

```powershell
# Hub and enrolled connector; creates development Cargo.lock if absent.
.\Build-Hub.cmd

# Separate native product editions:
.\Build-Full.cmd
.\Build-Host.cmd
.\Build-QuickSupport.cmd

# Optional Rust/WASM browser build (requires wasm32 target and wasm-bindgen).
.\Build-Web.cmd
```

For an explicit repo-wide native quality gate:

```powershell
cargo fmt --all
cargo check --locked --workspace --exclude aegis-web --all-targets
cargo test --locked --workspace --exclude aegis-web
cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
```

**Important:** A generated or modified `Cargo.lock` is **development only** until the full dependency graph is reviewed and pinned. The source snapshots contain no independently reviewed lockfile; production CI intentionally refuses an unreviewed release checkout.

## Hub operations and migration

`aegis-hub bootstrap`, `enroll`, `rotate-host`, `disable`, `inspect-state`, and `serve` operate from Rust binaries. Hub enrollment is offline, and CA signing keys must be moved offline before network exposure. The Rust Hub expects TLS 1.3 mutual authentication and enrolled client certificate fingerprints.

Do **not** reuse the Go M26 relay client with M27: the Rust Hub uses authenticated WebSockets, and the M26 upgrade protocol is not wire-compatible. Stop the M26 Go service, back up its ledger/keys, inspect the ledger read-only with the Rust `inspect-state` command, enroll or provision the M27 Rust connector, and validate an isolated tenant and actual Windows endpoints before switching production traffic. Never reset an existing ledger to fix a migration failure.

## Reliability improvements in HF1

- Clarified dedicated handler `ApiResult<T>` (stylistic; the preceding `anyhow::Result<T, ApiError>` syntax was valid Rust).
- Source-policy tests execute under both Python regression tooling and Rust Cargo; CI rejects a reintroduced Go/JS/C/C++/C# application runtime.
- Durable ledger validation now rejects orphaned or cross-scoped replay markers, and forbids approved pointer control outside an approved session phase.
- Engineering Dockerfile uses Cargo only and runs Rust tests and strict Clippy before compiling. It generates an **unreviewed** development lockfile only when absent; the image is not cleared for production.
- Original M26 milestone instructions in `README.md` are explicitly superseded to prevent mixed-language build paths.

## Quality status and release gate

Executed in this source-authoring environment: **444 Python source/regression checks passed, 1 skipped**; manifest/files SHA-256 validation; no-Go runtime source inventory. **Rust Cargo, rustc, rustfmt, Clippy, Windows NSIS/MSI, real two-machine support, remote control, and deployment tests could not be executed here** because Rust toolchains are not installed or available to download in this environment.

G0-G7 commercial release verdict: **NO-GO**. Rust-only runtime source migration is not the same as production acceptance. Pending: native compilation and warnings, real Windows screen/input operation, separately verified end-to-end grants, signed installers, Web browser control, unattended desktop broker, Entra MFA/RBAC, audited PKI lifecycle, database HA and multi-mode hosting.
