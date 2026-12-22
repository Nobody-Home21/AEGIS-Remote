# AEGIS M27: Rust-only backend and connector engineering migration

**Release: ENGINEERING ONLY. No native Rust compile, Clippy, Windows UI, two-machine, signed-installer, OIDC, unattended broker, or HA acceptance has been completed in this source-authoring environment. Production NO-GO.**

**M27 HF1 clarity and regression gates:** The Hub's request handlers now use the explicit `ApiResult<T> = std::result::Result<T, ApiError>` alias, while fallible server operations retain `anyhow::Result<T>`. Note: the previous `anyhow::Result<T, ApiError>` syntax was itself valid because `anyhow` supports an optional second type parameter; this is **not** claimed as a compiler fix. Added source-policy and CI gates guard against reintroducing a Go or JavaScript application runtime. These changes are **not a substitute for an actual Windows Cargo build**.

## Language and build decision

- **All application runtime code, server binaries, and session code are Rust.** Go Hub and Go signaling runtime source, Go manifests, Go Dockerfile, Go CLI and Go CI jobs have been deleted.
- `crates/aegis-hub` is the Rust control plane and contains two Rust binaries: `aegis-hub` and `aegis-link`.
- Windows build scripts/NSIS manifests, Python source-quality tests and a static CSS stylesheet are *tooling and assets*, not another application runtime language. No Go installation is needed for any current AEGIS build.
- Historical Go milestone *documents* and retired Python Go-era test contracts are preserved for audit traceability; they are not compiled or invoked.
- The older Rust `aegis-coordinator` and `aegis-relay` remain **research/lab crates**. The production-target control plane is now the consolidated Rust Hub. Do not run both as competing authorization authorities.

## Exact replacement map

| M26 Go component | M27 Rust replacement |
|---|---|
| Offline CA bootstrap, Host/technician certificates, rotation | `crates/aegis-hub/src/pki.rs` |
| Persistent Support ID and tenant identity model | `crates/aegis-hub/src/model.rs` |
| Versioned, checksummed, single-writer state and replay markers | `crates/aegis-hub/src/ledger.rs` |
| TLS 1.3 mTLS HTTP API, presence, requests, approval, revocation | `crates/aegis-hub/src/server.rs` |
| Opaque two-party relay | `server.rs` authenticated WebSocket relay |
| Client API and encrypted-tunnel bridge | `crates/aegis-hub/src/client.rs` |
| Enrollment and server CLI | `crates/aegis-hub/src/bin/aegis-hub.rs` |
| Interactive Host/technician CLI | `crates/aegis-hub/src/bin/aegis-link.rs` |
| Browser management portal | Rust-rendered read-only HTML + optional static CSS, no JavaScript runtime |
| Separate Go signaling service | Consolidated into Rust Hub's presence and session API, not a second exposed authority |

## Security rules

1. TLS 1.3 with CA-verified client certificates and enrollment database SPKI pins. HTTP headers cannot impersonate principals.
2. Permanent 16-digit Support IDs are linked to enrolled Host certificates; rotating keys preserves the permanent ID, disables the old key and revokes its sessions. Temporary LAN invitation IDs are distinct.
3. A technician must be in the same tenant and a Host must heartbeat. Session request IDs are persisted to prevent replay. Never interpret Hub transport approval as signed permission to capture a desktop or inject input.
4. Attended sharing is a separate foreground Windows action. The Host console must verify the signed local LAN invitation and the human-entered fingerprint before granting Hub transport. The one-time pairing secret never enters the Hub JSON API.
5. Relay uses the participant's own client certificate, exactly one Host and one technician, explicit approval, capped messages and byte budgets; revocation and expiry terminate streams. No anonymous relay.
6. The ledger must be operator-initialized, owner-only (POSIX), non-symlink, checksummed and single-writer. An I/O commit failure enters fail-stop. Approved/pending sessions are revoked on restart. The checksum/audit chain is **not tamper proof against a privileged administrator**.
7. Windows NTFS DACL review, offline CA protection, signed binaries, secrets management and remote session acceptance are mandatory before real deployment.

## Existing M26 ledger migration

**Do not reset or overwrite an existing M26 ledger.** The Rust parser is designed to read its version-1 `format` / `payload` / raw SHA-256 `checksum` envelope, state model, replay markers and RFC3339Nano audit hash chain. This is **source-level compatibility; executable cross-language migration has not been verified**.

1. Stop the Go M26 server and all connectors. Make an encrypted offline backup of ledger, TLS files and enrollment registry.
2. Run `aegis-hub inspect-state -state /ABS/PATH/ledger.json` with the Rust binary. A parse/chain failure is a migration stop; do not initialize a replacement state file.
3. Provision Rust Hub on a private test listener with the same server certificate, client CA and owner-only state directory. The offline CA signing key must remain offline.
4. Expect all old active approvals to be revoked when the Rust server first starts. Reconnect using a newly enrolled/verified Rust connector identity, test permanent ID, denied access, revocation and tamper handling before switching clients.
5. **Relay protocol changed** from Go's custom `aegis-relay-v1` HTTP Upgrade to authenticated Rust WebSocket binary frames. Both participants must use M27 Rust `aegis-link`; M26 Go clients are not wire-compatible and must be retired together.
6. Back out by stopping the Rust server and restoring the original offline snapshot, not by bypassing checksum validation.

## Build and test

Extract source; on Windows with stable Rust, PowerShell 7, native build tools:

```powershell
cargo generate-lockfile # Only if missing/stale; resulting lockfile remains UNREVIEWED
cargo fmt --all
cargo test -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
.\Build-Hub.cmd
```

Native release build outputs `dist/M27-Rust-Hub-Engineering/aegis-hub.exe` and `aegis-link.exe` on Windows. Separate Windows product editions still build with `Build-Full.cmd`, `Build-Host.cmd`, and `Build-QuickSupport.cmd`. No Go toolchain.

## Accepted vs missing

Source now includes a Rust backend covering enrollment, identity, mTLS, tenant-local presence, sessions, durable approval, revocation and Rust opaque relay. **Unverified:** compiler/Clippy acceptance, real Windows interaction, WebSocket relay interoperability, multi-site/WAN behavior, Windows service installer, production key rollover, OIDC/Entra/MFA, PostgreSQL/HA, browser desktop-control renderer, Session-0 broker, unattended policy, security penetration testing, signing, rollback and production SLOs. These are NOT declared complete or bypassed.
