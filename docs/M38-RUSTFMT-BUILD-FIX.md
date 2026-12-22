# M38 build hotfix: normalize rustfmt output (Windows source candidate)

## Root cause

The Windows edition builder exited at `installer/Build-Editions.ps1` because `cargo fmt --all -- --check` reported ten formatting discrepancies in four Hub Rust sources. This is a formatting-only source patch, not a new security capability or a fix for possible later compiler/Clippy errors.

The ten reported transformations were applied without changing the Rust expressions or algorithm choices:

- `crates/aegis-hub/src/client.rs` — 3 edits
- `crates/aegis-hub/src/client_key.rs` — 3 edits
- `crates/aegis-hub/src/lib.rs` — 1 edit
- `crates/aegis-hub/src/server.rs` — 3 edits

The source-only Hub TLS preflight and its regression tests were also updated to accept both Rustfmt layouts of the restrictive `kx_groups.retain()` call. The corrected guard still rejects removal of the hybrid-only filter; the previous exact-string test incorrectly flagged properly formatted code as a downgrade. These source checks are advisory and are **not** substitutes for Clippy or a negotiated TLS handshake.

The Windows CI pipeline now runs the **real** `cargo fmt --all -- --check` immediately after Rust toolchain setup, before Clippy and compilation. This avoids spending build time before discovering formatting problems. `installer/Build-Editions.ps1` retains its strict check and Clippy gates. The `SOURCE_MANIFEST.json` inventory is regenerated so immutable-source verification and isolated staging accept the updated exact file bytes.

## Required validation on the Windows builder

From a fresh extraction, with Rust + rustfmt + clippy available, run:

```powershell
cargo fmt --all -- --check
if ($LASTEXITCODE -ne 0) { throw 'AEGIS Rustfmt gate failed' }
cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { throw 'AEGIS strict Clippy gate failed' }
.\Build-Verified-Isolated.ps1 -Component All
```

The full Windows build additionally runs product-specific `cargo check`, test and Clippy gates. This hotfix is **not** proof that all later gates pass: `rustfmt`, `rustc`, Cargo, Windows MSVC, and signing tools were not available in the packaging environment. Run the real native checks on your Windows build host.

Do not use the old archive SHA-256, source manifest, detached release signatures or any previously issued binaries with these altered source files. This is a distinct source candidate. Secure-candidate promotion stays blocked until the pinned dependency lockfile is reviewed, production code signing is available, and all security acceptance is completed.
