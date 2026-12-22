# AEGIS M27 HF4 — Rust Hub post-quantum rustls provider repair

**Baseline:** `AEGIS_M27_HF3_RUST_HUB_STRICT_CLIPPY_SECURITY_COMPLETE_SOURCE.zip`.

**Release status:** Engineering source remediation; **commercial release NO-GO** pending native Windows, real two-machine remote desktop, enterprise authorization, HA, and signed-installer acceptance.

## Root cause (confirmed against upstream)

Rustls **0.23.48**, released December 3, 2026, deprecated `rustls::crypto::ring::default_provider()` because the ring cryptography provider has no post-quantum key-exchange support. Clippy with `-D warnings` therefore rejects the calls in both `crates/aegis-hub/src/client.rs` and `crates/aegis-hub/src/server.rs`.

Sources:

- [rustls 0.23.48 upstream release notes](https://github.com/rustls/rustls/releases/tag/v%2F0.23.48)
- [tokio-rustls 0.26 feature flags](https://docs.rs/crate/tokio-rustls/0.26.6/features)
- [AWS-LC Windows build requirements](https://aws.github.io/aws-lc-rs/requirements/windows.html)

## Exact changes

1. `crates/aegis-hub/Cargo.toml`: change `tokio-rustls` from optional crypto feature `ring` to `aws_lc_rs`, retaining `default-features = false`.
2. `src/client.rs` and `src/server.rs`: construct the explicit rustls `CryptoProvider` with `rustls::crypto::aws_lc_rs::default_provider()`. Keep `ClientConfig::builder_with_provider(provider)` / `ServerConfig::builder_with_provider(provider)` and **TLS 1.3 only**.
3. `src/lib.rs`: add a Rust unit test that confirms the provider offers the hybrid `X25519MLKEM768` key-exchange group. This test must run under native Cargo. Offering a hybrid group is **not** the same as proving it was negotiated for a particular connection.
4. Update `quality/rust_hub_clippy_preflight.py` and previous HF2/HF3 source tests. The guard now *rejects* reintroduction of the deprecated provider and verifies the Cargo feature.
5. `reqwest` 0.12.28's `rustls-tls` feature **implicitly enables ring**. Change it to `rustls-tls-no-provider` and explicitly install/validate the aws-lc-rs process default before creating REST clients. A default already installed by another library is permitted only if it supports `X25519MLKEM768`. The REST client still uses its exact private CA and TLS 1.3.
6. Add `quality/tests/test_m27_hf4_post_quantum_rustls.py` with mutation tests for deprecated-provider, implicit-ring and feature-regression cases.

**No TLS-version downgrade, no warning suppressions, no Go backend, no changes to enrollment/session authorization/ledger and no change to LAN fingerprint or pairing semantics.** The trust root remains the user-provided Hub CA, and client certificates remain required by the server.

## Windows MSVC build requirements

- Rust `stable` with MSVC target, Cargo, Clippy and Rustfmt.
- Windows Visual C++ build tools (`cl.exe`/linker), used by aws-lc-rs' native cryptographic implementation.
- NASM is recommended. For supported non-FIPS Windows x64 builds, the documented prebuilt NASM objects may avoid a separate NASM installation.
- **No Go application runtime or Go toolchain is required for non-FIPS aws-lc-rs builds.** FIPS variants have additional prerequisites and must be handled as a separately audited configuration.
- **Terminology:** AEGIS's application/Hub code remains authored in Rust, but aws-lc-rs bundles native cryptographic code. It is *not* correct to claim that every transitive dependency is pure Rust.

## Preferred fix for your existing HF3 checkout

1. **Back up your current checkout and Cargo.lock** (the patch does not include or overwrite them).
2. Extract `AEGIS_M27_HF4_PATCH_EXISTING_HF3_CHECKOUT.zip` into the current `AEGIS_Remote_Rust_M18_v3.6.0` project root, retaining paths.
3. The `aws_lc_rs` feature can add native dependency packages and therefore require a **Cargo.lock update**. Keep the current lockfile backed up. If `--locked` reports an outdated lockfile, run `cargo check -p aegis-hub --all-targets` once without `--locked` to resolve the *development* dependency change; inspect and approve the lockfile diff before treating it as production-reviewed.
4. Execute:

```powershell
python -B -m quality.rust_hub_clippy_preflight --root .
cargo fmt --all -- --check
cargo test --locked -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
.\Build-Hub.cmd
```

If `python` is unavailable, Cargo gates are still mandatory. Do not add `#[allow(deprecated)]`, disable Clippy, or force the old `ring` provider back.

## Fresh HF4 source installation

Extract the complete HF4 ZIP to a new folder. The source distribution intentionally contains no `Cargo.lock` because no independently reviewed lockfile was available at packaging time. On an isolated **development** checkout, use `cargo generate-lockfile`, then run the commands above; review dependencies and retain the resolved lockfile for reproducibility. Do not copy an incompatible M24/M25 lockfile.

## Tests actually executed during HF4 source packaging

- Python source regression suite, including prior product contracts and new HF4 regression cases: **485 passed; 1 skipped**.
- Static preflights: ordinary/raw Rust string literals, Default initializer pattern, test-module ordering, and Rust Hub Clippy/rustls API contracts: **PASS**.
- Full-source ZIP/TAR manifest and byte equivalence: verified independently against clean extraction.
- **NOT executed here:** native Rust compilation/Clippy or mTLS negotiation, because this environment has no Rust toolchain. The `X25519MLKEM768` runtime Rust test must pass on Windows. Real two-PC remote screen/control and enterprise release acceptance remain outstanding.

## Next actionable native evidence

Record `rustc -V`, `cargo -V`, `cargo tree -p aegis-hub -e features`, the `Cargo.lock` hash, results of `cargo test` and strict `cargo clippy`, the selected rustls version and provider, and a local two-party TLS 1.3 handshake. Source checks do not constitute product acceptance.
