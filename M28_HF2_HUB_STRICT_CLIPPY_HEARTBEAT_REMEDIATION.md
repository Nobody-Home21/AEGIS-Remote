# AEGIS M28 HF2 — Rust Hub heartbeat `unused_must_use` regression

**Scope:** Correct the strict-Clippy `-D unused-must-use` failure in the Rust Hub's M28 Host-offline unit test. **Release:** engineering source; not production acceptance.

## Observed failure

In `crates/aegis-hub/src/server.rs`, the `foreground_host_offline_revokes_pending_sessions_and_prevents_new_requests` test called the Hub `heartbeat()` handler and then discarded its `axum::Json<Value>` result. Under strict Clippy this is a compilation error. Local source line numbers depend on formatting and checkout revision.

## Remediation

- The test now binds the handler's `Json<Value>` return and checks **both** `online == true` and the enrolled Host's permanent `support_id` value before checking internal presence.
- Production `heartbeat`, session authorization, relay, PKI, storage and UI code are **not modified** by this HF2 fix.
- Extend `quality/rust_hub_clippy_preflight.py` to reject a bare `heartbeat()` result or `let _ = heartbeat()`, and to require public response assertions.
- Add `quality/tests/test_m28_hf2_hub_heartbeat_must_use.py` with positive/negative regression fixtures and repair-utility checks.
- Add `Repair-M28-HF2-Hub-Heartbeat.py`: an idempotent, scoped in-place repair that backs up the original `server.rs`, preserves Cargo.lock/target, and refuses unexpected revisions. It tolerates multiline Rustfmt invocation formatting.

Do **not** silence the warning with `#[allow(unused_must_use)]` or `let _ =`.

## Windows: existing M28 HF1 checkout

Place the supplied `Repair-M28-HF2-Hub-Heartbeat.py` alongside `Cargo.toml` and run:

```powershell
py -3 .\Repair-M28-HF2-Hub-Heartbeat.py --dry-run
py -3 .\Repair-M28-HF2-Hub-Heartbeat.py

# Native Rust gates — use your existing, reviewed Cargo.lock
cargo fmt --all
cargo test --locked -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
.\Build-Hub.cmd
```

Alternatively, extract the M28 HF2 full source ZIP into a fresh directory and use a compatible, reviewed M28 `Cargo.lock` before running `--locked` Cargo. The source-only ZIP intentionally has no credentials, binaries, or lockfile.

## Verification and release boundary

Checks run in this environment: scoped fixture repair, original-M28 archive repair equivalence, source regression tests, source preflights, ZIP/TAR byte-for-byte content validation and hashes. **Native Rust toolchain and Windows desktop are not available**, so actual Cargo test, Clippy and real Host-to-Full remote-screen acceptance remain pending.

A passed unit test or packaged source **does not** by itself establish functioning screen sharing, secure unattended access, enterprise SSO, HA or production SaaS acceptance.
