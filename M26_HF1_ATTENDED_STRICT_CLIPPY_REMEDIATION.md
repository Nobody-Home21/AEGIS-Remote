# AEGIS M26 HF1 — attended binary strict-Clippy ordering remediation

**Scope:** Fix the specific `clippy::items_after_test_module` failure reported on Windows during the M26 `Build-Full.cmd` native workspace Clippy step. **Status:** fixed in source; native Windows Rust compilation still must be verified. No production release approval.

## Root cause

`crates/aegis-attended/src/main.rs` defined `#[cfg(test)] mod m26_pairing_tests` *before* `fn run_client(...)` and `fn main()`. Rust accepts this declaration order, but Clippy with `-D warnings` rejects ordinary items after a test module. The error appears in `aegis-attended-lab`'s test target during workspace all-targets linting.

## Remediation

- Move the **unchanged** `m26_pairing_tests` module to the end of `main.rs`, after the binary's `main()`. The two pairing tests and their expected cryptographic proof value are preserved.
- Add `quality/rust_test_module_order.py`, a standard-library advisory scanner for file-scope test modules preceding subsequent source items. It skips strings, raw strings, character literals, and nested comments. It scans **all Rust crates** and refuses missing/wrong workspaces.
- Add `installer/Invoke-TestModuleOrderPreflight.ps1`, called before formatting/Clippy by both `Invoke-UI-Quality.ps1` and `Build-Editions.ps1`. The optional preflight uses Python when available. **Cargo/Clippy remain authoritative.**
- Add an early `cargo clippy --locked -p aegis-attended --all-targets -- -D warnings` check in the engineering build, quality runner, and Windows CI.
- Add `quality/tests/test_m26_hf1_test_module_order.py` to check the real code, negative fixtures, comments/literals, repair safety/idempotence, and build/CI ordering.
- Provide `Repair-M26-HF1-Attended-Module-Order.py` for **in-place fixes of the original M26 project**. It backs up `main.rs`, moves only the test module, refuses unexpected source shapes, and preserves `Cargo.lock` and cache. It is idempotent.

No lint suppressions, security protocol changes, Go backend changes, UI behavior changes, firewall changes, or new network services were introduced by this fix.

## Windows: repair an existing checkout with Cargo.lock

Put `Repair-M26-HF1-Attended-Module-Order.py` beside `Cargo.toml` and run:

```powershell
py -3 .\Repair-M26-HF1-Attended-Module-Order.py --dry-run
py -3 .\Repair-M26-HF1-Attended-Module-Order.py --run-checks
```

`--run-checks` executes Rustfmt and both narrow attended and full native workspace strict-Clippy checks. If you do not want source formatting updated, omit `--run-checks` and run `cargo fmt --all -- --check` manually. The repair does not overwrite the lockfile.

To confirm an engineering Full edition from the corrected source:

```powershell
.\Build-Full.cmd
```

Alternatively, extract the HF1 cumulative ZIP into a **fresh** folder, reuse your reviewed or current M26-compatible `Cargo.lock`, and run the same commands. Use a `Cargo.lock` compatible with the **M26 workspace**, not one that has not been updated since M24/M25.

## Verified and unverified

Executed in the source-generation container:
- Python source regression suite, including negative fixtures and in-place repair tests;
- exact original-vs-corrected test-module preservation check;
- Go Hub and signaling `go test -race -count=3 ./...` plus `go vet ./...` (unchanged code);
- source archive manifest and extraction verification.

Not executed here: native Rust `cargo fmt/check/clippy/test` (Rust toolchain unavailable), Windows MSI/NSIS builds, Windows GUI rendered screenshot acceptance, or a real Windows-to-Windows remote session. M26 and HF1 remain engineering source distributions, **not production-cleared binaries**.
