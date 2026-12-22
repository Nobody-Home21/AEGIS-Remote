# AEGIS M25 HF1 — native UI strict-Clippy hotfix

**Date:** 2026-12-11  
**Baseline:** `AEGIS_M25_ATTENDED_LAN_COMPLETE_SOURCE.zip`  
**Delivery:** Full cumulative source with explicit preflight, independent tests and an optional guarded in-place repair.  
**Release verdict:** **NO-GO** — Windows Rust compilation and actual two-machine attended LAN acceptance remain unverified.

## Cause and correction

The installed M25 Full client is compiled with `-D warnings`. A Windows `cargo clippy --locked -p aegis-ui --all-targets -- -D warnings` run exposed two real source issues:

1. `crates/aegis-ui/src/lan_ui.rs`: `pub fn start_lookup(target: Target)` is unused. It duplicates the active asynchronous host discovery/fingerprint-safe fallback in `AegisApp::probe_endpoint()` (`crates/aegis-ui/src/lib.rs`). Removed the orphaned helper and its unused `Target` import. **The active discovery worker, saved-ID fallback and signed AEGIS LAN discovery remain unchanged.**
2. `crates/aegis-ui/src/lib.rs`: Quick Actions' **Tools** list nested a clicked-button `if` inside a search-predicate `if` with no other behavior. Collapsed the two into a single condition, retaining Add computer, Library tools and Settings actions. No lint attributes or warning suppression were added.

The existing `installer/Invoke-QuickActionsClippyPreflight.ps1` now also checks these two M25 regressions and executes before the native Cargo gates in Windows build scripts and CI. `quality/tests/test_m25_hf1_ui_strict_clippy.py` includes negative fixtures and confirms LAN discovery still uses the actual `probe_endpoint` worker. This static check is a targeted safeguard, *not* a substitute for real strict Clippy.

## Source and runtime verification executed

- Python source suite from the working tree: **444 passed, 1 skipped** (native Rust-toolchain-dependent skip).
- Go signaling: `go test -race -count=2 ./...` **PASS**; `go vet ./...` **PASS**. Toolchain was Go 1.23.2, which is below the separately required patched production Go version.
- Guarded repair tested against the pristine M25 ZIP files: changes exactly the two source files, produces backups, and is idempotent on a second invocation.
- Native Cargo, rustfmt, strict Clippy, and compiled Windows UI acceptance: **NOT RUN** — Rust toolchain unavailable, and outbound Rust toolchain download resolution unavailable in this verification environment.

## Repair the same M25 checkout without reinstalling

Your downloaded source already has an M25 `Cargo.lock`. Do **not** regenerate it to fix these warnings. Place `Repair-M25-HF1-StrictClippy.py` beside `Cargo.toml` and run:

```powershell
py -3 .\Repair-M25-HF1-StrictClippy.py --check
```

Alternatively run `Repair-M25-HF1.cmd --check` if Python is installed. The program detects both exact M25 forms even if rustfmt has already reformatted the source, backs up changed files, preserves `Cargo.lock`, then runs `cargo fmt`, UI compilation, UI Clippy and native-workspace Clippy. If matching source differs, it aborts instead of applying an arbitrary edit.

If Python is unavailable, extract the complete HF1 source to a new folder, copy your **M25** lockfile into that folder, then run `Run-UI-Quality.cmd` followed by `Build-Full.cmd`. Do not reuse M24 `Cargo.lock` for the M25 workspace without regenerating/reviewing it.

## Security and acceptance boundaries

No changes to AEGIS LAN cryptography, consent gating, fingerprint verification, session transport, service, Host package, Quick Support, Web or Windows firewall defaults were necessary for these two Clippy errors. The M25 product remains an engineering build: its LAN path still needs live two-machine testing; support IDs are not cloud IDs; unattended access and WAN remain unimplemented.
