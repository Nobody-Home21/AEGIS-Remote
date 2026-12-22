# AEGIS M18 — Full-workspace G0 stabilization (consolidated source)

**Classification: source-level build stabilization; not production-ready.**

This distribution replaces incremental HF1–HF7 zip/patch application. It retains the M18 **3.6.0** workspace version to avoid unreviewed MSI/product-code, API or Cargo.lock changes. A fresh checkout or extraction must be used. Do not layer older patches on top.

## Issues covered in the single consolidated distribution

- HF1: RustCrypto ML-KEM 0.3.x peer-key construction and generic-array deprecation adjustments.
- HF2: `aegis-service` unit tests import parent module functions and constants.
- HF3: viewer default construction without moving from a `Drop` type; tray winit 0.30 event handler.
- HF4: signed grant validity-window error classification; negative Rust tests.
- HF5: repository-wide Rustfmt corrections and formatting-independent source contracts.
- HF6: Clippy `collapsible_match`, `derivable_impls`, `suspicious_open_options` (retain lock-file bytes), and test `field_reassign_with_default`.
- HF7: tray range checks, tray menu-ID references and a compile-time health concurrency bound.
- **Consolidated G0 additions:** `aegis-pairing` needless generic-argument borrows, coordinator snapshot `collapsible_if`, additional reviewed SHA-384 generic-argument borrow sites, and side-effect-free coordinator storage preflight (no lock file created during `Config::validate`).

## The one build / repair / verification command

In a **fresh extraction** of this complete source distribution on your Windows MSVC Rust workstation, open PowerShell in the directory with `Cargo.toml`:

```powershell
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -RequireWasm
```

The script backs up every `.rs` file before modification; attempts Clippy's compiler-provided **machine-applicable** source fixes; formats source; and then requires an unmodified strict Clippy pass, `cargo fmt --check`, all native Rust tests, coordinator-to-host grant integration, hybrid loopback smoke, WASM check and WASM Clippy. It never suppresses warnings, never reports G1–G7 as passed, and stops if any required test fails. It will not silently claim success if Clippy reports remaining non-machine-fixable warnings.

For a source tree **without Cargo.lock** you may generate a *development-only* lockfile:

```powershell
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -GenerateDevelopmentLockfile -RequireWasm
```

Review and commit the generated `Cargo.lock` before CI or packaging. Alternatively, copy the reviewed `Cargo.lock` from your prior build (the dependency manifests are unchanged from HF7). Confirm `rustup target list --installed` includes `wasm32-unknown-unknown`, or install that target with `rustup target add wasm32-unknown-unknown`.

For a strict **read-only** check that does not run Clippy's auto-fixer or mutate Rust source:

```powershell
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -CheckOnly -RequireWasm
```

The script stores complete logs and a machine-readable `verification.json` in `quality/consolidated-runs/<UTC timestamp>-<PID>/`. An automatic repair also saves original Rust files in `source-before-automatic-repair/`. Review the changes to your source after an automatic repair; the source archive itself is not overwritten.

After G0 passes, you may separately run the original M18 installer/Windows engineering gate:

```powershell
.\installer\Invoke-M18-EngineeringGates.ps1 -RequireWasm
```

## What has, and has not, been verified when publishing this source archive

**Executed in the packaging environment:** Python source-contract suite; archive entry/hash equality; Rust lexical structure checks; parsing of available TOML/JSON/WiX XML. The newly added Rust coordinator preflight regression test has **not** been executed in that environment.

**Not executed in the packaging environment:** `cargo check`, `cargo test`, `cargo clippy`, `cargo fmt` against an installed Rust toolchain, Windows service/GUI runtime, browser/WASM execution, WiX build, code signing and installation, physical two-Windows-machine screen/control sessions, Session-0 broker, production coordinator HA or relays. Rust Cargo/MSVC and Windows hosts were not available; the Rust download host was unreachable. The package remains a **NO-GO** for G0–G7 production release until independent executable evidence exists.

**Security boundary:** This is an experimental lab system. Keep remote access disabled in production, do not expose laboratory endpoints to the public Internet, and require host-local consent and pinned identity. A green Clippy/test run cannot substitute for session authorization review or Windows live acceptance.
