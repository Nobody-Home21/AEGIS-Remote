# AEGIS M24 HF1 — Rust Windows path literal remediation

## Exact reported failure

Both M23 and M24 sources previously contained an ordinary Rust string literal
for a Windows backup-import path. `\U`, `\A`, `\E`, and `\a` produced
syntax errors during `cargo fmt --all` before Clippy or NSIS packaging could
start. The single affected hint has been converted to an explicit Rust raw
string literal `r"..."`, preserving the displayed Windows path unchanged.

## Structural prevention

- `quality/rust_literal_sanity.py` scans normal string escapes across all Rust
  crate sources; it recognizes raw string syntax and skips nested comments.
  It is **not** a compiler, AST parser or borrow checker.
- `quality/tests/test_m24_hf1_rust_string_escape_regression.py` includes a
  negative test that reproduces the M23 source error and a positive test for
  the corrected hint.
- `installer/Invoke-RustLiteralPreflight.ps1` runs the scanner early in the
  Windows UI and edition build when Python 3 is available. With no Python,
  native `cargo fmt` and `cargo check` still provide syntax validation without
  introducing a new runtime dependency.
- Windows CI runs this source check before native Rust compilation.
- The underlying remote-control, authorization and signaling implementation
  remains unchanged. This repair is not a security or commercial acceptance.

## Build instructions

In the *existing* M23 checkout you can apply the one-line fix and continue
using its already-generated `Cargo.lock`. If extracting this complete HF1 ZIP
into a new directory, copy the validated existing Cargo.lock into the new
project root after verifying its provenance. Never treat an unreviewed lockfile
as a production-approved dependency set.

```powershell
cargo fmt --all
if ($LASTEXITCODE -ne 0) { throw 'Rust formatting failed' }
cargo check --locked -p aegis-ui --all-targets
if ($LASTEXITCODE -ne 0) { throw 'aegis-ui compile failed' }
cargo clippy --locked -p aegis-ui --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { throw 'aegis-ui strict Clippy failed' }
```

After native checks pass, build the Full edition via `Build-Full.cmd`, or
Host via `Build-Host.cmd` on M24. Only builds compiled from **this** source
should be packaged; `-PackageOnly` may silently reuse older binaries.

## Validation boundary

The Python source tests and Go signaling tests can run on Linux, but Rust,
Windows PowerShell, and NSIS were unavailable in the generating environment.
A successful Windows `cargo check`, strict Clippy and installation still need
actual evidence. Production release is **NO-GO** pending G0–G7 acceptance.
