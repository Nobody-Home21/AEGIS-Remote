# AEGIS M18 v3.6.0 -- Consolidated G0 compiler/Clippy remediation

**Delivery classification:** development Rust source only. Do not install as
production remote support. No native Rust toolchain, Windows test machines,
WiX or code-signing key is available to this packaging environment.

## Root causes found in the December 10 Windows execution log

1. `aegis-attended` had a top-level `std::io::Write` import that only the test
   module needed. Running `cargo clippy --fix` removed the unused library import,
   leaving three test-only `TcpStream::write_all` calls without the trait in
   scope, which caused E0599. Corrected with a test-local trait import.
2. Four host session entry points carried eight or nine parameters. Strict
   Clippy rejects them with `too_many_arguments`. Corrected structurally using
   the owned `HostBackends` record; all caller sites were updated.
3. A separate UI background worker also accepted eight arguments. It now takes
   one `WorkerConnection` plus the worker channels and stop signal.
4. The Cargo manifest declared `aegis-session` for the smoke-test client but
   its source never referenced that crate. It now validates the shared binding
   schema during the smoke test; no dependency graph change is required.
5. The consolidated gate automatically ran Clippy's source-changing fixer,
   creating a new missing-trait compiler error. The default is now read-only;
   formatting and Clippy mutation require separate explicit flags.
6. Native Cargo progress sent to stderr was presented as a Windows PowerShell
   `NativeCommandError` even when the process exited 0. Logs now convert native
   stderr records to text and rely on exit codes.

## Correct acceptance procedure

Use Windows 10/11/Server test hosts with the Rust MSVC toolchain (matching
required compiler version), the WASM target if testing web, and the Windows SDK.
In a fresh extraction of the full ZIP, execute:

```powershell
# Development only when no reviewed Cargo.lock exists
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -GenerateDevelopmentLockfile -ApplyFormatting -RequireWasm

# Read-only follow-up with reviewed Cargo.lock present
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -RequireWasm
```

Results should be saved from `quality\consolidated-runs\<timestamp>\verification.json`
along with the step logs and the reviewed lockfile. For code review, compare
source SHA-256 before/after the optional formatting normalization. Never enable
`-ApplyAutoFixes` in CI/release validation. It is an opt-in development aid only.

### Mandatory G0 evidence

- `cargo check --locked --workspace --exclude aegis-web --all-targets`
- `cargo fmt --all -- --check`
- `cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings`
- `cargo test --locked --workspace --exclude aegis-web`
- `cargo test --locked -p aegis-coordinator --test m17_authorized_attended`
- `cargo run --locked --release -p aegis-session-client -- --self-test`
- `cargo check --locked --target wasm32-unknown-unknown -p aegis-browser-session -p aegis-web`
- `cargo clippy --locked --target wasm32-unknown-unknown -p aegis-browser-session -p aegis-web --all-targets -- -D warnings`

### Important distinction

These native/WASM checks are separate from true Windows two-machine screen
sharing, live browser network remote control, Session-0 brokerage, enterprise
identity lifecycle, signed MSI/EXE installation and all three hosting modes.
All production gates **G0-G7 remain NO-GO** without independent executable
acceptance. No test result from a Windows workstation has been independently
reproduced in this build environment.
