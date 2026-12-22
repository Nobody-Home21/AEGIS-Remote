# M18 v3.6.0 Build HF3: viewer E0509 and winit 0.30 tray migration

Cumulative full-source archive includes HF1 (ML-KEM 0.3.7) and HF2
(aegis-service unit-test import). The reported current build was in the **HF1**
source directory, so the cumulative `FROM_HF1.patch` must be used if updating
that directory. `FROM_HF2.patch` applies only to the HF2 source tree.

## E0509 fix

`LabViewer` implements `Drop` to signal worker cancellation. Struct-update
syntax (`LabViewer {..., ..Default::default()}`) moves non-Copy fields from a
Drop-bearing temporary and is illegal in Rust. Initialize a mutable
`LabViewer::default()` and assign endpoint/status/coordinator individually.
No security/session or worker teardown logic is removed.

## Tray warnings

- Remove redundant parentheses in the icon accent expression.
- Replace deprecated winit 0.30 `EventLoop::run` closure with the supported
  `ApplicationHandler` and `EventLoop::run_app`, preserving settings checks,
  service status polling, menu event draining, singleton behavior and tray
  object lifetime. Windows tray runtime still requires real Windows testing.
- Cargo's unused dependency `aegis-session` warning in
  `aegis-session-client/Cargo.toml` is nonfatal and deliberately left unchanged
  in this limited compiler hotfix to avoid an unreviewed lockfile update.

## Windows verification from project root

```powershell
# Create/review Cargo.lock first if not already present.
cargo check --locked -p aegis-ui --bin aegis-viewer-lab --all-targets
cargo test --locked -p aegis-ui --bin aegis-viewer-lab
cargo check --locked -p aegis-tray --all-targets
cargo check --locked -p aegis-service --all-targets
cargo test --locked -p aegis-service
cargo check --locked --workspace --exclude aegis-web --all-targets
cargo test --locked --workspace --exclude aegis-web
cargo fmt --all -- --check
cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
```

The build scripts' G0-G7 promotion must remain blocked until native Windows,
networked control and installer acceptance evidence is produced. A successful
Python source-contract run is not a successful Rust build.
