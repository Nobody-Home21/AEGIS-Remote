# M10 Windows runbook (execute in a disposable development VM)

Requirements: Rust stable + MSVC toolchain + Windows SDK + WiX + an actual
logged-in STANDARD Windows user + two Windows computers for the final session
acceptance. Do not test with real users or open firewall ports to the internet.

1. Verify Cargo/rustc and record compiler versions.
2. `cargo generate-lockfile` then review and commit dependency resolution.
3. `cargo fmt --all -- --check`, `cargo test --locked --workspace --exclude aegis-web`.
4. `cargo run --locked -p aegis-session-client -- --self-test` (encrypted local smoke).
5. Compile `aegis-browser-session` for wasm32 and `aegis-web`.
6. `./installer/Build-Windows.ps1 -Strict` for **unsigned development** binaries.
7. Inspect process signatures and SHA256; never use unsigned binaries in production.
8. Install Host-only MSI on a fresh VM. Verify service status before any login,
   SCM recovery, and that `remote_ready=false`. Repair/reboot/uninstall.
9. Sign in as standard user; open Host and click Test local screen capture.
   Expected local resolution only, no file saved or content transferred.
10. On second Windows machine repeat smoke and verify tray config Save/Cancel.
11. STOP: AEGIS M10 has no network remote-control path or unattended broker.
    Do not classify real Windows/HTML5 remote-control acceptance as passed.

Any compiled errors in M10 source must be fixed before publishing binaries.
No fabricated signatures or developer bypasses are permitted.
