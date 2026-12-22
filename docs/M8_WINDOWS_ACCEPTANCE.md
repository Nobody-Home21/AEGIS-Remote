# M8 v2.6 — Windows Build and Acceptance Gates

Execute on **disposable** Windows 11 and Windows Server 2025 VMs with snapshots. Tests of actual GUI behavior, SCM, installer runtime and network security are mandatory before any release.

## A. Rust toolchain and source gate

1. Install a recent Rust MSVC toolchain (>=1.89), Windows SDK/C++ build tools, WiX 5 CLI and UI/Bal extensions.
2. Run `cargo generate-lockfile` once, inspect and commit Cargo.lock, record `cargo -V`, `rustc -V`, `wix --version`.
3. Run `cargo fmt --all -- --check`, `cargo test --locked --workspace --exclude aegis-web`, `cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings`.
4. Run `cargo build --locked --release --target x86_64-pc-windows-msvc --workspace --exclude aegis-web` and inspect the five executable files; fix all compile failures.
5. Run `installer/Build-Web.ps1` separately with wasm32 target and wasm-bindgen CLI. Confirm browser loads over HTTPS, without claiming remote-control functionality.

## B. Install, upgrade, repair and uninstall

1. Run `installer/Build-Windows.ps1` with source and WiX extensions. Fail if MSI/EXE are missing or code-signing requirement is unmet.
2. Install default full MSI, then repeat with a custom Advanced installation directory; the verifier must locate the folder from SCM PathName. Verify exactly one LocalService SCM entry, Automatic start, three recovery delays and all five files; run `installer/Verify-Windows.ps1 -Edition Full`.
3. Install Host-only profile on a *separate VM* with ADDLOCAL=CoreService,HostStatus,TrayOnLogon. Verify no Full Desktop/QuickSupport installed, and tray Settings opens Host UI; run `Verify-Windows.ps1 -Edition HostOnly`.
4. Stop/start service through SCM. Simulate abnormal process failure in a disposable test VM and observe SCM 5/15/60s recovery; do not confuse stop/start with failure recovery.
5. Upgrade from a prior installed version. Check service reconfiguration and reinstall of HKLM Run keys. Roll back a deliberately failed MSI upgrade.
6. Repair an incomplete installation, then uninstall. Confirm service entry, Run key and program files are removed. Persist user config only under documented retention policy; never delete unrelated user data.

## C. Headless and tray acceptance

1. On a VM, run `Register-Headless-Acceptance.ps1` elevated and reboot deliberately. Do not sign in before the startup task has run.
2. Confirm `$env:ProgramData\AEGISRemote\Acceptance\headless-boot.json` shows PASS with `remote_ready=false`, `active_sessions=0`. Remove the scheduled task using `-Remove`.
3. Sign in as User A: one tray icon; amber = health supervisor running but remote unavailable, red = stopped. No green remote-ready status.
4. Open Settings from tray; uncheck tray on sign-in and save. Confirm tray exits, but service remains Running. Re-enable from Full Desktop/Host, confirm tray returns.
5. Repeat with User B and Fast User Switching; each session has its own tray singleton and isolated preferences.
6. Save a device in one Full Desktop window, edit from another stale window; second write must report a conflict rather than overwriting the first.
7. Corrupt settings/device JSON intentionally in a test profile. Check read-only behavior and preservation of corrupt source. Repair and refresh.
8. Toggle Settings and Cancel; no theme/sign-in changes should apply. Save and relaunch to confirm persistence.

## D. Remote-control gates still blocked

- Cannot claim control of Windows logon screen, unattended user access, UAC, encrypted media, or browser/native feature parity.
- These require separate capture/input/crypto/WebRTC/session-broker implementation plus consent, cross-tenant isolation, forced disconnect and failure tests.
- Existing Rust service health probe must remain read-only and loopback-only.
