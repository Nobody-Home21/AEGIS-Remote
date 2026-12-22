# Windows acceptance checklist — AEGIS Rust v2.5

This checklist requires a disposable Windows 11 test VM and a Windows Server 2025 test VM. **Do not test unattended remote access on production endpoints.** The Rust version remains a non-remote-controlled shell and background supervisor.

## Phase 1 — Build provenance

- Check `rustc --version`, `cargo --version`, `wix --version`, the MSVC toolchain and Windows SDK.
- Generate/review and commit `Cargo.lock`, then run locked Rust tests, the release build, and WiX build.
- Verify the 5 compiled EXEs, MSI, optional setup EXE and portable Quick Support copy. Inspect PE architecture and Authenticode signatures before production consideration.
- Run `installer/Verify-Windows.ps1` after installing. Use `-RequireSigned` only for signed test builds.

## Phase 2 — Startup and recovery

- Install MSI with administrator authorization. Assert SCM service `AegisRemoteService` is `Automatic`, runs under `NT AUTHORITY\\LocalService`, and does not launch an interactive UI in Session 0.
- Check `http://127.0.0.1:34918/healthz`: service running=true; remote_ready=false; active_sessions=0; version=2.5.0.
- Log off all interactive users. Independently inspect SCM status through an authorized local administrative path. The service should remain running, but remote control must remain unavailable.
- Force-terminate the SERVICE PROCESS in the disposable VM, not through Stop-Service. Verify SCM applies configured restart actions and the listener returns. Verify normal Stop-Service does *not* trigger runaway restart.
- Reboot and check the service starts before any interactive logon. Repeat on Windows Server.

## Phase 3 — Tray and desktop

- Sign in as two separate standard users. Confirm one tray process per session and distinct per-user settings; no tray in Session 0.
- Toggle "Launch system tray at Windows sign-in", "Show tray status icon", "Open Full Desktop at my sign-in" and dark theme, then sign out/in. Confirm the service remains running independently.
- Ensure settings can be saved repeatedly (not only the first time) and that invalid/corrupt JSON files are not overwritten silently.
- Start Full Desktop, Host, and Quick Support. Verify status indicators: service health and remote-control readiness are distinct. Never show a green remote-ready state when only the status service is available.
- Inspect Task Manager and SCM for orphan tray/desktop processes after sign-out, log-off and uninstall.

## Phase 4 — MSI lifecycle and isolation

- Install default MSI, then uninstall. Verify service, HKLM tray startup, installed binaries and program shortcuts are removed; per-user data retention must be clearly documented.
- Test the Host-oriented MSI profile in a **fresh VM**: `msiexec.exe /i AEGISRemote-2.5.0-x64.msi ADDLOCAL=CoreService,HostStatus,TrayOnLogon /qn /norestart`.
- Test silent repair, full uninstall, upgrades from signed test build v2.4.0 where supported by Windows Installer product identity, and deliberate failure rollback. Do not claim this passes until Windows Installer logs are inspected.
- Test offline install and no outside infrastructure dependence for the service/status functionality.
- Check the status port binds only to `127.0.0.1`, not `0.0.0.0` or a LAN adapter; verify malformed requests are rejected.

## Phase 5 — Negative release gates

- Connection attempts to Windows sign-in/UAC/secure desktop remain unavailable; no privileged session worker exists.
- The session-policy crate must not be exposed over a public or unauthenticated network API.
- Verify no support code is fabricated, no remote-control UI control is enabled, and no Python/Node prototype runtime is included in installed Rust binaries.
- Rust-Web (WASM) is a UI shell only. A native real-browser handshake and media/control session are still unimplemented.

## Evidence to retain

Record Windows build logs, `cargo test` output, WiX compilation output, `sc.exe qc`/`qfailure`, event logs, hashes/signatures, before/after reboot status, user sign-in screenshots, MSI log and explicit pass/fail per item. A source package does not constitute runtime acceptance.
