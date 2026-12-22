# M7 v2.5: engineering release classification

**All new AEGIS application logic remains Rust.** WiX/PowerShell/YAML/Python files are build, deployment, or quality tooling. No Python/Tkinter or Node/JavaScript remote-control runtime is bundled into the Rust apps. A small JavaScript WASM bootstrap is required for browser initialization.

## Implemented source changes

- New `aegis-session` Rust crate: attended-only policy gate with external identity/transcript binding, host consent, strict control permissions, 30-minute TTL bound, recent authenticated frame references, replay fencing, and terminal revocation. Unit tests are included but **not run in this Linux authoring environment**, which has no Rust compiler.
- `aegis-common`: service probe additionally verifies the `service_running` field and exact protocol version; protects against treating an incompatible response as a healthy service; JSON settings writes now use per-process monotonic temp IDs and repeated-save tests; detects duplicate saved-device identifiers.
- `aegis-ui`: refuses to overwrite corrupted settings or saved-device files; runtime status still labels remote access unavailable.
- `aegis-web`: WASM WebRunner now obtains an `HtmlCanvasElement` from `web_sys` instead of passing a string ID.
- `installer`: separable MSI features (core service, Full Desktop, Host status, Quick Support, tray); Windows MSI and optional Burn EXE scripts run `cargo test` by default, with optional strict checks and Authenticode signing.
- `.github/workflows/windows-engineering.yml`: Windows build/MSI and Rust/WASM compilation workflows. It has **not run** in this environment.
- `installer/Verify-Windows.ps1`: checks file presence, SCM start mode, LocalService identity, failure-action policy, tray registration, and local health. Optional Authenticode verification.
- `installer/Build-Web.ps1`: builds the Rust WASM UI shell and bindgen glue once a matching toolchain is available.

## Build commands on a Windows 11 or Windows Server development machine

Install the Rust stable x64 MSVC toolchain, Windows SDK, .NET SDK, WiX v5 CLI and its optional Bal extension. First build may require internet access for Cargo dependencies. Review and commit generated `Cargo.lock` before creating any production artifact.

```
.\installer\Build-Windows.ps1 -SkipBundle
.\installer\Verify-Windows.ps1
```

Optional EXE bootstrapper: `\installer\Build-Windows.ps1` (without `-SkipBundle`).

A deployment-safe release additionally requires code signing, a pinned Cargo.lock, compilation, runtime testing, and security review. This package contains source/installer definitions only, **no compiled MSI or EXE**.

## MSI feature selection (for engineering environments)

A Host-only install using the authored WiX features, after the MSI is compiled:

```
msiexec.exe /i AEGISRemote-2.5.0-x64.msi ADDLOCAL=CoreService,HostStatus,TrayOnLogon /qn /norestart
```

The default MSI selects all features. The Full Desktop client and Quick Support executable are installed by default, but **none of these can establish a remote desktop session yet**. The Host-only option is an install profile, *not* a remote-controllable unattended Host.

## Hard blockers (must remain open)

- Rust binaries not compiled/tested on Windows; WiX XML not compiled into an MSI; no Authenticode signatures.
- No remote screen capture, image streaming, remote input, clipboard, file transfer, live support codes, login-screen control, enrollment or unattended access in the Rust runtime.
- No authenticated network transport or validated P-384 + ML-KEM-1024 handshake in the Rust runtime. The policy crate is neither crypto nor E2EE and should not be plugged into an unauthenticated transport.
- No browser-to-native remote-control parity, no real WebRTC/ICE/TURN/SFrame media, no multi-IdP federation, no self-hosted coordination or cloud-relay operation.
- No tested updates/rollback, silent Host provisioning, disaster recovery, or real Windows multi-user acceptance.

## Next gates

1. Run the GitHub Actions/Windows VM build to get actual compiler and WiX results; remediate reported issues.
2. Confirm live SCM service lifecycle, restart, reboot, sign-in tray, settings writes, uninstall/upgrade rollback and code signing on Windows 11 and Server 2025.
3. Implement and security-review mutually authenticated Rust transport; bind session keys and a trusted local Host consent event to the policy gate.
4. Implement Rust Windows capture/authorized input in the correct interactive session with a per-session broker and explicit Winlogon/UAC model.
5. Prove working native and HTML5 parity in Edge/Chrome using the same authenticated cryptographic protocol.
