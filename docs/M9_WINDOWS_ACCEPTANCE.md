# M9 Windows acceptance — what must be measured on a real machine

Run on disposable Windows 11 or Windows Server 2025 test VMs, not an operational endpoint. This is a source test plan and an executable script collection; tests have not executed in the container.

## 1. Prerequisites and compile gates

- Rust MSVC stable with `cargo`, `rustc`, `rustfmt`, `clippy`.
- WinSDK and MSVC native linker, WiX v5 and extensions; .NET for WiX installer tooling.
- Resolve and audit dependencies, generate Cargo.lock, run `cargo test --locked --workspace --exclude aegis-web`.
- Run `cargo fmt --all -- --check`, and Clippy for Windows.
- Build native Rust exe files and MSI/Setup EXE; inspect Windows Event Viewer and MSI logs if any command fails.
- Do not treat source-only structural checks as a substitute for compiler errors.

## 2. MSI lifecycle on clean VM

`Test-InstallerOnWindows.ps1 -MsiPath <compiled-msi> -ConfirmTestVm` installs the Host-only profile, verifies status and feature selection, runs MSI file repair, and uninstalls. It refuses to overwrite an existing AEGIS deployment, and saves MSI verbose logs and a JSON result. A clean uninstall must remove the service and tray sign-in registration. Full profile, upgrade and downgrade matrix remain separate manual gates.

## 3. Service without login

After installation, verify SCM StartMode=Auto, account LocalService, process PID, startup success before login, and recovery delays (5/15/60 seconds). Register the one-time SYSTEM boot probe, reboot, *do not sign in until the boot test has completed*, and inspect `%ProgramData%\AEGISRemote\Acceptance\headless-boot.json`. The JSON must report an NT AUTHORITY\SYSTEM run, service Running, active_sessions=0, remote_ready=false, and version 2.7.0. Remove the scheduled task afterward.

## 4. Tray and settings per user

Test normal sign-in, RDP session sign-in, two concurrent users, and sign-out. Verify one tray per interactive session; status amber for service running but remote unavailable, red/offline when unavailable; no fabricated green remote-ready. Verify each settings toggle, Save and Cancel, OS startup registration, and behavior after service crash/restart. Test Host-only profile with no Full Desktop installed.

## 5. Required failure injection

- Deny HKCU startup registry modification: preferences must not report Saved or persist when a true/false desktop-on-logon transition cannot be applied.
- Inject settings write failure: registry change must revert; rollback failure must be prominently shown.
- Send duplicate Host, Transfer-Encoding, Content-Length, pipelined or malformed health requests: no 200 response.
- Flood status endpoint with more than eight slow loopback clients: other probes should eventually recover; service must not expose a remote-control endpoint.
- Terminate status-only service in a disposable VM and verify SCM restarts with a different PID; consent/remote-control capabilities must remain disabled.
- Test file locking/corruption, small-window UI, custom install location, uninstaller cleanup, and older-version upgrade/downgrade behavior.

## 6. Product gates unaffected by M9

The current MSI/service/tray work does NOT enable Windows sign-in screen access, unattended remote control, private-network connectivity in the Rust engine, browser media, session encryption or central management. Those gates must be tested independently after implementation.
