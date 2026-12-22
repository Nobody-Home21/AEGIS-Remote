# M15 Windows / Rust acceptance plan — STOP-SHIP until executed

This is a **test plan**, not results. Work only on disposable Windows 11 and Server 2025 VMs; do not deploy the development client, coordinator or test listener on production networks. No native Rust compiler, Windows runtime, MSI verification, or two-machine connection was available to the M15 packaging session.

## A. Cargo compilation and provenance (G0)

Record `rustc --version`, `cargo --version`, `rustup show`, Windows SDK, `wix --version`, and approved registry configuration. Run `./installer/Invoke-M15-EngineeringGates.ps1 -GenerateDevelopmentLockfile` only to create an unreviewed development lockfile; inspect every direct/transitive dependency, then commit `Cargo.lock`. Repeat in strict mode with `-RequireWasm -BuildInstallers`. Review `quality/windows-execution-m15.json` and raw Cargo diagnostics; test every crate including the M15 coordinator snapshot tests (`cargo test --locked -p aegis-coordinator`) and attended viewer tests (`cargo test --locked -p aegis-attended -p aegis-ui`). Any failure blocks distribution.

Check that the production MSI excludes `aegis-viewer-lab.exe` and `aegis-attended-lab.exe` and that the status-only Windows service still reports `remote_ready=false`, `active_sessions=0`. No privilege escalation, Session-0 interactivity or unattended remoting is allowed.

## B. Coordinator snapshot durability (M15 addition)

With the lab coordinator **stopped**, create a dedicated private directory under a disposable VM's test data volume. On Windows grant access only to the identity running the coordinator and approved local Administrators; disable inherited broad Users/Everyone/Authenticated Users access. Example config field: `"session_store_path": "C:\\AEGIS-Lab-Private\\sessions.json"`. This field is optional and **must not** default to a shared or world-readable path. Avoid preloading secrets into a placeholder example JSON. Store is a lab snapshot of pending sessions, not an enrollment DB or a cryptographic authorization grant.

Execute the following in order: valid IdP token creates a pending session; restart and verify it is still pending and tenant-scoped; revoke it and restart and confirm it cannot be pending again; verify 32 simultaneous pending requests per technician are the maximum; inject invalid JSON, duplicate ID, cross-tenant records, expired records, oversized file and wrong ACL; expected startup rejection (or removal of expired records). Launch a second coordinator process using the same snapshot; expected exclusive lock failure. Force a disk-write failure; a new request must not report `201 Created` and a revocation must not report `204 No Content` unless durable commit succeeds. Inspect snapshot permissions and reject symlinks/reparse-point abuse. The prototype has no distributed locking or HA replication; two hosts must never share one snapshot by file share.

## C. Attended two-machine lab (G1/G2)

Use a dedicated isolated RFC1918 VLAN, for example host `192.168.40.11`, viewer `192.168.40.22`; restrict host inbound TCP/34920 to the exact viewer IP and remove the firewall rule afterward. On the host, run `aegis-attended-lab.exe --host-windows-private-lab 192.168.40.11:34920 192.168.40.22` under a signed-in **non-elevated** console user. Approve `APPROVE VIEW` locally and enter the host's actual pinned public key and one-time code in `aegis-viewer-lab.exe` on the other VM. Confirm actual remote pixels, not synthetic fixtures; repeat with a fresh one-time code and `APPROVE CONTROL` for bounded click tests. Confirm controls always use the displayed frame index, and stale/replayed/future frame references are refused. Test STOP, closing the viewer, a full control queue, stalled renderer, host lock, UAC desktop, sign-out, crash, malicious verifier-only controller, wrong code/pin, partial TCP frame, wrong exact source IP and expiry. Record raw PASS/FAIL evidence, do not infer success from source tests.

## D. Installer lifecycle (G6)

With a **fresh** disposable VM, install the unsigned engineering MSI using `installer/Test-InstallerOnWindows.ps1 -MsiPath <full-path> -ConfirmTestVm`. Validate service registration, LocalService identity, logon tray, repair, and full uninstall with MSI logs. Treat exit 3010 (reboot required) as a **blocked phase**: reboot and separately re-run the post-reboot service/installer acceptance before counting PASS. Run Windows 11 and Server 2025, with both no-user-signed-in and two-user-session conditions. Confirm health endpoint loopback-only. Test elevated/not-elevated installer failures, rollback, Windows Defender and code-signing inspection. No production signing or release promotion is permitted on M15.

## E. Intentionally blocked release capabilities (G3/G4/G5/G7)

HTML5: no WSS/WebRTC signaling, live rendering, keyboard/IME, clipboard, file transfer or reconnect. Managed unattended Host: no independently audited session broker, pre-login access, technician/device grant authority, or Windows secure-desktop policy. Coordinator: local snapshot does not provide enrolled device identities, dynamic key rotation, tenant-isolated relays, HA, audit, or SaaS control plane. Hosting modes: self-hosted/hybrid/cloud remain configuration declarations, not deployments. Mark these gates **FAIL / NOT IMPLEMENTED** until they are individually built and tested.

## Retain evidence

Approved `Cargo.lock` provenance, compiler and Rust test outputs, compiled PE hashes, signature verification, all MSI logs, Windows Event Viewer/SCM outputs, isolated firewall configuration, authenticated session denial traces (redact keys and code), actual display recordings from the disposable test systems, coordinator store/corruption/lock tests, browser traces once implemented, and a separate G0–G7 signoff. Source archive checksums never substitute for these acceptance criteria.
