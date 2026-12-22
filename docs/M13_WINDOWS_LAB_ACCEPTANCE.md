# M13 Windows-to-Windows attended lab — manual acceptance, never production

## Purpose and hard limits

M13 adds an opt-in **foreground attended** Rust Windows capture/controller
path for two **disposable** Windows VMs on a **firewalled, isolated** RFC1918
segment. The default listener is loopback-only. The host requires an exact
allowed technician source IPv4 address and explicit local **APPROVE VIEW** or
**APPROVE CONTROL**. The controller requires the exact P-384 uncompressed SEC1
host public key (97 bytes, hex) and 256-bit random one-time code. Encrypted
frames use the source-level P-384 + ML-KEM-1024 protocol.

This pairing mechanism is *not* PAKE, TLS 1.3 hybrid, audited authorization,
IdP-backed enrollment, durable host identity or a production permission grant.
The verifier remains bearer-equivalent and can be replayed until consumed.
Only test with disposable accounts, synthetic content and no sensitive data.
Never port-forward, expose through VPN shared with untrusted peers, or run as a
Windows service/SYSTEM. Do not interpret service `/healthz` as remote readiness.

## Before starting

1. Provision Windows 11 VM-A (Host) and VM-B (Controller), each with a different
   RFC1918 IP on an isolated lab VLAN. Do not use domain administrator accounts.
2. Build M13 on a Windows test builder using:
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\installer\Invoke-M13-EngineeringGates.ps1 -GenerateDevelopmentLockfile -BuildInstallers`
   Review/commit `Cargo.lock`; do **not** distribute binaries if any build/test
   gate fails. The MSI excludes the lab binaries intentionally.
3. Transfer `dist/engineering-lab-only/aegis-attended-lab.exe` to VM-A and
   `dist/engineering-lab-only/aegis-viewer-lab.exe` to VM-B. Never use the
   compiled app under an elevated process account.
4. On VM-A, add a temporary inbound Windows Firewall allow rule for **one exact
   controller IP and one port only**, using an isolated lab profile, then remove
   it after the test. Do not use `Any` or open all ports.

## Test sequence

On VM-A, launch from a **standard, signed-in interactive user** session:

```powershell
.\aegis-attended-lab.exe --host-windows-private-lab 192.168.40.11:34920 192.168.40.22
```

The app displays one-time pairing secret and host SEC1 public key. Check local
consent before entering `APPROVE VIEW`. On VM-B open `aegis-viewer-lab.exe`,
check **Isolated private lab**, enter `192.168.40.11:34920` and the exact
host identity pin and 64-char pairing secret; click **Connect once**. Verify
that the displayed pixels come from VM-A, with matching dimensions; confirm
no mouse/keyboard control is executed in view-only mode.

Repeat with fresh pairing and **APPROVE CONTROL**. Click within the image and
verify that the host cursor moves/clicks only while the host desktop is
available. Verify wrong/expired code, wrong identity, wrong peer IP, public IP,
malformed images, unapproved control and second-use attempts fail closed.

While connected: type `STOP` in VM-A host console, lock VM-A, disconnect VM-A
network, sign out, and expire the permit in separate runs. Each must close
viewing and reject further input. Test at least one 3840x2160 frame (if capture
fits the 4 MiB PNG limit), repeated resize, and 5-minute expiry. Collect logs,
Windows build IDs, IPs (omit secrets), source hashes and screen evidence.

## Exact release gate record

| Gate | Acceptance requirement | M13 delivery status |
|---|---|---|
| G0 | Cargo test + Clippy + rustfmt + Windows build | NOT EXECUTED here |
| G1 | Crypto audit; authenticated technician/device grant, anti-replay and independent verification | OPEN |
| G2 | Real Windows attended two-machine view/control, lock/revoke, negative tests | NOT EXECUTED |
| G3 | HTML5 authenticated WSS/WebRTC live media, consented input, full browser tests | NOT IMPLEMENTED |
| G4 | Audited, least-privilege Windows user-session broker, post-logoff lifecycle | NOT IMPLEMENTED |
| G5 | Enrollment, persistent audit/storage, JWK rotation, HA and production relays | OPEN |
| G6 | Signed MSI, EXE, upgrades/uninstall/repair and recovery tests | NOT EXECUTED |
| G7 | Actual self-hosted/hybrid/cloud integrated production deployments and DR tests | NOT IMPLEMENTED |

## Cleanup

Close the viewer, stop sharing on VM-A, delete the temporary firewall rule,
remove lab binaries and secrets, and power down/discard both disposable VMs.
