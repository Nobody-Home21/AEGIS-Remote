# AEGIS Remote Access — M16 v3.4.0 engineering release gates

**Classification:** experimental source-only. **Release decision:** NO-GO for production.
The measured status in the bundled validation report overrides any wording in a
README, UI, or CI file. Source-contract tests and archive hashes are not native
Rust tests, security acceptance, MSI installation, or two-machine validation.

## Status by gate

| Gate | Source progress | Exit condition not yet satisfied |
|---|---|---|
| G0 compilation | Rust workspace, strict Windows/CI scripts, M16 grant and registry Rust unit tests in source | Cargo.lock reviewed; `cargo fmt`, `cargo check`, Clippy, native/WASM tests, Windows release build all PASS |
| G1 grants | `aegis-authorization`: P-384 signed, 5-minute-max scope-bound grants; 1-use local memory ledger, typed keys and strict expiry | Actual coordinator issuer, secured key custody, issuer rotation, durable replay/revocation, endpoint proof of possession, grant consumption by live host, crypto review |
| G2 desktop | Existing foreground capture and opt-in isolated lab viewer; no changes claiming runtime success | Two independent Windows VMs run view/control/lock/stop negative test matrix with source and logs |
| G3 HTML5 | Prior shared Rust/WASM pairing proof | Browser network channel, authenticated encrypted stream, canvas/video renderer, input/clipboard permissions, three-browser acceptance |
| G4 unattended | Status-only Windows SCM service and foreground attended host | Secure session-0 broker, per-user agent IPC ACLs + challenge, user/session/desktop lifecycle, auth and unattended policy |
| G5 coordinator | Configured P-384 host public-key pins now required to issue pending sessions, stored key digest + technician issuer, schema-2 fail-closed snapshots | Secure enrollment protocol and device proof of possession, trusted IdP/JWKS rollover, HA DB, relay authorization, audited revoke |
| G6 installers | WiX MSI/EXE build scripts; MSI now signed and verified **before** EXE bundling; M16 Windows gate checks both outputs | Real code-signed builds, clean/upgrade/repair/uninstall/reboot/rollback on Windows VMs; signed bundle payload verification |
| G7 hosting | Separate example modes with no false service readiness | Three topology deployments, HA/failover, tenant isolation, TLS/relay/IdP outage and DR drills, audit+backup restore |

## Required Windows build and quality gate (disposable Windows 11 / Server 2025 VM)

Prerequisites: stable Rust MSVC, Windows SDK, WiX v5, Clippy/rustfmt, PowerShell,
Microsoft C++ build tools and (for WASM) the `wasm32-unknown-unknown` Rust target.
Use an approved Cargo registry mirror and pre-reviewed dependencies; do not
run an unreviewed development lockfile on production. On an isolated build VM:

```powershell
.\installer\Invoke-M16-EngineeringGates.ps1 -GenerateDevelopmentLockfile -RequireWasm
# Review Cargo.lock and check dependency licenses and provenance; commit in source control.
.\installer\Invoke-M16-EngineeringGates.ps1 -BuildInstallers -RequireWasm
```

The JSON `quality/windows-execution-m16.json` is the only evidence of the
machine-local build/CI gates; review any compiler output, test logs and hashes.
`LOCAL_GATES_PASS_PRODUCTION_BLOCKED` does **not** mean G1–G7 pass.

## G1/G5 security authorization test matrix

1. Signed grant succeeds only under a configured, independently pinned P-384
   coordinator public key and exact `key_id`.
2. Deny unsigned/altered data, wrong tenant, host P-384 key, technician issuer,
   technician subject, pairing verifier and client handshake nonce.
3. Deny expired, not-yet-valid, over-5-minute grants and control escalation.
4. Reuse of a consumed grant ID must be denied even under concurrency. **M16's
   in-memory ledger is not durable across restart** and is not a release gate.
5. Reject unauthenticated device enrollment, missing/disabled/duplicate pins,
   invalid P-384 points and stale pinned identities in snapshots.
6. Schema-1 snapshots must be refused on startup: the M16 schema-2 change is
   **not automatically migratable**. Archive and migrate under operator control.
7. Verify that `remote_ready=false`, `unattended_enabled=false`, and the
   `/v1/device-enrollments` endpoint remains non-operational.
8. Audit/log signed grant issuance, revocation, key rotation and enrollment only
   after full production APIs are implemented; no such API is present in M16.

## G2 two-machine Windows lab acceptance (must be executed by the operator)

- **Host VM:** Windows 11 standard signed-in user on isolated test VLAN.
  Start `aegis-attended-lab --host-windows-private-lab HOST_IP:PORT CONTROLLER_IP`
  from a user console. Do not run as Administrator or SYSTEM.
- **Controller VM:** use pinned host public identity and 256-bit one-time code.
  Launch `aegis-viewer-lab` and connect only to the exact host VM IP.
- Confirm actual screen pixels (not the synthetic PNG), view-only mode, then
  separate explicit control approval and a visible input effect.
- Attempt invalid code, wrong identity, wrong controller IP, replayed encrypted
  record, wrong pairing proof, expired code, deny of input in view-only mode.
- With a session active: lock screen, switch to UAC/Winlogon, log off, stop
  sharing, disconnect network, and exit user session; remote frames/input must
  cease. No green readiness simply because the SCM service is running.
- Repeat on Windows Server 2025 with an authorized foreground console.
- Record hostname/build, toolchain, process identity, ACLs, signed executable
  hashes, packet capture, screen/session observations and exact PASS/FAIL.

## G3 browser parity

Run Chrome/Edge/Firefox on a separate controller machine: encrypted live
frames, input acknowledgement, rekey/reconnect, clipboard permissions, text
entry/IME, multi-monitor, DPI changes, network outage and instant grant revoke.
**M16 does not include the network transport/renderer; this gate is NOT_RUN.**

## G4 secure Windows session broker design requirements

Service runs in Session 0 without an interactive UI, launches no unrestricted
shell, accepts no privileged remote input, and has an authenticated per-session
IPC channel to an explicitly selected user-session agent. IPC uses restrictive
Windows security descriptors, handles user SID/logon-session linkage,
challenge-response and short-lived authorization, and rejects Session 0
interactive capture and UAC/Winlogon/secure-desktop frames. Validate hard stops
on lock/logoff/disconnect/console switch and deny pre-logon control until a
separately reviewed privileged workflow exists. **Not implemented.**

## G6 installer lifecycle / signing

Use only a certificate issued for signing software under your own PKI/code-sign
policy. For an explicitly signed development build, pass `-SignThumbprint` to
`Build-Windows.ps1` in a controlled build environment; inspect timestamp and
`signtool verify /pa /all` for every artifact. The MSI must be signed **before**
WiX embeds it in the setup EXE. M16 source enforces that order.

On a **disposable** VM run the acceptance script only after clean build and
approved authorization. Test default MSI, HostOnly MSI, portable Quick Support,
EXE bootstrapper, silent install, repair, upgrade from an authorized previous
build, rollback, certificate changes, uninstall, restart and no-logon operation.
Record `msiexec /L*v` logs; code 3010 is **reboot pending**, not PASS.

## G7 topology matrix

- Self-hosted: own coordinator + identity keys + persistence + local relay
  only where explicitly deployed; no public listening by default.
- Hybrid: own coordinator with optional authenticated outbound relays, strict
  tenant pairing, egress filtering, relay outage and fallback drill.
- Cloud: independently managed tenant-isolated coordinator/relay, rotation,
  backups, audit, regional failover and service-disruption drills.

No topology can pass G7 until a complete actual remote session, enrollment,
authorization, recovery and audit are demonstrated under that topology.
