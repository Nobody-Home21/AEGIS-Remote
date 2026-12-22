# AEGIS Remote Access — M18 G0–G7 release gates (December 9, 2026)

**STOP SHIP / NO GO.** This is a development source release. No release claim is permitted on a check that has not actually been executed and independently reviewed. G0–G7 require real Windows build and multi-machine/network infrastructure. No Cargo, rustc, WiX, or Windows session is available in this container. No developer may replace an actual test with a Python source-contract assertion.

## Verified in the current execution environment

- M17 source ZIP/TAR SHA256 match published manifest, and M18 derives from that exact source tree.
- Python source-contract suite (see M18 validation report), JSON/TOML/WiX XML parser checks, Rust lexical delimiter check, package archive/hashes.
- M18 source modifications: raw JWK private-field and curve checks, strict pre-consent browser signed-grant adapter, stale-frame/input protection, secure installer labeling and signature checks, Windows/Linux/WASM release scripts.
- **No Rust compilation, executable crypto tests, signed binaries, screen captures, browser live sessions, unattended control, relays or production hosting tests.**

## Gates and required executable outcomes

| Gate | Current | Required acceptance evidence |
|---|---|---|
| G0 | NOT PASSED | Reviewed Cargo.lock, successful `cargo check --locked --workspace --all-targets` on Windows, `cargo test --locked`, strict Clippy/rustfmt, WASM build and Linux core tests; no compiler warnings. |
| G1 | NOT PASSED | Independent verification of real hardware-bound device enrollment and grant signature, tenant/device/technician/handshake binding, revocation propagation, key rotation and replay across restarts/HA. |
| G2 | NOT PASSED | Two independent Windows VMs; actual desktop image verified (not synthetic), view-only/control, lock/UAC/Winlogon denial, host STOP, disconnected-session handling, rollback and input after frame acknowledgement. |
| G3 | NOT PASSED | Browser UI with authenticated WSS/WebRTC network path, encrypted rendered media, host input, permission and revocation handling, Chrome/Edge/Firefox coverage, network interruption/reconnect, mobile; this is not implemented. |
| G4 | NOT PASSED | Production service and per-user session broker with ACL-protected IPC, Windows identity impersonation checks, Session-0 isolation, no unauthorized secure desktop access, pre-login service running, configured unattended policy, reboot/logoff acceptance; this is not implemented. |
| G5 | NOT PASSED | Durable authenticated device key enrollment, JWKS rotation, issuer trust, auditable persistent authority, multi-tenant isolation, service HA/backup/restore, secure relays with measured outages; this is not implemented. |
| G6 | NOT PASSED | Compiled/signature-verified MSI + bootstrapper, secure host installation, silent/interactive install, upgrade, repair, uninstall, rollback, reboot 3010 handling, hash attestations; this has not been executed. |
| G7 | NOT PASSED | Independent self-hosted, hybrid relay and cloud-hosted deployments including live remote sessions, tenant isolation, failover, certificate changes, backups/restore and DR tests; not implemented or tested. |

## How to run M18 checks on Windows (disposable isolated machines)

```powershell
# Generate UNREVIEWED Cargo.lock for developer inspection (not a production gate).
.\installer\Invoke-M18-EngineeringGates.ps1 -GenerateDevelopmentLockfile -RequireWasm
# Review and commit Cargo.lock. Then build unsigned engineering MSI/EXE.
.\installer\Invoke-M18-EngineeringGates.ps1 -BuildInstallers -RequireWasm
# Run separately on Windows test host/controller with real user consent.
.\installer\Invoke-M18-TwoMachineAcceptance.ps1 -Role Host -HostAddress '10.12.34.10:34920' -ControllerIp '10.12.34.11'
```

The Windows acceptance script prompts for the matching consent and evidence. The sample IPs above are placeholders for an isolated lab, not public host setup. Never put raw JWTs in command arguments or log pairing codes. This script does not automatically claim acceptance.

## Source-only release evidence report

`python tools/evaluate_release.py --evidence quality/G0-G7_EVIDENCE.json --output quality/release-verdict.json`

The evaluator deliberately returns a nonzero result and NO-GO even if all files exist: SHA-256 integrity cannot establish machine provenance or independent review. Each recorded PASS must be supported by original test logs, signed artifacts, recorded acceptance and independent security review. Production release authorization must be separate from development tooling.

## Mandatory architecture remaining

1. Reproducible Rust/MSVC Windows toolchain and reviewed lockfile, Linux tests, browser tests and negative fuzzing.
2. Device private-key proof and persistent revocation integrated into signed grants with no bearer-code approval bypass.
3. Real browser media/control gateway using authenticated secure transport; not simply WASM crypto functions.
4. Service-to-session broker, secure desktop policy, unattended device enrollment and persistent host identity.
5. Backend: DB migrations, HA coordinator and relay pairing, issuer/JWKS rotation, tenant isolation, audit retention and disaster recovery.
6. MSI/EXE signing and full system testing on all targeted Windows versions.
7. Independent deployment and failover acceptance for all 3 hosting modes.

The `-Production` installer option remains intentionally blocked. It must not be unblocked merely because source tests pass.
