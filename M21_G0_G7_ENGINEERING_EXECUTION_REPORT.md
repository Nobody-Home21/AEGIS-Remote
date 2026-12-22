# AEGIS M21 — G0–G7 engineering execution and remaining release blockers

**Assessment date:** December 11, 2026. **Production/commercial release: NO-GO.**  
**Scope:** M20 HF2 cumulative source plus M21 durable signaling, fail-closed recovery, multi-role signed acceptance, Windows evidence collectors and negative tests.  
**Important:** This document distinguishes executable subsystem proof from complete commercial release acceptance. A single green installer, Rust binary or source test is not an operational remote-access system.

## 1. What was actually implemented

1. **Durable single-node signaling ledger (G1/G5 partial).** Added `services/aegis-signaling/durable.go`, a bounded private file store with single-writer lock, explicit one-time initialization, checksum and JSON structure checks, hard size/capacity limits, atomic temporary-file replacement and sync, and no automatic reset or unsafe lock stealing.
2. **Replay and revocation semantics (G1 partial).** Successful session transitions are persisted before a success response. Request IDs are durably scoped to tenant+technician and remain consumed after session tombstone purging. Any previously active/pending session is forcibly revoked on restart. Presence is intentionally ephemeral and must be refreshed. Store I/O errors return 503 and put the service into a fail-stop state rather than regranting access from uncertain state.
3. **mTLS integration (G1/G5 partial).** The Go control-plane executable now requires `state_file` and an explicit `-init-state` operation. The actual TLS 1.3/mTLS test suite exercises creating, acknowledging, revoking and restarting the server using the same pinned principals and verifies that replay is denied. Cross-tenant access remains denied.
4. **Negative storage tests (G1/G5 partial).** Tests cover corrupt state, duplicate and case-aliased JSON fields, symlinks, unsafe POSIX permissions, second writer, deleted history, active-session restart, replay after tombstone expiration and storage failure after request parse.
5. **Signed evidence release gatekeeper (G0–G7 process).** Added `tools/m21_gatekeeper.py`. Each gate has an explicit checklist. Receipt JSON must be signed with independently provisioned P-384 ECDSA attestor keys, bound to the checked-out source fingerprint and real, SHA-256 matching evidence files. Two different trusted roles are required per gate; G2 specifically requires two distinct endpoint identifiers. Missing, forged, out-of-scope, stale and incomplete records are refused. Even complete signed receipts say **EVIDENCE_COMPLETE_PENDING_FINAL_REVIEW**, never automatic commercial approval.
6. **Windows engineering acceptance probes (G2/G6 process).** Added a disposable-VM QuickSupport portable-isolation check and a manual two-machine attended lab collector. These do **not** self-certify G2/G6; both require independent security/QA sign-off and real Windows computers. Neither uses a lab screenshot as production proof.

## 2. G0–G7 current implementation and acceptance

| Gate | Implemented source changes / existing laboratory capabilities | Evidence actually exercised in authoring environment | Remaining release-critical requirement | Gate |
|---|---|---|---|---|
| **G0** | Existing cross-target `release_sanity.py`; native & WASM gates; M21 Go tests | Python source suite, Go real mTLS/race/vet and Go Windows **cross-compilation only** | Reviewed `Cargo.lock`; Rust native/WASM compile, Clippy, tests, signed reproducible build and Windows executable acceptance | **NOT PASSED** |
| **G1** | Rust opt-in P-384 issued grant lab; M21 Go durable request/revoke ledger | Go mTLS restart/replay/corruption and negative tests | Hardware-backed long-lived identity, device enrollment/proof, consent-bound verified grants at *every* Rust media/input operation, independent crypto review, shared durable revocation | **PARTIAL / NOT ACCEPTED** |
| **G2** | Attended Rust private-network lab code, protected frame protocol; M21 two-PC evidence collector | Rust binary and two Windows systems unavailable here | Verified real full↔host authenticated encrypted session, multi-monitor view, input, DPI, STOP, UAC/lock, reconnect on **two distinct Windows machines** | **NOT ACCEPTED** |
| **G3** | WebAssembly preview, browser crypto crate and cross-target source contracts | Rust WASM runtime/browser unavailable | Real web SSO, encrypted streaming, browser input, relay/proxy, revocation, Edge/Chrome/Firefox automated acceptance | **NOT ACCEPTED** |
| **G4** | Windows status service and host capture laboratory with secure-desktop guardrails | No Windows Session-0 broker runtime | Broker with authenticated per-user IPC ACLs; session switching; user presence; unattended policy; UAC/Winlogon/lock isolation and reboot tests | **NOT ACCEPTED** |
| **G5** | M21 single-node durable signaling, per-tenant mTLS identity, bounded replay history | Go storage/TLS restart and cross-tenant negative tests | Multi-node consensus or transactionally durable shared tenant DB; enrollment/IdP/JWKS rotation; HA relay fleet, audit, backup/restore, DR and pen test | **PARTIAL / NOT ACCEPTED** |
| **G6** | Separate NSIS Full/Host installer sources and portable QuickSupport; M21 portable VM checker | No Windows NSIS compile, signing, install/repair/uninstall performed here | Sign all edition artifacts, verify trust/provenance, run independent silent install, service lifecycle, repair/upgrade/rollback/reboot/uninstall tests | **NOT ACCEPTED** |
| **G7** | Existing self-hosted/hybrid/cloud configuration concepts, isolated signaling | No real WAN, TLS proxies, regional systems or multi-node HA | Three real complete deployment modes, external networks, relay choice, cross-tenant abuse cases, failover, SLOs, operational on-call/BCDR | **NOT ACCEPTED** |

**Do not equate M21 durable Go signaling with production SaaS.** The service remains loopback-only, standalone, single writer, incapable of issuing authorization for Rust desktop control. Its JSON SHA-256 checksum is not an authenticated tamper-proof record; independent backups, trusted storage and Windows NTFS ACL validation remain necessary. The lockfile and current Go compiler security baseline are still blockers to deployable builds.

## 3. Run the executable checks now

### A. Python source tests and Go security tests

```powershell
python -B -m pytest -q quality/tests
Push-Location services\aegis-signaling
try {
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw 'Go vet failed' }
    go test -race -count=3 ./...
    if ($LASTEXITCODE -ne 0) { throw 'Go race tests failed' }
} finally { Pop-Location }
```

Go signaling requires a supported patched **Go 1.27.5+** toolchain to **start**. Running tests on an older Go version does NOT qualify as a deployable binary.

### B. Native Windows and WASM G0

Supply a reviewed, source-matched `Cargo.lock`; install MSVC/Rust, the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` as appropriate. Then run:

```powershell
.\Run-Full-Sanity.cmd
```

The result is `quality\audit-evidence\...\verification.json`. Do not ignore nonzero exit codes, missing tests, or `NOT_RUN` labels. A `PENDING_REVIEW` G0 status still requires dependency review and signed provenance.

### C. Validate the real Windows G2 lab, but do not mark G2 passed by assertion

Use **two isolated, nonproduction Windows PCs/VMs** and the compiled `dist\engineering-lab-only` binaries. On each PC run `installer\Invoke-M21-Windows-AttendedEvidence.ps1 -ConfirmDisposableLab` with the appropriate `-Role Host` or `Controller`, explicit RFC1918 addresses, coordinator enrollment, pending-session UUID and the host challenge. The script wraps the older M18 interactive authorized lab acceptance, saves evidence, and refuses automatic G2 acceptance. QA must independently test STOP, input consent, secure desktop, operator identity, lock and disconnection.

### D. Separate Windows installer life cycles

On dedicated disposable VMs, run the included `installer\Test-NSIS-OnWindows.ps1 -Edition Full` and independently `-Edition Host`, providing the matching edition-specific EXE. Then, on a fresh disposable VM without managed AEGIS, run:

```powershell
.\installer\Test-M21-PortableQuickSupport.ps1 -ConfirmDisposableVm `
  -PortableExe '.\dist\M20-Engineering-Editions\QuickSupport\AEGISQuickSupport-3.6.0.exe'
```

This is a *separation* test, not proof that QuickSupport can establish a remote-support session. Verify signatures and recovery separately.

### E. Independent gatekeeper—NO self-attestation

```powershell
python -B tools\m21_gatekeeper.py `
  --evidence quality\gate-evidence `
  --output quality\gate-assessment-m21.json
```

With no out-of-band approved trust policy, **NO_GO is the correct result and exit code 1**. A policy with independently provisioned P-384 public keys can be supplied with `--trusted-signers <path>` after separate release governance. The tool never generates attestor keys or grants production GO. Test artifacts and user-authored JSON alone are not trusted evidence.

## 4. Immediate remaining engineering sequence

- **M22 / G0 + G2:** Freeze UX and edition scope; obtain reviewed `Cargo.lock`, run native/WASM clean builds; integrate one existing Rust attended Host/client encrypted session into the actual Full and Host entry points, preserving explicit local view/control consent, exact coordinator-issued grant scope and immediate STOP. Record real Windows two-PC positive/negative tests.
- **M23 / G1 + G4:** Build a least-privilege Windows Session 0 broker with signed local IPC, certified desktop guardrails, enrollment and policy updates, followed by secure unattended opt-in and reboot/relogin tests.
- **M24 / G3 + G5:** Integrate the browser to an authenticated encrypted media path and replace the file ledger with an independently audited replicated database/authorization authority, IdP/JWKS lifecycle and cross-network relay fleet.
- **M25 / G6 + G7:** Sign edition-specific installers, implement upgrade/repair/rollback, operationalize the three deployment modes, perform fault injection/BCDR, security audit and release-review sign-off.

**Release decision remains NO-GO.** This milestone delivers meaningful G1/G5 durability improvements and stronger objective acceptance instrumentation; it does not claim end-to-end TeamViewer-class operation is complete.
