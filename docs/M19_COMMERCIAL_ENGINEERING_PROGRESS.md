# AEGIS M19: commercial engineering foundations — evidence and release gates

**Classification:** PRE-PRODUCTION, ENGINEERING ONLY. **Decision: NO-GO.**

## What was actually added

The M18 R5 source archive was preserved and extended with a standalone Go
mTLS signaling kernel in `services/aegis-signaling/` and a fail-closed
engineering verifier in `tools/run_m19_validation.py`.

The signaling kernel runs real HTTPS/TLS 1.3 with authenticated pinned-client
certificates. The executable refuses non-loopback listeners until a reviewed
public-ingress/rate-limit architecture is implemented. It supports tenant-scoped host presence, technician requests,
host acknowledgement (not real local-user consent), view/control scopes, replay-safe idempotent requests,
expiry and revocation. It carries **no screen pixels or input**. No existing
M18 Rust data-plane behavior was changed, because a large Rust rewrite cannot
be compiled on the packaging host and would not meet the requested assurance
standard.

The Go integration suite includes actual CA-signed client certificates and
real TLS endpoints, cross-tenant negative cases, race tests, expired/revoked
session tests, concurrent pending-request limits, duplicate-key JSON rejection,
slow-request and slow-response isolation tests, rejected non-loopback bind tests, and case-folded duplicate JSON rejection. All executable results are
recorded in the local evidence report. The security tests also reject case-folded
duplicate JSON fields and unaudited non-loopback listen addresses. Do not extrapolate these tests to a
production-grade SaaS.

## Current execution evidence (not a production attestation)

| Check | Evidence | Verdict |
|---|---|---|
| Go vet | Actual executable `go vet` | PASS (local Go 1.23.2) |
| Go race tests | Actual TLS 1.3 and race tests | PASS (local Go 1.23.2) |
| Go Windows cross-compile | `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` | PASS (binary not executed or signed) |
| Existing Rust source-contract tests | `pytest quality/tests` | PASS (source-level only) |
| Rust native/WASM compilation | Cargo/rustc unavailable; reviewed Cargo.lock absent | NOT RUN |
| Supported Go security compiler | Latest official 1.27.5, local is unsupported 1.23.2 | NOT MET |
| Live integrated media/input | New Go component not yet connected to Rust Host/Viewer | NOT RUN |
| Windows host broker, browser/WAN, multi-tenant DB, HA, signing | Not implemented/verified | NO-GO |

## Stop-ship invariants

1. Every endpoint identity must come from independently CA-verified mTLS and
   a pinned public key. An HTTP header or JSON field can never grant a role.
2. No tenant-scoped state is visible or revocable by another tenant or device.
3. No input or media permission exists until an enrolled host locally approves
   a scoped short-lived cryptographic grant, with active revocation polling.
   **The new signaling server does not yet implement this end-to-end invariant.**
4. A revoked or expired session never becomes approved again; concurrent
   requests must not bypass that terminal state.
5. No source change is made by quality validation; no missing test may be
   relabeled PASS; no unsigned engineering artifact is a commercial release.
6. No production credential, certificate private key, JWT or session secret is
   included in the distribution.

## Commercial work required to reach release candidate

**Critical-path sequence:** wire real Rust mTLS clients to signaling ->
per-user consent and Session-0-safe broker -> coordinator-signed, durable,
revocable session capabilities -> authenticated WAN relay/WebRTC media ->
HTML5/native viewer and multi-monitor capture -> production Postgres + tenant
RLS + KMS, billing and audit -> signed, upgradeable Windows installer ->
independent G0–G7 cross-platform and adversarial acceptance.

Each milestone is complete only after compiling all targets, running negative
and fault-injection tests, and verifying the feature end-to-end. The SaaS
signaling prototype is a working building block, **not** a hosted commercial
control plane. Preserve `quality/G0-G7_EVIDENCE.json` as NOT_RUN until proper
proof is obtained; do not modify the release verdict based on standalone Go
or Python tests.

## Local engineering validation

```powershell
python -B tools/run_m19_validation.py --output quality/m19-execution/verification.json
```

This runner never mutates source, auto-fixes Clippy or silently generates a
lockfile. It reports both successful executable tests and blocked native/WASM
checks, and always emits a commercial NO-GO verdict until the independent
release framework is revised and formally accepted. Use a committed, reviewed
`Cargo.lock`, a supported Go 1.27.5+ compiler, an actual Rust MSVC/WASM
toolchain, separate Windows test systems, and real SaaS infrastructure before
reconsidering any release gate.

## Commercial readiness matrix

`docs/M19_ACCEPTANCE_DELTA.json` maps the original M18 commercial capability
acceptance baseline to M19 evidence, preserving **NO-GO** for every user-facing
commercial requirement. It does not count standalone mTLS signaling unit and
integration tests as end-to-end remote-access acceptance.
