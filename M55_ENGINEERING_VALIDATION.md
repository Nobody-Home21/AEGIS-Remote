# AEGIS M55 — Engineering validation and release assessment

**Date:** 2026-12-15 (UTC)  
**Classification:** Complete cumulative engineering source, **production NO-GO**.  
**Existing HUB:** NOT changed, stopped, reconfigured, enrolled, or upgraded.

## Changed implementation

The baseline was independently extracted from the SHA-256-verified M54 ZIP
(`54b1c5e86393cc68eb75159985b7e9a33693bccdcfa3ac84ed462b58e7f61f4c`).
Exactly **three Rust source files** were intentionally changed; all **82**
Rust files remain. Prior pinned mTLS, PKI, audit, managed enrollment, and HUB
server feature-gating sources are unchanged.

1. `crates/aegis-hub/src/bin/aegis-link.rs`: Controller presence renewal now
   spans the pending consent interval. Host human consent no longer blocks Tokio
   signed presence or Ctrl+C. The request has a bounded join deadline; transient
   pending poll failures retry (maximum five); a changed idempotency `request_id`
   is rejected in addition to requester/target/scope/expiry. It rejects a
   signaling response that falsely claims desktop control authorization.
2. `crates/aegis-hub/src/managed_relay.rs`: Reuses the P-384 presence watchdog
   across the entire workflow. Optional verified local viewer launching checks
   an absolute file path, exact LAB filename, file type, SHA-256 fingerprint,
   and UNIX executable permissions. It uses `tokio::process::Command` with a
   fixed `--client` argument and no shell, reports viewer failures, and kills
   a lingering local child on teardown.
3. `crates/aegis-attended/src/main.rs`: The existing attended Windows Host can
   bind an exact approved localhost port via `--host-windows-live-port`, while
   retaining per-session foreground consent, an ephemeral Host public key,
   one-time code and refusal to operate on Windows secure/service desktops.

**No password, Quick, unattended or browser desktop control is activated.**
The attended LAB viewer receives one encrypted PNG frame and disconnects; it is
not a continuous Full-client GUI. The inner Host-key and one-time code remain
independently verified; a production-grade cryptographic binding to the managed
request/tenant is still absent.

## Executable verification completed here

| Test group | Passed | Skipped | Outcome |
| --- | ---: | ---: | --- |
| Historical product, management, UI and M39–M55 security regression tests excluding M37/M38 | 734 | 5 | PASS |
| M37/M38 Linux installer, signing, and security checks | 61 | 0 | PASS; 1 legacy warning |
| **Distinct tests, no overlapping groups** | **795** | **5** | **800 collected; zero failures** |

The broader unsplit suite exceeded the local execution limit; to avoid claiming
an uncompleted test as successful, the same collection was partitioned into
**two disjoint sets** and each completed. Focused M51–M55 tests also passed
`64 passed` and are a **subset** already covered above, not added to totals.
Most checks are Python and source-contract tests; some older suites exercise
local synthetic APIs and cryptography. They are **not native Rust tests**.

The strict M55 source manifest gate passed; optimized Python with
`--require-production` returned the required **NO-GO / exit 3**. The native
Linux preflight was actually invoked and exited **20 (BLOCKED)** because
`cargo` is missing. `rustc`, `rustfmt` and Clippy are also unavailable;
`static.rust-lang.org` DNS resolution failed, so native compilation was not
attempted through an untrusted alternative toolchain. **Zero native Rust tests,
Rust compilation jobs, two-PC Windows sessions or installer builds ran here.**

The cumulative ZIP and TAR.GZ passed independent fresh-extraction checks,
including unique archive entries, safe paths, no symlinks, per-file SHA-256
comparison, and the strict M55 source and release verification gates.

## Outstanding hard production gates

1. Actual Linux and Windows native locked Cargo build, rustfmt, strict Clippy,
   relevant Rust unit tests and manual verifier output, plus fix any real
   compile/Clippy failures.
2. One `ClientHello` with a pinned enrolled Host device, exact managed session,
   verified viewer code and tenant; two separate Windows machines with real
   screen capture, view-only, pointer and revocation.
3. Continuous Full/Host/Quick UI/session integration and secure service broker;
   current viewer exits after one image and performs no remote pointer action.
4. Channel-bound Quick rotating and Full custom-password E2EE proofs, and
   carefully scoped unattended authorization; currently forbidden.
5. Verified browser E2EE desktop access, OIDC/MFA scoping, Linux service
   backup/rollback, Windows NSIS signing, independent security review, and
   explicit operational release approval.

**Do not replace or enable this source on a running production HUB.**
