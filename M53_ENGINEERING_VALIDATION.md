# AEGIS M53 — Managed relay lifecycle source validation

**Engineering date:** December 15, 2026 (UTC). **Production verdict:** **NO-GO**. This package is the full cumulative Rust engineering source. No changes were installed on the production HUB.

## Baseline and integrity

- Reused the byte-verified M52 cumulative tree (`AEGIS-M52-Atomic-Managed-Pairing-Complete-Source.zip`, SHA-256 `ae4c2a0d759886703d2159a412288651589e8ba522ac2bf130a6a31345ae1360`). M52 contained 608 SHA-256-pinned source files, including 82 Rust files.
- The only intentionally modified Rust file is `crates/aegis-hub/src/server/managed/relay.rs`, and `M53_RUST_SOURCE_DIFF.patch` captures its exact M52→M53 code delta. **All 81 other Rust files** are hash-identical to the M52 baseline, including the old `/v1` certificate relay, PKI, durable ledger, device proof verification and server config gates.
- Source tests updated only where M53 legitimately replaces the obsolete ID-only room cleanup and the initial post-upgrade stage check. Old M52 source security assertions remain enforced through the stronger route-level wrapper; no client/host GUI code was changed.

## Implemented in Rust (native execution remains unverified)

1. A pure `relay_stage_allows` guard distinguishes **new joins** (unconsumed + within 90-second consent window) from **active forwarding** (consumed durable replay marker required, with no 90-second total-session cap). Both require attended consent and disallow endpoint password signaling as media authorization.
2. A `take_matching_room` helper prevents a closing socket from removing another registered relay room for the same unconsumed request ID: only the matching `Arc` is removed and marked stopped.
3. A new `consume_registered_room` path serializes room teardown with the Host's M52 single-use pairing transaction. The room must still be registered with the same Arc, not stopped and ready with both roles attached before the one-use consumption and audit are committed. Identity-bound signed Host checks remain in the atomic ledger policy.
4. Two feature-gated Rust unit tests are added: stage transitions and stale-room teardown. They are **authored only, not executed**. No passwords, unattended mode, browser input, or signed installers were enabled.
5. A separate Python regression suite, updated historical tests, a fail-closed M53 production gate and Linux/Windows native CI recipe are supplied. The CI file is not evidence of an actual CI run.

## Executed quality gates

| Test group | Completed result | Coverage |
| --- | ---: | --- |
| M7–M17 historical product/security | **157 passed** | Prior source and API contracts |
| M18/M20–M25 UI/product/build | **259 passed, 1 skipped** | Product, service and interface regressions |
| M26–M34 build/installer/TLS | **144 passed, 4 skipped** | Final refreshed manifest, build and installer contracts |
| M37/M38 Linux security/installer | **60 passed, 1 warning** | 59 standard tests and one separate encrypted-recovery test; a Python `pty` deprecation warning |
| M39/M43–M53 managed security | **141 passed** | Signed transcript, grants, atomic pairing, source contracts, M53 independent state models |
| **Disjoint total** | **761 passed, 5 skipped** | Python source and historical local integration; **not native compiled Rust** |

M53's newly authored test file contributed 22 passing Python cases. A first run of the M26–M34 and M37/M38 groups encountered the expected stale M52 manifest; the corrected M53 manifest passed source integrity, and those affected checks were rerun. The large M37/M38 run was separated after the combined runner exceeded its execution window: its 59 non-recovery tests reported PASS and the encrypted recovery test passed separately with one Python deprecation warning. M53 `m53_release_gate.py` returned normal source-validation PASS, and intentionally returned **3** / production NO-GO when invoked with `--require-production`, including under `python -O`.

Native Rust toolchain availability: `cargo`, `rustc`, and `rustfmt` were absent; a check of the public Rust distribution endpoint failed due to DNS resolution. No Rust compilation, Clippy, Windows binaries, host-side GUI session, machine-to-machine E2EE proof, service deployment or external security review occurred in this environment.

## Remaining release blockers

1. Execute `cargo fmt`, `cargo test --locked`, and `cargo clippy --locked -- -D warnings` for the default and experimental HUB builds on Linux and Windows. Fix actual compile errors, then run the new native Rust lifecycle tests with concurrency instrumentation.
2. Verify live authentic P-384 Hub WebSockets between two physical Windows PCs, with host-key-pinned hybrid inner E2EE `ClientHello` and local consent. Show a valid view-only screen and explicit pointer consent, and verify STOP/lock/UAC rules.
3. Exercise disconnection/rejoin order, stale-room teardown, durable marker loss, replay, grant expiry, offline-managed access grant updates and signed presence lease failure against the **running native Hub**. The current grant/revoke administration is offline-only; do not claim tested live revocation through a missing online admin API.
4. Implement and validate Full custom-password and Quick rotating-code cryptographic proof bound to the actual E2EE session, Host unattended broker, Full/Host/Quick GUI workflow, browser remote desktop and tenant access policy.
5. Produce signed NSIS and Linux deployment artifacts, rehearse rollback/recovery and undergo external security and cryptographic assessment before production approval.

**The M53 release gate must continue to return `NO-GO`; this source package cannot be advertised as a working remote-access commercial release.**
