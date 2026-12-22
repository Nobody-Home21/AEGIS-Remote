# AEGIS M52 — Authenticated participant and atomic managed relay pairing

**Engineering cutoff:** December 15, 2026 (UTC). **Release classification:** **PRODUCTION NO-GO**, complete cumulative Rust engineering source only. Nothing was installed or changed on the live HUB.

## Baseline and product scope

- Recovered source: `AEGIS-M51-Managed-Relay-Liveness-Complete-Source.zip`; validated full ZIP CRC and extracted the cumulative source tree.
- Baseline ZIP SHA-256: `66d2c3c4476bfc065622132541d5d836e57d4d48053d66feb5b08b8d55daadea`.
- M52 maintains all **82 Rust source files** and the complete cumulative application/module inventory. The final SHA-256 source manifest covers **608 files** excluding its own descriptor; the archive includes the descriptor as the 609th item.
- The registered HUB origin remains `https://aegis.securegatewaylabs.com` on TCP **443**. No forbidden corporate domain was present in the source tree scan.
- The M51 compatibility file pins 11 unchanged security-sensitive files, including `Cargo.lock`, mTLS router code, ledger, P-384 signed device client, server PKI and managed policy endpoints.

## Implementation in actual Rust source

**Modified:** `crates/aegis-hub/src/server/managed/relay.rs` (the only changed Rust source file).

1. **Verified actor binding:** The WebSocket upgrade route forwards the actual verified `actor.id` into `relay_socket`. The socket rechecks that the signed identity matches its exact requester/target role. It cannot silently substitute an actor loaded from mutable session state after the upgrade.
2. **Atomic final authorization:** A new `pairing_policy()` checks attended-only consent, active request expiry, exact signed Host ID, never-consumed relay ID, exact requester→target grant and scope, grant expiry, tenant equality, device editions, disabled flags and 90-second presence windows. `consume_once()` invokes it inside the same `Ledger::update` transaction that commits the permanent pairing marker and audit event, eliminating the previously observed authorization-check/time-of-use gap.
3. **Native Rust test cases authored:** Four feature-gated Rust tests are included in `relay.rs`: feature gating and three negative/positive policy scenarios. Their compilation and runtime are **not verified** here.
4. **Security-preserving tests:** Existing M50 source assertions were updated for the signed-Host argument. An unrelated old M9 source check was updated to reflect the established read-only managed-status argument on the service health dispatcher; neither change alters production service code.
5. **Regression and gate:** Added M52 Python negative tests, an optimization-resistant fail-closed release gate, proposed Linux/Windows native CI jobs, operator test plan and strict manifests.

## Completed tests: disjoint counts

| Group | Tests | Scope |
| --- | ---: | --- |
| M7–M17 historical security/product | **157 passed** | Earlier architecture and health source regressions |
| M18/M20–M25 product, UI, service | **259 passed; 1 skipped** | UI/security and build contracts |
| M26–M34 toolchain, packaging, TLS | **144 passed; 4 skipped** | Build/installer/source tests |
| M37/M38 Linux security/installer | **60 passed** | Local OpenSSL/GPG and installer-related tests; 1 Python pty deprecation warning |
| M39/M43–M52 native managed security | **119 passed** | Signed cryptographic transcripts, source security and negative policy cases |
| **Distinct total** | **739 passed; 5 skipped** | These are Python and historical local integration checks, NOT compiled Rust tests |

Checks completed:

- SHA-256 manifest verification and legacy unchanged-file hash pins.
- Feature and configuration default-off assertions; legacy `/v1` mTLS policy preserved.
- Signed P-384 transcript negative cases (actor, method, route, wrong public key).
- New M52 source coverage for same-transaction final grant checks and signed actor binding.
- A deterministic independent policy oracle checked 20 adversarial state mutations.
- Production release gate returns expected exit code **3**, including `python -O`; forged production flags or a missing actor binding are rejected.
- Full M37/M38 security/installer suite completed with 60 passes. All five skipped tests are from earlier groups, not new M52 checks.

## Explicit evidence limitations

- `cargo`, `rustc`, `rustfmt` and Clippy are **not installed** in this execution container; external Rust registries were not reachable. **No Rust source was compiled** and none of the new Rust unit tests ran.
- No native Linux HUB service, Windows Full/Host/Quick executable, actual two-machine signed WebSocket relay, hybrid E2EE `ClientHello`, screen capture, pointer control, installer, production TLS handshake or live revocation race was run.
- Python source checks and independent cryptography-policy models do not prove native Rust memory safety, concurrency behavior, cryptographic implementation, UI functionality or production security.
- GitHub Actions workflow files are build **recipes**, not CI completion evidence. No binary, MSI, EXE or signed installer is delivered.
- Full custom password, Quick rotating password, Host unattended access and browser remote control are not integrated/available on this experimental relay.
- The source manifest and checksum list protect file consistency, not authenticity; publisher signatures or externally authenticated provenance would be required for production distribution.

## Critical next gates

1. Run and repair **actual** Rust compilation (`cargo fmt`, locked builds, unit tests, strict Clippy) for default and experimental builds on Linux and Windows; retain logs/artifact provenance.
2. Exercise simultaneous signed WebSocket upgrades and atomic commit on a live lab HUB while deleting grants, disabling devices, racing expires and replaying requests. Verify no ciphertext can pass before the durable one-use commit.
3. Demonstrate the existing full attended Rust desktop engine running in real Full→Host Windows GUI sessions over this transport with independently verified pinned host identity and foreground consent.
4. Add live-session cryptographic binding for Full passwords and Quick codes, Host interactive/unattended policy separation, browser remote control, signed release installers, backup/rollback and independent penetration assessment.
5. Issue a **new**, externally reviewed production release only after each gate has genuine executed evidence. M52 itself must remain **NO-GO**.

Refer to `M52_ATOMIC_PAIRING_OPERATIONS.md` for exact commands and two-Windows-endpoint acceptance protocol.
