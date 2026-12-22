# AEGIS M51 — Cumulative Engineering Validation

**Cutoff:** December 15, 2026 (UTC). **Release status:** **PRODUCTION NO-GO**.
**Artifact:** Full cumulative AEGIS Rust engineering source, not a compiled installer or operational remote-control product.

## Recovered baseline

- Source input: `AEGIS-M50-Managed-Attended-Transport-Complete-Source.zip`.
- Original M50 ZIP SHA-256: `82e4c2dca3d05b3f46dcd5cec6e4ca7fb5b7ce55bfb21f504f537805272899bb`, checked against M50's supplied SHA-256 list.
- The M51 source tree preserves the full original product inventory; only the listed files are added or edited. Eleven unchanged, security-sensitive M50 files are pinned in `M51_UNCHANGED_BASELINE.json`.
- Configured HUB origin remains `https://aegis.securegatewaylabs.com` on TCP 443. The source review found no references to prohibited former company domains.

## M51 changes implemented in real source

1. `crates/aegis-hub/src/managed_relay.rs`: Signed device-presence renewal occurs before the managed bridge connects and every 25 seconds while the controller or Host is active. Failure lasting at least 70 seconds tears down the bridge. Uses the pre-existing P-384 signed/nonce-bound managed heartbeat, not an unauthenticated URL ping. The controller checks that its enrolled edition is `full`; the Host bridge requires `host` or `full`. The existing strict loopback-only Host destination and controller listener restrictions are retained. Fixed missing `use super::*` import in its native Rust unit test.
2. `crates/aegis-hub/src/server/managed/relay.rs`: Server-generated WebSocket PING every 25 seconds, prioritized over media messages, prevents inactivity alone from exceeding the existing 75-second receive watchdog. The HUB continues checking permissions, presence, revocations and exact relay grant expiry; no overall session-duration cap is added. Still denies `full_password` and `quick_password` in the experimental relay.
3. `quality/rust_test_module_order.py` plus source checks: Historical preflight now accepts several consecutive test-only Rust modules at the end of a file, while continuing to reject production items after a test module. Historical mTLS guard check updated to match M43 opt-in managed registration: legacy `/v1` and web routes must still enforce peer certificates.
4. Added M51-specific negative source tests, release gate, compatibility SHA-256 list, CI recipes and operating instructions. Feature and configuration defaults remain explicitly OFF.

## Completed checks

| Disjoint test selection | Result | Scope |
| --- | ---: | --- |
| `test_m18*.py`, `test_m20*.py`–`test_m25*.py` | **259 passed, 1 skipped** | Historical product, UI and service source checks |
| `test_m26*.py`, `test_m27*.py`, `test_m28*.py`, `test_m30*.py`–`test_m34*.py` | **144 passed, 4 skipped** | Build, installer, TLS source/manifest regressions |
| `test_m39*.py`, `test_m4*.py`, `test_m5*.py` | **89 passed** | Includes M49/M50/M51 source security and release gate checks |
| **Disjoint total** | **492 passed, 5 skipped** | Python tests/source contracts; NOT native Rust runtime |

Additional 70 focused tests spanning earlier and current groups passed (included above; not counted twice). `tools/verify_linux_source.py --root .` verified all SHA-256 entries in the cumulative source manifest. `tools/m51_release_gate.py` returned NO-GO and `--require-production` returned the expected exit code 3, including under Python `-O`. Previous archive-to-source checks were repeated after edits.

**Incomplete execution:** The larger M37/M38 and full-collection regression runs exceeded the available local execution window. They must not be reported as passing. No native Rust toolchain (`cargo`, `rustc` or `rustfmt`) was installed; no native Linux/Windows compilation, strict Clippy, compiled Hub integration, certificate validation against a deployed HUB, Windows desktop capture/control, two-device E2EE, GUI pairing, or installer tests were executed. GitHub Actions YAML contains proposed builds only, not completed CI runs. No production HUB was touched.

## Release acceptance blockers

1. Native Linux and Windows `cargo fmt`, `cargo test`, and strict Clippy, both default and experimental-feature builds; resolve all findings. Full source/lockfile and third-party license assessment.
2. Two *physical Windows endpoints*: prove a successful P-384 and ML-KEM-authenticated encrypted attended `ClientHello` over the experimental HUB transport, foreground consent, screen viewing, pointer control, and immediate revocation, including lock/UAC behavior.
3. Actual 10-minute idle, 60-minute active, loss-of-heartbeat, unstable-WAN, replay, invalid key, wrong tenant, room overflow, restart recovery and privilege boundary tests.
4. Cryptographically bind Full custom-password, rotating Quick Support codes and Host unattended authorization to the same protected end-to-end media channel. Those functions are **NOT** delivered by M51.
5. Integrated Windows Full/Host/Quick GUI onboarding to HUB, tenant provisioning and management portal, public OIDC/MFA browser desktop, signed Windows installers, Linux deployment/rollback, penetration testing and explicit signoff.

## Operator instructions

Do **not** overwrite an installed production HUB with M51. On an isolated build agent with the complete Rust toolchain and dependencies, execute the non-destructive commands in `M51_MANAGED_RELAY_OPERATIONS.md` and record each process exit status and full logs. Only after explicit engineering/security signoff can a later release change its production gate from NO-GO.
