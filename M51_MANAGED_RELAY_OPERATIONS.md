# AEGIS M51 — Managed-ID attended relay liveness hardening

**Status:** Cumulative engineering source. **Production NO-GO**. This is not an approved native remote-control release. It must not replace the installed HUB.

## Security and scope

M51 maintains the existing HUB HTTPS origin `https://aegis.securegatewaylabs.com` and TCP 443. It retains TLS 1.3, explicit experimental Rust build feature plus default-off JSON setting, P-384-signed device requests, pinned enrollment CA, precise tenant and endpoint grants, local consent, durable request replay prevention, and the legacy mTLS ingress guard. The relay is **attended-only** and neither authorizes screen capture/input nor accepts password/unattended Quick sessions. A foreground encrypted attended engine must still validate its own end-to-end peer and user consent; it has not been demonstrated over M51.

## Concrete code changes

1. `crates/aegis-hub/src/managed_relay.rs`: `with_verified_presence` requires a successful signed heartbeat **before** connecting. Controller and Host bridges renew signed presence every 25 seconds throughout *connection setup and streaming*, rather than silently expiring when no external command is scheduled. Temporary failures are tolerated but renewal failure beyond 70 seconds tears down the bridge. A controller must have the enrolled `full` edition. Both bridges retain existing loopback and attended-port restrictions.
2. `crates/aegis-hub/src/server/managed/relay.rs`: per-connection 25-second WS PING keeps a quiet encrypted session from hitting the existing 75-second inbound watchdog, while unreachable or dead peers still close. The Hub continues checking grants and device presence every second. Join windows remain bounded and one-use, with no overall 5-minute session cap.
3. Added a SHA-256 compatibility baseline for 11 untouched, security-sensitive M50 source/dependency files (hash integrity only; not a digital signature). Added fail-closed release gate, M51 source tests and Linux/Windows CI recipes.

## Verification on a build agent with Rust installed

```bash
python3 -B tools/verify_linux_source.py --root .
python3 -m pytest -q quality/tests/test_m49_native_session_policy.py quality/tests/test_m50_native_managed_relay.py quality/tests/test_m51_managed_relay_liveness.py
python3 -B tools/m51_release_gate.py --root . --require-production # EXPECTED exit 3, NO-GO
cargo fmt --all -- --check
cargo test --locked -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
cargo test --locked -p aegis-hub --all-targets --features experimental-managed-relay
cargo clippy --locked -p aegis-hub --all-targets --features experimental-managed-relay -- -D warnings
```

Windows must also compile the Full, Host and Quick binaries with MSVC and run the two-machine acceptance suite; CI scripts are **instructions and not executed evidence**. The M50 signed WebSocket upgrade, durable ledger mutation, consent and E2EE socket binding still need direct native/runtime testing.

## Release acceptance

- Compile and format all Rust sources on Linux and Windows, with locked versions and strict Clippy. Resolve any diagnostics.
- Run live end-to-end with real desktop capture and cryptographically authenticated ClientHello on two separate Windows endpoints. Test 10-minute idle remote viewing, 60-minute connected session, consent revocation, device disablement and 90-second heartbeat loss, then network loss/recovery. Check that live sessions are not cut off at the signaling join deadline.
- Complete Full custom-password, Quick one-use password after every close, Host unattended authorization, tenant admin portal and browser remote desktop **in the native media security model**; all remain unfinished.
- Complete signed installers, safe migration, backups, rollback, license compliance, penetration testing and release approval.

**Do not deploy M51 over a running HUB.**
