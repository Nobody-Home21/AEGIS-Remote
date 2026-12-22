# AEGIS M52 — Native managed attended relay: atomic pairing acceptance

**Classification:** Complete cumulative engineering source, **not a compiled executable**. **PRODUCTION NO-GO**. Do not overwrite the installed HUB or enable the experimental relay on a production tenant.

## Fixed HUB architecture and trust

- Official HUB origin: `https://aegis.securegatewaylabs.com`, port **443**.
- The old `/v1` relay and web paths remain guarded by their existing mandatory client-mTLS checks.
- The managed `/api/v2/sessions/{id}/relay` is only registered if **both** the nondefault Cargo feature `experimental-managed-relay` and explicit disabled-by-default server config switch are enabled.
- The upgrade requires a fresh, route-and-method-bound P-384 signature from the enrolled device key and a durable single-use nonce; browser `Origin` requests are rejected.
- A signed device enrollment and signaling consent alone do **not** authorize capture, input, or unattended desktop access. The inner Rust attended engine independently performs hybrid E2EE, host-key verification, secret pairing, and foreground consent.
- No password, Quick Support, unattended Host, browser remote-control, or persistent VPN-like proxy is authorized by this relay.

## M52 code changes

1. The upgrade handler carries the *actual cryptographically verified actor ID* into the WebSocket task. It no longer reconstructs the actor by reading the session record after the upgrade.
2. A new `pairing_policy()` function checks the exact signed Host ID, attendee mode, live consent, one-use marker, grant scope and expiry, tenant identity, Host/Full edition, disabled flags and fresh presence of both participants.
3. Crucially, `consume_once()` calls `pairing_policy()` **inside the same locked durable ledger update** that writes the one-use pairing tombstone and audit event. A revoked/expired grant or disabled device between upgrade and commit fails closed.
4. The earlier M51 25-second signed presence renewals and WebSocket keepalive remain active. Live relays check revocation every second and are subject to grant and device status; no blanket session-duration timer was added.
5. Three additional Rust unit tests and M52 Python tests cover happy-path atomic authorization, signed Host mismatch, replay, no/expired consent, wrong mode, scope escalation, revoked grant, disabled/offline actor and cross-tenant access. The Rust tests **require a working Cargo toolchain** and have not been run here.

## Isolated native CI validation — do not skip steps

On Linux with Rust/Cargo, a correctly populated Cargo.lock and private isolated test deployment:

```bash
python3 -B tools/verify_linux_source.py --root .
python3 -B tools/m52_release_gate.py --root .
python3 -m pytest -q quality/tests/test_m49_native_session_policy.py quality/tests/test_m50_native_managed_relay.py quality/tests/test_m51_managed_relay_liveness.py quality/tests/test_m52_managed_pairing_atomicity.py
cargo fmt --all -- --check
cargo test --locked -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
cargo test --locked -p aegis-hub --all-targets --features experimental-managed-relay
cargo clippy --locked -p aegis-hub --all-targets --features experimental-managed-relay -- -D warnings
cargo check --locked -p aegis-ui -p aegis-service --all-targets
```

On Windows with the MSVC toolchain and Windows SDK:

```powershell
cargo check --locked -p aegis-hub -p aegis-service -p aegis-ui --all-targets
cargo test --locked -p aegis-hub --all-targets --features experimental-managed-relay
cargo clippy --locked -p aegis-hub --all-targets --features experimental-managed-relay -- -D warnings
```

**If a command fails, the next stage is blocked.** The GitHub Actions M52 workflow is a proposed build job. Its presence is not evidence that any external CI ran.

## Two-physical-Windows-machine acceptance (not yet executed)

1. Preserve an encrypted backup of the existing HUB and a matching managed ledger. Restore onto an isolated VM; do not use the deployed HUB. Leave the experimental config off in the baseline boot. Confirm the existing `/v1` client certificate guards and web portal behavior.
2. Build the HUB with the experimental feature, enable the config *only* on that isolated lab VM, bind TLS 1.3 to 443 with the pinned enrollment CA, and prove a default build or config-disabled feature build never mounts `/api/v2/sessions/{id}/relay`.
3. Enroll two separately administered Windows identities, a Full controller on PC A and attended Host on PC B. Give an explicit exact Full→Host grant with `attended` mode and `view` scope. Issue a fresh managed request, have PC B approve via its own local UI, then have both clients open a signed WebSocket.
4. Launch the existing inner foreground attended Host server locally on PC B, and the authenticated Rust attended viewer on PC A. Confirm the host-key fingerprint out-of-band, require the one-time code, verify protected `ClientHello` and screen viewing before enabling any pointer scope.
5. **Atomic race cases:** while the two WebSockets wait for pairing, revoke the grant; disable either endpoint; change the tenant or expiry in a copied offline ledger; allow a lease to expire; attempt a second Host; reuse the consumed session ID; wrong P-384 signature; duplicate nonce; wrong request path; missing local consent. None may produce a usable E2EE media channel. Audit events and one-use state must survive restart.
6. **Continuity cases:** 10-minute idle, 60-minute interactive, packet loss, network drop, heartbeat failure after 70 seconds, 25-second WS keepalive, abnormal process termination, local console lock, UAC, capture denial, local STOP and immediate revoked-pointer behavior.
7. Validate a complete unload, backup and restore, then repeat legacy `/v1` mTLS verification. Confirm Full, Host and Quick Windows NSIS packaging, signatures and upgrade behavior separately; the M52 ZIP contains **source only**, not tested installers.

## Acceptance recording

Record the `rustc -Vv`, `cargo -V`, Windows OS/build, dependency lock digest, CI job URL, all command exit statuses, network captures that exclude plaintext desktop/passwords, P-384 and TLS negotiated groups, sanitized audit chain, and signed change approval. Attach negative tests and actual two-PC E2EE evidence to a new release gate rather than editing M52's immutable **NO-GO** claim.

## Known unfinished product functionality

- Managed transport is still not wired automatically into the Full/Host/Quick GUI foreground desktop flow.
- Encrypted Full custom-password and Quick rotating-password access is not bound to the *live* managed media handshake.
- Dedicated Host unattended desktop access is not implemented in this M52 managed relay.
- Public multi-tenant OIDC/MFA browser remote desktop is not complete.
- Rust binaries, live TLS handshakes, Windows services, Linux installer, signed NSIS and independent pentest were not executed in this source environment.

**M52 is intentionally prevented from being advertised as a commercial production release.**
