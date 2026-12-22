# AEGIS M53 — Managed relay room lifecycle, one-use E2EE forwarding guard

**Status: engineering source; PRODUCTION NO-GO.** M53 is a complete cumulative AEGIS code snapshot, not a compiled binary or installer. Do **not** replace the installed HUB with this source. Changes only target the experimental attended-only managed relay and its Python test contracts. The old certificate-authenticated `/v1` relay is unchanged.

## Network and identity contract

The registered HUB stays `https://aegis.securegatewaylabs.com` on HTTPS/WSS port **443**. No alternate corporate domain is configured. On a laboratory server, the `experimental-managed-relay` Cargo feature **and** the explicit, default-false `experimental_managed_relay` server setting must both be enabled to mount `/api/v2/sessions/{id}/relay`. Existing `/v1` requests remain client-mTLS-only.

The client must present its separately enrolled, P-384 signed request with a fresh durable nonce. The HUB checks the device, tenant, edition, exact session, issued grant and approved attended consent. Host and Full endpoint software must then independently authenticate an encrypted inner attended session, verify the remote host key and enforce local viewing/input permission. Management `ConsentedTransportOnly` is not desktop-control authorization. No one-click Full, Quick Support, unattended Host or browser remote-control capability is enabled by these changes.

## M53 source changes

1. **Replay state applies continuously.** Before committing a new pairing, an unconsumed session ID must have unexpired attended consent. After commit, any byte-forwarding authorization requires the **durable consumed-relay marker**. If storage recovery loses that marker, the transport now fails closed. The short initial request expiry does not set a total session duration; ongoing grants, fresh presence and terminal consent still control lifetime.
2. **Stale teardown cannot close a replacement room.** An old socket closing by request ID alone previously could remove a newer pre-commit room for that ID. The new `take_matching_room` checks `Arc::ptr_eq()` against the exact room that originally admitted the socket. A stale socket cannot clear another room or terminalize an unrelated active attempt.
3. **Pairing commit respects the current room identity.** The Host's one-use ledger commit happens only while the current room remains registered, is not stopped, and both signed participants have attached (`ready`). The lock order is `registry → room → durable ledger`, serializing shutdown against pairing. The M52 atomic access-grant, consent, session scope, Host identity, presence and tenant checks are retained unchanged inside `consume_once`.
4. **Native Rust test source added.** A stage-transition unit test confirms that forwarding before consumption is refused and live sessions are not restricted by join TTL. A room-registry test confirms old-room teardown cannot evict a new room. These tests were authored but **were not run** in this execution environment.
5. **Expanded regression gates.** New Python source tests and an independent state oracle cover join/active phases, pointer-specific cleanup and commit ordering. `m53_release_gate.py` rejects unauthorized source drift, tampered manifest, altered legacy security modules, and unverified production claims (including Python `-O`). These are not substitutes for native execution.

## Native verification commands — isolated Linux HUB

Use a throwaway host/VM, backed-up managed ledger copy, licensed test devices, genuine Rust/Cargo, and a reviewed toolchain. Run from the extracted source root:

```bash
python3 -B tools/verify_linux_source.py --root .
python3 -B tools/m53_release_gate.py --root .
python3 -m pytest -q quality/tests/test_m49_native_session_policy.py quality/tests/test_m50_native_managed_relay.py quality/tests/test_m51_managed_relay_liveness.py quality/tests/test_m52_managed_pairing_atomicity.py quality/tests/test_m53_relay_room_lifecycle.py
cargo fmt --all -- --check
cargo test --locked -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
cargo test --locked -p aegis-hub --all-targets --features experimental-managed-relay
cargo clippy --locked -p aegis-hub --all-targets --features experimental-managed-relay -- -D warnings
cargo check --locked -p aegis-ui -p aegis-service --all-targets
```

On Windows 11 / Server with MSVC and Windows SDK:

```powershell
cargo check --locked -p aegis-hub -p aegis-ui -p aegis-service --all-targets
cargo test --locked -p aegis-hub --all-targets --features experimental-managed-relay
cargo clippy --locked -p aegis-hub --all-targets --features experimental-managed-relay -- -D warnings
```

The M53 `.github/workflows/m53-managed-relay-lifecycle.yml` is an **unexecuted recipe** until a CI run provides its own attested logs. Failed Cargo commands must block further rollout. The release gate's `--require-production` intentionally returns exit code **3** for this package regardless of the Python test count.

## Required two-physical-Windows-machine acceptance

1. Start the default-off HUB using a copy of the managed ledger on an isolated lab VM. Confirm that the managed `/relay` route is absent by default and every legacy `/v1` operation still enforces existing client-mTLS trust. Enable experimental feature and config only in the lab.
2. On two separate Windows machines, enroll a Full controller and a Host in the same lab tenant. Assign a narrow exact requester-to-target `attended/view` grant, approve the request locally on Host, then connect both signed WebSockets and complete the **actual** inner E2EE `ClientHello`, key pinning and local consent.
3. **Race the room ID:** open and abort a controller socket, reconnect pre-commit, trigger the stale socket's teardown after the replacement room registers, and verify the replacement remains attached. Race a Host commit concurrently with STOP and request expiry. Use a specially instrumented, isolated Hub fixture for grant/device policy mutations; native grant/revoke administrative commands are currently offline-only and cannot update a running server. Prove no ciphertext or desktop frame crosses without a durable consumed marker and valid grant.
4. **Replay and recovery:** restart with a copied ledger after a consumed request and attempt to reattach; it must fail. In a *separate disposable test ledger*, remove a consumed marker from an otherwise valid session and verify ongoing forwarding closes. Never tamper with production audit state or replay markers.
5. **Availability:** verify view-only idle for 10 minutes, active one-hour session, graceful/abnormal disconnect, 90-second presence failure, WAN packet loss, local STOP, accidental control escalation, host locked desktop, UAC and consent cancellation. Record revocation latency, backpressure behavior and byte-forwarding termination.
6. Separately complete native Full/Host/Quick GUI integration, custom Full password, Quick rotating password with E2EE binding, unattended Host, OIDC/MFA browser desktop, signed Windows installers and an independent security review before considering a production release.

## Known limitations and evidence boundaries

- No `cargo`, `rustc`, or `rustfmt` was available in the authoring environment; access to the public Rust distribution host was unavailable. Thus **none of the newly authored Rust unit tests, native binaries, Windows GUI workflows, signed WebSocket protocol sessions or installations were executed** here.
- No new Windows EXE/MSI/NSIS binaries or native Linux HUB service are delivered. This is a **complete source distribution**, not an app installer.
- The existing synthetic Python tests include cryptographic transcript verification, unit/source contracts, and isolated lab APIs. They provide limited assurance and **do not establish that the Rust relay compiles or is safe under real concurrent load**.
- A manifest plus SHA-256 list establishes byte consistency, not a cryptographic publisher identity. Independent signature/certificate verification is necessary for a commercial release.

**Do not deploy M53 over the production HUB. All unchanged legacy security-sensitive modules are protected by baseline digests.**
