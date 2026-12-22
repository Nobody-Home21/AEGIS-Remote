# AEGIS M46 - Native signed managed-session signaling

**Engineering source only. Production NO-GO.** This milestone extends the **existing Rust Hub and Rust `aegis-link`**, not the isolated Python control-plane lab. The new API is installed only when the managed ledger is explicitly enabled, and it does not authorize the legacy mTLS relay, decrypt a password, or control the desktop.

## Changes to the native Rust application

- `crates/aegis-hub/src/model.rs` adds backward-compatible, durable `managed.connect_requests`. Existing M43-M45 records deserialize using `#[serde(default)]`; the legacy ledger remains independently locked and is not migrated or overwritten.
- `crates/aegis-hub/src/server/managed/consent.rs` adds signed, tenant-bound **request / poll / decision / status / cancel** actions. Each request has a 32-character replay/idempotency ID, 90-second consent window, fixed scope, and independent signed device-key authentication. The only requester edition allowed is **Full**. Host/Full targets must have recent signed presence. **Quick targets are explicitly rejected** until rotating password proof is enforced in the native encrypted session.
- Every action proves possession of the enrolled device's P-384 private key over the **exact method, path, raw body digest, time and nonce**, with durable replay-nonce rejection. It does not trust a device-ID header, cookies or a user-provided tenant ID on its own.
- Offline managed-device disablement cancels the device's pending and previously consented signaling requests atomically with revocation. Historical request IDs remain tombstones.
- `crates/aegis-hub/src/managed_client.rs` signs these calls, pins the Hub CA, disables proxy inheritance and redirects, and uses the same DPAPI/current-account device identity as managed enrollment. `aegis-link` exposes native operator actions and requires explicit foreground approval text before an approval command.

**All successful responses explicitly report:** `remote_control_authorized:false`, `password_verified:false`, `relay_available:false`. The new routes do not expose a WebSocket or forward screen/keyboard/mouse data. This intentionally prevents anyone from interpreting enrollment, an ID, or a consent record as an unrestricted remote-control grant.

## Native API routes (compiled Rust Hub only)

| Route | Caller | Body / outcome |
|---|---|---|
| `POST /api/v2/sessions` | Signed Full | `{"target_id":"16 digits","scope":"view|pointer","request_id":"32 lowercase hex"}` creates or idempotently recovers a pending request. |
| `GET /api/v2/sessions/pending` | Signed Host/Full | Returns only active pending requests addressed to that device. |
| `GET /api/v2/sessions/{id}` | Signed participant | Returns a filtered request status, including expiration. |
| `POST /api/v2/sessions/{id}/decision` | Signed target | `{"approve":true|false}`. Approval is **signaling only**. |
| `POST /api/v2/sessions/{id}/cancel` | Either signed participant | `{}` cancels an active request. |

No route accepts passwords, raw private keys, untrusted tenant claims, or anonymous portal sessions. Requests are bounded and independently audited. An expired request cannot be approved. A disabled device cannot retain active requests. Every management read also consumes a signed, replay-protected nonce.

## Native Linux/Windows acceptance commands (after a successful compiled build)

Build from this complete source on a supported machine with Cargo, using **the repository's existing lockfile**:

```bash
cargo fmt --all -- --check
cargo test --locked -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
cargo build --locked --release -p aegis-hub --bin aegis-hub --bin aegis-link
```

For a disposable, isolated Hub test with its managed ledger configured, enroll an independent Full and Host into the **same tenant**. The Host's registered identity may be bound to a Windows service account: its DPAPI-protected key cannot be used by another Windows user. Do not export or copy the Host service identity to a technician workstation.

Use the **correct per-device** private `managed-client.json`:

```bash
# Full: request a Host's 16-digit ID
./target/release/aegis-link managed-request -config /secure/full/managed-client.json -support 0123456789012345

# Target device: poll for requests, then verify the technician by a trusted channel
./target/release/aegis-link managed-pending -config /secure/target/managed-client.json

# Target device: explicitly consent to SIGNALING ONLY, or deny
./target/release/aegis-link managed-approve -config /secure/target/managed-client.json -session 0123456789abcdef0123456789abcdef
./target/release/aegis-link managed-deny -config /secure/target/managed-client.json -session 0123456789abcdef0123456789abcdef

# Full: retrieve outcome and optionally cancel
./target/release/aegis-link managed-status -config /secure/full/managed-client.json -session 0123456789abcdef0123456789abcdef
./target/release/aegis-link managed-cancel -config /secure/full/managed-client.json -session 0123456789abcdef0123456789abcdef
```

The above IDs are placeholders, not real credentials. In practice the CLI outputs the actual request ID. Keep endpoint private identity files restricted and do not use a personal administrator token as a service key.

## Unfinished commercial requirements

**This release is NOT a TeamViewer replacement.** The native Rust Hub/Windows sources have not been compiled in this environment. A true release additionally requires:

1. Native Linux/Windows Cargo **compilation and Clippy**, NSIS packaging and Authenticode verification.
2. Host/Full/Quick enrollment, consent, password proof and connection state exercised in the **actual Windows applications** under the right service or user identity.
3. An endpoint-only **Full custom password verifier** and **Quick one-session random password** cryptographically bound to each new encrypted Rust session, with rotation on all exit paths and lockout/rate limits.
4. The real **E2EE Rust relay** activated only after the session's same tenant, authenticated operator, live target, policy scope and password/consent decision are checked. Unattended permission must not be inferred from an ID or prior presence.
5. An authenticated **multi-tenant Web Portal**, OIDC MFA/WebAuthn, user/role/group/device CRUD, tenant isolation, reliable auditing and browser-based remote control.
6. Signed installers, two physical Windows endpoints, Linux Hub, LAN/WAN/NAT testing, lock/logoff/UAC handling, failover, restore, upgrade and independent security assessment.

The GitHub workflow `m46-native-managed-sessions.yml` declares native build/test gates for an environment with a toolchain. No workflow run has been observed here. Running source-contract tests, hashing files and creating a ZIP do **not** satisfy native acceptance.

**Do not overwrite the live HF7 Hub with M46.** The new API and ledger are an explicit opt-in engineering feature; legacy mTLS routes must remain authenticated.
