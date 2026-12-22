# AEGIS M54 — integrated attended LAB workflow (NOT a production release)

**Current status:** `NO-GO` for deployment. This release contains real Rust
source changes but was **not compiled or run as a Rust binary** in the packaging
environment. The installed production HUB must remain unchanged.

## What M54 actually changes

M54 extends the *existing* `aegis-link` binary with two **feature-gated**
foreground commands. It does not create a new desktop stack and does not
modify the legacy certificate-authenticated `/v1` relay, managed ledger,
HUB configuration, encrypted attended engine, or remote-control permission
engine. The only Rust file intentionally changed from M53 is
`crates/aegis-hub/src/bin/aegis-link.rs`.

- `managed-attended-connect`: an enrolled Full identity submits a signed,
  exact-device `attended` request with `view` or `pointer` scope; checks the
  returned request identity; polls its approved status; and launches the
  loopback-to-signed-HUB WebSocket bridge. A controller may only use an
  explicitly authorized Full identity and a loopback listener.
- `managed-attended-serve`: an enrolled Host or Full identity renews its
  signed presence, polls the HUB, skips all password modes, displays the
  exact requesting ID and scope, and accepts **only** `APPROVE <request-id>`
  from the foreground local operator. It refetches the request after the
  human prompt to detect revocation, expiry or substitution, then starts the
  loopback-only Host bridge and attempts session cancellation afterward.
- The controller watches for cancellation and refuses altered identities,
  escalated scope, password-mode records, vanished approval or repeated
  control-plane errors. Both paths retain the previous M51-M53 signed
  presence, single-use relay pairing and live revocation checks.
- The original 90-second signaling window controls **joining**; an
  established session does not have an arbitrary fixed total duration cap.
  It still stops on transport failure, grant expiry/revocation, device disable,
  lease expiry, explicit stop, or independent desktop policy.

The bridge transports opaque encrypted inner attended protocol records. **It
is not sufficient to authorize screen capture, mouse or keyboard by itself.**
The existing Rust attended Host and viewer still need to complete their own
pinned-identity `ClientHello`, one-time code verification and local consent.

## Prerequisites for isolated validation (not a production server)

1. Have a native Linux or Windows Rust toolchain with Cargo, rustfmt, Clippy,
   network/cache access to the exact dependencies in `Cargo.lock`. Run
   `tools/run-m54-native-gates.sh` or `tools/Run-M54-Native-Gates.ps1`; if any
   command fails, stop. **Do not treat the source-level Python tests as
   compiling the Rust application.**
2. Build with the explicit feature:
   `cargo build --locked --release -p aegis-hub --bin aegis-hub --bin aegis-link --features experimental-managed-relay`.
   A feature-enabled HUB additionally requires an explicit
   `experimental_managed_relay` server configuration opt-in. Never change a
   running production config to enable this experiment.
3. On a disposable LAB HUB at `https://aegis.securegatewaylabs.com` *only if
   this is deliberately isolated from your actual production server*, enable
   the feature with a cloned test configuration and managed state. Use TCP
   443, valid trusted server CA, no anonymous relay, and **retain** the
   certificate guard for all legacy routes. Prefer a separately isolated test
   environment rather than a shared/installed HUB.
4. Enroll two different managed identities: a Full controller and a Host or
   Full target in the same tenant, each with their own P-384 device key.
   On the offline stopped LAB HUB, grant the exact controller-target pair
   `attended` access, for the requested `view` or `pointer` scope, with an
   explicit finite expiry. Enrollment alone is never authorization.
5. On the target, start the **independent** local attended Rust sharing
   application, with local foreground consent and an approved localhost
   session port (for example `127.0.0.1:34920`).

## Operator commands

On the **Host** (foreground, after starting the local attended sharing app):

```powershell
.\aegis-link.exe managed-attended-serve `
  -config 'C:\AEGIS-LAB\host\managed-client.json' `
  -forward 127.0.0.1:34920
```

Type `LAB` at the prompt. The Host poller shows each attended request; the
operator must type the exact response `APPROVE <32-character-request-id>`.
Any other response DENIES that request. There is **no** auto-approve switch.

On the **Full controller**, with separately enrolled credentials:

```powershell
.\aegis-link.exe managed-attended-connect `
  -config 'C:\AEGIS-LAB\full\managed-client.json' `
  -support 2222222222222222 `
  -listen 127.0.0.1:34930
```

The support ID is **illustrative**, not a real key or credential. For an
additional pointer request, append `-pointer`; this is a request scope, not
permission to control a desktop without the second-layer consent. Type `LAB`,
allow the target to approve, and start the independent encrypted attended
viewer on the localhost listener. Confirm the Host's fingerprint and one-time
pairing code through a separate trusted channel.

`Ctrl+C` ends the local operation. The controller attempts signed cancellation
when it exits. The Host attempts signed cancellation after the connection
ends. A failed remote cancel is reported as unconfirmed; the one-use relay ID
and Host-side policy remain protective, but cleanup is not falsely claimed.

## Fail-closed acceptance matrix

| Case | Required result |
|---|---|
| Full requests Host without exact access grant | Reject request |
| Wrong tenant or disabled device | Reject request |
| Host sees Full-password signaling in pending inventory | Skip; never launch attended relay |
| Host enters anything other than exact `APPROVE <id>` | Deny signaling |
| Consent expires while Host operator is typing | Reject; never start media |
| HUB returns altered requester, target, scope or expiry | Abort and cancel if possible |
| Controller receives cancelled/denied/expired status | Abort and cancel if possible |
| LAN bind for controller or non-loopback Host forwarding | Reject before issuing request/approval |
| Host local attended listener absent | Secure transport fails; no fabricated desktop session |
| Authenticated E2EE Host key or one-time code mismatches | Independent attended engine must reject |
| Active grant revoked, device offline/disabled, lease expires | Server terminates active managed relay |
| Original 90-second join window elapses after pairing | Do not terminate solely due to join-window expiry |
| Relay request ID reused after disconnect | Reject one-use replay |

## Operational and production blockers

The new CLI is **not** integrated into the desktop Full/Host/Quick GUI, and
no real two-PC Windows test was completed here. There is still no verified
unattended access, Full custom-password or Quick rotating-code authorization
bound to the actual encrypted media session. Multi-tenant browser desktop
control, signed NSIS installers, Linux deployment/rollback, concurrency and
penetration testing also remain required. Treat `M54_RELEASE_GATES.json`
with `status=NO-GO` as binding until separately verified release evidence exists.
