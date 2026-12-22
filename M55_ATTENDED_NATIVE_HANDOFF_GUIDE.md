# AEGIS M55 — Attended native lab handoff and presence-safe consent

**Security status: engineering/source-only. Production deployment: NO-GO.**

The M54 cumulative source is retained. M55 edits exactly three Rust source files:

1. `crates/aegis-hub/src/bin/aegis-link.rs` — signed presence continues while waiting for a Host to approve; asynchronous human approval, bounded join deadline, five-error pending-poll tolerance, exact immutable session request ID, and explicit optional viewer launch arguments.
2. `crates/aegis-hub/src/managed_relay.rs` — a reusable signed-presence watchdog and an opt-in, localhost-only launcher for **a locally selected, SHA-256-pinned AEGIS attended LAB viewer**. The native binary is launched with a fixed `--client <loopback>` argv; no shell, no Hub-supplied executable path, no automatic Host consent. Viewer exit failure is an error; a lingering child is killed when the future is dropped.
3. `crates/aegis-attended/src/main.rs` — `--host-windows-live-port 34920` (ports `34920-34927` only). A foreground Windows Host can now bind the known localhost port required by the managed relay. All existing local approval, one-time-code, host-key verification, UAC/secure-desktop refusal and peer policy stay independently required.

There is **no change** to default Cargo features, the production server, the legacy mTLS listener, managed user/device enrollment and authentication, backend grants, audit ledger, or Web Portal. Experimental managed relay still requires both a non-default Cargo feature and separate server setting, and still carries *attended sessions only*. M55 **does not** enable Full/Quick passwords, unattended sessions, or browser media.

## Compilation (isolated lab build host only)

Run one of:

```bash
bash tools/run-m55-native-gates.sh
```

```powershell
.\tools\Run-M55-Native-Gates.ps1
```

Both gates demand a real native Rust toolchain and fail if it is missing. They run native Cargo/rustfmt/strict Clippy on the Rust HUB, attended viewer, service and UI. Even passing them does **not** authorize production.

For manually building only the relevant binaries on a properly configured Windows x64 developer host:

```powershell
cargo build --locked --release -p aegis-hub --bin aegis-hub --bin aegis-link --features experimental-managed-relay
cargo build --locked --release -p aegis-attended --bin aegis-attended-lab
```

The experimental HUB must be disposable and independently isolated, not the existing deployed server. A trusted CA, TLS 1.3 hybrid group, unique enrolled Full and Host device keys, the explicit server feature switch and an administrator-issued exact requester/target attended grant are mandatory. Use the configured `https://aegis.securegatewaylabs.com` origin only where a **separate lab DNS/host mapping or segregated test instance** ensures traffic cannot reach or alter the installed production HUB. Otherwise use a dedicated independent LAB endpoint by changing the development configuration; do not change production.

## Two-Windows-machine manual acceptance (not executed here)

On the **Host** machine, in the signed and trusted foreground Windows LAB build, start:

```powershell
.\aegis-attended-lab.exe --host-windows-live-port 34920
```

The Host independently types `APPROVE VIEW` or `APPROVE CONTROL`, and the attended process displays a fresh Host public-key pin and one-time pairing secret. **Transmit both to the technician through a separately authenticated channel.** This one-shot local permit has a short expiry; start it close to the managed approval flow, not hours beforehand. Use a *separate foreground console* for the Host's managed-ID poller:

```powershell
.\aegis-link.exe managed-attended-serve `
    -config 'C:\AEGIS-LAB\host\managed-client.json' `
    -forward 127.0.0.1:34920
```

Type `LAB`, then examine each request's enrolled Full ID, scope and expiry. Consent to signaling requires the full exact typed command `APPROVE <32-hex-request-ID>`. Timeout, any different input or changed consent details deny the request. This is **separate** from consent in the attended Host process.

On the **Full controller** machine, verify the *actual* local compiled attended viewer hash:

```powershell
(Get-FileHash -LiteralPath 'C:\AEGIS-LAB\bin\aegis-attended-lab.exe' -Algorithm SHA256).Hash
```

Start the signed managed request with explicit local viewer launch:

```powershell
.\aegis-link.exe managed-attended-connect `
    -config 'C:\AEGIS-LAB\full\managed-client.json' `
    -support 2222222222222222 `
    -listen 127.0.0.1:34930 `
    -viewer-exe 'C:\AEGIS-LAB\bin\aegis-attended-lab.exe' `
    -viewer-sha256 '<64-hex-digest-of-this-executable>'
```

The Support ID above is **illustrative only**. The controller verifies the path, filename, permissions and expected hash before requesting and again before executing the local binary, and never uses a shell. The viewer prompts for the Host's authenticated identity pin and fresh one-time secret; entering an incorrect value must fail. The CLI demonstration **receives one encrypted real Windows PNG frame and disconnects**; it is **not a finished continuous GUI remote-desktop product** and does not send control input. A full encrypted stream with live input remains a release blocker.

To use the original separate viewer path, omit both `-viewer-exe` and `-viewer-sha256`, then separately launch `aegis-attended-lab --client 127.0.0.1:34930` after managed approval. A single option without its matching hash is rejected.

### Failure / attack cases to verify on a real test deployment

| Attack or failure | Required safe behavior |
| --- | --- |
| Host takes longer than the remaining signaling join window | Reject/deny and stop stale reader, never approve on expired request |
| Host's pending-poll HTTP request transiently fails once | Retry without auto-approving or losing signed presence |
| Signed presence renewal fails beyond 70-second failure budget | Stop both controller and Host work, including attached local bridge |
| Server changes its stable `request_id`, source ID, target, scope, or expiry | Refuse, cancel if possible, never attach media |
| Hub claims managed signaling authorizes desktop control | Reject response; local E2EE handshake remains mandatory |
| Missing/wrong executable hash, nonabsolute path, symlink, wrong filename | Reject before signaling or spawning |
| Viewer exits early, fails E2EE handshake or does not exit | Report failure, terminate child on teardown; no false success |
| Host requests a non-loopback forward or an unapproved port | Deny |
| Controller requests password-based media or unattended control | Deny |
| Browser origin tries to attach the native managed relay | Deny |
| Existing production HUB or certificate-backed relay | **Leave unchanged** |

### Important limitations

The locally pinned SHA-256 is an operator-controlled **lab integrity check**, not Authenticode code-signing, hardened update provenance or a fully race-free executable launch. The inner attended engine's key/code and lab context are not yet cryptographically bound to the managed session ID and tenant. Two signed Windows machines must prove that full chain end to end. The default viewer is a one-frame engineering CLI, not the Full GUI. Host Windows live console/UAC/secure-desktop behavior must be tested on real machines, not inferred from Python source tests.

## Deployment and compliance

**Do not replace or restart an installed production HUB.** No real tenant permissions, production keys or active endpoints are touched by this package. Do not enable unattended or password modes by interpreting a successful signaling/transport response as permission for desktop capture or input. Production acceptance additionally requires Rust binary builds, native unit tests, two-machine cross-tenant/consent/reconnect/lock/UAC testing, full GUI, independent E2EE identity binding, signed installers and security review.
