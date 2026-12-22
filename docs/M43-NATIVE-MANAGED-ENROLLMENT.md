# AEGIS M43 | Native Rust managed-enrollment integration

## Engineering status and hard boundary

This is an **opt-in, not-yet-built native source increment**, NOT a production release or a completed TeamViewer-style system. The source introduces Rust-managed Host/Full device registration on the **existing combined HTTPS listener** at `https://aegis.securegatewaylabs.com` (TCP 443) while leaving the old Hub relay and mTLS Web routes protected. No actual Rust compilation, systemd startup, GUI integration, Quick Support registration, login/MFA, remote desktop session or Windows installer execution was verified in this environment. **Do not replace a running HF7 Hub.**

Existing Python M40-M42 loopback demos are preserved solely for regression and protocol reference; the new device admission endpoints, signed proof verification, durable IDs, token lifecycle and heartbeat are written in the **Rust Hub**.

## Security architecture

- The separate managed ledger is opt-in by `managed_state_file`. The legacy ledger is retained byte-compatible when the new `managed` field is absent/empty. All legacy `/v1`, `/web`, and legacy dashboard paths still require a validated mTLS client certificate. Enabling v2 permits an optional certificate at the TLS handshake **only to support registration paths**. Do not remove the route-level guard.
- Managed enrollment keys are generated **offline by the Hub administrator** using `managed-issue`; only a SHA-256 digest is persisted. Edition (`host` or `full`), tenant, expiration, and maximum uses are scoped. Tokens are never accepted as remote-control credentials.
- A new client creates its own P-384 signing key; public DER SPKI and a short-lived, signed challenge are verified by the Rust Hub using the existing `AEGIS-M39-ENROLL-V1` transcript. A collision-checked 16-digit device ID is issued. The device proves possession of its key on every signed presence update. Neither a device ID nor a successful heartbeat authorizes an actual session.
- A `recover` proof permits recovering the same assigned ID after a dropped completion response without consuming another token. Durable replay markers reject repeated heartbeats and recovery proofs. On Windows, the key is DPAPI CurrentUser-protected; on Unix the key and receipt require private files. The provisioning token file is deleted only after a receipt has been durably written.
- TLS remains 1.3, hybrid X25519MLKEM768-only, server CA pinned by the client, no HTTP redirects, no inherited HTTP proxy, and no non-443 port. Explicit legacy mTLS guard is required even when managed enrollment is enabled.
- Rate limits are currently global to the Rust process. This is a denial-of-service risk under public exposure; tenant/user/IP policy, device revocation/rotation, CSPRNG key lifecycle, 24x7 service health, OIDC/MFA and independent security review are still required.

## Compile the source on a supported build host

Requires the pinned Rust toolchain/dependencies, a functioning Cargo registry cache or network, and Linux MUSL/Windows build prerequisites. From the project root:

```bash
python3 -B tools/verify_linux_source.py --root .
cargo fmt --all -- --check
cargo test --locked -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
```

For the entire Linux/Browser kit use `Build-Linux.cmd -LinuxDistro Debian` on Windows with configured Debian WSL2, or `bash deploy/web-linux/build.sh /absolute/new/output` on supported Linux. **Until these steps pass, do not deploy.** The existing compiled HF7 kit does not contain the new API, and cannot be upgraded by swapping the installer script alone.

## New server installation: opt-in only

The updated `AEGIS-Deploy.sh` detects build evidence `M43-native-v1-compiled` and offers an explicitly **engineering-only** managed enrollment choice, default **No**. A direct fresh install of the compiled kit may use:

```bash
sudo ./install.sh /root/ae-import/server 10.20.30.40 \
  --enable-managed --managed-tenant Pilot \
  --managed-host-uses 25 --managed-full-uses 5
```

Use the server's real configured RFC1918 address. Both Web Client and Hub remain served by `aegis-web.service` on **TCP 443**.

Private files added to a new installation:

| Location | Access |
| --- | --- |
| `/var/lib/aegis-web/managed.json` | `aegis-web`, mode `0600`, separate writer/lock and audit state |
| `/root/aegis-managed-initial/host.token` | `root`, mode `0600`; initial limited-use Host enrollment key |
| `/root/aegis-managed-initial/full.token` | `root`, mode `0600`; initial limited-use Full enrollment key |

**Treat token files as sensitive bearer credentials.** Transfer each only through an approved authenticated secret-delivery channel; do not put their contents on the command line, in logs, or inside a public installer. In production, per-device short-lived tokens and TPM-backed keys should replace shared setup tokens. Remove provisioning copies after successful registration. The issuer CA remains offline.

## Native client enrollment and presence (CLI protocol validation)

After a compiled native kit is verified and the server initialized, on a device with a separately verified trusted CA, private application data directory and approved token file:

```bash
aegis-link managed-enroll \
  -hub https://aegis.securegatewaylabs.com \
  -ca /secure/client-ca.pem \
  -identity-dir /secure/aegis-device \
  -token-file /secure/host.token \
  -edition host -alias Host01

aegis-link managed-heartbeat \
  -config /secure/aegis-device/managed-client.json
```

For Full, use an independently issued `full.token`, `-edition full`, and unique alias. The permanent assigned ID is stored in the device receipt. **This command-line flow is not automatic Windows application enrollment yet.** The native Windows GUIs still use legacy certificate profiles and cannot initiate v2 remote-control sessions. No auto-start service/installer/mass deployment integration is claimed.

## Compatibility and release blockers

1. **Rust build and integration tests:** native compilation, rustfmt, Clippy, staging and TLS 443 API tests must pass on both Linux and Windows. Source-level Python tests are not enough.
2. **Native apps:** Full/Host/Quick Support must automatically enroll and show IDs, reconnect securely, manage credentials and passwords; Quick requires temporary ID lifecycle.
3. **Authorization/relay:** account-bound tenant permissions, password proof, session consent, replay prevention, E2EE signaling and live Rust relay must be joined and tested. Current v2 receipt explicitly returns `remote_control_authorized:false`.
4. **Web:** multi-tenant OIDC/MFA, users, roles, groups, devices, revocation, session audit and browser remote control must replace the certificate-only pilot administration UI.
5. **Commercial:** independent cryptographic review, signed client/setup builds, vulnerability scanning, physical Windows Host/Full/Quick tests, NAT/reconnect and unattended safety/recovery tests. **NO-GO** until completed.

This source intentionally does not alter current deployed server state. Back up `/etc/aegis-web` and `/var/lib/aegis-web` before any future evaluated migration. Never rebootstrap an active instance or erase a revocation ledger.
