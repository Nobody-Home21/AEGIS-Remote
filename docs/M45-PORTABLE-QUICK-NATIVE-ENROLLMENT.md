# AEGIS M45 — Native Quick Support identity on the Rust Hub

**Classification:** Integrated Rust SOURCE candidate; **not compiled, not security audited, not production approved.** A 16-digit ID is an endpoint locator, **never a remote-control permission**. The 20-character random code below is local display state; the Rust relay has **not yet implemented** its password proof. There is no TeamViewer-style Quick remote control in this build.

## Changes in this release

- Original Rust Hub (`aegis-hub`) gains an **opt-in** Quick guest admission mode under `/api/v2/quick/challenges`, `/api/v2/quick/complete` and `/api/v2/quick/{id}/close`, plus the existing device-signed heartbeat.
- Registration uses a fresh process-local P-384 key with signed nonce and tenant/alias transcript. No enrollment token is transferred from a Quick user, no private key is written to disk, and the portable app never starts a Windows service.
- Hub chooses one **operator-configured tenant** for temporary Quick IDs, rate-limits guest admission (60 requests/minute globally, no per-IP protection), allocates a collision-checked 16-digit ID across managed/legacy ledgers, and stores a 90-second renewable lease. Expiry stops renewals; disabling/changing the configured guest tenant also immediately rejects renewals and signed ID recovery. Normal close signs revocation and leaves the ID as a durable tombstone.
- Native Quick Support UI displays ID/presence and a **locally generated** 20-symbol, 100-bit random code. It rotates on explicit reset and on ending an attended LAN share. Closing the portable executable invalidates the identity best-effort; a crash lets the server lease expire. **The code is not accepted by the Hub session relay.**
- Legacy mTLS and existing encrypted relay routes remain protected. No anonymous registration handler can access, start, or approve remote desktop sessions. No existing Hub or M26 ledger is overwritten.

## Administrator configuration (isolated test server only)

1. Compile a **matching** M45 Rust Hub binary and Full/Host/Quick client binaries with an audited Rust toolchain. `cargo fmt`, `cargo test`, `cargo clippy`, Windows/NSIS builds and actual TLS/browser tests **must pass first**. The accompanying source was not compiled in this environment.
2. Back up both state ledgers, `/etc/aegis-web` and service units. Use an isolated test Hub, not an active HF7 server. The Hub must already have the separate managed state (`managed_state_file`) configured and initialized with root-controlled private permissions.
3. In the Hub's private `server.json`, explicitly add `"quick_guest_tenant": "Pilot"` alongside `"managed_state_file": "/var/lib/aegis-web/managed.json"`. Choose an approved tenant identifier. The field is **absent by default**; Quick guest admission stays disabled until deliberately enabled. The server must not be exposed publicly until DoS testing, audit retention, onboarding policy, and account authorization are completed.
4. Stop/start the test service through the normal controlled restart process. Do not modify or reset the legacy ledger, TLS credentials, or CAs. Require TLS 1.3, hybrid X25519/ML-KEM-768, and the original legacy client-certificate guard.

## Prepare the portable Windows package

The compiled `aegis-quicksupport.exe` needs these **three adjacent files** in the same trusted directory:

- `aegis-quicksupport.exe` — built from this exact native source; code-sign before distributing outside an isolated lab.
- `aegis-quick-ca.pem` — verified **public** CA certificate used by the Hub. Never include its private key.
- `aegis-quick.json` — small nonsecret, schema-versioned public configuration containing the intended HTTPS origin and the SHA-256 of the exact public PEM bytes.

Use this PowerShell 7 example on the **trusted administrative packaging computer**, after verifying the CA independently against the Hub:

```powershell
$folder = 'C:\AEGIS\QuickBundle'
$ca = Join-Path $folder 'aegis-quick-ca.pem'
$hash = (Get-FileHash -Path $ca -Algorithm SHA256).Hash.ToLowerInvariant()
@{
  schema = 'aegis.quick.v1'
  server_url = 'https://aegis.securegatewaylabs.com'
  ca_sha256 = $hash
} | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $folder 'aegis-quick.json') -Encoding utf8
```

Create the destination directory securely and place the compiled Quick executable and verified public CA first. Avoid saving the issuer private key, bootstrap Host/Full tokens, or technician credentials in this bundle. The program verifies the public CA hash and refuses unknown or symlinked configuration paths. These adjacent files are **not publisher-signed**; a final production implementation must authenticate the whole deployment policy and executable, not just a PEM's own hash.

## Protocol summary

| Step | Route | Proof | State |
| --- | --- | --- | --- |
| Bootstrap challenge | `POST /api/v2/quick/challenges` | HTTPS TLS 1.3, P-384 SPKI, controlled global admission | 60-second challenge in memory |
| Complete | `POST /api/v2/quick/complete` | ECDSA P-384 over `AEGIS-M45-QUICK-REGISTER-V1` + exact challenge fields | New 16-digit ID, 90-second lease in managed ledger |
| Presence | `POST /api/v2/devices/{id}/heartbeat` | Signed P-384, timestamp, unique nonce, method, route, SHA-256 body | Lease extended to 90 seconds; no relay permission |
| Close | `POST /api/v2/quick/{id}/close` | Same device key, exact method and route, durable replay marker | Disabled tombstone; ID not reused |

Replay, expired lease, invalid key/tenant, duplicate proof headers, and disablement are rejected. A lost registration response can be recovered by **the same ephemeral private key** while the original lease remains active.

## Acceptance and hard NO-GO criteria

This is **source work** with Python protocol-vector/source-contract tests. The following are **not implemented or demonstrated**: compiled Linux Hub and Windows Quick binaries; live TLS 1.3 hybrid handshake; ID + random password remote-control sessions; automatic real-session password rotation; production MFA/RBAC management portal; multi-tenant guest invitation distribution; NAT/reconnect/load tests; signed installer/Quick bundle; independent security review. Do not replace the installed Hub or distribute this engineering candidate as a production support utility.

For compatibility, the original Host/Full managed client behavior and all M26/HF7 legacy mTLS remote-control routes retain their existing code paths. The new Quick mode is strictly optional and isolated to the managed ledger.
