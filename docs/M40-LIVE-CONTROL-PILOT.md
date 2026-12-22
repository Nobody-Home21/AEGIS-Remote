# AEGIS M40 — Networked control-plane pilot

**Scope:** Executable tenant/device control API, **not** a production AEGIS Hub V2 release.
The M38/HF7 Rust Hub and Windows Full/Host/Quick binary source are unchanged. Existing `serve-web` on port 443 continues to require mTLS client certificates, and it cannot see devices enrolled in this M40 pilot. Never replace the existing `/var/lib/aegis-web` ledger, TLS files, or service using this pilot.

## Delivered and verified

- Real TLS 1.3 HTTPS service **only on `127.0.0.1:9445`**. The binding code rejects `0.0.0.0`, public addresses and port 443. Do not put it behind a public reverse proxy. Remote clients may reach it for tests through individually authorized SSH local port forwarding.
- Transactional SQLite stores tenant accounts, group-scoped permissions, device groups, expiring enrollment keys, challenge nonces, durable support IDs, device P-384 public keys, presence leases, replay counters, and audit records.
- **Host / Full:** One-time tenant enrollment token and signed P-384 challenge/response issue a persistent 16-digit Support ID. Private key stored with Windows CurrentUser DPAPI (on Windows) or owner-only `0600` file (Linux lab). Client can refresh presence with a signed, time-limited, non-replayable heartbeat without reusing the enrollment token.
- **Quick:** Process-scoped signed registration and a 15-minute temporary ID lease, renewed by signed heartbeats; closing the program revokes the ID, and a local 16-character random password rotates after a simulated completed session. The server does not store that password. This does **not** create a remote desktop session.
- **Web administration:** A loopback-only browser page at `/portal/` for tenant-owned devices, groups, users, short-lived enrollment keys and audit records. Operator tokens are issued locally, expire in 15 minutes by default, and remain only in the browser's JavaScript memory. No cookies or browser storage. The UI is not OIDC or MFA authenticated; **do not internet-expose it**.
- **Full personal password:** Local Argon2id verifier vault, sealed with CurrentUser DPAPI on Windows. Password proof is not yet connected to the Rust E2EE/PAKE session protocol, so this is a lab-only local verifier.
- Production M39 offline model invariants preserved: cross-tenant deny, restricted group admins, durable revocation, audit-atomic management writes, strict request framing, body caps, no token logging, and no unauthenticated relay.

## Run a local, disposable lab

Requirements: Python 3.11 or newer; install dependencies from `managed_control/requirements.txt` into a dedicated virtual environment. Never run this alongside the production Rust service in a privileged deployment context.

```bash
cd AEGIS-M40-Engineering-Source
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r managed_control/requirements.txt
python -m managed_control.lab_setup \
  --state-dir "$HOME/.aegis-m40-lab" \
  --tenant-name 'Pilot' --owner-subject 'pilot-owner'
```

The setup command refuses an existing state directory. It outputs the tenant UUID and a short-lived operator token once. Keep the token confidential and copy it only to a protected operator vault. It creates `tls-cert.pem`, `tls-key.pem`, and `control.sqlite` inside the `0700` lab directory.

Start the local service (no root required):

```bash
python -m managed_control.cli \
  --database "$HOME/.aegis-m40-lab/control.sqlite" serve \
  --port 9445 \
  --tls-cert "$HOME/.aegis-m40-lab/tls-cert.pem" \
  --tls-key "$HOME/.aegis-m40-lab/tls-key.pem"
```

From the same machine, open `https://127.0.0.1:9445/portal/` in a browser after deliberately trusting the **lab-only** certificate; don't change your production CA trust to accommodate it. Enter the tenant UUID and operator token. If the token expires, mint another locally:

```bash
python -m managed_control.cli \
  --database "$HOME/.aegis-m40-lab/control.sqlite" operator-token \
  --tenant-id <TENANT-UUID> --subject pilot-owner
```

### Host and Full auto-ID enrollment (pilot)

From the portal choose **Issue enrollment key**, scope it to `host` or `full`, and select the device group. The token is displayed once; store it as a secret in a private file. Example from the **same loopback machine**:

```bash
umask 077
mkdir -p "$HOME/m40-host-private"
# Store the issued ae1... token as one line in a chmod-600 file:
$EDITOR "$HOME/m40-host-private/enroll.token"
python -m managed_control.client_agent \
  --endpoint https://127.0.0.1:9445 \
  --ca-cert "$HOME/.aegis-m40-lab/tls-cert.pem" \
  --edition host --alias Host01 \
  --token-file "$HOME/m40-host-private/enroll.token" \
  --identity-dir "$HOME/m40-host-private/identity" --erase-token
python -m managed_control.client_agent \
  --endpoint https://127.0.0.1:9445 \
  --ca-cert "$HOME/.aegis-m40-lab/tls-cert.pem" \
  --identity-dir "$HOME/m40-host-private/identity" --heartbeat
```

Replace `host` with `full` and issue a separate full-scoped enrollment key to test Full. The ID is generated by the pilot control server and persists in `enrollment.json`; it is **not** yet visible in the existing Windows Full/Host UI.

For lab testing of protected mass-deployment JSON, use `managed_control/examples/host-lab.json` as a schema guide and run:

```bash
python -m managed_control.client_agent --deploy-config /absolute/private/per-host.json
```

On success the per-device configuration has its `enrollment_token` removed atomically; only the protected local identity files remain. This is **not yet** an NSIS `host-setup.exe /config ...` integration.

### Quick Support demonstration

```bash
python -m managed_control.quick_client \
  --endpoint https://127.0.0.1:9445 \
  --ca-cert "$HOME/.aegis-m40-lab/tls-cert.pem" \
  --alias QuickTrial
```

It prints a server-assigned temporary ID and local random password, heartbeats with its process-local key, and revokes on Ctrl+C. The temporary ID expires automatically after 15 minutes without a renewal. It **does not serve or receive desktop pixels**.

### Full local-password verifier demonstration

```bash
python -m managed_control.full_password_store \
  --identity-dir "$HOME/m40-full-private" set
python -m managed_control.full_password_store \
  --identity-dir "$HOME/m40-full-private" verify
```

This verifies an Argon2id secret locally. It is not a network unattended password or a working password-authenticated remote session.

## Security / release gates

| Gate | M40 status |
| --- | --- |
| Real networked Host/Full enrollment, IDs, replay-safe presence | **TESTED, loopback pilot only** |
| Tenant and group CRUD/audit, secret issuance | **TESTED, short-lived lab token only** |
| Quick temporary network ID and password lifecycle | **TESTED locally, NOT a remote session** |
| Rust Hub V2 API integration on production 443 | **BLOCKED** |
| Production IdP/OIDC, MFA, user sessions, WebAuthn | **BLOCKED** |
| Full, Host and Quick native UI/client binding and Windows installer switches | **BLOCKED** |
| E2EE password proof / PAKE, attended consent and unattended relay | **BLOCKED** |
| Browser screen and input with verified consent and revocation | **BLOCKED** |
| HA, monitoring, upgrades, signed binaries, real Windows acceptance | **BLOCKED** |

**No production replacement or migration is authorized**. The next engineering step is the Rust Hub's optional-client-certificate TLS transition with explicit mTLS-only legacy route guards, a verified account-authenticated portal boundary and a new durable device-credential model. Those changes require native Cargo builds, TLS interoperability and security review before internet exposure. No existing security gate should be relaxed as a shortcut.
