# AEGIS M41 - Signed connection intent + attended consent (engineering lab)

**Version status:** LAB ONLY. The production Rust Hub/Win Full/Host/Quick clients, binary encryption/relay, OIDC/MFA, and actual desktop control are NOT integrated. Do **not** replace your running AEGIS Rust Hub or expose this lab service to the Internet.

## What is functional

- The existing M40 loopback HTTPS (TLS 1.3) service accepts **tenant-role-authorized**, 16-digit Support ID connection requests. Both Host and Full target identities are supported in the lab.
- An enrolled and online device can query requests using a signed P-384 key proof covering the HTTP method, exact URI, body hash, timestamp and random nonce. The DB rejects nonce reuse and disabled device identities.
- A local *interactive* endpoint consent console presents the requesting verified subject and requested `view` or `pointer` scope; approve and deny are each signed and recorded. There is **no auto-approve/unattended behavior**.
- Requests are **90 seconds**, limited to five pending per requester and five per device, persisted in SQLite and audited atomically. Operator cancel and role/group/device revocation are enforced at status and decision time.
- The portal's **Connect by ID** tab can request, check and cancel attended consent. The Devices tab can rename, change group, disable/enable and retire a managed device. An issued enrollment secret is briefly displayed in a one-time field, then cleared.
- Endpoint HTTPS clients reject redirects, HTTP/HTTPS proxy environment variables, non-loopback origins, invalid TLS certificates, TLS versions older than 1.3, unexpectedly large/invalid JSON responses, and untrusted CA paths. These restrictions apply **only to the isolated laboratory transport**.

**Approved != connected.** `remote_control_authorized` is **always false** in this implementation. No video/input/WebSocket relay is enabled, no password accepted as a network credential, and Quick guest Support IDs cannot receive M41 consent sessions. Do not describe this as remote desktop access or a production security test.

## Run the isolated pilot

Requires Python 3.11+, `cryptography` and `argon2-cffi`, installed from `managed_control/requirements.txt`. The lab API binds exclusively to `127.0.0.1`. For remote test machines use a dedicated authenticated SSH tunnel; only a secure, access-controlled pilot environment is appropriate.

From the complete source root:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r managed_control/requirements.txt pytest
python -m managed_control.lab_setup --state-dir "$HOME/.aegis-m41-test" \
  --tenant-name LabOne --owner-subject test-owner
python -m managed_control.cli --database "$HOME/.aegis-m41-test/control.sqlite" serve \
  --port 9445 --tls-cert "$HOME/.aegis-m41-test/tls-cert.pem" \
  --tls-key "$HOME/.aegis-m41-test/tls-key.pem"
```

The setup prints a **tenant UUID** and an **operator token** (15-minute default). Treat the latter as a secret. Obtain a fresh token through the local CLI when necessary. Open `https://127.0.0.1:9445/portal/` using an isolated browser profile with the exact verified lab CA certificate. The generated certificate is self-signed and is intentionally **not** a production-public certificate.

1. In the local portal, enter the tenant UUID and operator token. Create a group if desired and issue a single-use Host enrollment key. Save it as one line in a mode-0600 file under a mode-0700 directory, or use a private per-machine `--deploy-config` JSON file. Never pass enrollment tokens as CLI arguments.
2. Enroll the first Host with `python -m managed_control.client_agent --endpoint https://127.0.0.1:9445 --ca-cert "$HOME/.aegis-m41-test/tls-cert.pem" --edition host --alias LabHost --token-file /absolute/private/enroll.token --identity-dir /absolute/private/host-identity --erase-token`.
3. In a **separate local console**, run the attended consent agent (also refreshes presence every ~30 seconds):

```bash
python -m managed_control.session_agent \
  --endpoint https://127.0.0.1:9445 \
  --ca-cert "$HOME/.aegis-m41-test/tls-cert.pem" \
  --identity-dir /absolute/private/host-identity
```

4. In the portal, navigate to **Connect by ID**, enter the Host's displayed 16-digit ID and select View only. Click **Request attended consent**. In the endpoint terminal, verify the requester and choose `approve` or `deny`. In the portal, click **Check request status**.
5. You can confirm the endpoint is receiving requests without interactive approval using the `--once` consent-agent argument. This one-shot command also refreshes its presence lease. Do not reuse a deployment token after successful enrollment.
6. For Full, issue a separate `full` enrollment key and use `--edition full` in another private identity directory. Quick Support continues to use the M40 temporary signed lease and local rotating password demonstration, not M41 attended connection authorization.

## Network routes added to the loopback lab

| Verb | Route | Identity | Behavior |
|---|---|---|---|
| `POST` | `/api/v2/sessions` | operator bearer with `sessions.connect` | Create 90s `view`/`pointer` request to online permitted ID |
| `GET` | `/api/v2/sessions/{request_id}` | original operator bearer | Check status, reauthorize against current roles/groups |
| `DELETE` | `/api/v2/sessions/{request_id}` | original operator bearer | Cancel a pending request |
| `GET` | `/api/v2/devices/{id}/requests` | device-signed request | Receive pending attended requests, not secrets |
| `POST` | `/api/v2/devices/{id}/requests/{request_id}/decision` | device-signed request | Sign `approve` or `deny` decision; no relay grant |

A compromised local lab admin token, device key or browser still compromises that principal. Public deployment needs IdP/OIDC+MFA, device credential rotation, continuous relay authorization and independent review.

## Acceptance evidence and remaining release gates

Run:

```bash
python -B -m pytest -q -p no:cacheprovider managed_control/tests
python -B -m quality.full_product_sanity --root .
python -B -m quality.m39_release_gate --require-production
```

The last command must exit **3** with `NO-GO`. The M41 implementation is not a signed production release. Native Cargo/Rustfmt/Clippy, the actual Rust Hub v2 TLS/auth transition, native Win client embedding, full unattended PAKE, Quick remote pairing, MFA-backed Web portal, and two-machine desktop-control acceptance remain **unverified or unimplemented**.
