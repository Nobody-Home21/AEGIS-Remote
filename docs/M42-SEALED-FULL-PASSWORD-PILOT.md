# AEGIS M42 — Endpoint-sealed Full-password signaling (engineering continuation)

**Release boundary: LAB ONLY, no native remote control.** This release does **not** upgrade or replace the installed Rust Hub at `https://aegis.securegatewaylabs.com`, and it does **not** connect any Full/Host/Quick Windows edition to the M42 API. The verified M42 service binds **only** `127.0.0.1:9445` (TLS 1.3), not public TCP 443. Do not expose it to the internet.

## What is now actually implemented

The previously tested M41 Host/Full signed device enrollment, short-lived operator account tokens, tenant RBAC, and signed consent signaling are retained. M42 adds one functional, endpoint-only Full-custom-password verification workflow to the same HTTPS lab API and Web Portal:

1. A tenant-authorized operator creates a 90-second request by permanent Full ID, selecting `require_password=true`.
2. The **enrolled Full endpoint**, authenticated by its P-384 device signing key, publishes a **new, request-specific ephemeral P-384 ECDH public key**, a random nonce, and a P-384 signature over the exact request ID, target ID, operator subject, scope, expiry, and challenge.
3. The operator's Web Portal checks the challenge signature. The operator must independently compare the enrolled device signing-key fingerprint with an already trusted record before submitting a password. The broker supplies that device key; a compromised broker can substitute its own key unless the fingerprint is independently pinned.
4. A browser WebCrypto implementation encrypts the password to the endpoint's ephemeral key using ECDH P-384, HKDF-SHA-384, and AES-256-GCM. The encryption authenticates the canonical request context as associated data. A Python command-line operator client uses the same protocol.
5. The API stores **only the opaque encrypted envelope**. The local Full agent decrypts it from memory, verifies the locally stored Argon2id custom-password verifier (DPAPI CurrentUser on Windows), then signs an `approved`/`denied` **signaling state** to the API. No plaintext password or reusable password verifier is accepted by the server.
6. A failed password is denied, with persistent server-side lockout after five failed attempts within 15 minutes. Request replay, duplicate challenge, duplicate password submission, revoked operator, disabled device, expired request, altered AEAD context and restarted-agent missing ephemeral key are rejected.

**Every API response includes `remote_control_authorized=false`.** Even an `approved` result is **not** an authorized remote desktop session. No Windows screen capture/input, unattended service, port-443 routing, relay integration, file transfer, OIDC/MFA or signed installer was implemented in M42. Full's local password verification uses an encrypted challenge but is **not a standardized PAKE**; a production implementation requires vetted OPAQUE/SPAKE2+ or equivalent E2EE-bound protocol review, forward-secure device authentication, rate and revocation enforcement, and an independently verified endpoint identity.

## Run safely, locally

Requires Python 3.11+, cryptography and argon2-cffi from `managed_control/requirements.txt`. Run only on an isolated trusted test computer, or through an **authenticated SSH tunnel** that forwards loopback without publishing the service.

```bash
cd /path/to/AEGIS-M42-Engineering-Source
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r managed_control/requirements.txt pytest
python -m managed_control.lab_setup --state-dir "$HOME/.aegis-m42-lab" \
  --tenant-name IsolatedPilot --owner-subject test-owner
python -m managed_control.cli --database "$HOME/.aegis-m42-lab/control.sqlite" serve \
  --port 9445 --tls-cert "$HOME/.aegis-m42-lab/tls-cert.pem" \
  --tls-key "$HOME/.aegis-m42-lab/tls-key.pem"
```

`lab_setup` prints the tenant UUID and a short-lived operator bearer token. Treat them separately: the token is a secret, the UUID is not. In an isolated managed browser profile, verify the laboratory certificate and open `https://127.0.0.1:9445/portal/`. Do not bypass TLS warnings.

Issue a `full` enrollment key through the local portal (Devices tab), save it as a single line in a protected mode-0600 file and enroll an isolated Full **laboratory endpoint identity** (this is the Python lab identity, not a Windows Full binary):

```bash
python -m managed_control.client_agent --endpoint https://127.0.0.1:9445 \
  --ca-cert "$HOME/.aegis-m42-lab/tls-cert.pem" \
  --edition full --alias LabFull01 \
  --token-file /absolute/private/full-enroll.token \
  --identity-dir /absolute/private/full-identity --erase-token
```

Configure its **local** custom password, entering it twice in the hidden prompt:

```bash
python -m managed_control.full_password_store \
  --identity-dir /absolute/private/full-identity set
```

Run the Full-only password worker in another terminal. It automatically sends signed presence heartbeats:

```bash
python -m managed_control.session_agent --full-password-worker \
  --endpoint https://127.0.0.1:9445 \
  --ca-cert "$HOME/.aegis-m42-lab/tls-cert.pem" \
  --identity-dir /absolute/private/full-identity
```

In the portal, open **Connect by ID**, enter Full's 16-digit ID, check **Full custom-password authorization**, supply the local password, and choose a scope. The browser verifies the ephemeral challenge and displays the enrolled signing-key SHA-256 fingerprint. **Confirm it independently** against the enrollment record before sending the password. A valid password produces `approved` signaling, but never opens remote control. A wrong password results in `denied` and contributes to the lockout counter.

## Operator CLI alternative

Save a fresh lab operator bearer token in a protected file, then:

```bash
python -m managed_control.password_client \
  --endpoint https://127.0.0.1:9445 \
  --ca-cert "$HOME/.aegis-m42-lab/tls-cert.pem" \
  --operator-token-file /absolute/private/operator.token \
  --support-id 0000000000000000 \
  --trusted-device-sha256 VERIFIED_64_HEX_DIGIT_ENROLLMENT_FINGERPRINT
```

Replace the example ID with the Full identity assigned during enrollment. The CLI hides password input. Both browser and CLI require an independently verified enrolled device-key fingerprint; the CLI rejects missing or mismatched pins. This laboratory does not yet implement production certificate transparency or centrally managed device-key pinning.

## Main implementation files

- `managed_control/consent_requests.py`: persistent credential challenge/response states, per-device failure lockout, M41 database migration and RBAC rechecks.
- `managed_control/sealed_password.py`: canonical transcript, P-384 challenge signatures, HKDF/AES-GCM request envelope and context validation.
- `managed_control/session_agent.py`: Full-only worker with ephemeral private keys held in RAM; original attended approval remains separate.
- `managed_control/password_client.py`: operator CLI, no password in arguments.
- `managed_control/password-browser.js`: browser WebCrypto challenge verification, fingerprint and password sealing.
- `managed_control/portal.js`, `portal.html`, `api_server.py`: real operator controls and authenticated lab endpoints.
- `managed_control/tests/test_m42_password.py`, `test_m42_browser.py`: HTTPS integration and cross-language compatibility.

## Production release gates that remain OPEN

- Replace mTLS-only Rust Hub bootstrap with compatible, audited automated enrollment on TCP 443; safely migrate live IDs, device presence, revocations and ledger state.
- Integrate signed Full/Host/Quick clients with the **native** Rust protocols and installers; allow the tenant/Hub endpoint to be centrally updated, with tenant-scoped host mass-deployment keys.
- Complete live consent/password-to-E2EE relay binding with anti-replay, endpoint confirmation, per-session key exchange, revocation and real remote desktop capability. Quick Support must rotate its password after each actual session; Host must never accept a static shared login password.
- Implement production OIDC/MFA, user roles, group and device management, privacy-respecting audit and an actual browser-based remote-control view.
- Build/sign native binaries; test Windows Full/Host/Quick and the Debian/Ubuntu Hub on at least two Windows machines, through LAN and NAT, with lock-screen/UAC/DPI/consent/rollback/recovery gates and independent security assessment.

**Production readiness: NO-GO. Do not upgrade the running Hub with this source-only increment.**
