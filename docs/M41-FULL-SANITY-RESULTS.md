# AEGIS M41 - Functionality, security and release verification

**Classification: CONTROLLED LAB ONLY / PRODUCTION NO-GO.** Source package is not compiled Windows or Linux executable distribution.

## Delivered

- M40 durable tenant/device registry and P-384 enrollment are preserved.
- M41 HTTPS endpoint consent: request by 16-digit Support ID; signed P-384 pending poll and approve/deny; 90-second expiry; caller/target quotas; cancellation and full state persistence.
- Dynamic security checks on request, poll and decision: current membership/role, tenant, group, disabled devices and device public key, signed body, nonce and timestamp. Explicitly no remote-control grants.
- Web Portal lab UI: Connect by ID; status and cancel; device alias/group/disable/retire; group deletion; user disabling; enrollment token temporarily visible and cleared.
- Consent console for Host and Full laboratory identities: interactive confirmation, 30-second presence lease refresh and retry backoff. No automatic unattended approvals.
- Transport hardening: loopback-only HTTPS TLS 1.3, explicit CA, no system proxy, HTTP redirects denied, bounded response size and canonical paths.
- Versioned M41 OpenAPI 3.1 contract and dedicated CI regression workflow.

## Completed tests

| Category | Result | Evidence |
| --- | --- | --- |
| Managed-control domain, real HTTPS and security tests | 93 passed, 16 subtests | `python -B -m pytest managed_control/tests` |
| Legacy source/installer tests A (33 test files) | 279 passed, 1 skipped | First 33 alphabetical `quality/tests/test_*.py` files |
| Legacy source/installer tests B (all except HF6 recovery file) | 343 passed, 4 skipped | Remaining 32 files; HF6 file separately |
| HF6 encryption/recovery tests | 6 passed, 1 warning | `test_m38_hf6_fresh_server.py` |
| Total distinct test executions in successful groups | **721 passed, 5 skipped, 16 subtests** | No test assertion failures in these groups |
| Rust Hub static security preflight | PASS | Native Cargo still required |
| M41 client/portal script syntax | PASS | Python compile and `node --check` |
| OpenAPI 3.1 parsing | PASS | 4 route patterns, 5 distinct HTTP operations |
| Source SHA-256 inventory and archive validation | PASS | Separately verified on final packaged source |

**Test harness note:** On two combined runs, the legacy GnuPG/PTY tests produced progress but did not terminate reliably before the host tool limit. Running the HF6 tests separately succeeded (6 passed). The legacy PTY test emits a Python 3.13 `forkpty` deprecation warning. These are reported without misclassifying a timed-out command as a success.

## Native build and functionality boundaries

| Product requirement | Verified? | Explanation |
| --- | --- | --- |
| M41 Host/Full HTTPS enrollment into isolated pilot | Yes, lab | Signed P-384 challenge, durable 16-digit ID |
| M41 attended request ID -> endpoint signed approval | Yes, lab | Real TLS network requests and SQLite state |
| M40 Quick temporary ID/rotating local password | Yes, lab model | Not linked to actual remote session |
| Multi-tenant users/devices/groups/RBAC UI | Yes, lab only | Short-lived manually issued operator tokens, no SSO/MFA |
| Rust Hub v2 `https://aegis.securegatewaylabs.com:443` integration | **No** | Current production TLS listener still enforces client mTLS; no v2 API integration |
| Native Windows Full / Host / Quick automatic ID and GUI | **No** | M41 consent CLI is Python lab only; edition binaries unchanged |
| Full custom-password unattended remote control | **No** | E2EE PAKE and Rust relay authorization missing |
| Quick Support password-gated remote support | **No** | Local password reference, not remote verification |
| Browser remote screen streaming and input control | **No** | Consent `remote_control_authorized` is always `false` |
| Public tenant portal with OIDC/MFA and HA | **No** | Loopback-only pilot; public exposure prohibited |
| Native Rust Clippy/cargo build, signed Windows/Linux binary release | **No** | Rust toolchain unavailable in this environment; no native acceptance |

**Release decision: NO-GO.** Do not replace an existing AEGIS Rust Hub with this source, do not expose the Python laboratory service to the Internet, and do not equate signed consent with an encrypted remote desktop session.

## Next implementation gates

1. Implement a security-reviewed native Rust Hub v2 listener/auth architecture with public OIDC sign-in and new-device bootstrap while keeping legacy relay routes mTLS-authenticated. Require native Cargo tests and TLS adversarial checks before opening port 443.
2. Implement native Full/Host/Quick enrollment, encrypted persistent device key storage, and actual Windows GUI ID display. Build and test signed Windows installers and host mass-deployment CLI.
3. Bind endpoint-local Full and Quick password proofs to authenticated E2EE session keys and Rust relay ACLs; enforce consent, rate limits, expiry, revocation and unattended policy.
4. Build the real multi-tenant portal with OIDC/MFA, tenant/user/role/group/device CRUD, trusted session controls and live browser remote desktop.
5. Run real two-PC Windows and Debian/Ubuntu Internet/LAN tests plus NAT, reconnection, accessibility, performance, cryptographic review, signed release, backup/upgrade/rollback and incident-response validation.
