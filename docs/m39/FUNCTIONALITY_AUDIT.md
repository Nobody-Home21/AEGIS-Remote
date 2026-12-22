# AEGIS M39 — Functional, Security, and Integration Audit

**Build:** M39-Audit / offline reference increment. **Production:** NO-GO.

This release preserves the M38/HF7 Rust Hub, Windows Full/Host/Quick Support, and browser Web Client unchanged. It adds executable and tested **in-process** business-layer components; it does not replace the live Rust server. It is **not a completed TeamViewer-class platform**.

## Tested baseline

- Original complete M39 Python suite: **651 passed, 5 skipped**. Following all audit changes, the expanded suite passed **668 tests with 5 skipped** and no failures. One legacy `pty.forkpty` deprecation warning. Native Rust compilation was not performed.
- M39 proof-of-possession authentication and device/group RBAC are verified in in-process tests.
- Source files can be verified via `python3 -B -m quality.full_product_sanity --root .`, which checks the inventory and known TLS provider invariants, NOT a native security audit.
- Windows and Linux native cargo/rustfmt/Clippy cannot execute in this audit environment. Do not infer their success from Python source checks.

## Audit findings and remediations in this archive

| Finding | Severity | Status | Remediation |
|---|---|---|---|
| Scoped `group_admin` could enumerate tenant-wide audit events | High | Fixed offline | Restrict audit access to `owner`, `admin`, and `auditor`; negative RBAC test. |
| Group could be deleted with active enrollment tokens or scoped administrators | High | Fixed offline | Deny deletion until keys are revoked/exhausted and dependent admins reassigned. |
| Management change and audit event committed separately | High | Fixed offline | Atomic SQLite mutations with rollback when audit fails. |
| Unlimited pending registration challenges per enrollment token | Medium | Fixed offline | Limit active challenges to 64 per key; bounded concurrency for rollout. |
| Duplicate registered P-384 public key surfaced raw SQLite integrity error | Medium | Fixed offline | Normalize as `ControlError` and roll back token usage. |
| Device tombstoning, role-scoped user listing, target policy query absent | Medium | Added offline | `retire_device`, `list_users`, `target_for_session` and policy negative tests. |
| Full/Host registration has no client-side reproducible workflow | Critical | Partial offline | P-384 `EnrollmentAgent` test adapter; NOT a Windows executable or live connector. |
| Remote authorization intent not uniformly rechecked on revocation | Critical | Partial offline | `SessionPolicy` demonstrates per-query RBAC reevaluation, target retirement, expirations, and cancellation; does NOT authorize a relay or verify passwords. |
| No validated tenant management adapter | High | Partial offline | `PortalAdapter` provides principal-scoped user, group, key and device management operations; no HTTP service or OIDC yet. |
| No automated M39 production-release denial | Critical | Fixed guard | `quality.m39_release_gate` lists five BLOCKED acceptance gates and returns nonzero under `--require-production`. |

## Mandatory engineering milestones — progress and release blockers

| Milestone | Verified in this release | Not implemented / blocking |
|---|---|---|
| Hub V2 | Offline tenant registry, P-384 challenge, IDs, group RBAC, keys, audit transactions | Rust `/api/v2/*`, compatible TLS listener, production DB migrations, durable device credentials, real tenant creation and OIDC integration. |
| Windows Full, Host, Quick Support | In-process Full/Host registration adapter, Quick password state machine, mass deployment config schema validator | Windows Host silent installer arguments, Full account login, persistent protected keys and passwords, Hub-issued Quick ID and reconnect/revocation. |
| Real remote sessions | Session-intent policy, cross-tenant denial, reenforced authorization at status, expiry, device retirement | PAKE/E2EE authorization transcript, real device proof, screen streaming and pointer control from all editions, password binding, stop/revoke live streams. |
| Web Portal | In-process adapter for user/group/device read/mutate operations | Live OIDC+MFA, CSRF/session auth, per-tenant HTTP API, CRUD UI, browser remote-control authorization and device group portal. |
| Commercial acceptance | Python regressions, source inventory verification, CI offline model job, explicit NO-GO gate | Cargo/native Windows and Linux compiles, 2-PC manual screen/input acceptance, signed installers, security audit, HA and restore/recovery drill. |

## Safe developer commands

From the source root after installing `managed_control/requirements.txt` and `pytest`:

```bash
python3 -B -m pytest -q managed_control/tests quality/tests/test_m39_release_gate.py quality/tests/test_m39_managed_product_contract.py
python3 -B -m quality.full_product_sanity --root .
python3 -B -m quality.m39_release_gate --root .
# Expected refusal (exit code 3):
python3 -B -m quality.m39_release_gate --root . --require-production
```

`EnrollmentAgent`, `SessionPolicy`, `PortalAdapter` are **Python in-process development models** with trusted test-only principals. They do NOT expose HTTP, write to the active Rust ledger, enroll actual client executables, or authorize live remote access. Do not copy their SQLite database onto `/var/lib/aegis-web`, and do not turn these modules into publicly exposed routes without independently reviewed OIDC/MFA, rate limits, cryptographically verified device identity, protocol binding and production Rust implementation.

## Release-boundary constraints

- Do **not** install this source over an existing M38/HF7 Hub or replace its ledger.
- Keep legacy mTLS enforced until a properly reviewed per-route authentication migration is available and tested on TCP 443.
- Device IDs are nonsecret locators; possession of an ID never authorizes control.
- Full password proofs must be bound to end-to-end encrypted sessions using a reviewed password-authenticated key exchange, never a plaintext Hub password or copied Argon2 hash.
- Quick Support passwords must be invalidated on session end; Host access requires authenticated tenant policy; revocation must actively terminate established relays.
- Cargo.lock remains unreviewed, and source hashes alone do not authenticate the publisher.
