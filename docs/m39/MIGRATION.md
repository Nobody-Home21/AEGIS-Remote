# M38/HF7 to M39 Migration Plan (NOT currently executable)

**Do not run the M39 reference code against the live Hub ledger.** The current
Hub is a one-writer append-audited Rust mTLS service. The M39 offline SQLite
model is a prototype for future API/business rules only and is NOT a
replacement for `/var/lib/aegis-web/ledger.json`.

## Required production migration stages

1. Freeze new enrollment. Inventory tenant, active client fingerprints,
   group ownership, assigned Support IDs and current policy/consent state.
2. Take a verified, encrypted and offline backed-up snapshot of the exact
   executable, Web assets, `/etc/aegis-web`, `/var/lib/aegis-web`, service
   unit, state hashes and private file modes. Stop the service before state
   copying to prevent a torn ledger. Do not expose the CA private key.
3. Run schema and authorization preflight using a read-only copy. Verify every
   existing 16-digit Host Support ID remains globally unique and maps to the
   same device. Migrate revocations and audit history; never reset counters.
4. Create a new authenticated control-plane database that uses strictly
   tenant-scoped records and host-device key mappings. Do not import PFX
   private keys into that database. All new issued key material remains bound
   to a verified OS/device identity.
5. Enable v2 server-auth bootstrap and account login on TCP 443 while keeping
   legacy `/v1/*` routes mTLS-only at the **HTTP route authorization layer**.
   Audit all negative paths for anonymous/unauthorized access and tenant leaks.
6. Have each legacy device migrate through a signed, one-time rebind handshake
   using its existing verified credential plus a newly generated device key.
   Keep the old ID stable. No trust decision is based on device name alone.
7. Deploy signed client installers and Web Portal together with server-side
   capability negotiation (`/api/v2/capabilities`). Legacy clients continue
   using legacy mTLS only until a defined sunset; reject silent fallbacks.
8. Verify role boundaries, password state machines, end-to-end secure channel,
   live session revocation, group policy, MFA/IdP, disaster recovery and
   cross-tenant isolation before switching any public traffic.
9. Rollback only through a deliberate rollback point consistent with newest
   revocations. Never restore a stale ledger that re-enables disabled keys.

## No-go checklist

- New server authentication is not fully implemented and independently tested.
- Existing `run_server` still rejects an unauthenticated TLS peer before API.
- Rust Hub has no production tenant bootstrap token issuer or web account login.
- Windows Full/Host/Quick do not implement automatic v2 registration.
- Full's new custom-password PAKE is not wired into Rust E2EE/remote input.
- Web Portal users, groups, tenant switching and device CRUD are not wired to
  production storage and RBAC.
- Native Windows/Linux test and signing pipelines have not accepted new code.

Until these are fixed and validated, **do not change the live M38 server or
attempt to deploy M39 as a binary update**.
