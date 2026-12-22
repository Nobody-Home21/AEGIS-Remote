# AEGIS M39 - Managed Remote Access Product Contract

**Status: target architecture and tested offline domain-model foundation, NOT a deployable upgrade.**
The current M38/HF7 Hub + Windows apps still use offline-issued client mTLS
certificates. Running M38 does NOT provide the capabilities described below.
This document supersedes the earlier one-Host/one-technician pilot assumption.

## Product invariant

All **Full**, **Host**, and **Quick Support** editions connect to the same
AEGIS Hub service. No offline CA setup is required for ordinary user onboarding.
The Hub automatically assigns a globally unique 16-digit ID after admission.
IDs are locators, never credentials. A session is an explicitly authorized,
end-to-end protected connection between identified endpoints.

## Experience contract

| Edition | Admission | Identity | User-visible credentials | Intended access |
| --- | --- | --- | --- | --- |
| Full | Account login (OIDC+MFA), or admin managed-device deployment | Stable, locally held device identity and permanent ID | Permanent ID; user-configured personal unattended password (optional) | Receive and initiate support, user-consented or password-authorized unattended |
| Host | Signed package and tenant-scoped enrollment key supplied in deployment config | Stable device-bound identity; assigned tenant/group | Permanent ID and availability only (no shared connection password in its UI) | Managed unattended, only for account users authorized by group/role/policy |
| Quick Support | Signed portable app; guest/rate-limited provisional registration | Ephemeral process-scoped identity | Current session ID and 16-char random password | Attended inbound only; rotate password when session ends, on explicit reset, and every launch; close revokes identity |
| Web Portal | OIDC account session with MFA, WebAuthn supported | Tenant-scoped user subject | Devices, groups, people, access and ID+password connect | Central administration and browser remote sessions |

Quick Support never silently installs a background service. Full's unattended
access is **off by default**. Host has no standalone password, but tenant
identity alone is not sufficient: the technician must have RBAC permission,
policy scope and an authorized device assignment. The Hub must refuse access
without a valid authenticated session/consent policy. Optional guest connection
by ID+password is attended-only unless explicitly enabled by a higher policy.

### Enrollment

1. Client verifies the pinned/configured Hub origin and publisher updates.
2. Device creates a P-384 key locally (Windows CNG/TPM if available). Private
   key is non-exportable when supported, otherwise DPAPI-protected. This identity
   is distinct from technician account login and from any visible password.
3. For Host, a short-lived tenant enrollment token is supplied in a restricted
   JSON config file. The token is only exchanged during initial registration.
   For Full, an authenticated account or managed deployment authorizes the
   registration. Quick Support uses protected guest rate-limited registration.
4. Hub issues a short-lived challenge, verifies a signed response proving
   possession of the new private key, enforces tenant/group/edition scopes, and
   generates a collision-checked, CSPRNG 16-digit ID.
5. Hub delivers a renewable device-bound credential. The agent stores it
   securely and deletes the initial enrollment token when installation succeeds.
   The tenant's issuer/CA private root is never stored on client machines.
6. Endpoint reconnects automatically with backoff on TCP 443 and heartbeats.
   The ID persists across process restarts; Quick Support uses a new ephemeral
   enrollment on each program start.
7. Revocation, offboarding or reassignment closes sessions immediately and
   requires fresh authorization. Reinstall/reimage of managed devices uses
   an explicit tenant-admin controlled rebind, not merely matching a hostname.

**TLS compatibility change required:** Current M38 accepts only pre-enrolled
mTLS certificates, denying TLS connections before the HTTP API is reached. M39
must offer server-authenticated TLS 1.3 for initial enrollment and Web login
while preserving a route-level verified-device-identity requirement for every
existing relay, device heartbeat, and privileged operation. Use optional client
certificate verification at TLS level (with strict CA trust) or physically
separated listeners behind a single secure 443 entrypoint; never silently
make an existing privileged endpoint anonymous. Requiring a single hybrid TLS
KEX group for ordinary browsers must be replaced by standards-compatible
TLS 1.3 profiles, with hybrid-capable endpoints using the hybrid profile where
supported. Cryptographic negotiation must be tested for downgrade resistance.

### ID + password connection authorization

- The technician enters the target's ID. Hub locates it without disclosing
  private tenant membership or administrative data to unauthorized callers.
- Quick Support: endpoint displays a fresh random password. A password proof
  and target-side consent are required, and 5 failed attempts trigger a cooldown
  (plus Hub/IP/account-level distributed rate limits). Success authorizes only
  one session; on disconnect or target app exit the proof expires and the
  displayed password changes. Never reuse an ended-session credential.
- Full: owner opts into unattended mode and sets/rotates a high-entropy custom
  password. Its password verifier must live on the endpoint, protected by the
  OS; the Hub does not learn the raw password or an offline-crackable verifier.
  Use a reviewed PAKE (OPAQUE or SPAKE2+), bound to the signed device identity,
  session transcript and E2EE key exchange. Password verification alone does
  not grant admin scope or bypass tenant access policies/MFA.
- Host: users see only the ID. Account/group authorization is the additional
  factor; there is no shared target password. An administrator can optionally
  require Just-In-Time approval, MFA and privileged access elevation.
- Transport approval is not the OS input grant. Host-side policies, consent,
  Windows secure desktop/UAC limitations, display selection and session scope
  must still be enforced in the endpoint engine.
- IDs, passwords and enrollment keys are never logged; access logs contain
  redacted metadata only. End-to-end payloads must remain opaque to the Hub.

## Administration and isolation

Every tenant-controlled record (users, roles, groups, device identity, policy,
credentials, sessions, connection invitations, audit) must include a tenant ID.
Every request enforces that ID on the server; the client-provided value is not
trusted as an authorization decision. Global IDs may be used for device lookup,
but lookup must not disclose cross-tenant data. Tenant owner, tenant admin,
group admin, operator, viewer and auditor permissions are distinct; group scope
and resource ownership are additional filters.

| Capability | Owner | Admin | Group admin | Operator | Viewer | Auditor |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| Tenant settings/credentials | Yes | Policy-limited | No | No | No | No |
| Users and role grants | Yes | Yes | Scoped grants only | No | No | No |
| Groups/devices | Yes | Yes | Assigned groups | Read | Read | Read |
| Remote sessions | Policy | Policy | Assigned groups | Assigned groups | No | No |
| Connection/history audit | Yes | Yes | Own group | Own sessions | No | Yes |
| Revoke enrollment, rotate key | Yes | Yes | No | No | No | No |

Tenant administrators can add a device to their address book by ID and,
where required, password/owner-approved claim. Merely knowing a Full user's
connection password must **not** transfer device ownership or bypass existing
tenant assignment. A saved device reference is different from tenant ownership.

## Web Portal page contract

- **Overview:** tenant switcher (authorized memberships only), session pulse,
  active/available/offline devices, security notices and recent access.
- **Remote Control:** search by ID, authorization dialog, view/control toggle,
  session progress, connection diagnostics and recent connections.
- **Devices:** assign/remove, rename, state, tags, notes, software version,
  role/group, unattended policy, audit, permission changes and revocation.
- **Device Groups:** tree, scoped permissions, mass actions, group-specific
  access policies, installer configurations.
- **Users & Roles:** OIDC identities, invitations, role/group assignments,
  MFA status from IdP, deactivation, audit. Never store account passwords.
- **Deployment:** create group-scoped expiring enrollment tokens, download
  JSON configs, rotate/revoke tokens, monitor deployment results.
- **Sessions:** active sessions, consent, terminate, connection logs, export
  only authorized non-secret metadata.
- **Security:** allowed technician identities, MFA policies, lockout,
  security alerts, device key rotation, session policy, network restrictions.
- **Tenant settings:** org profile, IdP federation/SCIM roadmap, domains,
  branding, quotas, ownership transfer, audit and retention.

## API contract

See `openapi.yaml`. Protocol endpoints below are **design contracts**, not
implemented production routes. Server replies MUST be idempotent where noted,
strictly schema validated, bounded, and audit logged.

- `POST /api/v2/enroll/challenges` - device key/edition bootstrap proof challenge
- `POST /api/v2/enroll/complete` - validates device signature + tenant permit,
  allocates ID and device credential atomically
- `POST /api/v2/quick/registrations` - ephemeral run-only ID + lease
- `POST /api/v2/quick/{id}/end` - immediate credential invalidation
- `POST /api/v2/sessions` - ID lookup/request with authenticated initiator
- `POST /api/v2/sessions/{id}/password-proof` - PAKE transcript, not plaintext
- `POST /api/v2/sessions/{id}/approve` - target consent or managed policy
- `DELETE /api/v2/sessions/{id}` - stop, invalidate single-use secret
- `GET/PATCH/DELETE /api/v2/tenants/{tenant}/devices...` - tenant-scoped CRUD
- `GET/POST /api/v2/tenants/{tenant}/users` - role-gated membership
- `GET/POST /api/v2/tenants/{tenant}/groups` - group and policy management
- `POST /api/v2/tenants/{tenant}/enrollment-keys` - group-scoped, expiring,
  token presented once, hash-only persisted, revocable, bounded usage

## Deployment and updater behavior

See `DEPLOYMENT.md`. A signed installer must work silently as SYSTEM via GPO,
Intune, RMM and scripted deployment. Enrollment secrets arrive through a
protected config file rather than process arguments. Updaters maintain stable
IDs and key identities, verify signed endpoint manifests, and allow changing
Hub origins without recompilation (subject to publisher verification).

## Non-negotiable acceptance gates

1. Fresh full/host/quick get IDs automatically without pre-issued client PFX.
2. Full custom password works across restart and requires explicit opt-in;
   invalid/expired password and failed proof do not establish a session.
3. Quick rotates on every end/close/relaunch; replay, brute force and stale
   invitation fail. No persistence or headless service in Quick edition.
4. Host mass-enrolls by group-scoped expiring tenant token, then deletes token;
   revoking it prevents NEW enrollments without disabling existing devices.
5. Support through the browser works with OIDC+MFA and normal TLS 1.3 browser;
   mTLS is not required merely to render the portal.
6. Sessions are denied across tenants or disallowed device groups; even valid
   ID+password cannot override policy.
7. Two concurrent sessions cannot reuse one-time credentials; revoke ends all
   live relays, including Web Client sessions.
8. Accounts, groups, devices and audit survive reboot/upgrade in durable DB
   with backup/restore tested. Data migrations are reversible/transactional.
9. Full desktop control, Quick Support attended control, Host unattended
   behavior and Web Client control are tested on 2 real Windows machines and
   Debian/Ubuntu Hub over LAN and internet with NAT/reconnect, UAC, DPI scaling,
   lock/logoff boundaries, emergency stop and explicit consent.
10. Signed Windows installers and signed Linux deployment manifests validated;
    server TLS, device credentials, protocol and crypto undergo independent
    security testing. No legacy mTLS route is accidentally anonymous.

## Implementation phases

- **M39-A (this archive):** decision record, executable offline tenant/device
  registry reference, challenge-response, RBAC, group management, expiring
  bootstrap keys, rotating Quick secret state machine, local Argon2id password
  verifier example, tests. NO network API or remote session integration.
- **M39-B:** production Rust Hub v2 authenticated control plane, persistent
  tenant/user/group stores, safe device identity/auto-enrollment and migration.
- **M39-C:** signed Full/Host/Quick installers and end-to-end automatic
  enrollment, reconnection, stable IDs, device presence.
- **M39-D:** E2EE password-gated session protocol, Quick rotation, Full
  unattended endpoint policy and secure Web RTC/WS transport bindings.
- **M39-E:** real multi-tenant Web Portal, OIDC/MFA, device groups and RBAC,
  operator audit, installation/deployment wizard and access reviews.
- **M39-F:** 24/7 support quality, NAT/relay scaling, HA, disaster recovery,
  code-signing, operational and security release gates. Commercial release
  remains blocked until all required gates pass.

Never claim a later phase implemented merely because its API is listed here.
