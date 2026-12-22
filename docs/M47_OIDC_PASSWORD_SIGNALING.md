# AEGIS M47: authenticated tenant management and managed password intents

**Release classification: ENGINEERING SOURCE / NO-GO for production.** This
change set is built on the complete M46 native source. The AEGIS M46 installed
Hub must NOT be upgraded with this uncompiled M47 source package.

## What changed in executable Python

The existing loopback-only HTTPS management service now has an allowlisted
OIDC **API access-token** verifier. Verification requires an issuer-specific
RS256 signing key downloaded only from the configured HTTPS JWKS endpoint; the
exact API audience; approved `azp`/`appid` client; scope; exp/iat/nbf; issuer;
explicit issuer-tenant to local-tenant mapping; and configured MFA evidence.
Each request re-checks the user subject against local live tenant membership,
role and disabled status. The verified OIDC subject is derived from a SHA-256
namespaced subject to prevent collision with legacy operators. A service in
OIDC mode rejects lab-issued `ao1.` tokens; no local-token fallback exists.
JWKS requests have bounded response size, no proxies or redirects and a finite
cache. The private OIDC configuration is required to be owned by the service
identity and accessible only to its owner (0600).

The loopback portal can present an operator-supplied short-lived API access
token obtained from an approved external OAuth client after MFA. Tokens are
held only in tab memory and cleared on errors/logout. **There is no built-in
OAuth authorization-code + PKCE sign-in, browser OIDC account chooser, or
production public portal in this release.** The API does not accept browser-
asserted identity, a self-asserted tenant role, or an unsigned JWT.

## Configuring a laboratory issuer

Save this template with owner-only permissions on the isolated lab server and
replace every placeholder with independently verified IdP and local tenant
values. The client ID is the trusted OAuth SPA/client, whereas the API audience
and scope identify the management API; they must not be confused. All URLs
must be trusted HTTPS issuer-owned endpoints. The issuer is not obtained from a
user's token.

```json
{
  "version": 1,
  "issuers": [{
    "issuer": "https://idp.example.net/tenant/v2.0",
    "audience": "api://aegis-management-api",
    "jwks_url": "https://idp.example.net/tenant/discovery/v2.0/keys",
    "allowed_tenants": {"external-tenant-id": "12345678-1234-1234-1234-123456789012"},
    "scope": "aegis.portal",
    "allowed_clients": ["approved-spa-client-id"],
    "mfa_amr": ["mfa"],
    "mfa_acrs": []
  }]
}
```

```sh
chmod 600 /secure/m47-oidc-policy.json
python3 -m managed_control.cli --database /secure/aegis-lab/control.sqlite \
  oidc-subject --issuer https://idp.example.net/tenant/v2.0 --sub USER_SUBJECT
python3 -m managed_control.cli --database /secure/aegis-lab/control.sqlite \
  serve --tls-cert /secure/lab-cert.pem --tls-key /secure/lab-key.pem \
  --oidc-config /secure/m47-oidc-policy.json --port 9445
```

An authorized local administrator must provision that deterministic subject
into the correct tenant membership; merely having a JWT must never create an
administrator. Only `https://127.0.0.1:9445/portal/` is served, under private
lab TLS. Do not proxy, port-forward, expose it publicly or point DNS at it.

## Native Rust managed password intent

`ManagedAccessMode` now stores one immutable mode per signed request:
`attended`, `full_password`, or `quick_password`. Old M46 records default to
`attended` during deserialization. Requests are initiated by an enrolled Full
and target a Host/Full for attended, a Full for its custom-password mode, or
a currently leased Quick for the short-lived Quick-code mode. The service
rejects tenant changes, offline targets, expired leases, replayed device
signatures, reused request IDs with different authorization, and mutation of
a password request via the ordinary attended approval endpoint.

The new target-only `/api/v2/sessions/{id}/password-decision` route accepts a
signed *local result* with code generation. A Quick positive result consumes
a monotonically increasing code generation. In `QuickCodeGate`, the 20-symbol
code has fixed-length comparison, a five-failure lockout, single-request
consumption, explicit reset when idle, and rotation on session end. The
portable Windows UI has been connected to the same in-memory code gate.
These Rust changes are **source only and have not been compiled or run on
Windows/Linux in this environment**.

### Hard authorization boundary

A target-signed Boolean is not cryptographic evidence that the correct
password was checked against a trusted user prompt; the Hub must not make
that assumption. An M47 signaling receipt always contains
`remote_control_authorized:false`, `password_verified:false`, and
`relay_available:false`, even after a positive result. This release DOES
NOT mint media keys, permit screens, mouse, keyboard, file transfer or
unattended login. The legacy mTLS relay remains unchanged and guarded.

## To reach the requested commercial product

The following remain blocking work, not minor defects:

1. Compile and strict-Clippy the Linux Hub and Windows Full/Host/Quick native
   targets; run integration tests with the compiled binaries.
2. Bind endpoint-authenticated password verification (full and Quick) to a
   single channel-bound, replay-protected E2EE session authorization. A
   client-supplied `valid:true` claim is insufficient. Enforce tenant/group
   RBAC, target presence, individual request, scope and revocation on every
   media/input path.
3. Implement a true end-user OIDC/OAuth2 authorization-code + PKCE browser
   experience with required MFA, admin consent, log out and token lifecycle;
   deploy the authenticated portal on the native Rust Hub on TCP 443.
4. Connect installed Windows application UIs and services with target-side
   password challenge consumption, session-end rotations, and emergency stop.
5. Validate signed installers, Linux systemd, upgrades and rollback, tenant
   isolation and real two-PC attended/unattended/Quick control. Complete
   external security review and HA/disaster-recovery before any release.

**Production release: NO-GO.** The source-integrity and regression checks
below are NOT substitutes for compilation, live session transport acceptance,
independent code review or operating-system signing.
