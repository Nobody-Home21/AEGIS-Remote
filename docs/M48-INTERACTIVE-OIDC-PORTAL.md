# AEGIS M48 - Interactive OIDC portal and release boundary

**Classification:** engineering / isolated TLS laboratory. **Not** a public production portal; no remote-control authorization. This is the **complete source tree**, not a hotfix add-in.

## Working application behavior

M48 replaces the prior manual paste-an-OIDC-token browser experience with an OAuth 2.0 **authorization-code + PKCE S256** sign-in for the existing tenant-management Web UI. The server issues one-time state, PKCE verifier and nonce, redirects to a preconfigured provider, exchanges a code at a pinned token endpoint, verifies both RSA-signed API access and ID tokens, requires the configured MFA claims, checks issuer/audience/client/scope/tenant and current AEGIS membership, then issues a random HttpOnly Secure SameSite=Lax session cookie. The API access token remains **server-side only**. A short-lived CSRF nonce is required on all cookie-authenticated changes; bearer-token API clients still use the normal Authorization header. All requests repeat MFA/tenant/RBAC checks. User disablement takes effect immediately.

This has been exercised over local TLS 1.3 with a synthetic **signed** identity provider and negative tests for PKCE transcript, nonce, cookie flow binding, callback replay, token expiry, invalid MFA, disabled user, tenant crossing, CSRF, wrong Origin, ambiguous authentication and Host-header rebinding. The real Chromium navigation test is available but **blocked by the managed browser policy** in the evaluation environment; it must pass in an authorized browser lab before release.

## Configuration (loopback-only evaluation)

Register the callback `https://127.0.0.1:9445/auth/callback` **only if the IdP explicitly supports this type of HTTPS loopback redirect**. Otherwise keep the portal in manual-token laboratory mode until a dedicated trusted, public-origin BFF has been engineered and validated. Do not substitute a reverse proxy or permit wildcard redirects.

Prepare an owner-only mode-0600 issuer config, with only independently verified values. The issuer, key source, authorize endpoint and token endpoint must be on the **same pinned HTTPS hostname**, port 443, with no proxy or redirects during key/code exchange. This is deliberately stricter than generic OIDC discovery. Policy file version **2** requires the browser fields; version 1 continues to support access-token API verification without browser sign-in.

```json
{
  "version": 2,
  "issuers": [{
    "issuer": "https://idp.example.net/tenant/v2.0",
    "audience": "api://aegis-management-api",
    "jwks_url": "https://idp.example.net/tenant/discovery/v2.0/keys",
    "allowed_tenants": {"external-tenant-id":"12345678-1234-1234-1234-123456789012"},
    "scope": "aegis.portal",
    "allowed_clients": ["approved-browser-client-id"],
    "mfa_amr": ["mfa"],
    "mfa_acrs": [],
    "browser": {
      "authorize_url": "https://idp.example.net/tenant/oauth2/v2.0/authorize",
      "token_url": "https://idp.example.net/tenant/oauth2/v2.0/token",
      "client_id": "approved-browser-client-id"
    }
  }]
}
```

Install laboratory dependencies with a locked environment of trusted packages and start the existing loopback TLS service using the `managed_control.cli serve` command. **Never bind it to a public interface.** The CLI rejects non-loopback bindings. An authorized administrator must **pre-provision the exact OIDC subject** in the registry with appropriate roles. The IdP does not grant a platform administrator role by default.

```bash
python3 -m managed_control.cli --database /secure/aegis-control/registry.sqlite \
  oidc-subject --issuer https://idp.example.net/tenant/v2.0 --sub THE_VERIFIED_SUBJECT

python3 -m managed_control.cli --database /secure/aegis-control/registry.sqlite \
  serve --tls-cert /secure/aegis-lab-cert.pem --tls-key /secure/aegis-lab-key.pem \
  --oidc-config /secure/aegis-oidc-v2.json --port 9445
```

Browse to `https://127.0.0.1:9445/portal/` in the **authorized lab**. Click **Sign in with single sign-on**, choose the configured IdP and complete MFA. A successful login resumes the existing device, group, user, enrollment-key and audit UI. Sign-out invalidates the local session; cookies are not reusable. No access tokens are persisted in browser local/session storage.

## Exact security boundary

* The M48 Web UI is **not deployed on the Rust Hub** at TCP 443. Its Python HTTP server remains bound to `127.0.0.1`, with private TLS and a synthetic-provider-only integration acceptance run.
* The existing native Rust relay remains mTLS-protected. OIDC portal login, a device ID or a signed **password accepted** signaling result must **not** be treated as E2EE media authorization.
* No production OAuth provider was contacted. A real IdP integration, public-origin BFF, reverse-proxy threat model, session lifecycle, service hardening, external penetration testing, upgrade testing and independent review remain open.
* The Rust Hub and Windows applications are unchanged from M47. Native Linux/Windows compilation, signed installers and actual two-Windows-PC remote-control acceptance were **not performed** in this environment.

## Test evidence

```bash
python3 -B -m pytest -q managed_control/tests/test_m48_browser_login.py managed_control/tests/test_m47_oidc.py
python3 -B -m pytest -q managed_control/tests/test_m42_password.py managed_control/tests/test_m42_browser.py
python3 -B -m pytest -q quality/tests/test_m47_native_password_oidc.py quality/tests/test_m46_native_managed_signaling.py
python3 -B tools/verify_linux_source.py --root .
python3 -B tools/m48_release_gate.py --root . --require-production  # must return nonzero
```

A full commercial release needs all of these before **GO**: compiled Rust Linux/Windows binaries with strict Clippy; signed packages; native endpoint password/key proof bound to the **same encrypted session** and tested in an actual Host/Full/Quick-to-Web connection; tenant-scoped OIDC + MFA on a production server; verified 2-PC LAN/WAN/UAC/lock/reconnect flows; migration, rollback and an independent security review. **Do not install M48 over a running HF7 Hub.**
