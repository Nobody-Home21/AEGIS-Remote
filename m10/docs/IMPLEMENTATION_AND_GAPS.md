# M10 implementation status and unresolved requirements

## Security boundaries

- `aegis-wire` only validates framing, message sizes, syntax and operation fields.
- `aegis-crypto` authenticates a *pinned host key* and establishes directional
  encryption. It DOES NOT authenticate that a caller may control an endpoint.
- `aegis-session` makes consent, expiry and input checks. A trusted local host
  UI must call `approve`; a remote controller cannot legitimately call it.
- `aegis-host-engine` performs Windows desktop checks before/after image capture,
  and before input, and revokes consent if the desktop is not the normal console
  desktop. It refuses UAC/Winlogon and elevated workers.
- The local M10 TCP smoke test never sends desktop pixels or input to a system.
- The coordinator issues only pending-consent sessions and returns not implemented
  for device enrollment. No bearer token can directly approve an endpoint.
- The browser WASM binding cannot connect to the coordinator by itself and is
  not wired to the live remote session UI.

## Matrix - actual status as of M10 source

| User requirement | Source deliverable | Status / missing work |
|---|---|---|
| Rust Windows desktop remote control | Guarded screen and input backend | Source-only; no connected controller, Windows test or acceptance |
| P-384 + ML-KEM-1024 transport | Rust handshake, AEAD, TCP localhost smoke test | Source-only; no TLS hybrid RFC 10024, no audited endpoint/grant integration |
| HTML5 encrypted remote control | Rust/WASM crypto binder sharing native API | No signaling, browser WebRTC/SFrame or live remote viewing |
| Quick Support portable remote session | Existing Quick Support Rust GUI + local capture preflight | No remote session, signed portable EXE or verified support codes |
| Managed unattended Host | SCM service, Host UI and attended engine | Service stays status-only; no pre-login/session broker |
| Multiple IdPs and coordinator | RS256/ES384 JWT verification for multiple configured issuers; pending session API | In-memory loopback lab; no dynamic JWKS, enrollment or tenant SaaS |
| Fully self-hosted | explicit config mode | No production topology, database or relay |
| Self-hosted + optional relays | explicit config mode | No relays or routing |
| Fully cloud-hosted service | explicit config mode | No multi-tenant control plane or operations |
| Windows MSI/EXE | WiX source and build scripts | Not built, signed, installed or tested |

## Critical release gate strategy

G0 Rust/Cargo build and test on Windows + Linux, including WASM target.
G1 Cryptographic handshake identity/grant binding, tests, code audit and fuzzing.
G2 Windows attended host capture and input consent on two real Windows PCs.
G3 Browser remote encrypted frames, clipboard and input with fail-closed policy.
G4 Service session broker, secure desktop lifecycle, sign-in and unattended access.
G5 Coordinator persistent storage, JWK rotation, device enrollment, HA and relays.
G6 MSI/EXE signing, install/repair/upgrade/uninstall/reboot and security tests.
G7 Three actual deployment mode integration and failover tests.

NO gate G0-G7 may be called PASS based on structural source inspection alone.
