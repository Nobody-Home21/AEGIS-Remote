# AEGIS Rust M11 — security, defects, and unsatisfied release gates

## Implementation deltas (source, uncompiled)

1. Added attended TCP session integration with native Rust crypto, one-use
   locally printed pairing secret, SHA-384 secret verifier in ClientHello,
   authenticated host pinning, explicit client/server AEAD key confirmations,
   and typed encrypted command exchange.
2. Hooked this experimental TCP path to `HostEngine` and `SessionGate` rather
   than issuing unrestricted OS operations. The local host approves view-only
   or view+control; pending or revoked input is denied. Only normal user-session
   desktop capture is reachable through the Windows-specific foreground CLI.
3. Shared the wire and key-confirm constants with the browser/WASM codec and
   added a browser-side consent state machine. Actual browser transport is not
   implemented, and no browser UI can display remote PNG frames yet.
4. Added a bounded opaque relay laboratory. It never decrypts media, refuses
   nonloopback binds and has no production tickets, TLS ingress or tenant RBAC.
5. Tightened coordinator issuer parsing and relay host-name validation.
6. Versioned MSI/EXE sources and Windows CI, with test commands for M11.

## Security and engineering defects remaining

- **P0:** No Rust Cargo compilation, no dependency lockfile, no Windows/WASM
  executable tests or WiX builds. The delivery container cannot reach Rust or
  crates.io download hosts. Static checks are not a substitute.
- **P0:** No reviewed and mutually authenticated enrollment/technician grant
  protocol. A SHA-384 hash of a 256-bit secret is used as a one-use lab bearer
  verifier; it is not a production PAKE, and client identity is not IdP-bound.
- **P0:** The experimental crypto protocol is not RFC 10024 hybrid TLS 1.3,
  is not independently audited, and the RustCrypto `ml-kem` crate explicitly
  warns it has not been independently audited. No FIPS validated module.
- **P0:** No Windows service-to-session broker, lock/UAC/logoff resilience,
  real desktop workflow validation, secure sign-in screen, or unattended host.
- **P0:** Actual browser WebSocket/WebRTC/SFrame transport, frame rendering,
  screen control, permission UX, and browser interoperability are absent.
- **P0:** No real remote TCP beyond localhost in the Rust product. The M11 relay
  lab intentionally cannot run across hosts or through a cloud gateway.
- **P1:** Coordinator persists no sessions and has no JWKS refresh/rotation,
  enterprise access decisions, telemetry, device enrollment, HA, backups,
  mTLS, or real relays.
- **P1:** Host-only MSI, service recovery, tray lifecycle, install/repair/
  upgrade/uninstall and QuickSupport portable binary need real Windows tests.
- **P1:** No end-to-end privacy indicator/Stop Sharing button connected to
  the new Rust TCP path (foreground CLI supports Ctrl+C termination only).
- **P1:** Client presently validates/decrypts a PNG and reports its dimensions;
  it does not render it. No monitor switching, continuous video, multi-user
  collaboration, file transfer, audio, logging/recording controls or remote
  administration.

## Mandatory actual release evidence

- `cargo check`, `cargo test`, `cargo clippy`, rustfmt, and `cargo build` with
  reviewed locked dependency graph on Windows and Linux.
- Windows-to-Windows capture and input with human-visible consent, immediate
  host Stop Sharing, lock/UAC/sign-out revocation and no privilege bypass.
- Genuine Edge/Chrome/Firefox browser acceptance through secure HTTPS/WSS
  and client-side end-to-end media encryption with a tested crypto profile.
- Windows service uptime before sign-in, watchdog/recovery, tray sign-in
  startup and preferences, MSI upgrade/repair/uninstall, signed portable
  QuickSupport and code signing.
- Self-hosted, hybrid optional relays and hosted SaaS installation with
  separate tenant isolation, cross-tenant attacks, IdP rotation and DR tests.
- Independent security review, fuzzing, abuse prevention, dependency/SBOM
  audits, cryptographic protocol review, penetration testing and recovery.

**No M11 component should be represented as production remote-access ready.**
