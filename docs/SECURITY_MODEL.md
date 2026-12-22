# AEGIS Remote Rust M7 security boundary

This release has a local status service, desktop/tray status interfaces and a **transport-neutral policy crate**. It is not an encrypted remote-control implementation. Do not deploy it as a remote-access service.

## Principal boundaries

- **SCM service:** `LocalService` account, Session 0, no interactive UI, no credentialed host control, no public or LAN listener. The only open socket is `127.0.0.1:34918` with read-only `/healthz`. SCM state is checked alongside HTTP content by native clients; the response must match the exact version and report `remote_ready=false` and `active_sessions=0`.
- **Tray & Desktop:** standard user processes in their logon sessions. Can show read-only service health and manipulate their own saved preferences/device labels. Tray exit does not stop the machine service; the HKLM startup entry only launches the per-user tray process.
- **Saved devices:** private-address metadata, not enrolled devices. Do not imply online presence, cryptographic trust, or authorization from a saved IP/ID.
- **SessionGate:** a pure Rust policy state machine. It checks tenant/host/technician/handshake binding, host approval, view/control scope, bounded TTL, monotonic input frame and command references, and terminal revocation. **It does not authenticate the binding.** The future host broker must construct it only from verified cryptographic handshake material and local user consent.
- **Web shell:** Rust/WASM UI bootstrap; no authentication, screen streaming, remote input, or network sessions. Web code must remain unavailable for remote control until the full protocol is reviewed and tested.

## Requirements before enabling control

1. Verify device enrollment and identity using a reviewed protocol, including P-384 + ML-KEM-1024 authenticated key agreement in all clients, independent of signaling/relay trust.
2. Bind key derivation, session authorization, device identity, tenant, technician and media keys to the same authenticated transcript.
3. Obtain genuine local host consent or separately authorized organization policy. An untrusted technician's message must never be able to call `approve` without a trusted host-side authorization event.
4. Run a dedicated service-to-user-session broker with explicit Windows desktop-state checks; deny input during lock, session disconnect, UAC, or unknown desktop states until an approved, privileged broker is implemented and validated.
5. Audit every session and permission transition, provide immediate revocation and key destruction, and block unsafe downgrade and plaintext relay modes.
6. Perform independent crypto review, Windows integration tests, multi-user testing, browser networking and encoded-media tests, and signed installer/update/rollback acceptance.

## Specific M7 improvements

- Service response validation now rejects spoofed/incompatible version and `service_running=false` values instead of treating any valid JSON with `remote_ready=false` as a healthy service.
- Device library save rejects duplicate IDs; JSON writes use unique temporary names, complete-file sync before rename, and Unix directory sync where available.
- A malformed saved settings/device file is not silently replaced by the GUI. The application displays an explicit warning and blocks persistence until recovery.
- The new `aegis-session` crate has no network/cryptography dependencies and cannot open sockets, capture screens, or inject input by itself.

The included static source checks do not validate actual Windows ACLs, executable signatures, SCM behavior, service token permissions, web script provenance, or cryptographic interoperability.
