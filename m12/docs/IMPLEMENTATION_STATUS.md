# AEGIS Remote Rust M12 v3.0.0 — verified scope and open release gates

## Source-level engineering changes over M11

1. Windows service health endpoint now accepts normal HTTP/1.1 `Host` headers
   `127.0.0.1:34918` and `localhost:34918`, as well as existing unqualified
   local names. Remote or wrong-port hosts remain denied. This corrects the
   mismatch with `Invoke-WebRequest -Uri http://127.0.0.1:34918/healthz` in
   `Verify-Windows.ps1`.
2. Added host-owned `StopSignal`, `serve_one_with_stop` and an interactive
   foreground-only `STOP` console command. The host-local STOP can cancel a
   listener awaiting a connection, a partial handshake or an idle authorized
   session. There is no remote API that can impersonate host consent.
3. Replaced unbounded `TcpListener::accept()` with a bounded, polling accept;
   pairing permits now expire while awaiting a remote participant.
4. Added polling of desktop-lock/consent/expiry state during an idle encrypted
   session. The host refuses authorization once the desktop is no longer a
   normal permitted console desktop.
5. Added `GuardedReader`: a partial encrypted frame remains in the same read
   operation across short TCP timeouts. Restarting a frame parser on timeout
   would corrupt framing and break replay/AEAD expectations.
6. Added per-message allocation bounds at wire decoding, before allocating:
   8 KiB handshake, 128-byte encrypted key confirmation and 4 MiB + AEAD tag
   encrypted data. A hostile 8 MiB frame is no longer allocated during a
   handshake just to reject its length afterward.
7. Added source-level Rust regression tests for stop-before-connection,
   interrupted partial handshake, fragmented frames, idle desktop lock and
   unclaimed permit expiry. These Rust tests are **not executed** in the
   delivery environment because Cargo/rustc are unavailable.

## Engineering evidence / nonclaims

- `quality/validation-m12.json` is a *Python source-contract* and lexical
  inspection report. It does not constitute compiled Rust tests or Windows
  acceptance evidence.
- Installer .wxs/.ps1 files are source only; no MSI or EXE is supplied in the
  source archive. `-Production` deliberately fails closed.
- Session transport is restricted to localhost and is an **unaudited custom
  application-layer hybrid protocol**, not RFC 10024 hybrid TLS 1.3, not a
  PAKE, not a FIPS 140-3 validated cryptographic implementation.
- `StopSignal` is integrated into the foreground CLI laboratory, not a native
  AEGIS tray or Host GUI Stop Sharing button; GUI wiring remains mandatory.
  Socket writes and screen capture are still synchronous and may delay STOP;
  the 150 ms polling does *not* imply universal 150 ms cancel latency.

## Mandatory P0 release blockers

- G0: Build `cargo check/test/build/clippy/fmt` with a reviewed Cargo.lock, all
  native+WASM targets and a reproducible build runner; test on actual Windows.
- G1: Replace the lab verifier with production mutual device enrollment,
  technician identity and short-lived least-privilege grants, independent
  cryptographic review, authenticated coordinator and relay ingress.
- G2: Implement and test a Windows interactive-session broker, desktop
  streaming/rendering on another PC, local GUI consent and STOP, lock/logoff,
  RDP/monitor changes and secure-desktop fail-closed policy. Separate system
  service health from remote availability.
- G3: Build real HTTPS/WSS/WebRTC browser handshake/media/control path and
  HTML5 viewing/input; validate with Edge, Chrome and Firefox.
- G4: Complete portable attended Quick Support with verified Windows EXE,
  code exchange and session lifecycle.
- G5: Complete managed unattended Host through an explicitly authorized and
  audited Windows session broker; no coercion of SYSTEM/Winlogon desktop.
- G6: Persisted coordinator, IdP JWKS rotation, tenant isolation, audit logs,
  relay routing, quotas/abuse prevention, HA, backup/recovery.
- G7: Test each fully self-hosted, self-hosted+optional-relay and SaaS hosting
  mode end-to-end; build/sign/repair/upgrade/uninstall MSI and EXE on disposable
  VMs, retain logs, negative security tests and red-team evidence.

Release classification: **SOURCE_ONLY_EXPERIMENTAL_NOT_PRODUCTION**.
No G0–G7 production gate is marked PASS without its actual runtime evidence.
