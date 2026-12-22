# AEGIS Remote M12 — acceptance execution checklist

## Gate A — compile, lock and test on Windows

Use a disposable Windows 11 or Windows Server test VM with Rust stable/MSVC,
Windows SDK, WiX v5 and a preapproved Cargo registry or offline mirror.

Run `.\installer\Invoke-M12-EngineeringGates.ps1`; archive its generated JSON,
all Rust compiler diagnostics, and Cargo.lock. Failure of any Rust unit test
blocks installer distribution. `cargo fmt --all -- --check` and Clippy must
also pass. Build unsigned MSI only after these checks.

## Gate B — single-machine attended session

Run the foreground CLI as a standard, signed-in interactive user.
Do not run as SYSTEM or administrator. Verify captured desktop content
matches the actual display, then lock screen and verify immediate shutdown.
Host consent must be explicit; do not authorize via controller request.
Run view-only, control-approved, and denied sessions separately.

Expected: identity pin mismatch, wrong code, expired code, unauthenticated
command, replayed encrypted record, malformed frame, expired view reference,
reused command counter, and client cancellation must be refused.

## Gate C — two Windows machines

**NOT AVAILABLE in M12.** Requires authenticated network ingress, independent
endpoint enrollment, relay selection, logging, adaptive reconnect and transport
hardening. Do not forward the M12 lab port across the network.

## Gate D — browser parity

**NOT AVAILABLE in M12.** WASM codec shares the Rust record format, but there
is no WSS/WebRTC connection, decoding/raster/renderer integration or actual
browser acceptance. Tests should cover Edge/Chrome/Firefox and user gestures,
clipboard permissions, text/IME, file transfer, monitor switching, reconnect,
network loss and immediate consent revocation.

## Gate E — unattended service/Quick Support

**NOT AVAILABLE in M12.** Verify Windows SCM process before logon separately
from remote access readiness. Service health must never be interpreted as
an active session capability. No privileges should be delegated from the
status service until a secure audited Windows session broker exists.

## Gate F — three production hosting models

**NOT AVAILABLE in M12.** Require separate self-hosted, hybrid optional relay,
and SaaS tests: authenticated outbound connection, tenant-isolated relay
pairing, IdP key rotation, persistent audited authorization, HA, backups,
restore, certificate changes, zero public exposure by default and DR.
