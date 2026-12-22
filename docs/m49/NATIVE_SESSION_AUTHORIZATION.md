# AEGIS M49: Native managed-session policy and Quick revocation

**Classification: uncompiled engineering source. Production rollout: NO-GO.**

This document describes the M49 additions to the **real Rust Hub source**. The
older HF7 client-certificate relay is untouched. A managed session approved by
`/api/v2/sessions/{id}/decision` or `/password-decision` continues to report
`remote_control_authorized: false`, `password_verified: false` and
`relay_available: false`. None of these APIs grants display capture, keyboard,
mouse, file transfer, privilege escalation or unattended desktop access.

## Security change: enrollment no longer implies permission

M48 allowed any enrolled Full device to *request a signaling session* with a
reachable same-tenant target, subject to edition and scope rules. M49 requires
an additional explicit offline-managed authorization for every requester,
target, access mode and maximum scope. The managed ledger defaults to an empty
access policy, so it denies all new managed session requests until an
administrator deliberately grants access.

- The requester must be an **active Full** ID and the target must be an active,
  separately enrolled Host, Full or Quick ID within the same tenant.
- `attended` can address Host or Full; `full_password` can address Full only;
  `quick_password` can address Quick only.
- `view` permits viewing requests only; `pointer` permits either `view` or
  `pointer` requests. It does NOT authorize actual remote input.
- Grants are exact ID-to-ID and mode-bound; no wildcards. They expire after
  an operator-selected 1–720 hours and are never implicit from an ID.
- Grant issuance, revocation and device disablement require exclusive access
  to the protected managed ledger. They are intentionally **offline** and must
  not be invoked while the Hub daemon has the ledger open.
- Revocation cancels pending/approved signaling requests for the exact pair.
  Disabling either device cancels all of its active signaling requests and
  removes its access grants.

### Example offline commands

Shut down the managed Hub service cleanly. Back up the managed ledger and its
recovery material before changing policy. Use the **actual path** configured as
`managed_state_file` on this server; do not alter the original HF7 ledger.

```bash
./bin/aegis-hub managed-inventory -state /path/to/managed.json

./bin/aegis-hub managed-authorize-device \
  -state /path/to/managed.json \
  -requester 1111111111111111 \
  -target 2222222222222222 \
  -mode attended -scope view -hours 24

./bin/aegis-hub managed-revoke-access \
  -state /path/to/managed.json \
  -requester 1111111111111111 \
  -target 2222222222222222 \
  -mode attended
```

IDs here are **illustrative** and are not valid enrollment credentials. Use
real IDs from your managed inventory. A grant for a Quick run-only ID is valid
only for that particular ephemeral ID. Do not attempt to reuse it on relaunch.
For convenience, future production tenant/group policies should issue bounded
per-user access grants through an MFA-protected management API; **that API is not
implemented in the native Rust Hub**.

### Quick Support close and one-use code fixes

Previously, `quick_close` could set `disabled = true` while leaving pending
managed requests. State validation disallows disabled devices with active
requests, causing the close transaction to fail. M49 calls the common
`ManagedState::cancel_for_device` method *before committing*, cancelling
all active requests, removing grants, and retaining immutable request IDs.

`ManagedState::quick_consumed_generations` is a new durable high-water map keyed
by Quick ID. The target-signed positive password decision consumes its current
generation in the **same transaction** that records the decision. A later
request with an equal or lower generation is rejected even if old connection
records are compacted or the process restarts. The server still does not
receive the Quick secret and cannot directly verify it.

All new ledger members use `#[serde(default)]` and omit empty values on write,
so older managed-ledger files remain readable without replacing the original
HF7 state. A managed identity and a Support ID remain **locators only**.

## Acceptance evidence required before production

1. Native Rust build, tests and strict Clippy on Linux and Windows with the
   exact locked dependency graph; the CI workflow is provided but is unrun.
2. Device-to-device authorization tests using the compiled `aegis-hub` binary,
   including tenant boundary, grant expiry, pointer escalation, revoke races,
   Quick close while pending, and restart/replay.
3. Bind an endpoint-verified password/consent proof, pinned device keys,
   immutable request, role/group policy, and per-session E2EE transcript to the
   **actual desktop relay**. This remains absent.
4. Wire Full/Host/Quick UI to this same checked session and enforce rotation
   after session closure. Native runtime and two-PC acceptance remain absent.
5. Integrate the production OIDC/MFA portal and browser-controlled encrypted
   desktop on TCP 443; perform installer signing, failover, backups and an
   independent security assessment.

Never promote this engineering source by changing a JSON status flag. Do not
replace the running Hub until these items have independently passing evidence.
