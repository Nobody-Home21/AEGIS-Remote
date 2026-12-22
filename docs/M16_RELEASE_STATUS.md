# M16 / v3.4.0 — release classification

**NO-GO / source-only / experimental / NOT production-ready.**

Implemented in source: (1) pinned admin-provisioned P-384 device identity registry
for *pending* coordinator session requests, including disabled/unknown denial;
(2) a typed P-384 authorization grant verifier bound to tenant, technician,
issuer, host identity, client hello, pairing verifier, 5-minute TTL, and view/
control privileges; (3) bounded one-use process-local grant ledger, not durable;
(4) coordinator snapshot schema 2 preserving device identity and issuer,
rejecting schema 1 and stale host identities at startup; (5) MSI-before-bundle
signing order and M16 Windows engineering gates for both MSI/EXE outputs.

**Not implemented or executed:** actual signed grant issuance/rotation, live
host consumption of grant, secure endpoint proof-of-possession, durable replay
ledger, browser transport, unattended service broker, production relays, HA,
three working deployments, Windows two-machine acceptance, compiled MSI/EXE.

M16 snapshot migration is breaking: old schema-1 session snapshots will cause
startup refusal. Back up the old private snapshot and revoke/expire old pending
sessions before creating a new schema-2 store in an authorized lab. Do not
rename the original file to bypass evidence retention policies.

See `docs/M16_GATE_STATUS_AND_ACCEPTANCE.md` and `quality/validation-m16.json`
for a detailed gate matrix and verified source evidence.
