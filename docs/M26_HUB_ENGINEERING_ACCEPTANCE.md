# AEGIS M26 - Backend implementation, evidence and hard release gates

## Why this milestone exists

M25 had an encrypted opt-in LAN sharing prototype but no deployable permanent
Support ID directory, enrollment registry, session coordinator or WAN relay.
M26 adds a genuinely running Go backend and a browser control-plane portal.
The existing Rust Full/Host graphical apps are **not** fully integrated into that
Hub yet. No source-only source assertion can establish a safe remote-desktop
product. G0-G7 commercial status remains NO-GO until Windows labs and all gates
are signed off by independent reviewers.

## Executable components

| Module | Execution path | State |
| --- | --- | --- |
| Self-hosted Hub | `services/aegis-hub/cmd/aegis-hub` | Runnable source, HTTPS/mTLS, durable single-node ledger |
| CLI connector | `services/aegis-hub/cmd/aegis-link` | Runnable source, Host/technician authenticated relay, user-consent prompt |
| Web console | `services/aegis-hub/internal/hub/portal/` | Real Hub data over mTLS; not a remote viewer |
| Attended LAN | `crates/aegis-lan` | Bounded UDP 34920-34927 discovery, temporary LAN identity |
| Attended engine | `crates/aegis-attended` | Rust encrypted media protocol; native Windows integration unverified |
| Native GUI | `crates/aegis-ui` | M25 Full/Host, local LAN only; direct Hub operation pending |
| Legacy signaling | `services/aegis-signaling` | Separate Go experimental backend; NOT auto-integrated |

## Test matrix

- Go `go test -race -count=3 ./...` and `go vet ./...` on new Hub and existing
  signaling service; real TLS1.3 integration tests, real relays and revocation.
- Windows cross-compilation of Hub/Link sources; deliverable binaries must be
  built again with **patched Go >=1.27.5**. No shipping binaries compiled on
  this environment's unsupported toolchain.
- Signed-UDP discovery verifier matches Rust P-384 wire fields; negative tests
  reject forged signature, changed nonce, changed ID, wrong private IP/port.
- Unenrolled or disabled client cert must not create requests or authorize relay.
- Host must actively be sharing via M25 GUI and manually approve by matching its
  fingerprint and technician scope; wrong one-time pairing code fails encrypted
  media handshake even when the Hub transport is approved.
- Stop button, revoked grant, expired invitation, browser session, TLS reconnect,
  cross-tenant role and session restart must close live relay paths.

## Windows two-machine acceptance checklist - NOT YET PERFORMED

1. Build Full/Host/attended Rust binaries with pinned reviewed `Cargo.lock`,
   Clippy `-D warnings`, rustfmt check and signed executables; record hashes.
2. Import independent client certificates; log in to the web Hub with verified
   personal mTLS certificate; verify stable Support ID after host reboot.
3. On Host GUI, start an explicit one-time invitation; start Host connector with
   correct **private IP:actual selected port** as an engineering administrator.
4. On technician, request permanent ID with `aegis-link connect` and launch the
   Rust client on the reported loopback bridge. Enter code and verify fingerprint.
5. Verify real screen pixels at both ends, pointer blocked in view-only and
   permitted in control mode. Test multiple DPI/monitors and lock/UAC states.
6. Repeat negatives: nonexistent Support ID, absent Host, wrong code, spoofed
   discovery, expired code, revoked Host cert, cross-tenant technician, untrusted
   TLS root, denied requested control, terminating host UI, killing Hub relay,
   restarting Hub with durable ledger, internet link interruption.
7. Run NSIS Full/Host/Quick Support install/upgrade/uninstall in disposable
   Windows VMs. Ensure no insecure auto-started desktop listener/firewall rule.
8. Pen-test PKI provisioning and revocation; implement verified OIDC/MFA,
   multi-node availability and independent audit before organization-wide pilot.

## G0-G7 status

G0: NOT PASSED (no native Windows Rust compilation/verified installers here)
G1: PARTIAL (cert-bound Hub enrollment and revocation, no production IdP/OIDC)
G2: PARTIAL/UNVERIFIED (WAN relay and attended engine separate console, no 2-PC proof)
G3: NOT IMPLEMENTED (browser screen/control)
G4: NOT IMPLEMENTED (least-privilege unattended Session-0/user bridge)
G5: PARTIAL (durable single-node identity + relay, no enterprise HA/Postgres)
G6: NOT PASSED (unsigned/unverified installers, no upgrade/rollback acceptance)
G7: NOT PASSED (no validated self-host/hybrid/cloud WAN SLO or failover)

### Production verdict: NO-GO

Do not mistake a runnable control plane, passed unit tests or a management UI for
an independently certified professional remote-support product.
