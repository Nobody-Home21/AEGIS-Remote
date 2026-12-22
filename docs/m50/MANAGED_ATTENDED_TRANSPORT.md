# AEGIS M50 - experimental managed-ID attended opaque relay

**Engineering source only. Commercial release: NO-GO.**

This distribution adds an opt-in Rust Hub WebSocket transport for *attended*
Host/Full sessions whose endpoints were enrolled through the M43-M49 managed
P-384 device protocol. It uses the existing TLS 1.3 listener on TCP 443 and
keeps the original certificate-authenticated relay unchanged. The experimental
transport is a network byte forwarder, **not a finished remote-control workflow**
or an authorization-to-capture grant. It has not been compiled in this execution
and has not passed a two-PC acceptance test.

## Exactly what was added

- A separate Hub endpoint at `GET /api/v2/sessions/{id}/relay` with a fresh,
  device-key-signed HTTP upgrade transcript and durable nonce anti-replay.
- A build feature `experimental-managed-relay`, **off in normal Cargo builds**.
- A second, explicit `experimental_managed_relay` JSON server setting, **false
  by default and omitted from previously valid config files**. A build with
  the feature but without this server setting cannot mount the route.
- Configuration validation requires a separate protected managed ledger, the
  approved Hub DNS/TLS identity `https://aegis.securegatewaylabs.com`, port 443,
  and no anonymous Quick guest tenant when the experimental relay is on.
- Both endpoints must possess the enrolled device private key and have current
  signed presence, matching tenant, an exact default-deny per-device grant,
  the *attended* access mode and recorded foreground consent within the joining
  window. Quick and Full-password/unattended records are not relay candidates.
- A separate bounded Hub relay-room namespace, per-endpoint backpressure,
  periodic revocation checks and a durable one-use session ID marker. An
  incomplete session can expire before joining, while an established transport
  has no imposed 5-minute or 90-second overall session cap.
- An experimental `aegis-link managed-attended-relay` **command-line** bridge,
  which reuses the existing opaque TCP bridge. It does not create or authorize
  a desktop screen-sharing session. The Host-side destination must be loopback
  and must use an approved foreground attended port, preventing arbitrary
  cross-machine LAN forwarding.

## Hard safety boundaries

1. **No password or unattended access.** This relay route *deliberately rejects*
   Full-password and Quick-password requests even when an endpoint claims to
   have checked a password. The M42/M47 password protocols remain signaling.
2. **No browser remote control.** Requests with browser `Origin` headers are
   rejected; browser/OIDC portal sessions cannot borrow a device P-384 key.
3. **No implicit desktop authorization.** Hub forwards opaque records only. The
   existing attended engine must separately verify its cryptographic peer and
   obtain the appropriate current local screen/input authorization. The M50
   source does not prove that this binding works over this new transport.
4. **No legacy mTLS bypass.** All original `/v1/*` and `/web/*` certificate
   policies remain enforced separately. The new route needs both feature and
   configuration opt-ins; no installed HF7 binary recognizes it.
5. **No production deployment.** In particular, do NOT overwrite the installed
   Linux Hub, enable the feature on the public service, or claim an operational
   remote-control application on the basis of this package.

## Native build checks on provisioned systems

Run inside the extracted source root, with pinned Rust dependencies available:

```bash
python3 -B tools/verify_linux_source.py --root .
python3 -B tools/m50_release_gate.py --root . --require-production  # EXPECTED NO-GO/exit 3
cargo fmt --all -- --check
cargo test --locked -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
cargo test --locked -p aegis-hub --all-targets --features experimental-managed-relay
cargo clippy --locked -p aegis-hub --all-targets --features experimental-managed-relay -- -D warnings
```

Windows targets require MSVC, a Windows SDK, native Rust/Cargo and the repository's
Windows dependency setup. The GitHub Actions M50 job is an **unexecuted** build
recipe, not proof that the code compiles. No installers have been built, signed,
or certified here.

## Acceptance sequence required before any rollout

1. Compile the default and opt-in Rust Hub and Windows Full/Host/Quick binaries
   with strict Clippy, rustfmt and locked dependencies; repair all compiler and
   dynamic behavior failures. Prove the default binary does not contain the
   experimental endpoint, and a feature-build with config disabled does not
   route it.
2. Validate Hub migration and restore with a copy of the existing managed
   ledger, including historical session records, and prove that old client-mTLS
   connections continue working identically.
3. On **two separate Windows machines**, prove that enrolled Full/Host devices
   connect to the same Hub, receive stable IDs, request/poll/approve with exact
   grants, and that the pre-existing attended engine completes a real peer-key
   authenticated and encrypted ClientHello over the new transport.
4. Exercise no-consent, wrong-tenant, disabled, expired, wrong-key, replay,
   target reassignment, network loss, reconnect, session end, lock/UAC and input
   revocation. A consumed relay request must never pair a second time.
5. Complete **separately** the Full custom-password E2EE authorization, Quick
   rotating per-session password binding, Host unattended authorization, public
   OIDC/MFA tenant management portal/browser desktop control, signed installers,
   backup/rollback, external security assessment and an explicit release approval.

## Release status

| Requirement | This source |
| --- | --- |
| Experimental attended transport source and default-off guard | Implemented; source tests only |
| One-use session markers and grant revocation checks | Implemented; Rust runtime unverified |
| Host local forwarding and controller loopback | Implemented; Rust runtime unverified |
| E2EE inner handshake through new transport | **Not verified** |
| Native Full/Host/Quick compiled executables | **Not verified** |
| Full and Quick ID/password remote desktop | **Not implemented** |
| Production OIDC/MFA multi-tenant Web Portal with browser control | **Not complete** |
| Signed installers, two-PC tests, security review | **Not verified** |

**Do not deploy M50 over a running Hub. Commercial release remains NO-GO.**
