# AEGIS Remote Access M17 v3.6.0 — executed work, release gates and Windows laboratory acceptance

**Release class: EXPERIMENTAL SOURCE ONLY. NO GO for production.**

## What has actually been verified

- The M16 source ZIP was recovered and its published SHA-256 matched before modification.
- Python source-contract tests passed locally, plus a delimiter scan of Rust files and TOML/JSON/WiX XML parsing.
- `cargo` / `rustc` are not installed in the build environment; Rust dependency registry/toolchain downloads were unavailable (DNS). **Zero Rust source files were compiled here; zero Rust native tests were run.**
- No Windows machine, interactive desktop, networked controller, code-signing certificate or WiX compiler was available. **No two-Windows-machine acceptance, MSI/EXE build, signing, installation or repair was performed.**
- An executable Rust integration test *source* exists, including a real loopback HTTP path for a signed ES384 IdP JWT to a coordinator-issued P-384 grant and a locally approved encrypted attended synthetic frame. It must be compiled and executed before its outcome can be claimed.

## Gate-by-gate status (do not conflate source presence with acceptance)

| Gate | M17 delivery | Status / required evidence |
|---|---|---|
| G0 | Rust workspace, updated build scripts/CI, new tests; M16 missing `new_pairing_secret` function implemented | **NOT PASSED.** Generate/review `Cargo.lock`, native/WASM/Windows `cargo check`, `cargo fmt`, Clippy `-D warnings`, all native integration tests |
| G1 | Opt-in `GrantIssuer`, host-verifiable P-384 signed claims, short lifetime, exact device key/identity and ClientHello binding, original pairing proof, host-local consent, process-local anti-replay | **PARTIAL, UNCOMPILED.** No HSM/CNG durable key, attested enrollment, external authorization review, multi-node durable replay or immediate coordinator revocation push |
| G2 | Opt-in RFC1918 Windows desktop host, native frame viewer, exact-controller-IP ingress, Windows two-PC evidence script | **NOT ACCEPTED.** Two real isolated Windows machines, ordinary user sessions, view/control, lock/logoff/UAC denial, outage, 5-minute expiry, clipboard/accessibility, input behavior and real pixel review |
| G3 | Browser/WASM record/crypto adapter retained | **NOT IMPLEMENTED.** No live WSS/WebRTC, browser renderer or actual browser remote input |
| G4 | Status-only Windows service and distinct attended user process preserved | **NOT IMPLEMENTED.** No secure Session-0-to-user broker or managed unattended Host; do not infer remote readiness from SCM service status |
| G5 | Enrollment pins and private schema-2 session snapshots; one-time grant issuance; opt-in ephemeral coordinator signing key for Windows lab | **PARTIAL.** Manual pins only, no enrollment proof-of-possession, automatic JWKS rotation, HA, audit store or production relay |
| G6 | WiX MSI/EXE build scripts, separate engineering binaries, signing order, stricter checks | **NOT BUILT/ACCEPTED.** Full MSI/EXE lifecycle on disposable Windows machines, real code-signing verification, repair/rollback/reboot evidence |
| G7 | Three hosting mode config scaffolds | **NOT IMPLEMENTED OR ACCEPTED.** No production deployment, routing, failover, cross-tenant isolation or disaster-recovery evidence |

## Key security boundary

The lab coordinator issues a signed grant **only after** verifying an IdP JWT for an already pending session and a statically pinned device. The grant binds tenant, technician issuer/subject, exact host P-384 public identity, session pairing verifier, fresh encrypted transport `ClientHello`, control permission and time window. The host verifies the signed grant **inside its encrypted channel**, after proof of support-code possession and before local consent activation. A remote request alone cannot approve the desktop. The grant is one-time per pending coordinator session and per host process, **not** a distributed/HA revocation system.

### Known limitations and caveats

- Windows host identity keys are **ephemeral**, generated at foreground start and manually pinned in the coordinator config. Restart requires deliberate reprovisioning; there is no managed device enrollment.
- Windows test coordinator can use `--lab-ephemeral-key-id <kid>` to generate a **memory-only** signing key and print a public pin. Each restart changes its key; durable trust and rotation are not provided. Windows raw-key-file import is intentionally refused pending secure CNG implementation.
- The signer requires an absolute, pre-created **private snapshot directory** and `session_store_path`. The operator must apply a restrictive Windows NTFS ACL before use. An old M15 schema-1 session database is rejected.
- Coordinator HTTP and bearer tokens are **loopback only**. Never bind this laboratory authorization service to a remote IP or route it over a relay. A real production deployment needs TLS, identity bootstrap, authenticated host enrollment, hardened signing key storage, audit and revocation.
- Test grant lifetime is <=90 seconds at issuance, with an independent 300-second max session lifetime; a grant-accepted session also ends by its signed expiry. Clock drift, coordinator restart, revoked JWT/group/employee while session is active, and HA replay are **not solved**.
- The standalone native viewer is not HTML5 parity. The installed MSI/SCM service is still **status-only** and has no session broker.
- The Rust integration tests use synthetic 1x1 PNGs, not real desktop pixels or native Windows mouse events. Structural tests do not execute Rust code.

## G0 — actual executable Rust build and tests

Provision a disposable Windows 11/Server 2025 VM with stable Rust/MSVC, Windows SDK, WiX v5 and an approved dependency source. Do not use production endpoints for this milestone.

```powershell
# Development dependency resolution; this produces an UNREVIEWED file.
.\installer\Invoke-M18-EngineeringGates.ps1 -GenerateDevelopmentLockfile -RequireWasm

# Independently review all dependencies, commit the final Cargo.lock.
.\installer\Invoke-M18-EngineeringGates.ps1 -RequireWasm

# Integration-focused checks.
cargo test --locked -p aegis-authorization
cargo test --locked -p aegis-coordinator --test m17_authorized_attended -- --nocapture
cargo test --locked --workspace --exclude aegis-web

# DEVELOPMENT-ONLY binaries, MSI and setup EXE after all above gates pass.
.\installer\Invoke-M18-EngineeringGates.ps1 -BuildInstallers -RequireWasm
```

The script writes `quality/windows-execution-m17.json`. Archive the lockfile, stdout/stderr, Windows build number, cargo/rustc versions, compiler diagnostics, CI run, installer logs and SHA-256 hashes. No gate may be marked PASS unless the raw execution evidence is present.

## G1/G2 — physical attended two-machine laboratory setup

**Prerequisites:** two disposable Windows machines on an isolated test VLAN. Choose distinct explicit RFC1918 host and controller IP addresses. In the examples, **192.168.50.10** is the Host and **192.168.50.20** is the Controller; replace with the actual isolated addresses. Run Host and Viewer under **standard logged-in users**, never SYSTEM/elevated; local user must consent. Firewall ingress must allow only the exact controller IP to the one chosen lab port. Never port-forward from WAN or expose over enterprise VPN.

1. **Provision the trusted IdP verifier on the Controller:** supply a valid published `RS256` or `ES384` IdP public JWK with correct `kid`, issuer (`https:`), audience and required technician group. No private IdP key belongs in the coordinator config. Generate a proper signed test JWT using that IdP; do not put JWTs into a chat or log.
2. **Start the Host foreground runner**, e.g. from `dist/engineering-lab-only`:

   ```powershell
   .\aegis-attended-lab.exe --host-windows-private-lab-authorized 192.168.50.10:34920 192.168.50.20
   ```

   Note the displayed ephemeral *public* 97-byte P-384 host identity and one-time pairing secret, both transmitted to the controller through an operator-approved channel. Keep the host at its local approval prompt while configuring the coordinator. Private key material must never be copied.
3. **Configure the loopback coordinator** on the Controller: put that exact Host public pin under `enrolled_devices` with the stable test device ID, set `session_store_path` to an absolute `.json` file in a protected existing local directory, and populate trusted IdP verifier settings. For example, with explicitly restricted folder ACLs and genuine trusted JWKs, start:

   ```powershell
   .\aegis-coordinator.exe --config C:\AEGISLabPrivate\coordinator.json --lab-ephemeral-key-id m17-lab-1
   ```

   Copy the printed **coordinator public** P-384 SEC1 key and key ID to the host's approval setup. The ephemeral signing key is destroyed when coordinator exits. Do not place the coordinator on a nonloopback listener.
4. On the **Host**, approve `APPROVE VIEW` for view-only or `APPROVE CONTROL` for control. Supply the enrolled tenant/device/technician, coordinator public pin, key ID and exact JWT issuer in the prompts. Leave the Host process running. If the coordinator pin or host identity changes, start a fresh session; never bypass pinning.
5. On the **Controller**, authenticate the technician and submit a pending session using the authenticated local API. Example with a **local, protected JWT file** (do not print or log `$jwt`):

   ```powershell
   $jwt = (Get-Content -Raw -LiteralPath C:\AEGISLabPrivate\technician.jwt).Trim()
   $headers = @{ Authorization = "Bearer $jwt" }
   $payload = @{ device='registered-host'; requested_control=$false } | ConvertTo-Json -Compress
   $pending = Invoke-RestMethod -Uri 'http://127.0.0.1:8787/v1/sessions' `
     -Headers $headers -Method Post -ContentType application/json -Body $payload
   $pending.id
   Remove-Variable jwt
   ```

   The `registered-host` label must exactly match the enrolled device ID. Use `requested_control=$true` only when the Host approved control. Grant issuance and the exact new cryptographic `ClientHello` happen inside the controller app, not at pending-session creation.
6. **Launch Controller CLI**:

   ```powershell
   .\aegis-attended-lab.exe --client-private-lab-authorized 192.168.50.10:34920 127.0.0.1:8787 <PENDING_UUID>
   ```

   Enter the displayed host public pin, one-time support secret, enrolled tenant/device/technician, and local protected technician JWT file path. The CLI obtains a grant over coordinator **loopback**, completes a fresh encrypted handshake, then fetches one authenticated PNG frame and disconnects. Alternatively run `aegis-viewer-lab.exe` and enable **Require centrally issued signed grant** for a graphical view/click test.
7. **Capture raw Windows execution evidence** (actual Host/Controller machines):

   ```powershell
   # Host VM:
   .\installer\Invoke-M17-TwoMachineAcceptance.ps1 -Role Host `
      -HostAddress '192.168.50.10:34920' -ControllerIp '192.168.50.20'

   # Controller VM:
   .\installer\Invoke-M17-TwoMachineAcceptance.ps1 -Role Controller `
      -HostAddress '192.168.50.10:34920' -ControllerIp '192.168.50.20' `
      -PendingSessionId '<PENDING_UUID>' -CoordinatorAddress '127.0.0.1:8787' `
      -EvidencePng 'C:\AEGISLabPrivate\real-host-frame.png'
   ```

   The runner records process outcomes and PNG dimensions/hash, but deliberately leaves `full_g2_accepted=false` and `production_ready=false` pending an independent full acceptance. It never records pairing codes, private keys or JWT values.
8. **Execute negative acceptance** from the separate checklist: wrong JWT identity/group/audience, expired token, wrong host pin, changed/disabled device identity, altered encrypted grant, grant replay, expired support code, cross-client IP, view-only denial of clicks, Windows lock/UAC/Winlogon, local STOP, sign-out, network disconnect, multi-monitor and input coordinate accuracy, wrong foreground session. Record outcomes with timestamps and security events. Never call G2 PASS with only a synthetic 1x1 PNG.

## Go/no-go

At release completion, obtain separately signed engineering and security approvals. Every G0–G7 criterion must have reproducible, machine-specific execution logs with PASS status. There are **no such Windows machine logs in this environment**. M17 stays **NO-GO**; do not deploy or publish installer artifacts as production remote access.
