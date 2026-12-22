# AEGIS M28 — Rust Hub ↔ Host ↔ Full attended remote-session integration

**Engineering source milestone. Commercial release: NO-GO.**

## Scope actually implemented

M28 joins the existing Rust Hub's certificate-bound device directory, temporary approval, revocation, and encrypted WebSocket relay with the **existing Windows Full and Host foreground UI** and Rust attended screen capture, pointer and local STOP engine. The path is:

```text
Host (interactive Windows session)
  Start attended LAN sharing → signed ephemeral P-384 Host identity + one-use code
  Host's per-user enrolled mTLS identity → Rust Hub heartbeat only while sharing
  Incoming tenant-scoped technician request → local Host UI approval (scope exact)
  Rust Hub mTLS WebSocket (Host participant) → wait for first encrypted viewer frame
  Deferred private-IP Host TCP connection (34920–34927) → Host's one-use attended engine
                  ↕ opaque WebSocket relay; Hub does not see pairing code
Full technician client
  Per-user enrolled mTLS identity → permanent 16-digit Support ID lookup/request
  Verify Host identity fingerprint directly with the Host person; enter one-use code locally
  Prepare Rust Hub TLS/WebSocket before launching the encrypted viewer
  Ephemeral 127.0.0.1 loopback bridge → independently authenticated Rust attended viewer
  Host consent mode + Hub decision must match, or viewer disconnects
  Foreground sharing STOP → authenticated Hub offline + all Host sessions revoked
```

The Web/WASM edition's `egui 0.37` `CentralPanel::show(&mut Ui, ...)` compiler mismatch is corrected. **The Web edition remains a separate engineering preview**; this change does not create browser remote control.

## Offline provisioning — never distribute the CA private key to a server/client

Build the Rust Hub first with `Build-Hub.cmd`. On an offline provisioning workstation, create a fresh private directory and use the commands described by `aegis-hub --help` and `M27_RUST_ONLY_CONTROL_PLANE.md`. Illustrative commands (review the exact CLI flags against the compiled binary):

```powershell
.\dist\M27-Rust-Hub-Engineering\aegis-hub.exe bootstrap -dir C:\AEGIS-Offline-Authority -server-name hub.example.com -tenant engineering
.\dist\M27-Rust-Hub-Engineering\aegis-hub.exe enroll -dir C:\AEGIS-Offline-Authority -tenant engineering -role host -alias workstation-a
.\dist\M27-Rust-Hub-Engineering\aegis-hub.exe enroll -dir C:\AEGIS-Offline-Authority -tenant engineering -role technician -alias support-b
```

- Keep the CA signing key offline and encrypted. Expose only the reviewed server cert/key, client-trust CA and durable Hub state to the Hub host; the Hub refuses startup if it finds an offline CA private key in the bootstrap directory.
- Configure the server's public TLS name/IP and listener, firewall it, and confirm both computers can reach the Hub over TCP 8443; TLS 1.3 mutual certificates are mandatory. Port/address are for **Hub deployment**, not user-entered support sessions.
- On each Windows endpoint, securely deliver the **individually enrolled** per-user client certificate, private key and CA; use `installer/Install-M26-ClientIdentity.ps1` to install into `%LOCALAPPDATA%\AEGISRemote\HubIdentity\client.json` with restrictive ACLs. Host gets `host`, Full technician gets `technician`, within the same tenant.
- Check `aegis-link.exe status -config "<local client.json>"` on both machines before any screen-sharing attempt. A missing or expired cert fails closed.
- Test on a **segmented, isolated two-Windows-machine lab**, not on live customer devices. Avoid publishing the foreground 34920–34927 Host listener to the public Internet.

## Two-Windows-machine acceptance — NOT YET EXECUTED

1. On the Hub Windows or Linux lab server, start the compiled Rust `aegis-hub serve` from the reviewed configuration. Record its version, state-ledger checksum and server cert fingerprint. Ensure its offline CA key is not present.
2. On **Host A**, install the Host engineering build and per-user *host* client certificate. Verify it reports the **permanent Hub Support ID**. Enable experimental foreground attended LAN sharing in Host Settings → Security, and start one **view-only** session. Note the displayed temporary LAN ID, P-384 fingerprint and one-time code. Confirm the advertised enrolled ID is *different* from temporary invitation ID.
3. On **Technician B**, install the Full build and a separate enrolled *technician* client certificate. Navigate to Remote, select Host A by permanent Hub Support ID (no remote IP/port), enter the one-time Host code in the masked field, and request a **view-only** session.
4. On **Host A**, verify the incoming technician *certificate fingerprint* displayed in Host UI, approve view-only. Host must require matching foreground invitation scope; no silent downgrades or control upgrades. Host relay must remain idle until it receives the remote viewer's first encrypted handshake data.
5. On **Technician B**, compare the Host's ephemeral P-384 fingerprint **out of band** with the person at Host A; check “Verified” only after confirmation. Click **Connect encrypted desktop**. Confirm both sides show real screen pixels (not placeholder graphics), resolution/frame freshness, screen lock handling, and no control in view-only mode.
6. Restart with an explicit **view+pointer** Host invitation and a matching technician request. Verify clicks reference the last displayed frame and Host STOP immediately closes both relay paths. Repeat over cross-site/WAN routing (only Hub TCP needs public or SD-WAN reachability), and deliberately block direct inbound Host TCP from Technician B.
7. Negative tests: wrong code, wrong Host fingerprint, mismatched requested/Host scope, denied request, revoked/expired session, stale heartbeat/offline host, disabled/expired certificate, different tenant, direct unauthenticated relay, corrupt/replaced ledger, Host STOP, network loss, killed Hub, Hub restart, Windows lock/UAC screen, disconnect/reconnect attempts. Verify no session persists or resumes authority without a new explicit approval and code.
8. Execute Windows packaging and installer upgrade/uninstall with non-admin users. Document code-signing, firewall scope, rollback and per-user key ACLs. Track actual frame timing, memory growth, crash recovery, error logs, audit chain and operator actions.

## Native build gates (M28)

```powershell
.\Verify-Full-Product.ps1
cargo fmt --all -- --check
cargo test --locked -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
cargo test --locked -p aegis-ui --all-targets
cargo clippy --locked -p aegis-ui --all-targets -- -D warnings
cargo check --locked --target wasm32-unknown-unknown -p aegis-web -p aegis-browser-session --all-targets
cargo clippy --locked --target wasm32-unknown-unknown -p aegis-web -p aegis-browser-session --all-targets -- -D warnings
.\Build-All-Engineering.cmd
```

Create/review the M28-compatible `Cargo.lock` on a development machine **before** using `--locked`. The project's `.cmd` entry points require PowerShell 7 (`pwsh.exe`). Rust/MSVC, the `aws-lc-rs` build dependencies, wasm32 target, matching `wasm-bindgen`, NSIS and relevant Windows SDKs are separate requirements.

For machine-by-machine evidence capture use `Run-M28-Windows-Acceptance.cmd` on both Host and Full. Its automated status checks **cannot** sign off real remote pixels or input. Human operator acceptance must be recorded independently.

## Security boundary and limitations

The Hub is an enrollment/control plane and TLS/WSS opaque relay, **not** a production-signed media-authorization issuer. The attended engine remains a foreground **experimental pairing protocol**; Host consent is still locally enforced and STOP remains available. This does not implement enterprise SSO/MFA policies, device fleet lifecycle, Session-0 unattended access, multi-node HA, SaaS SLAs, browser desktop viewing, clipboard/file transfers, code signing, or third-party security audit.

**G0–G7 production verdict: NO-GO** until native cargo checks, real two-Windows-machine sessions, authorization threat assessment, policy integration, resilience and signed deployment lifecycle all pass with retained artifacts. A successful source ZIP or all-green Python checks are not evidence of completed remote access.
