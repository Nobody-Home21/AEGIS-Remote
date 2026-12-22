# M14 Windows engineering acceptance — do not run on production endpoints

## Gate 0 — prove the release build

Use disposable Windows 11 and Windows Server 2025 VMs. Install Rust MSVC toolchain, Windows SDK and WiX 5 from a controlled source; configure an approved Cargo mirror if needed. Verify tool versions with `rustc --version`, `cargo --version`, `wix --version`; capture output. Run `./installer/Invoke-M14-EngineeringGates.ps1 -GenerateDevelopmentLockfile`, review and commit `Cargo.lock`, then rerun `./installer/Invoke-M14-EngineeringGates.ps1 -BuildInstallers -RequireWasm`. The gate collects `quality/windows-execution-m14.json`. Do not claim success without actual build logs and returned exit statuses. Validate actual EXE and MSI signature state: unsigned development builds must not be installed on production endpoints.

## Gate 1 — proof-of-code-possession, and denial cases

Run native Rust tests: `cargo test --locked -p aegis-pairing` and `cargo test --locked -p aegis-attended -- --nocapture`. The M14 negative test `m14_public_verifier_alone_cannot_authorize_attended_control` constructs a malicious client with an observed public verifier, completes handshake and key confirmation, then sends the wrong encrypted proof. Expected: host rejects before `HostEngine` activation; zero frames, zero inputs. Check expired code, malformed length, wrong identity pin, wrong original code, transcript tampering and previously observed ciphertext replay. Also verify case-insensitive 64-character hexadecimal input maps to one verifier; HMAC known-answer test must pass. A cryptographic review independent of the source author remains mandatory.

## Gate 2 — two-machine attended Windows test

**Lab isolation is required.** VM-A (host) = `192.168.40.11`, VM-B (controller) = `192.168.40.22` as *examples only*. Configure two disposable VMs on a lab-only network. Add a temporary firewall rule permitting TCP/34920 only FROM exact `192.168.40.22` TO `192.168.40.11` on VM-A. Verify another source IP cannot connect, and remove the rule afterward. NEVER wildcard the listen address or expose on production LAN/Internet.

On VM-A, as a **non-elevated, signed-in interactive user** (never SYSTEM/Administrator):

```powershell
.\aegis-attended-lab.exe --host-windows-private-lab 192.168.40.11:34920 192.168.40.22
```

Host prints one-time code and uncompressed P-384 SEC1 public-key pin (97 bytes, hexadecimal). Approve via local `APPROVE VIEW`, not remote request. On VM-B, run `aegis-viewer-lab.exe`, select isolated private lab, enter the exact host endpoint, pin and original 64-character code. Connect once. Verify actual VM-A pixels, valid dimensions, no input; repeat with a fresh code and local `APPROVE CONTROL` then validate click placement and strictly monotonic input references. Test canceled consent, STOP, lock, UAC/Winlogon, host process close, controller crash, peer IP mismatch, unexpected EOF, stale frame, frame-size limits, and session TTL. The source does not assert these tests passed.

## Gate 3 — HTML5 and unattended

**BLOCKED:** no actual WSS/WebRTC media session. The `BrowserCrypto` WASM helper generates an encrypted pairing proof but has no browser transport. Build a live transport and explicitly gate viewing/input on host approval, with close/revoke and across-browser tests. **BLOCKED:** Session-0 Windows service is status-only; do not introduce privileged screen injection or login-screen access without an independently reviewed least-privilege broker. Tested logoff, reboot, local console arbitration, host enrollment, and policy-based unattended grants are still absent.

## Gate 4 — coordinator, installers, three hosting modes

**BLOCKED:** coordinator persistent device enrollment, authenticated grant minting, durable audit, JWKS rotation, tenant isolation, production relay, rate limiting and HA. **UNVERIFIED:** installer signature chain, repair/upgrade/uninstall rollback, reboot recovery and availability without interactive logon (service may be running, remote access must remain unavailable). **BLOCKED:** fully self-hosted, self-hosted+optional relay and cloud-hosted modes must each pass an independent integration/recovery test.

## Evidence to retain

Record SHA-256 source/EXE hashes, Cargo.lock commit and registry provenance, complete build/test output, gate JSON, negative-test cases, VM OS versions, Windows SCM and Event Viewer traces, screenshots of actual pixels, firewall configuration, network traces with secrets redacted, and explicit PASS/FAIL per gate. An archive's hash integrity is not executable acceptance. Destroy disposable VMs after test and revoke/clear lab pairing codes.
