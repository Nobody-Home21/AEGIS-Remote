# M9 — Defect audit, implemented remediation, and hard release gates

## Source defects corrected in M9

| ID | Severity | Evidence in v2.6 | Corrective action | Verification |
| --- | --- | --- | --- | --- |
| M9-01 | High | Desktop Save persisted settings before HKCU Run registration, so Save could report partial success | Lock, compare, apply registry side effect, save, compensate on failure; expose rollback failures | Rust tests declared; Python source contract passed |
| M9-02 | Medium | Fixed `174+274+200+` px pane widths overflowed narrow desktop windows | Layout tier selection: three, two, stacked; remove forced list width | Rust layout unit test declared; source contract passed |
| M9-03 | Medium | Reapplying egui visuals on every paint pass | Apply visuals on first paint or when theme changes | Source contract passed |
| M9-04 | High | Local health parser accepted ambiguous Host headers and pipelined input | Single Host, no request body, no pipelining, strict method/path and UTF-8 | Rust negative tests declared; source contract passed |
| M9-05 | Medium | Serial health handling allowed one slow loopback client to block UI/tray probes | Eight-handler bounded dispatcher; timeout retained | Rust constant test declared; source contract passed |
| M9-06 | High | MSI Advanced UI could allow deselecting the always-required background supervisor | Mandatory hidden service feature; other editions remain optional | WiX element and feature-contract tests passed |
| M9-07 | High | Build pipeline had no explicit production/signing gate | `-Production` requires reviewed Cargo.lock, tests, strict checks, certificate; artifacts validated and SHA-256 sums emitted | Source contract tests passed; actual build not executed |
| M9-08 | Medium | Host-only installation lacked a dedicated, understandable operation | Elevated `Install-HostOnly.ps1` selects CoreService+HostStatus+TrayOnLogon | Source contract tests passed; actual MSI not executed |
| M9-09 | High | Boot-time task could fail before the service finished starting | SYSTEM probe retries 30 times with bounded 2-second backoff; checks PID/health/identity | Source contract tests passed; actual boot not tested |
| M9-10 | High | No repeatable CI MSI install/repair/uninstall lifecycle | Disposable Windows CI test script with explicit opt-in and preexisting-install refusal | Source contract tests passed; hosted runner not executed |

## Release blockers — NOT CLOSED

**P0 — Rust Windows build / MSI**
- Cargo and Rust compiler unavailable in this sandbox; no `Cargo.lock` exists in supplied workspace; dependency resolution and compiler/linter errors unknown.
- WiX v5 validation/build unavailable. Service setup, upgrade, rollback, uninstall, and host-only feature selection require a clean Windows VM.
- No signed or unsigned `msi`/`exe` was produced here. The project ships *installer source*, not an installer binary.
- SCM automatic start/restart, headless SYSTEM boot state, tray multi-user behavior and Windows registry registration remain untested on Windows.

**P0 — security-critical product functionality**
- No Rust host capture/input or properly isolated user-session broker. Secure desktop / Windows sign-in screen require dedicated privilege architecture, not an unchecked service shortcut.
- No Rust authenticated P-384 + ML-KEM-1024 handshake and no reviewed end-to-end media encryption. The earlier Python lab cannot be treated as converted Rust code.
- No actual Rust HTML5 encrypted remote session. WebRTC ICE/TURN, SFrame encoding, replay protection integration and full browser/native parity remain absent.
- No independently verified trusted signing/distribution or secure update/rollback mechanism.

**P1 — product editions and central infrastructure**
- Full Client is a UI shell with saved devices; Host is status-only, Quick Support is a UI shell with no pairing session, and the tray is not a Windows-verified binary.
- No enrolled device identities, identity federation/SSO, central coordinator, relay infrastructure, tenant boundaries, or policy-authorized unattended access.
- All three hosting modes are planned, NOT implemented deployment topologies.
- No native session toolbar, multi-monitor streaming, file transfer, clipboard, terminal, audio, printing, or recording.

**P1 — robustness and usability**
- Actual hardware/VM testing for DPI scales, accessibility, multi-user sign-in, service restarts, boot races, tray lifecycle, installer repair and clean uninstall remains open.
- No authentic compiled Rust screenshots; the native source has not executed on Windows here.
- Lock-file coordination applies only to cooperating writers and is not a substitute for NTFS/AV/power-loss tests.

## Mandatory release sequence

1. Compile/format/lint/test on a Windows MSVC builder; review and check in the generated Cargo.lock.
2. Build unsigned engineering MSI/EXE via WiX; install/repair/uninstall on disposable VM; verify service automatic startup and truthful status.
3. Reboot VM with SYSTEM boot probe; verify no user login is required for health, then validate tray per-user startup separately.
4. Implement Rust authenticated hybrid session transport; complete independent cryptographic protocol review and real Windows/Edge browser interoperability.
5. Implement Windows session worker for attended view/control; prove no capture or input without proper authorization and consent.
6. Only then undertake unattended Host, Quick Support deployment, central services and additional TeamViewer-like functionality.

**Current classification:** Source candidate. No production remote-support or sign-in-screen support is claimed.
