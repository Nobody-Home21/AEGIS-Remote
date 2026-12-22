# M8 v2.6 — Deep Sanity Audit, Bug-Fix Register and Open Gates

Scope: Rust M7 v2.5 source code, Windows SCM service, per-user tray, Full Desktop egui UI, Rust policy gate, WiX MSI/Burn, WASM build and Windows acceptance scripts. Inspection performed on the original source, not solely on prior assistant summaries.

## Concrete defects addressed in source

| Severity | Finding in v2.5 | M8 change | Verification evidence |
|---|---|---|---|
| High | Two application windows could replace each other's device library with stale data. | Cross-process `.lock` file plus version comparison under exclusive lock; conflict is `AlreadyExists`. | Source checks; declared Rust conflict unit test. |
| High | Failed device file save left in-memory list modified. | Build a detached next snapshot and replace visible state only when `write_devices_checked` succeeds. | UI contract tests. |
| Medium | Settings toggles mutated the live configuration before Save/Cancel. | Draft settings with explicit commit/discard. | UI contract tests. |
| Medium | Library JSON read accepted semantically invalid duplicate device IDs. | Validate on load and write; remain read-only on corruption. | Model checks; declared Rust unit test. |
| Medium | Deleting a saved computer was immediate, without confirmation. | Explicit confirmation dialog; no remote machine action. | UI contract checks. |
| Medium | Device groups were not sorted or filterable and repair required an app restart. | Group filter, sorted entries, Refresh; clear read-only state after successful reload. | UI contract checks. |
| Medium | Tray Settings silently failed with Host-only package lacking the desktop EXE. | Host UI fallback when Full Desktop binary is absent. | Tray source checks. |
| Medium | Health HTTP server assumed request headers arrived in a single TCP read. | Bounded, multi-read header parser with strict method/host. | Source check + declared Rust parser test. |
| High | Unexpected listener failure could be reported as a graceful service stop, weakening SCM restart behavior. | Unexpected accept failure exits nonzero; intentional Stop reports `Stopped`. | Service source checks. |
| High | HTML5 PowerShell build script contained literal ASCII BEL bytes in path names. | Rewrote WASM build script using valid Windows paths; file-existence guards. | Installer script byte checks. |
| Medium | Full-edition MSI verification was incorrectly used for Host-only installations. | Edition-aware `Verify-Windows.ps1` checks only expected files. | Installer-contract checks. |
| Medium | MSI runtime verifier assumed the default Program Files path even when the user selected another install directory. | Derive installation directory from the running service executable path. | Installer source checks. |
| Medium | Existing MSI had no authored install wizard beyond WiX baseline. | WiX Advanced UI plus offline engineering-preview RTF notice. | XML parsing and element checks. |
| Medium | Session policy might accept a future-dated frame due to saturating time arithmetic. | Require frame timestamp not after input time; reject backwards records. | Source check + declared Rust negative test. |
| Low | Repeated Stop requests changed policy generation after already being revoked. | Idempotent terminal revocation. | Source check + declared Rust unit test. |

## Verification categories — do not confuse

1. **Observed source/structure checks:** Python pytest verifies exact code contracts, no control-byte corruption, TOML/XML validity, installer profile switches, and required safeguards. These tests have run.
2. **Declared Rust unit tests:** Present in the source for session guards, files/locking and HTTP headers. They have **not** run, because Cargo/rustc are not installed and cannot be fetched here.
3. **Windows/WiX integration:** No Windows host is available; no MSI/EXE has been built or run; WiX schema validation and compiler diagnostics remain open.
4. **End-to-end remote access:** No Windows capture, input, authenticated P-384/ML-KEM, WebRTC, or unattended worker has been migrated to Rust. These are not partially credited as functional.

## Critical remaining release blockers (not fixed)

- **P0:** Build Rust on Windows with a committed Cargo.lock; resolve compiler, Clippy, rustfmt and transitive dependency errors.
- **P0:** Build MSI and EXE with WiX v5 UI and Burn extensions; verify install, repair, upgrades, rollback and uninstall in clean Windows VMs.
- **P0:** Verify service starts before user logon, survives logoff, recovers from unexpected termination, and is removed correctly after uninstall.
- **P0:** Verify tray starts once per user, reflects true SCM health, respects per-user settings, and does not surface a remote-ready false positive.
- **P0:** Implement and security-review authenticated Rust remote-session transport (P-384 + ML-KEM-1024), Windows capture/input/session broker and HTML5 media parity.
- **P0:** Signed binaries and trusted distribution/updates; no production credentials or secrets stored in world-readable settings.
- **P1:** Implement signed portable Quick Support binary with real consent and support-code service, and policy-governed unattended Host.
- **P1:** Central coordination, IdP federation, self-hosted/hybrid/cloud deployment profiles, and transactional device enrollment.
- **P1:** Accessibility, DPI scaling, focus/navigation, high contrast, keyboard-only operation and Windows native visual screenshot acceptance remain unverified.
- **P1:** Lock-file implementation is advisory and only prevents races among cooperating writers; test antivirus interference, Windows file sharing behavior and power-loss durability on NTFS.

**Release classification:** source candidate only. This milestone is NOT approved as a remote-support application, Windows installer, secure desktop product, or military-certified cryptosystem.
