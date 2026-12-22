# M28 HF4 - Important: source integrity / isolated builds

The previous M28 HF3 build scripts could run `cargo fmt --all` **inside** the verified source tree, invalidating later source-manifest checks. M28 HF4 builds from an isolated manifest-verified copy and preserves the distributed tree. Start with [`M28_HF4_SOURCE_INTEGRITY_GUIDE.md`](M28_HF4_SOURCE_INTEGRITY_GUIDE.md). For a previous checkout hash mismatch, use `Repair-Verified-Source.py` against the exact original ZIP; do not regenerate its manifest.

Production status remains NO-GO pending native compilation, Windows end-to-end remote desktop and security acceptance.

---

**M28 HF3 strict GUI Clippy fix:** The Hub Full-client `Connect encrypted desktop` click condition is now Clippy-safe without disabling warnings. Read `M28_HF3_RUST_UI_STRICT_CLIPPY_REMEDIATION.md`; existing M28 HF2 checkouts can use `Repair-M28-HF3-UI-Clippy.cmd`. Native Windows Rust and two-PC acceptance are still mandatory.

# M28 HF2 — Rust Hub heartbeat strict-Clippy fix

This cumulative source release fixes `aegis-hub`'s `unused_must_use` error in the Host-offline test by verifying the returned `Json<Value>` (`online` and permanent Support ID), without suppressing Clippy. All M28 HF1 Hub/Host/Full and egui Web engineering sources remain included. See `M28_HF2_HUB_STRICT_CLIPPY_HEARTBEAT_REMEDIATION.md` and `Repair-M28-HF2-Hub-Heartbeat.py` for native Windows validation and safe in-place repair. Rust application runtime only; **native Windows integration is not yet accepted, production NO-GO**.

---

# AEGIS M28 — Managed Rust Hub / Full / Host attended integration (engineering)

**M28 connects the Rust Hub, enrolled Host and Full GUI through a certificate-authenticated WebSocket relay to the existing independent encrypted attended viewer.** The Host is advertised only during active foreground sharing, each technician request requires local Host approval, and Full must verify the temporary Host fingerprint and enter the one-use code locally. The Rust Hub does not receive the pairing code or see decrypted screen/input content. `aegis-web` now uses the required egui 0.37 `CentralPanel::show(&mut Ui, ...)` call.

**Start with `M28_RUST_HUB_FULL_HOST_END_TO_END_ENGINEERING.md`.** Run `Verify-Full-Product.ps1`, `Build-All-Engineering.cmd`, then `Run-M28-Windows-Acceptance.cmd -Role Host` and `-Role Full` on **two different Windows machines**. All native tests/Clippy and real remote-screen acceptance remain unverified in the source-authoring environment. Browser remote control, enterprise IdP, signed grants, HA and unattended Windows brokerage are not finished. **PRODUCTION NO-GO**.

---

# Complete M27 HF4 engineering product distribution

Start with [`START_HERE_FULL_PRODUCT.md`](START_HERE_FULL_PRODUCT.md) for source verification and the all-component Windows build. Full, Host, Quick Support, Rust Hub/link, and Rust/WASM source are included. This is **source**, not signed binaries or production acceptance.

---

# M27 HF4 — TLS crypto-provider compatibility hotfix

The Rust Hub now uses the **aws-lc-rs** `CryptoProvider` in the TLS client and
server, replacing the deprecated `ring::default_provider()` after rustls 0.23.48.
It keeps TLS 1.3-only and mTLS. See
`M27_HF4_POST_QUANTUM_RUSTLS_PROVIDER_REMEDIATION.md` for verified source
changes, Windows C/C++ toolchain requirements, Cargo.lock migration, and native
acceptance gates. This remains an engineering source release (production NO-GO).

---

# M27 HF3 — strict Rust Hub Clippy and security-boundary remediation

This cumulative source corrects the seven rustls/Clippy errors from an actual Windows M27 HF2 build, and addresses additional fail-closed approval-key binding, disabled identities, ambiguous session-request JSON, private CA-only trust, and stale build artifacts. The Hub, connector and all application runtime components remain Rust. See `M27_HF3_STRICT_CLIPPY_AND_HUB_SECURITY_AUDIT.md` for exact changes, native Windows validation commands and release limitations. **Production NO-GO** until native Clippy, two-machine acceptance and broader enterprise gates pass.

---

# AEGIS M27 HF2 — Rust Hub replay and transport hardening (read first)

This engineering source hotfix corrects the invalid orphaned replay-marker test and strengthens durable replay binding, TLS1.3, WebSocket origin isolation, relay revocation, connection quotas and Hub build acceptance. **Rust runtime only; no Go application source.** See `M27_HF2_DEEP_RUST_AUDIT_AND_REMEDIATION.md` for evidence, source-review limits and outstanding commercial NO-GO gates. Start Windows checks with `Build-Hub.cmd`; the old `-SkipTests` bypass is removed.

---

# AEGIS M27 - RUST ONLY application runtime (engineering, NO-GO)

All application/server runtime and tooling clients have Rust source. No Go toolchain or Go application source is distributed. The M26 Go Hub and standalone Go signaling were retired in favor of `crates/aegis-hub`, which builds `aegis-hub` and `aegis-link` with Cargo. See [`M27_RUST_ONLY_CONTROL_PLANE.md`](M27_RUST_ONLY_CONTROL_PLANE.md). Existing M26 clients are not wire-compatible with the new WebSocket relay, and native compilation/Windows acceptance is pending.

# M26 archive notes (superseded)

M26's Go-based Hub and signaling source were retired. Their historical documents are preserved only for migration context; **do not run the M26 Go deployment commands**. For the current Rust Hub, use `Build-Hub.cmd`, `crates/aegis-hub`, and `M27_RUST_ONLY_CONTROL_PLANE.md`. The standalone M26 Go upgrade protocol is not wire-compatible with the Rust WebSocket relay.

---

# M25 HF1 — strict-Clippy UI blocker fixes (2026-12-11)

This cumulative engineering source corrects two Windows `-D warnings` failures:
unused `lan_ui::start_lookup` and Quick Actions' `collapsible_if` in Tools.
The active no-port attended-LAN session path and all edition boundaries are
unchanged. A source preflight and six regression tests catch both regressions.
See `M25_HF1_GUI_STRICT_CLIPPY_REMEDIATION.md`. You can repair an already-built
M25 checkout (preserving its `Cargo.lock` and dependencies) with
`py -3 Repair-M25-HF1-StrictClippy.py --check`. Native strict Clippy and
end-to-end Windows sessions **still require your Windows toolchain**;
commercial release remains NO-GO.

---

# M25 Attended LAN engineering changes

The latest implementation and two-machine acceptance instructions are in
`M25_ATTENDED_LAN_ENGINEERING_REPORT.md` and `docs/M25_LAN_WINDOWS_ACCEPTANCE.md`.
Use **Build-Full.cmd**, **Build-Host.cmd**, or **Build-QuickSupport.cmd** for
separate M25 engineering editions. Release remains NO-GO.

---

> **M24 HF3 shared-crate Clippy correction (Dec 2026):** Fixes the HostProfile
> `field_reassign_with_default` unit-test regression without lint suppression.
> Adds strict common-crate all-targets Clippy before UI and workspace gates.
> The in-place repair preserves the existing Cargo.lock. See
> `M24_HF3_SHARED_COMMON_CLIPPY_REMEDIATION.md`. G0–G7 release status NO-GO.

> **M24 HF2 strict UI Clippy repair:** See `M24_HF2_STRICT_CLIPPY_REMEDIATION.md`. Existing HF1 users can run `Repair-M24-HF1-QuickActions.ps1 -RunChecks` without replacing `Cargo.lock`.

> **M24 HF1 Rust string literal fix (2026-12-11):** The import-path
> hint is now an egui raw Rust string literal. Source-escape sanity tests and
> optional early Windows preflights were added. See
> `M24_HF1_RUST_PATH_LITERAL_REMEDIATION.md` for build and release limitations.

# AEGIS M24 Host edition and MSI reference study

**Host:** `Build-Host.cmd` compiles the independent managed Host package. Output: `dist\M24-Engineering-Editions\Host`. Full and QuickSupport remain separate. See `M24_HOST_ENGINEERING_IMPLEMENTATION.md` and `docs/M24_TEAMVIEWER_HOST_MSI_READONLY_STUDY.md`. No vendor code or assets are shipped. Managed remote access remains disabled.

---

# AEGIS M23 — Productive Full Client + isolated attended LAN research (engineering only)

M23 adds an actual Ctrl+K command palette, transactional versioned device-library JSON import/export with conflict preview, bounded persistent local TCP diagnostics, and fast saved-device addressing. Full/Host/Quick Support remain distinct. The two-machine attended Rust lab tools are now built in a separate research kit and require explicit opt-in; they are **never installed** by production edition packages. No unattended access, remote enrollment, or production session engine is implied. See `M23_FULL_CLIENT_PRODUCTIVITY_AND_ATTENDED_LAB_REPORT.md`, `docs/M23_WINDOWS_UI_ACCEPTANCE.md`, and `docs/M23_ISOLATED_ATTENDED_LAB.md`.

**Build Full:** `Build-Full.cmd` from a fresh source checkout. **Build all editions:** `Build-Installer.cmd`. **Build isolated research lab only:** `Build-Attended-Lab.cmd` on disposable Windows VMs. Current independent edition output: `dist\M24-Engineering-Editions`. Rust/NSIS and actual Windows visual/runtime acceptance remain **unverified** in the source-authoring environment. Commercial approval: **NO-GO**.

---

# AEGIS M22 — Full-client UI and MSI reference study (engineering, NO-GO)

The current Full client has a dedicated Remote Control home, a searchable
Computers & Contacts library, bounded Recent checks, working local diagnostics
and six-section Settings. The layout is independently designed from the
user-provided TeamViewer Full reference screenshots and read-only MSI metadata;
no proprietary MSI payload, vendor assets or protocol is shipped.

**Windows verification:** `Run-UI-Quality.cmd`, then `Build-Installer.cmd`
from a fresh checkout. Inspect the resulting Full client at multiple DPI and
window sizes; see `M22_FULL_CLIENT_IMPLEMENTATION_AND_ACCEPTANCE.md` and
`quality/M22_FULL_CLIENT_VISUAL_ACCEPTANCE.md`. A green source/Go test suite
is not a Windows UI or remote-session acceptance pass. Commercial release
remains **NO-GO**.

---

# M21 HF3 — AEGIS desktop viewport redesign (2026-12-11)

The UI previously used `ui.horizontal` around three full-height allocated child
Uis, creating the photographed mid-window overlapping controls and blank
right-hand column. **This is fixed at the layout root**, not with color patches:
`egui::Panel::{top,bottom,left,right}` and `CentralPanel` now own geometry.
The detail pane appears only for a selected computer on genuinely wide
windows. Compact windows use a top navigation bar and back-to-list flow.

**Build visibly identifies M21 HF3** in the application header. Run a **fresh
Rust source build** using `Build-Installer.cmd` from this checkout; never use
`-PackageOnly` with binaries from an earlier HF, or you will reinstall the old
interface. Run the visual screenshot evidence collector as explained in
`M21_HF3_VIEWPORT_REDESIGN_REPORT.md`. Real native compile and visual approval
remain independent gates, not claimed by Python source tests.

---

> **M21 HF2 clean source lockfile fix:** To run strict UI checks from a fresh extraction, use `Run-UI-Quality.cmd` before any manual `cargo --locked` command. It generates a **local, UNREVIEWED development Cargo.lock only if missing** and records the SHA-256. See `M21_HF2_LOCKFILE_AND_G0_BOOTSTRAP.md`. Production CI still requires a reviewed lockfile; G0–G7 remain NO-GO.

**M21 HF1 strict-Clippy UI fix:** the shared status footer now invokes edition-specific readiness messaging; a pre-Cargo source-contract regression guards orphaned UI methods. See `M21_HF1_G0_UI_STRICT_CLIPPY_REMEDIATION.md`. Windows strict Clippy/G0 and G1–G7 commercial acceptance are **not** asserted complete.

# M21 — G0–G7 release remediation (2026-12-11)

**Commercial release: NO-GO.** This cumulative source adds **durable, fail-closed
single-node mTLS signaling state** (revocation/replay survives restart), real Go
race-tested storage and mTLS negative cases, cryptographically signed acceptance
checking, and additional disposable-Windows G2/G6 evidence collectors.

See **`M21_G0_G7_ENGINEERING_EXECUTION_REPORT.md`** for exact implementation,
executed tests and remaining release blockers. The Go signaling server now
requires an explicitly initialized `state_file`; this is a deliberate
configuration change from M20 HF2. Use supported patched Go and the one-time
`-init-state` procedure in `services/aegis-signaling/README.md`.

**Important:** Rust remote-control integration, hardware enrollment, browser
media/input, unattended Windows broker, multi-node HA/relays, signed edition
lifecycle and three production hosting modes are not delivered in this milestone.
Passing source/Go tests or executing `tools/m21_gatekeeper.py` does not approve
production; independent Windows endpoint acceptance and security review are
required.

---

> **M20 HF1 - egui 0.37 compatibility:** `crates/aegis-ui/src/lib.rs` now uses
> `Context::set_theme`, `Context::style_of`, and `Context::set_style_of`.
> The Windows editions builder checks the GUI crate before full workspace
> Clippy. See `M20_HF1_EGUI_037_THEME_COMPATIBILITY.md` for details.

# AEGIS M20 — separate editions and visual-workflow overhaul

**Use `M20_PRODUCT_EDITION_UI_ENGINEERING_REPORT.md` for current build and acceptance instructions.**

**The previous bundled Full/Host/QuickSupport Setup EXE is retired.** `Build-Installer.cmd` now builds three **independent** outputs under `dist/M20-Engineering-Editions/` (`Full`, `Host`, `QuickSupport`). AEGIS Web is built with `installer/Build-Web.ps1` and never packaged into Windows installers. Full and Host cannot coexist on the same machine because they still use one `AegisRemoteService` SCM name. Only verified status and local device management features are enabled; real remote control remains incomplete. **Commercial release: NO-GO.**

---

## Historical source documentation (M7–M19)

The material below describes historical engineering checkpoints and must not be interpreted as current installer instructions.

> **NSIS language 1033 warning-9100 correction (2026-12-11).**
> Extract into a NEW directory. First run `Verify-Installer-Metadata.cmd`.
> It checks the real NSIS compiled Windows version resource before Rust
> compilation. See `M19_NSIS_9100_LANGUAGE1033_PERMANENT_FIX.md`.

**M19 installer compiler warning 9100 remediation:** See `M19_NSIS_VERSION_METADATA_AND_PREBUILD_PREFLIGHT.md` for strict version metadata and the pre-Cargo NSIS compile gate. No product release approval.

# AEGIS M19 - NSIS ONLY engineering build (December 2026)

**Current recommended build:** double-click `Build-Installer.cmd` from the extracted project root. It compiles the included Rust source to five Windows x64 release executables, then builds the **NSIS-only engineering Setup EXE**. No existing binaries or pre-existing Cargo.lock are required; if a lockfile is absent, a new **unreviewed development lockfile** is generated locally (not eligible for commercial release). PowerShell equivalent: `./installer/Build-Windows.ps1 -Strict -GenerateDevelopmentLockfile -ApplyFormatting`. `-PackageOnly` is an advanced mode that NEVER compiles and requires preexisting executables.

**Important:** this package is *complete source*, NOT a precompiled customer installer. You must have five previously compiled x64 Windows binaries and NSIS 3 installed to produce the engineering Setup EXE; compilation and Windows install/uninstall acceptance are not claimed to have been run here. See `M19_NSIS_ONLY_FIXED_PRODUCT.md`. Production remote access remains NO-GO.

---

> **Packaging clarification:** NSIS 3 and five existing Windows release executables are sufficient for `-PackageOnly`; no `Cargo.lock` is required. For a new full Rust compile, a reviewed `Cargo.lock` is mandatory. The authoritative source-first instructions are in `M19_NSIS_SOURCE_FIRST_BUILD.md`. No MSI installer is built.

> **M19 commercial engineering foundations — NOT A PRODUCTION RELEASE.**
> The complete M18 R5 Rust source is retained, with a **new executable Go
> mTLS signaling service** for tenant-scoped host presence, requests, scope,
> expiry and revocation, and a fail-closed combined native/WASM build validator.
> Go's real TLS integration and race tests execute in this delivery; the Rust
> host, Windows service and browser are **not yet connected** to this service.
> No commercial remote-control feature, cloud HA, installer, or G0–G7 gate is
> thereby approved. Start with `docs/M19_COMMERCIAL_ENGINEERING_PROGRESS.md`
> and `services/aegis-signaling/README.md`.

> **G0 R5 complete-source replacement (WASM strict Clippy).** Corrects the
> `aegis-browser-session` `clippy::collapsible_match` failure by checking
> control permission, server-only commands, and frame/input replay constraints
> in an independently testable guarded-match policy. Includes WASM-target Rust
> tests and the unchanged strict `-D warnings` gate. Use this complete package
> instead of layering HF/R patches; see `G0_R5_WASM_STRICT_CLIPPY_REPORT.md`.
> **Source-contract checks are not executable Rust validation; G0-G7 NO-GO.**
> The default consolidated quality runner is read-only. Older release-note
> sections below are historical and do not override the R5 procedure.

> **G0 R4 development-source rebuild:** WASM-only pairing-proof `E0308`
> repaired with explicit byte-slice coercion while retaining proof zeroization.
> Native and WASM compilations remain unverified in this packaging environment.
> Use the complete fresh archive and the strict `-RequireWasm` gate. See
> `G0_R4_BROWSER_WASM_COMPILER_REMEDIATION.md`. Production G0-G7 remain NO-GO.

> **G0 R3 source stabilization (development only).** This full distribution incorporates
> the Windows strict-Clippy `collapsible_if` and `manual_clamp` viewer fixes. Extract
> fresh, run `cargo fmt --all` with the installed toolchain, then run
> `installer/Invoke-M18-ConsolidatedQuality.ps1 -RequireWasm`. G0–G7 are NOT approved.
> See `G0_R3_FULL_SOURCE_CLIPPY_AND_ACCEPTANCE.md` for evidence and commands.

## M18 G0 strict-Clippy stabilization R2 (source only, production NO-GO)

- `aegis-attended` Base64 maximum frame length now uses `MAX_PNG_BYTES.div_ceil(3) * 4` (identical padded Base64 limit, Rust 1.73+ const-compatible). A Rust unit test compares this calculation with real padded Base64 encoding across 0–64 bytes.
- Native `cargo check` and strict `cargo clippy` use `--keep-going` to report additional independent workspace failures in one run. They still fail on **any** error or warning under `-D warnings`.
- Use `installer/Invoke-M18-ConsolidatedQuality.ps1` without `-ApplyAutoFixes` or `-ApplyFormatting` for read-only source validation. Generate a development `Cargo.lock` only if it is absent and review it; it is not included in the archive.
- No Rust compiler, Windows devices, WiX or signing certificate are available to this build environment. **No Cargo/Clippy/Rustfmt, two-machine remote-control, unattended broker, browser, signed MSI, HA or G0–G7 acceptance is claimed as passed.**

# M18 Consolidated G0: Windows Rustfmt-diff integration

This full-source distribution incorporates all **109 rustfmt hunks across five source files** from the Windows `cargo fmt --all -- --check` log. All 109 matched the baseline source without ambiguity. The source was normalized without changing dependency manifests or intentionally modifying authorization and remote-control logic.

**This is still a source-only development build.** 206+ Python source checks passing does **not** certify `cargo`, `clippy` or live Windows remote-control behavior. The actual Windows `cargo fmt --check`, native Cargo/Clippy tests, WASM tests, and G1–G7 acceptance must still run.

Use this complete ZIP as a **fresh extraction**, not a patch over an older tree. From Windows PowerShell in the extracted folder (the one containing `Cargo.toml`):

```powershell
# With a reviewed Cargo.lock copied into this directory:
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -RequireWasm -RunExistingEngineeringGate

# If the lockfile is missing, for development validation only:
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -GenerateDevelopmentLockfile -RequireWasm
```

The consolidated runner performs formatting, machine-applicable Clippy fixes, strict `-D warnings`, Cargo tests, signed-grant integration and WASM checks (and can run the original gate afterward). It records failures rather than hiding them. See `docs/M18_G0_RUSTFMT_NORMALIZATION.md` for the five changed files and verification scope.

---

# M18 consolidated G0 engineering source (HF1–HF7 integrated)

**Use this complete source package instead of layering patches.** For Windows, run `./installer/Invoke-M18-ConsolidatedQuality.ps1 -RequireWasm` from PowerShell (or prefix `-GenerateDevelopmentLockfile` if a reviewed lockfile is not available). The script backs up source, applies compiler-provided Clippy fixes, runs strict native/WASM quality and test gates, and writes full logs. See [docs/M18_CONSOLIDATED_G0_STABILIZATION.md](docs/M18_CONSOLIDATED_G0_STABILIZATION.md). Production G0–G7 remain unapproved until independently accepted.

---

# M18 Build HF6 - strict Clippy source hotfix

Cumulative from M18 HF5, retaining Crypto HF1, service HF2, viewer/tray HF3,
authorization HF4, and formatting HF5. Addresses the Windows Clippy failures in
`aegis-wire` and `aegis-common`, plus the equivalent coordinator lock-open
invariant; adds source and Rust regression tests. See `RELEASE_NOTES_HF6.md`.

**Source-only / production NO-GO.** These are not verified Cargo/Clippy or
Windows acceptance results in this environment. Use your Windows Rust toolchain
for `cargo fmt`, tests and `cargo clippy -D warnings`.

---

# M18 Build HF3 - AEGIS Remote Access (source hotfix)

Cumulative source hotfix based on M18 v3.6.0 Build HF2, retaining Crypto HF1.
Fixes E0509 in aegis-viewer-lab by constructing LabViewer::default()
and assigning fields without struct-update syntax on a Drop-bearing value.
Keeps the Drop cancellation guard and adds a Rust viewer startup test.
Migrates the tray winit 0.30 event loop from deprecated run to run_app,
and removes redundant parentheses around the status icon accent expression.

The prior HF1 ML-KEM API correction and HF2 service test import are included.
**Validation boundary:** Python source tests, format parsing, patch replay and
ZIP/TAR integrity are verified. Rust/Cargo and Windows acceptance are NOT
executed in this environment. Production release remains NO-GO.

See docs/M18_BUILD_HF3.md for how to apply and validate on Windows.

---

# M18 Build HF2 — AEGIS Remote Access (source hotfix)

Applied on top of **M18 v3.6.0 Crypto HF1**. This hotfix repairs Rust compiler E0425 errors in the `aegis-service` unit-test module: `is_health_request` and `MAX_INFLIGHT_HEALTH` are parent-module symbols that require an import in the nested `#[cfg(test)] mod tests`. No runtime code is altered. HF1's ML-KEM 0.3.7 API correction is retained.

**Validation scope:** Python source-contract tests and archive verification are run here; Rust/Cargo, Windows service acceptance, MSI/EXE and remote-access release gates are **not** executed in this environment. Do not mistake HF2 for a production release.

Refer to `docs/M18_BUILD_HF2.md` for Windows patching and check commands.

---

# AEGIS Remote Access — M18 v3.6.0 (UNVERIFIED SOURCE)

**Release status: NO-GO.** No Cargo/rustc, Windows test hosts, signed MSI or
production hosting infrastructure are available in this execution environment.

M18 hardens raw JWK public-only validation before it is deserialized by the JWT
library, rejecting private/symmetric attributes, off-curve ES384 coordinates,
invalid RSA moduli, and contradictory key types. The Rust/WASM session codec
now has an explicit strict coordinator-authorized mode, pre-consent encrypted
grant frame construction bound to the exact ClientHello, and bounded frame/input
counters. It is **not a live HTML5 renderer/transport**. Native Windows
remote control, unattended Host, real enrollment/HA/relay and all three hosting
modes remain blocked. M18 includes separate Windows/native/Linux/WASM
engineering entrypoints, fail-closed release evidence, and installer signing
verification. No unsigned development artifact may be called production.

Start with `docs/M18_GATES_AND_EXECUTION.md` and
`installer/Invoke-M18-EngineeringGates.ps1`. Do not deploy lab listeners to
corporate networks.

---

# AEGIS Remote Access — M17 v3.6.0 (EXPERIMENTAL SOURCE)

**RELEASE NO-GO. Neither compiled Rust nor two-Windows-machine acceptance was completed in this execution environment.**

M17 advances M16 with a Rust laboratory coordinator grant issuer (P-384 ECDSA), enrolled-device binding, authenticated JWT issuance endpoint, durable single-issuance state, encrypted host-side authorization before consent, direct native lab viewer integration, optional memory-only Windows coordinator test signer, two-machine lab evidence automation, and executable Rust integration *test source*. M16's missing `new_pairing_secret()` was implemented. **No Rust runtime tests were executed here; Python checks are source-only.**

The Windows service remains status-only. Browser remote control, a production-grade unattended Host/session broker, production relays, HA, audited key management, signed installers and three production hosting modes are still open. **Do not deploy for production remote access.**

See `docs/M17_GATE_STATUS_AND_ACCEPTANCE.md` for the full G0–G7 matrix, exact CLI commands, secure lab workflow and separate acceptance criteria.

---

# AEGIS Remote Access — M16 v3.4.0 (EXPERIMENTAL SOURCE)

**Not production ready. No compiled Windows installation and no end-to-end
remote-access release acceptance have been produced.** The Windows status
service remains status-only; unattended connections, live browser control,
production relays and complete hosting modes are not implemented.

M16 source changes: an unintegrated P-384 signed-grant verification library,
configured coordinator P-384 device pins for pending requests, schema-2
snapshot identity binding and migration refusal, in-memory one-use lab ledger,
and MSI signing-order correction. These are foundations, not completed G1/G5/G6.
See `docs/M16_GATE_STATUS_AND_ACCEPTANCE.md` for the current G0-G7 matrix.

---

# AEGIS Remote Access — Rust M15 v3.3.0

**EXPERIMENTAL, SOURCE-ONLY, NOT PRODUCTION-READY.** **NOT PRODUCTION** software; there are **no compiled** executables or installers and Rust/Windows acceptance has **NOT been** executed. **HTML5** remote control, managed **unattended** access, and **Multiple** enterprise IdPs with real enrollment are **not implemented** end-to-end.

 No executable binaries, MSI or EXE were built in this environment. The source has **not compiled** here (Cargo/rustc unavailable, no external registry access). Existing native Rust tests and real Windows acceptance were **not run**. The installed Windows service remains **status-only** and reports `remote_ready=false` and `active_sessions=0`.

## M15 changes from M14

1. **Opt-in restart-durable coordinator pending sessions.** The loopback-only coordinator can use `session_store_path` to retain *pending* support requests and revocation state in a versioned bounded JSON snapshot. The path must be an absolute `.json` file within a pre-provisioned, private directory. Invalid/truncated/foreign-tenant records block startup; stale records do not resurrect; duplicate IDs, cross-tenant rows, oversized snapshots, invalid lifetimes and symlinks are rejected. Writes use an exclusive same-directory temporary file, sync and rename. A separate OS file lock prevents two local coordinator processes from writing the same snapshot. Failure to commit denies request success. In-memory revocation remains fail-closed on disk error. **This is not a security authority, persistent enrolled-device identity store, audit ledger, or HA database.** On Windows the operator must explicitly lock down the directory ACL.
2. **Native viewer safety.** Remote clicks refer to the exact displayed, authenticated frame index, not an unseen newer one. A session queue limits commands to 16 and rendered-frame events to 3. Failure to drain frames ends the test session rather than accumulating unlimited decoded images. A separate atomic cancellation signal takes precedence even if the command queue is full. Closing the UI signals cancellation; socket ownership is dropped before any potentially blocking UI finish message. On the host, desktop state is rechecked immediately before sending an encrypted frame, and decrypted pairing proofs are zeroed after checking.
3. **Pending-session quotas.** Per-technician pending request cap is 32 (total cap remains 10,000); expiry and revocation are honored. These pending requests never constitute host enrollment or an active remote-control authorization grant.
4. **MSI test rigor.** Windows installer acceptance treats `msiexec` code 3010 (reboot required) as a blocked phase, rather than an installation/repair PASS before reboot validation. The M15-specific PowerShell engineering gates and CI continue to refuse production promotion without an approved lockfile and executable tests.
5. **Regression evidence.** Added Rust tests for disk snapshot round trips, revocation, lock contention, corruption, duplicate IDs, cross-tenant data, expiry, symlinks, rejected mutations and future-frame control denial. Python tests validate source contracts only; they do not execute those Rust tests.

## Architecture status

| Component | State |
|---|---|
| Rust workspace, Windows desktop/Host/Quick Support/tray/service source | Present; compiler acceptance **blocked** |
| Local health-only service and tray startup | Source present; real SCM/installer acceptance pending |
| Attended native host and viewer | Laboratory-only source, one-shot opt-in TCP; two-Windows-machine test pending |
| Hybrid P-384 + ML-KEM-1024, pinned host, encrypted one-use proof | Experimental Rust source; independent cryptographic review required |
| Browser/WASM cryptographic codec | Source only; live browser WSS/WebRTC streaming **not implemented** |
| Quick Support portable connections | GUI foundation only; remote support **not implemented** |
| Managed unattended Host, Windows session broker and secure-desktop policy | **Not implemented** |
| Coordinator | Loopback pending-session API; optional local snapshot; device enrollment/auth grants, durable audit, HA **not implemented** |
| Production relay and route selection | Loopback lab only; **not implemented** |
| All three hosting modes | Configuration examples only; no production operations or acceptance |
| NSIS engineering Setup EXE, install/uninstall | NSIS-only source; installer compilation and VM acceptance **not run here**; repair and in-place upgrade unsupported |

## Run the M15 Windows engineering gates

**Historical M15 commands below are NOT the supported installer path.** To compile and package M19 use `Build-Installer.cmd` or `installer/Build-Windows.ps1 -Strict -GenerateDevelopmentLockfile -ApplyFormatting` with NSIS 3. The old installer flags deliberately refuse execution.

```powershell
# For a development workstation ONLY: generates an UNREVIEWED lockfile.
.\installer\Invoke-M15-EngineeringGates.ps1 -GenerateDevelopmentLockfile

# Review and commit Cargo.lock before strict release engineering checks.
.\installer\Invoke-M15-EngineeringGates.ps1 -BuildInstallers -RequireWasm
```

The second command does not make the product production-ready even if it succeeds. Actual Windows MSI, two-machine consent/controller, relay, Web and Session-0 broker tests must be executed separately. An opt-in source-only coordinator snapshot requires a secured directory; see `docs/M15_WINDOWS_ACCEPTANCE.md`.

## Stop-ship release gates

G0: Cargo.lock reviewed, Windows/Linux/WASM `cargo check`, `cargo fmt`, `clippy -D warnings`, Rust unit/integration tests PASS. **NOT RUN here.**

G1: Enrollment-backed technician/device authentication, grant/session binding, revocation propagation, audited cryptographic design. **NOT IMPLEMENTED.**

G2: Real attended remote desktop accepted on two Windows VMs (view-only/control, lock, revoke, disconnection). **NOT RUN.**

G3: Real browser transport, rendering, input, clipboard, multi-monitor, accessibility and reconnect. **NOT IMPLEMENTED.**

G4: Least-privilege Windows service-to-user-session broker, managed Host and unattended policies; no implicit SYSTEM/UI input. **NOT IMPLEMENTED.**

G5: Persistent device enrollment, rotating IdP/JWKS, auditable multi-tenant grant storage, trusted relays, HA and DR. **Only pending-session snapshot prototype.**

G6: Signed/reproducible installer lifecycle, repair, upgrade, rollback, reboot, SCM tests. **NOT RUN.**

G7: Three independent production hosting mode deployments with backup/failover, tenant isolation and security acceptance. **NOT IMPLEMENTED.**

**Do not expose laboratory listeners to corporate LAN, VPNs, or the public internet.** Test only in isolated disposable VMs. The custom protocol is not an independently audited TLS/RFC 10024/PAKE deployment or an enterprise authorization system.

## M18 Build HF4 — authorization validity-window test correction

HF4 separates structural signed-grant validation from the signed validity-period
policy. The verifier returns `NotValidNow` for a grant with a non-positive
validity interval, an interval longer than 300 seconds, or a grant that is
not current. It continues returning `Malformed` for malformed field encoding.
The issuer still refuses to sign invalid validity intervals. Rust negative
tests cover equality, reverse ordering, 300-second boundary, 301 seconds and
`u64::MAX` order safety.

**Status: source hotfix.** Cargo tests and Windows execution must be run on
a Windows/Rust build host; source-contract tests are not a build certificate.


## M18 HF5 — Rustfmt verification repair (no new production authorization)

- The original HF3 Windows build reaches Rustfmt and stops at `cargo fmt --all -- --check` because the Rust sources use nonstandard formatting.
- HF5 includes the Rustfmt diffs supplied by the Windows build for 23 files, plus HF4 authorization fixes. The pasted output started partway through the authorization file, so **full formatting cannot be certified without executing Rustfmt on your Windows machine**.
- The release gate remains nonmutating by default. Choose `-ApplyFormatting` explicitly or run `installer/Invoke-M18-HF5-FormatRepair.ps1` to format and independently check all workspace sources with the local Rust toolchain.
- Legacy Python source contracts are now formatting-independent: their Rust-code assertions check lexical tokens, preserving identifier boundaries and string literal contents. This prevents Rustfmt from generating fake security regressions. These source contracts are **not a replacement for native Rust tests**.

From the HF5 source root in PowerShell:

```powershell
.\installer\Invoke-M18-HF5-FormatRepair.ps1
# or, to format and resume G0 compilation/testing:
.\installer\Invoke-M18-EngineeringGates.ps1 -ApplyFormatting -RequireWasm
```

The source package is **pre-production**. Rustfmt verification, Clippy, Windows two-machine, unattended/broker, browser and installer acceptance are not claimed as passed until run and evidenced.


## M18 HF7 — Clippy strict gate (tray and service)

See `RELEASE_NOTES_HF7.md`. HF7 fixes the real Windows `manual_range_contains`,
`op_ref` and `assertions_on_constants` diagnostics. It preserves the tray icon's
exact raster mask, menu routing and the maximum of eight concurrent local health
requests. The HF7 patches target either the original HF5 source directory or an
HF6-updated directory (not both). Source tests pass; native Clippy/Windows gates
are **not** certified in the authoring environment. The release is still NO-GO.


## M18 consolidated G0 corrective rebuild (December 10, 2026)

This full-source replacement supersedes the previous consolidated and G0-stabilized
archives for the **native Rust quality-gate development workflow**. It includes
all previously integrated HF1-HF7 changes and the additional fixes reported by
the Windows Cargo/Clippy output:

- The `aegis-attended` test module now imports `std::io::Write` locally. This
  prevents Rust/Clippy auto-fix from removing an import that test-only `write_all`
  calls require (E0599).
- `HostBackends<C, I, G>` groups host-owned capture, input and desktop guards.
  The private-LAN and signed-authorization entry points now have no more than
  seven Rust arguments, with every CLI and coordinator integration caller
  updated to the typed API. Consent and exact-peer authorization remain mandatory.
- The native viewer's background worker owns a `WorkerConnection` record, reducing
  its eight-parameter signature to four arguments without changing stop behavior.
- The encrypted loopback smoke now exercises the `aegis-session` identity schema,
  so the existing dependency is used without changing the dependency graph.
- `Invoke-M18-ConsolidatedQuality.ps1` runs READ-ONLY by default. `-ApplyFormatting`
  explicitly normalizes source and saves a backup. `-ApplyAutoFixes` is a separate,
  explicit development option; the runner checks **all targets again after every
  source-modifying fix** to detect compiler regressions immediately.
- Windows PowerShell 5.1 native stderr progress is converted to strings for
  logging, with the actual Cargo process exit code determining success/failure.

### Build and validate on Windows

Extract the new complete archive into a clean folder. It does **not** include
`Cargo.lock`, so use a previously reviewed lockfile or specify
`-GenerateDevelopmentLockfile` for a development run and review the result.
Run from the project root:

```powershell
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -ApplyFormatting -GenerateDevelopmentLockfile -RequireWasm
```

If a reviewed Cargo.lock is already present, omit `-GenerateDevelopmentLockfile`.
For a read-only rerun, omit `-ApplyFormatting`. **Do not use `-ApplyAutoFixes`
for routine validation**; source mutation during CI obscures the provenance
of tested files.

The complete workspace still requires real Windows Cargo/Clippy/Rustfmt/WASM
execution. Passing Python source-contract tests is not proof of G0 and does not
complete G1-G7. This build is **EXPERIMENTAL SOURCE, NOT PRODUCTION**.

