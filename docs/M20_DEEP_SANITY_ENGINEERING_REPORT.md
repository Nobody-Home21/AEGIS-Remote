# AEGIS M20 HF1 — comprehensive engineering sanity audit

**Audit date:** December 11, 2026  
**Scope:** Full, managed Host, portable Quick Support, browser Web, Rust authorization/attended/coordinator/relay laboratory, Go mTLS signaling, NSIS, CI, source integrity.  
**Decision:** **NO-GO for commercial production.** This is not a working TeamViewer-class remote-access system.

## 1. Executive finding

The previous "281 tests passed" evidence measured predominantly **source contracts**, not a working commercial product. The native Windows UI had received an egui 0.37 API hotfix, but the **browser-only WASM code still called the removed `egui::Context::style()` and `set_style()` methods**. Its build is separate from the native UI and escaped the earlier focused tests. The missing cross-target acceptance discipline is a root cause of the recurring patch sequence.

The installed status-only Windows service reports its *own loopback health*; it is not an authenticated host control service. A screen-capture probe is not a working encrypted session. Separating the executables and improving colors also does not deliver enrollment, consent, media streaming, input control, Windows desktop brokering, or SaaS HA.

The correct engineering direction is: **one integrated, fail-closed release gate with distinct source, native/WASM, functional, security, deployment, and commercial acceptance evidence.** No green source test changes the production verdict.

## 2. What was actually executed

| Check | Observed result | Boundary |
|---|---|---|
| Original M20 HF1 source contracts | **281 passed, 1 skipped** | Static assertions and structural checks; skip requires native Rust toolchain |
| Go signaling `go test -race -count=1 ./...` | **PASS** | Laboratory mTLS signaling only |
| Go signaling `go vet ./...` | **PASS** | Go static vet only |
| Fixed source-contract suite | Executable suite results in attached `verification.json` | Does not compile Rust or NSIS |
| Go repeat race suite, hardened config negatives | Executable results in attached logs | Does not prove production durability or HA |
| Native Rust/MSVC builds, strict Clippy, rustfmt | **NOT RUN** | Cargo/Rust absent in this audit environment |
| Rust WASM target compilation | **NOT RUN** | Cargo/Rust and WASM target absent here |
| NSIS Full/Host compilation and installation | **NOT RUN** | No Windows/NSIS runtime here |
| Browser render, login and remote-control | **NOT RUN / NOT IMPLEMENTED end-to-end** | Browser is an engineering preview |
| Two-Windows-machine remote-control acceptance | **NOT RUN** | Required physical/VM test endpoints not available |

A clean Python contract run and successful Go race tests are real results, **but not interchangeable** with compiler, GUI, installer or integration acceptance. The updated full source-contract suite passed **292 tests, with one Rustfmt-dependent skip**. The complete evidence is stored in machine-readable JSON and numbered stdout logs, with the source-hash manifest embedded in the package.

## 3. Findings, root causes and dispositions

| ID | Severity | Subsystem | Evidence / root cause | Disposition |
|---|---|---|---|---|
| WEB-01 | **P0** | Web compile | `crates/aegis-web/src/lib.rs` used removed egui 0.37 Context style methods behind `cfg(wasm32)`; native UI compile never exercises it | **Source corrected** to `set_theme`, `style_of`, `set_style_of`, plus current-frame `Ui::set_style`; real WASM build pending |
| WEB-02 | P1 | Web failure handling | Browser `WebRunner::start` error and missing canvas returned silently, potentially presenting a blank canvas | **Source corrected** to show the existing boot-error panel; real browser visual check pending |
| WEB-03 | P1 | Web bundle integrity | Web package wrote files directly into final `dist/Web`; interrupted `wasm-bindgen` could leave a partially published distribution | **Source corrected** to same-volume staged asset verification, SHA-256 evidence and directory rename; Windows build pending |
| QA-01 | **P0** | Release QA | Previously reported passing source contracts without all-target Rust/WASM compiler or real UI verification; this permitted WEB-01 | **Process corrected** with `tools/release_sanity.py`, cross-target tests, source/Go/native/WASM status separation and unforgeable NO-GO verdict |
| QA-02 | **P0** | Reproducibility | Source ZIP lacks reviewed `Cargo.lock`; CI requires it, so G0 release cannot pass from the provided source alone | **OPEN**: generate, independently audit and commit exact lockfile; do not label generated development lockfile approved |
| QA-03 | P1 | Runtime toolchain | This environment has Go 1.23.2; executable signaling service explicitly requires patched Go 1.27.5+ for startup | **OPEN**: use supported Go to produce deployable binary; the old-version unit tests may run but launch gate intentionally refuses it |
| SEC-01 | **P1** | Go mTLS configuration | Go's standard JSON unmarshal allows duplicate/case-folded keys; duplicated `pinned_keys`, `listen`, or principal fields could silently override operator policy | **Code corrected and race-tested**: recursive unique-key verification with depth limit, exact file checks and negative tests |
| SEC-02 | P1 | Local policy files | A symlink or group/world-writable config can substitute TLS identity policy on Unix | **Code corrected and tested**: symlink rejection, private-writable policy and depth checks; Windows NTFS ACL audit still pending |
| UX-01 | P1 | Desktop/Host GUI | No executable screenshot, DPI, keyboard-navigation, accessibility, contrast-at-runtime or minimum-window visual evidence | **OPEN**: verify actual Windows rendered UI; source palette tests are insufficient |
| FUNC-01 | **P0** | Full edition | Device library and TCP diagnostics exist, but Connect is deliberately disabled and no end-to-end remote session is integrated | **OPEN**: implement and accept native control/view + authorized session state machine |
| FUNC-02 | **P0** | Managed Host | SCM service is a loopback status supervisor; Windows Session 0 broker, per-user consent broker, enrollment and unattended session transfer missing | **OPEN**, never expose elevated desktop/control from status service |
| FUNC-03 | **P0** | Quick Support | Portable UI has no code issuance, authenticated support pairing or operator-controlled streaming | **OPEN**: temporary attended support flow with revocation and local STOP |
| FUNC-04 | **P0** | Web edition | Authentication, encrypted live media, browser input and network proxy/relay remain unavailable | **OPEN**: G3 not satisfied merely by WASM compilation |
| SAAS-01 | **P0** | Signaling | Go kernel is intentionally loopback/in-memory and acknowledges requests without host-user consent proof; not connected to native controller | **OPEN**: integrated grant issuance, tenant RBAC and durable replicated revoke/presence/session state |
| RELAY-01 | **P0** | WAN/relay | Relay crate is a bounded loopback laboratory; no TURN/TLS, NAT traversal, route selection or HA fleet | **OPEN**: production routing and resilience acceptance |
| PKG-01 | P1 | Supply chain | Package-only mode can copy externally supplied unsigned PE binaries; SHA-256 copy equality does not prove source provenance | **OPEN**: reproducible signed build receipt, provenance chain, trusted signature and artifact verification |
| PKG-02 | P1 | Installation | Edition-specific NSIS sources exist, but independently signed Full/Host repair/upgrade/reboot/uninstall and rollback have not been observed on Windows | **OPEN**: controlled test VMs, signed binaries, upgrade/rollback lifecycle |
| OPS-01 | **P0** | Commercial operations | No completed IdP/JWKS key rotation, tenant audit/permissions, HA database, backup/restore, disaster recovery, abuse/rate protection, SLOs | **OPEN**: G5/G7 production architecture and operational acceptance |

## 4. Engineering scope by product

| Edition | Verified source-level functionality | Not yet a commercial feature |
|---|---|---|
| Full Windows | Saved private-address devices, favorites, groups, editable notes, local diagnostics, preferences, service health | Authorized remote screen/input, session timeline, persistent presence, cross-network controls |
| Host Windows | Status view, local capture preflight, private settings | Device enrollment, attended host listener, user-session IPC broker, unattended service |
| Quick Support | Portable UI and local capture preflight; no persisted device library | Time-limited support code, consent prompt, streaming, incident/session log |
| Web | Static browser preview and WASM UI shell (source repair) | Working SSO, interactive session, encrypted media, clipboard/input, hosted delivery |
| Coordinator / Go signaling | Lab-only signed grant paths and in-memory mTLS device/session kernels | Durable tenant authorization authority, production IdP, WAN routing and HA |

## 5. Non-negotiable G0–G7 acceptance

| Gate | Objective production acceptance | Current audit decision |
|---|---|---|
| G0 | Reviewed `Cargo.lock`; native Windows/Linux plus WASM cargo checks, strict fmt/Clippy, tests and signed release builds from one pinned toolchain | **NOT PASSED** |
| G1 | Tenant/device identity hardware-backed, possession-bound signed grants with atomic replay/revoke and negative security tests | **NOT ACCEPTED** |
| G2 | Two separate Windows systems; authenticated attended view/control, multi-monitor, DPI, disconnect/revoke, STOP, lock/UAC and real desktop input | **NOT ACCEPTED** |
| G3 | Edge/Chrome/Firefox browser login, encrypted live media + input, consent, revocation, TLS proxy, reconnect, bandwidth tests | **NOT ACCEPTED** |
| G4 | Winlogon/UAC isolation, Session 0 broker with ACL IPC, unattended policy, logon/logoff/lock/reboot tests, least privilege | **NOT ACCEPTED** |
| G5 | Real identity enrollment, rotating JWKS, HA persistent tenant state, audit, BCDR, relays and fault injection | **NOT ACCEPTED** |
| G6 | Signed separate editions, install/upgrade/repair/uninstall, silent mode, rollback, cert change, reboot and signature verification | **NOT ACCEPTED** |
| G7 | Self-hosted, hybrid-relay and SaaS production scenarios with external networks, failover, tenant isolation, measured SLOs | **NOT ACCEPTED** |

**Production must remain blocked until all required independent evidence is accepted.** Do not interpret Rust unit tests, a local screenshot, a synthetic 1×1 PNG, a loopback health result, or a signed EXE alone as functional release approval.

## 6. Prevention of repeating tiny patches

1. **Single auditable source-of-truth:** `tools/release_sanity.py` executes source contracts, Go race/vet, platform/compiler prerequisites, locked Rust native checks, strict Clippy/test, Windows release compilation and WASM all-target compilation. It produces `verification.json`, a Markdown summary and numbered logs. It never sets `commercial_release` to anything other than `NO_GO` without a separate commercial acceptance process.
2. **Test the correct build target:** The browser has `cfg(target_arch = "wasm32")`; a successful Windows `aegis-ui` build does not test that code. All changes to the Rust UI must run native **and WASM** validation.
3. **No source-only release labels:** Distinguish `PASS`, `FAIL`, `NOT_RUN`, and `NOT_VERIFIED` for every gate. Strict native regression failures stop the release pipeline; missing prerequisites are not skipped silently.
4. **Separate distributions:** Only Full or Host installer owns the Windows status service on one endpoint; Quick Support never installs a persistent service; Web assets and Go signaling are server-side deliverables and are not smuggled into the Windows setup.
5. **Negative security cases:** Go config duplicate, symlink, group-write and excessive nesting tests must remain enforced under the race detector. In future milestones, add cross-tenant authorization, token expiry and key rollover fault injection at the integrated media/control boundary.
6. **Packaging discipline:** Create artifacts in temporary same-volume staging with exact hashes; publish only once all required files exist. Never claim a source hash alone is cryptographic build provenance.
7. **Visual/functional evidence:** Capture Windows 100/125/150/200% DPI screenshots on light/dark, 520px/800px/1280px widths and both editions; keyboard-only navigation; contrast and focus; approved enrollment state; two-machine media/control tests. Record device/session state and system behavior, not just screenshots.

### Operator commands

From the extracted project root with Python and Go:

```powershell
python -B tools
elease_sanity.py --mode source --output quality/audit-evidence\source-review
```

For the **real native** Windows compiler suite (requires reviewed Cargo.lock, Rust toolchain, wasm32 target and Go):

```powershell
.\Run-Full-Sanity.cmd
```

Use the documented separate Windows/VM installer lifecycle tests after compilation. The source-only audit is not a substitute for compiling, installing or controlling an actual remote workstation.

## 7. Recommended next integrated engineering milestone

**M21 = G0 deterministic cross-platform build + G2 attended native thin slice.** Freeze editions and new UI decoration. From one reviewed lockfile, complete Windows/WASM clean compile, then implement one authorized Host-to-Full connection through a real persistent/session-aware signaling path. Require explicit local consent, typed view-only/control modes, end-to-end encryption, a functioning remote frame, input only when approved, immediate STOP/revoke, and replay/expiry failures. Demonstrate on two Windows machines before enabling unattended operation, browser control, or commercial SaaS marketing. Add sign/upgrade/recovery testing only after the native functional thin slice passes.

Until that is achieved, the current package is a **quality-hardened source milestone**, not a completed remote-support product.
