# AEGIS M56 - in-depth engineering sanity analysis

**Engineering classification:** complete cumulative Rust source, **production NO-GO**.
**Source baseline:** verified M55 complete ZIP, independent SHA-256 verification and 82 Rust files retained. **No live HUB was modified.**
**Official production origin:** `https://aegis.securegatewaylabs.com`, external TCP **443**. Experimental relay feature is default-off and requires an explicit server setting.

## Executive audit

The M55 enrolled-device handshake, request-intent approval and managed WebSocket bridge existed as source, but the automated Full workflow could spawn only the CLI attended viewer (`aegis-attended-lab`), which displays a single frame. The separate native `aegis-viewer-lab` already implemented a continuous sequence of decrypted PNG frames plus frame-index-checked, attended-consent-gated pointer clicks. M56 integrates this GUI only into the **experimental attended lab**, preserving independent P-384 Host-key authentication, user-entered one-time pairing secret and explicit foreground approval. This source is **not a claim** of continuous streaming through a real HUB.

M56 also fixes a race where HUB WebSocket PINGs were not read during the GUI startup interval. It extends only the managed initial pairing wait to a **105-second** bounded join interval. This is **not** an active-session timeout: no arbitrary five-minute session cap has been added. A standalone Host operator selected view/pointer ceiling is added to the foreground Windows attended lab. The GUI applies local `view` restrictions both in the UI and in the worker, and connects only to the **exact** assigned loopback listener.

## Severity-ordered security and reliability findings

| Priority | Observed deficiency | M56 result and residual risk |
| --- | --- | --- |
| **Critical / block** | Managed Hub grant and request identity are not cryptographically included in the **inner** attended E2EE transcript / Host session context. | **Unresolved.** The lab Host still uses locally chosen `lab/attended-host/technician` context. A local scope ceiling is not a substitute for signed request binding. Production NO-GO. |
| **Critical / block** | New Rust sources have not been natively compiled or linked; remote-control acceptance has not executed on two independent Windows PCs. | **Unresolved.** Real Linux and Windows Cargo/rustfmt/Clippy gates are supplied and must be executed with a toolchain; CI scripts are not evidence until they run. |
| **High / block** | Live Hub revocation and desktop lock/privilege transitions have not been demonstrated to suppress actual pointer input on the inner session in real time. | **Unresolved.** Do not claim revocation or unattended security certified. |
| **High** | Managed Full viewer integration used single-frame CLI, despite an existing native GUI streaming worker. | **Source fix:** locally hash-pinned GUI handoff with exact loopback and managed-scope checks; no native streaming proof. |
| **High** | A controller stalled on human pairing while ignoring periodic HUB WebSocket PINGs. | **Source fix:** answer PING before first viewer connection; Host awaits first ClientHello with PING servicing. New native Rust async test written, not executed. |
| **High** | A locally provided Hash of an EXE and repeat validation do not eliminate last-moment replacement or establish software publisher trust. | **Residual.** Code-signing and securely managed executable installation mandatory before any deployment; no claims of race-free verification. |
| **Medium** | A managed GUI could be redirected to another localhost port if its launch state were mutated. | **Source fix:** record immutable assigned endpoint and refuse any different address; UI input disabled too. |
| **Medium** | M54/M55 tests hard-coded previous three-file changes / obsolete direct-bridge calls and therefore failed on the intended M56 source changes. | **Test maintenance:** recognize newer exact four-file changes and supervised bridge calls; freeze old milestone release gates, never loosen M56 negative production status. |
| **Medium** | Inherited Docker compose exposes `8443`, inconsistent with desired external `443`. | **Lab-only example:** additional independent compose uses `443:8443/tcp` on a disposable VM. The original deployment compose and installed HUB remain untouched. This is not a validated production deployment. |
| **Low** | Historical Python `pty` fork deprecation appears in installer tests. | Warning only, not a runtime Rust/HUB result. Remediation tracked separately. |

## Control-path inspection, in implementation order

1. `aegis-link` enrolled Full must possess a signed managed client identity and have an exact, finite-duration, mode-specific grant to the intended enrolled Host/Full.
2. Full requests only the `attended` mode, records immutable request ID, requester, target, scope and expiry, and polls without accepting password-mode media approval.
3. Foreground Host enters `APPROVE <request_id>` and re-fetches exact signed status before consent. Denial, expiry or stale state refuses the transport. No automatic approval is provided.
4. Signed device presence is supervised across polling and media phases. A separate signed WebSocket upgrade is verified by the HUB. Initial relay pairing is committed durably only after exact identity, grant and presence checks (M52/M53 inheritance).
5. An explicitly supplied absolute, SHA-256-pinned local binary is launched with fixed argv; managed GUI receives `--managed-bridge 127.0.0.1:34930 --managed-scope view|pointer`. The local viewer independently prompts for P-384 Host key and one-time pairing code.
6. The Host foreground attended listener binds only permitted loopback ports 34920-34927. Its independently entered local approval is capped at locally chosen `view`/`pointer` (M56) and never by itself grants HUB authorization.
7. Encrypted media and pointer events flow only after the inner attended engine's separate handshake. Both native caller and GUI have local scope checks; no real proof of signed Hub intent being cryptographically bound to this inner channel yet.
8. Client disconnect, network loss, spent one-time pairing and Host local STOP must fail closed. Real endpoint acceptance, lock/UAC and live revocation tests remain required; source tests cannot establish these outcomes.

## Source-change boundary

Only four previously existing Rust files changed against the verified M55 Rust inventory:

- `crates/aegis-hub/src/managed_relay.rs` - signed-presence sharing, PING-safe GUI wait, managed-only Host join window, hash-pinned GUI launch.
- `crates/aegis-hub/src/bin/aegis-link.rs` - supervised controller/Host workflow calls and exact intent-to-bridge scope handoff.
- `crates/aegis-ui/src/bin/viewer_lab.rs` - managed launch parser, exact endpoint, worker-enforced view ceiling and result propagation.
- `crates/aegis-attended/src/main.rs` - explicit foreground live Host managed-port / local scope ceiling and finite **initial** pairing permit.

The other 78 native Rust source files and the M51-pinned legacy mTLS/PKI/ledger/Cargo lock files remain byte-identical to the archived source. Older milestone reports remain present for traceability. Updated M54/M55 historical Python tests adapt only their obsolete version-specific assumptions, and still validate consent, loopback, exact identity and negative production gate behavior.

## Evidence boundaries

The manifest and checksum verifier establish source byte integrity **relative to packaged metadata**, not publisher authenticity. Python regression suites exercise source contracts, modelled policy rules, packaging, and some loopback Python test systems; **they do not compile or run the modified Rust code**. The new Rust unit tests for WebSocket PING handling, exact managed URI, launcher and Host scope are **authored but not executed here**. Native build runners and CI workflows were created, not executed successfully in this environment.

## Production release checklist

- [ ] Compile default and feature-enabled `aegis-hub`, `aegis-link`, `aegis-viewer-lab`, `aegis-attended-lab` on real Windows and Linux build workers using locked dependencies and zero Clippy warnings.
- [ ] Execute feature-gated Rust unit/integration tests plus anti-replay, pinned identity, expiry, authorization and revocation tests.
- [ ] Demonstrate attended `view` and `pointer` modes with two real Windows endpoints and independently verified GUI frames, denial states, Ctrl+C, lock/UAC/desktop switch, lost connectivity, and relaying through an isolated Hub on TCP 443.
- [ ] Include exact signed managed request/tenant/scope/Host key in the authenticated inner E2EE handshake; enforce revocation on actual frame/input channel, not just future joins.
- [ ] Implement & verify Full/Quick password-bound sessions and expressly authorized unattended Host workflow, without weakening attended privacy.
- [ ] Complete Windows installer signing, rollback, upgrade, HA, logging/audit, multi-tenant OIDC/MFA browser E2EE screen control, third-party penetration testing and explicit release approval.

**Deployment decision:** NO-GO. **Installed HUB impact:** none.

## Completed validation results

**815 distinct Python/source/lab checks passed, 5 skipped, zero failures in completed groups**. The count includes 751 passed + 5 skipped in the core quality suite (with the M37/M38 keyword group deselected), 3 subsequently added M56 checks passing independently, 25 + 35 passed in separate Linux/security installer groups, and 1 M39 compatibility test deselected by the original keyword filter. The latter M38 group has one legacy deprecation warning. A combined rerun reached its terminal 100% progress indicator but hung during/after runner teardown and was killed at its execution limit; **it is not counted as a completed single-suite pass**. The grouped completed runs are authoritative. See `M56_TEST_RESULTS.json` for commands and non-overlapping counts.

The Linux source SHA-256 verifier passed. The M56 source-only gate passed normal and optimized Python checks. The production approval check refused with expected exit **3**. The native toolchain runner refused with expected **20** because `cargo`, `rustc` and `rustfmt` are missing. Neither negative gate outcome implies any Rust code was built or tested. The new Rust tests are only authored.
