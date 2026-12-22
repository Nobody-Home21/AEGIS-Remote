# AEGIS M27 HF3 — Rust Hub strict-Clippy repair and fail-closed security audit

**Scope:** Complete cumulative Rust application source; targeted hand review of Hub ledger, TLS client/server, enrollment/PKI, session approvals, relay/revocation and Windows build gates. **Verdict: Engineering source only / commercial NO-GO.** No `allow` lint suppressions and no Go runtime.

## 1. Windows-reported errors — corrected in source

| Reported error | File | Change |
| --- | --- | --- |
| Unused `bail` import | `crates/aegis-hub/src/ledger.rs` | Remove unused import. |
| Deprecated `ClientConfig::builder_with_protocol_versions` | `crates/aegis-hub/src/client.rs` | Use `builder_with_provider(Arc::new(rustls::crypto::ring::default_provider())).with_protocol_versions(&[&rustls::version::TLS13])?`. |
| Deprecated `WebPkiClientVerifier::builder` | `crates/aegis-hub/src/server.rs` | Use explicit `builder_with_provider(roots, provider)`. |
| Deprecated `ServerConfig::builder_with_protocol_versions` | `crates/aegis-hub/src/server.rs` | Use explicit ring provider and `.with_protocol_versions(&[&rustls::version::TLS13])?`. |
| `needless_question_mark` during JSON decoding | `crates/aegis-hub/src/ledger.rs` | Return the contextualized deserialization result directly. |
| `needless_question_mark` during exclusive file creation | `crates/aegis-hub/src/ledger.rs` | Return contextualized `opts.open()` result directly. |
| `collapsible_if` in certificate disabling | `crates/aegis-hub/src/pki.rs` | Combine participant identity and active-session conditions; preserve revocation. |

The rustls 0.23 API migration uses an **explicit ring `CryptoProvider` on both the server TLS verifier and the client TLS connection**. It retains an exact TLS 1.3 protocol list and required client certificates. Source verification was checked against the current rustls 0.23 official API documentation. **Rust compilation and strict-Clippy execution were not possible in the authoring container.**

## 2. Additional security issues discovered and addressed

| Priority | Finding | Remediation |
| --- | --- | --- |
| High | Previously persisted Hub-approved transport sessions could lack an attended Host P-384 identity. | `State::validate()` now refuses approved transport without the attended Host key. Native negative unit test added. Old/corrupt ledgers containing such sessions now fail closed; migration must be reviewed offline. |
| High | Active sessions could reference enrollment certificates subsequently disabled by tampering or incomplete migration. | `State::validate()` refuses active sessions with a disabled Host or technician; revoked/expired history remains auditable. |
| High | The HTTP JSON request path accepted duplicate/case-ambiguous JSON members even though the durable ledger rejected them. | POST session requests and Host decisions now use the existing recursive `strict_json` parser with a 2048-byte body limit and explicit content type checks; native negative tests cover duplicate scope/approval keys and unknown fields. |
| Medium | Duplicate `Content-Type` values could produce ambiguous interpretation across intermediaries. | Exactly one `application/json` header is now required on mutable JSON endpoints. |
| High | REST client `.add_root_certificate(root)` alone could leave public/system CA roots enabled. | Disable built-in root certificates; only the operator-provisioned AEGIS CA is trusted. The encrypted relay already used a dedicated RootCertStore. |
| Medium | A prior successful engineering Hub executable could survive a subsequent failed rebuild, allowing accidental execution of stale binaries. | Explicitly clear known Hub/Link binaries and `SHA256.json` at the beginning of the engineering build, keep `BUILD_NOT_VALIDATED.txt` until all Cargo checks succeed. |
| Reliability | Future regressions could repeat the same Clippy failure after expensive builds. | Add `quality.rust_hub_clippy_preflight.py` and native Rust negative tests. Windows CI runs source preflight before the Rust gates, but native Clippy is always required. |

## 3. Validation performed here

- Full existing + HF3 Python source tests: **475 passed, 1 skipped** in the initial HF3 run; the final count after any additional tests is recorded in external verification JSON.
- Preflights: rustls/Clippy source contracts, source-literal escapes, immediate Default reassignment, test-module order all PASS.
- Targeted Rust source read-through; every Rust source path and SHA-256 is enumerated in the accompanying inventory. The inventory is a **static inspection**, not a compiler or formal-verification proof.
- Full ZIP/TAR archive SHA-256 validation, archive equivalence, source-manifest validation and fresh-extraction source regressions are required prior to delivery.

**Not performed:** `cargo fmt`, `cargo test`, `cargo check`, `cargo clippy`, native Windows NSIS packaging, real two-machine remote-control tests, external penetration testing. This container lacks `rustc`/`cargo` and cannot resolve the official Rust download host. The user's installed MSVC Rust toolchain must execute the native gates.

## 4. Recommended Windows commands

Extract the cumulative archive into a fresh directory; reuse your **current M27-compatible Cargo.lock** (and review dependencies before release). For an existing checkout, overlay only the patch ZIP's files; it does not contain or overwrite `Cargo.lock` or `target/`.

```powershell
py -3 -B -m quality.rust_hub_clippy_preflight --root .
cargo fmt --all
cargo test --locked -p aegis-hub --all-targets
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
cargo check --keep-going --locked --workspace --exclude aegis-web --all-targets
cargo clippy --keep-going --locked --workspace --exclude aegis-web --all-targets -- -D warnings
.\Build-Hub.cmd
```

Do not disable warnings, downgrade dependencies, delete the ledger, or regenerate a reviewed lockfile just to bypass a diagnostic. If new native warnings appear, collect the complete log and fix the specific code; the automated output marker prevents a failed build from appearing approved.

## 5. Persistent commercial blockers

G0 compiler and audited dependency lockfile; G1 OIDC/Entra/MFA and production-validated signed authorization grants; G2 integrated Full↔Host and two-Windows-PC screen/control acceptance; G3 browser viewer; G4 secure unattended Session-0 broker; G5 HA database, independent audit-chain signing and backups; G6 signed installer/update/rollback; G7 multi-site WAN support, monitoring, SLOs, independent security review. Windows credential DACL enforcement still depends on the deployment procedure; the source's Unix-mode private file check **does not validate NTFS DACLs**. Single-writer file ledger remains a scalability and recovery constraint.

**Commercial verdict: NO-GO.** Passing source tests or a Clippy gate is not equivalent to completing or independently certifying a million-dollar enterprise remote-support product. Neither this fix nor a source inventory can truthfully guarantee every code line is defect-free.
