# AEGIS M57 — request-bound inner E2EE context, engineering validation

**Release status: NO-GO.** This is complete cumulative engineering source, **not a production executable**. The installed HUB was not touched. Native Rust compilation and actual remote-control interoperability were **not** performed here.

## Source provenance

M57 was derived from the original independently checksum-verified M56 ZIP (`a9fcb24e3aae821081a2db06e74da70ae9860277dbab0fe469109e39b471bda1`). All 82 Rust source files remain present. Five existing Rust files changed; 77 others are unchanged. Pinned legacy crypto, mTLS relay, ledger, Cargo.lock, and server PKI files are unchanged relative to M56. The original M56 source-to-hash mapping is retained in `M56_SOURCE_BASELINE.json`.

## Specific source changes

- **Managed control plane** — `aegis-link` computes a domain-separated, length-prefixed request tag for both independently authenticated Full and Host workflows, including tenant, requester, target, both request IDs, scope and expiry. Invalid identifiers and expired requests are denied.
- **Managed bridge** — only the hash-pinned graphical viewer is accepted in the orchestrated controller path; a generic single-frame CLI cannot silently enter the request-bound media workflow. The launcher supplies exact tenant, target and tag, and rechecks the local Full identity.
- **GUI and worker** — the managed launch is now an all-or-nothing fixed argument set. It carries the tenant, Host Support ID, and tag into the existing signed E2EE ClientHello context. Nonloopback redirection, missing binding, unrelated coordinator-grant mode, and view-to-pointer escalation are denied.
- **Host attended engine** — the managed port/permission mode requires exact tenant, target and matching scope-specific request tag. The local permit uses these instead of M56's generic lab identity, making a different ClientHello context fail before any decrypted desktop input. Legacy lab modes retain prior values.
- **Tests and gates** — added native unit tests (authored, **not executed**) and source-level regression checks. Packaging, source hashes and negative production controls require independent verification.

## Evidence boundaries and residual risk

The M57 tag is *not* an independently signed HUB media capability. It is derived from trusted TLS control-plane data and copied manually into the attended Host process. The existing Host-signed E2EE transcript authenticates the **match**, not the provenance of the human-entered tag. Production must provide a signed, endpoint-verifiable authorization and bind continuous input/frame permission to current revocation/desktop state. Real two-Windows-machine sessions, native compilation, Clippy, code signing, GUI/HUB streaming, Quick/Full passwords, unattended Host, browser E2EE, secure installer upgrade and penetration testing remain release blockers.

## Verification results

**Completed M57 segmented Python/security/source regression suite:** 832 passed, 5 skipped, zero failed, zero errors across 837 collected test cases. All 82 `quality/tests/test_*.py` files ran exactly once in eight disjoint bounded groups with JUnit evidence and exit code 0 per group. Group results are included in `M57_TEST_RESULTS.json`. The earlier monolithic invocation exceeded its execution limit, so its partial progress is **not** counted as success.

**Source and distribution checks:** `tools/verify_linux_source.py` and `tools/m57_release_gate.py` passed. The manifest is refreshed after this report is finalized and independently checked on fresh ZIP and TAR.GZ extractions. `python -O -B tools/m57_release_gate.py --require-production` intentionally exits 3 (production NO-GO). The Linux native gate exits 20 because `cargo`, `rustc` and `rustfmt` are absent; the Linux gate shell script passed `bash -n` syntax validation. This is not a Rust build, a native unit-test pass, nor proof that the Windows/Linux executable runs.

**Next mandatory native acceptance:** On isolated build hosts, compile with `cargo test --locked`, strict `cargo clippy -- -D warnings`, and `cargo fmt --check` for both default and explicitly enabled experimental feature, then run the lab from `M57_LAB_OPERATIONS.md` between two real Windows PCs. Prove wrong tenant/session/request/scope/expiration fails closed, no replay, foreground consent, pinned Host key, local one-time code, view-only input suppression, runtime revocation, disconnect handling and secure teardown. Do not approve a signed commercial installer or installed HUB upgrade from these Python-only results.
