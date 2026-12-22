# M28 HF4 - Important: source integrity / isolated builds

The previous M28 HF3 build scripts could run `cargo fmt --all` **inside** the verified source tree, invalidating later source-manifest checks. M28 HF4 builds from an isolated manifest-verified copy and preserves the distributed tree. Start with [`M28_HF4_SOURCE_INTEGRITY_GUIDE.md`](M28_HF4_SOURCE_INTEGRITY_GUIDE.md). For a previous checkout hash mismatch, use `Repair-Verified-Source.py` against the exact original ZIP; do not regenerate its manifest.

Production status remains NO-GO pending native compilation, Windows end-to-end remote desktop and security acceptance.

---

# M28 integrated engineering build — start here

Latest M28 cumulative source integrates the Rust Hub into the Windows Full and Host UI and corrects `aegis-web` egui 0.37 compilation source. **This source is not a signed Windows product and real WAN sessions are NOT YET ACCEPTED.**

1. Extract to a NEW project directory. Install PowerShell 7, Rust/MSVC, aws-lc-rs native prerequisites, NSIS, wasm target and matching wasm-bindgen; generate and review a compatible development `Cargo.lock`.
2. Verify `Verify-Full-Product.ps1`; build with `Build-All-Engineering.cmd` on Windows. For a targeted Hub+UI build use `Build-Hub.cmd`, `Build-Host.cmd` and `Build-Full.cmd`; Web is separate `Build-Web.cmd`.
3. Enroll two independent Host/technician certificates with the offline Rust Hub CA, transfer only endpoint credentials, and run the Hub on a reachable server.
4. On Host, import its mTLS identity via `installer/Install-M26-ClientIdentity.ps1`, enable foreground attended LAN sharing and approve requests in Host UI. On Full, import distinct technician mTLS identity, select the permanent ID, enter the human one-time code locally, confirm the temporary fingerprint out of band, and connect.
5. Execute `Run-M28-Windows-Acceptance.cmd -Role Host` and `Run-M28-Windows-Acceptance.cmd -Role Full` on separate Windows machines and complete the manual acceptance matrix in `M28_RUST_HUB_FULL_HOST_END_TO_END_ENGINEERING.md`.

**No Cargo or Windows binaries were built/tested in the source-authoring environment. Commercial verdict: NO-GO.**

---

# AEGIS M27 HF4 — Complete cumulative product source

**Contents:** Full, Host, Quick Support, standalone Web/WASM edition, Rust Hub,
Rust technician/Host connector, attended-LAN research engine, support tooling,
Windows NSIS deployment scripts, migration guidance, security validation tests.

**This deliverable contains the complete engineering source tree, NOT built or
signed Windows installers, production credentials, or a commercially accepted
remote-control product.** No native Windows build was performed by the package
author; the executable and end-to-end acceptance gates remain mandatory.

## What's different from the HF4 TLS repair kit

- **One complete source download**, not patch-only, based on the exact verified
  M27 HF4 source archive. All original application crates and legacy source
  documentation remain present.
- The HF4 `aws_lc_rs` provider is already present in both Rust Hub TLS builders.
  No `ring::default_provider()` remains in the client or server.
- Adds the read-only **`Verify-Full-Product.ps1`** verifier, a Python equivalent
  `python -B -m quality.full_product_sanity --root .`, and a manifest covering
  every distributed source file.
- Adds **`Build-All-Engineering.cmd`**, orchestrating the independent Hub,
  Full/Host/QuickSupport, and Web scripts, while leaving a visible incomplete
  marker if any native gate fails. Does not claim commercial release approval.
- Includes the prior guarded HF4 repair utility/Windows TLS source diagnostics
  for people migrating an older checkout; those are optional and should NOT
  be used on this already-correct, freshly extracted source.

## Build on a Windows x64 MSVC workstation

Prerequisites: recent supported Windows, Rust stable toolchain with `rustfmt`
& Clippy, MSVC C/C++ build tools (required for aws-lc-rs), PowerShell 7,
NSIS 3.x, and the wasm32 Rust target plus a compatible wasm-bindgen CLI for
Web/WASM. A **Go toolchain is not required.**

1. Extract this ZIP into a **new folder**. Do not merge source with M27 HF2/HF3
   or copy over an older installed application. Open PowerShell 7 **inside
   `AEGIS_Remote_Rust_M18_v3.6.0`**, next to `Cargo.toml`.
2. Verify exactly which checkout will be compiled:

   ```powershell
   pwsh -NoProfile -File .\Verify-Full-Product.ps1
   py -3 -B -m quality.full_product_sanity --root .   # optional Python equivalent
   cargo locate-project --workspace --message-format plain
   ```

3. This archive intentionally has **no independently reviewed `Cargo.lock`**.
   Use your previously reviewed and HF4-compatible lockfile, or generate a
   **development-only** lockfile via `cargo generate-lockfile`; review all
   changes (including aws-lc-rs) before release and do not treat it as pinned
   production dependency evidence.
4. Run the complete engineering orchestrator:

   ```powershell
   .\Build-All-Engineering.cmd
   ```

   It runs, in order:
   - Whole-source hash and HF4 crypto-provider verification.
   - Rust Hub unit/integration tests, strict Hub Clippy and release compilation.
   - Full, Host and portable Quick Support engineering builds under the historical
     `dist/M25-Engineering-Editions/` folder (that name is from prior source).
   - Separate Rust/WASM Web check, strict Clippy, wasm-bindgen generation.

   **The orchestration stops on a failure and keeps
   `dist/FULL_PRODUCT_BUILD_NOT_VALIDATED.txt`.** Do not distribute partial
   artifacts. The output `Full-Product-Engineering-Build-Evidence.json` is
   emitted only after every invoked engineering build has succeeded.
5. If you need separate editions instead, use `Build-Hub.cmd`,
   `Build-Full.cmd`, `Build-Host.cmd`, `Build-QuickSupport.cmd`, `Build-Web.cmd`.
   These still perform native Rust checks but are independent; a successful
   build of one is not evidence that all five succeeded.
6. For a previously installed Host/Full deployment, follow the targeted
   upgrade/rollback and two-machine Windows acceptance plans in `docs/`.
   Do not deploy this engineering source directly into production.

## Source-vs-runtime delivery matrix

| Component | Included | Authoring validation | Required next acceptance |
|---|---|---|---|
| Rust Hub and connector | Complete source | SHA-256 + source contracts | Cargo unit/integration + 2-PC mTLS/WAN |
| Full desktop | Complete source | Source contracts | Native Windows UX, remote media and input |
| Host desktop | Complete source | Source contracts | Consent, STOP, locks, UI/SCM lifecycle |
| Quick Support | Complete source | Source contracts | Portable Windows binary, no persistence |
| Web/WASM edition | Complete source | Source contracts | Native wasm compile; browser media/input is not implemented |
| NSIS installer tooling | Complete source | Packaging contracts | Build, code signing, upgrade and rollback |

**Known missing commercial capabilities:** seamless production Rust Hub UI
integration, centrally signed desktop authorization, production OIDC/Entra
MFA, reliable unattended Session-0 brokerage, complete browser remote media,
multi-node HA/recovery, signed installers and two-machine security/runtime
acceptance. The existing Rust Hub and attended LAN work are engineering
foundations, not proof that an Internet remote-control session is production
safe. Release status remains **NO-GO**.

## Deployment integrity

`SOURCE_MANIFEST.json` stores per-file SHA-256 hashes, and the external
verification report checks ZIP and TAR contents against that manifest. A
manifest inside an archive is a consistency check, **not** a substitute for
publisher signatures or supply-chain provenance.

`AEGIS_M27_TLS_SOURCE_AUDIT.ps1` reports whether the exact checked-out Hub
client/server still use ring. If this **full HF4** checkout fails that test,
verify `cargo locate-project --workspace` and avoid compiling an older root.
