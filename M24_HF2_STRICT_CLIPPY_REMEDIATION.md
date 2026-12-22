# AEGIS M24 HF2 — strict Clippy quick-action remediation

The M24 HF1 Ctrl+K quick-action dialog contained two `if` blocks that Clippy
reported as `clippy::collapsible_if` with `-D warnings`. Both branches now
combine the existing keyword filter and button-click predicate with `&&`.
Search, Add Computer and Library Tools behavior is unchanged. No warning is
silenced with an `allow` or `expect` attribute.

## Keep your existing checkout and Cargo.lock

Download `Repair-M24-HF1-QuickActions.ps1` into the root of your existing M24 HF1
checkout (alongside `Cargo.toml`), then run:

```powershell
.\Repair-M24-HF1-QuickActions.ps1 -RunChecks
```

The script backs up the original `lib.rs` before changing it and leaves
`Cargo.lock` untouched. It refuses unknown source layouts. The `-RunChecks`
option formats the workspace, checks the UI crate, then runs strict UI Clippy.
If those pass, run `Build-Full.cmd` or `Build-Host.cmd`.

## New complete source archive

Extract HF2 to a fresh directory; copy your existing development lockfile
if you need identical dependency resolution. Run `Run-UI-Quality.cmd` and
`Build-Full.cmd` or `Build-Host.cmd`. The correction is also integrated into
CI and the edition-specific build flow as a narrow source preflight before
Cargo formatting and Clippy.

**Limitations:** The preflight catches the two documented quick-action
regressions, not every possible future Clippy lint. Real native Rust/Clippy,
Windows installer, GUI screenshot acceptance and G0–G7 commercial acceptance
are still separate mandatory gates. Full/Host/QuickSupport/Web inventories,
transport and authorization code have not been modified.
