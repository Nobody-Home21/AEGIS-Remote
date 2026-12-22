# AEGIS M24 HF3 — HostProfile `field_reassign_with_default` correction

**Source-level engineering patch; commercial release remains NO-GO.**

## Exact failure

`cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings`
failed in `crates/aegis-common/src/host_profile.rs`, inside
`invalid_host_profile_fails_closed`. The test constructed
`HostProfile::default()`, immediately reassigned `schema_version`, and triggered
`clippy::field_reassign_with_default` under `-D warnings`. The test did not
fail because the Host profile had invalid data; Clippy rejected its setup.

The test now constructs `HostProfile { schema_version: 2,
..HostProfile::default() }`, then exercises the original sequence of rejected
schema, control characters, overlong labels and finally valid multiline note.
The production HostProfile schema and its validation logic are **unchanged**.

## Broader audit

A workspace scan found one other immediately assigned Default value in the
experimental viewer lab; its `LabViewer` implements `Drop`, so struct-update
syntax is intentionally not used there to avoid moving out of a Drop-bearing
type. The `ServedSession` and cryptographic nonce cases are not direct field
reassignments and were left unchanged. No lint suppressions were added.

HF3 adds `quality/default_field_init_sanity.py` (a narrow heuristic, not a Rust
parser), a PowerShell source preflight, and a strict `aegis-common --all-targets`
Clippy step **before** UI and workspace Clippy in Windows builds and CI. It
also adds nine source regression tests, including a negative fixture and a
Drop-bearing-type exception.

## Fast in-place repair for existing M24 HF2

Copy `Repair-M24-HF2-HostProfile-Clippy.ps1` to the same folder as `Cargo.toml`
and your existing `Cargo.lock`, then run:

```powershell
.\Repair-M24-HF2-HostProfile-Clippy.ps1 -RunChecks
```

The script is fail-closed, idempotent, backs up the edited Rust file, and
preserves `Cargo.lock`. After strict Clippy passes, run `Build-Full.cmd` or
`Build-Host.cmd` from the same checkout. The repair script does not alter the
Rust session engine, installer identity, authorization policy, or Go service.

## Independent verification

The updated source regression suite passes **416 tests, one skipped** in the
non-Windows validation environment. Rust/Cargo and PowerShell were not
available in that environment, so native Clippy and installer compilation
remain to be verified on the Windows workstation. No reviewed dependency lock,
production remote-control functionality, or release approval is implied.
