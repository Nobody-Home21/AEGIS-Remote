# AEGIS M20 HF1 - egui 0.37.0 Theme Compatibility Remediation

## Root cause

The M20 UI invoked `Context::style()` and `Context::set_style()` in
`crates/aegis-ui/src/lib.rs`. Those methods were removed from egui 0.37;
`Context::style_of(theme)` and `Context::set_style_of(theme, style)` are the
corresponding supported interfaces. `Context::set_theme(theme)` is also
necessary to activate the saved theme rather than relying on the OS default.

## Implementation

- `apply_theme` now explicitly selects `egui::Theme::Dark` or `egui::Theme::Light`,
  activates it, clones the style from the **same** theme, updates spacing,
  text sizes, widget backgrounds and contrast, and saves the style for that theme.
- The root `egui::Ui` immediately adopts that active style; this prevents a
  one-frame mismatch when the UI root was created before the theme switch.
- Edition-specific features (Full, Host, portable Quick Support, standalone Web)
  remain unchanged; all three Windows frontends share the fixed renderer.
- The NSIS-only edition builder and Windows CI check/Clippy `aegis-ui` first,
  before the expensive full Rust workspace Clippy gate.
- Windows CI acceptance paths and upload manifests now match the actual
  `dist/M20-Engineering-Editions/` publication tree.
- Twelve new regression checks reject removed egui methods, require selected-theme
  styling, ensure the three editions share the renderer, and check the build order.

## Windows build instructions

Extract the complete corrected ZIP to a new directory, then from its project
root (with the reviewed Cargo.lock supplied, or using the existing engineering
lockfile creation flag):

```powershell
cargo fmt --all
cargo check --locked -p aegis-ui --all-targets
cargo clippy --locked -p aegis-ui --all-targets -- -D warnings
cargo test --locked -p aegis-ui --all-targets
```

Only after the UI-specific checks pass, build edition-specific packages:

```powershell
.\installer\Build-Windows.ps1 -Edition All -Strict -GenerateDevelopmentLockfile -ApplyFormatting
```

Successful source packaging is not Windows UI rendering, service lifecycle,
remote desktop, or commercial SaaS release acceptance. Native compiler,
Windows visual acceptance, installation/uninstallation and actual two-PC remote
control remain mandatory release gates.
