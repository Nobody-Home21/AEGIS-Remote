# AEGIS M21 HF3 — Interactive layout acceptance

**No source-level assertion or screenshot capture substitutes for actual visual
review. Native Rust/NSIS execution was not available in the authoring environment.**

## What to test

Build from source on Windows with a reviewed or explicitly development-only
Cargo.lock. Run the Full edition as an interactive desktop app and capture
screenshots at 1280×760, 1024×680, and 700×560 using:

```powershell
.\installer\Capture-UI-Visual-Acceptance.ps1 -Edition Full -ConfirmInteractiveDesktop `
    -Executable '.\target\x86_64-pc-windows-msvc\release\aegis-remote.exe'
```

Also capture Host (`aegis-host.exe`) and portable QuickSupport
(`aegis-quicksupport.exe`) with the corresponding `-Edition` value.

The evidence JSON deliberately says `CAPTURED_REVIEW_REQUIRED`, never PASS.

## Acceptance checklist (manual; fail on any regression)

- [ ] At 1280×760, navigation is a vertical rail at the **top left**, never a
  one-line strip centered vertically. No overlap, clipped buttons, or
  tiny right-hand detail column.
- [ ] With zero saved computers, the center displays dashboard metrics and a
  **Get Started** card with an actionable **Add your first computer** button.
  It does **not** show a blank device-detail pane.
- [ ] After adding a valid private IPv4:port computer, the saved entry appears
  in the list; select it to reveal device details; favorite, edit, connectivity
  test, and delete work and persist through restart.
- [ ] The selected-computer panel appears only on wide displays, with
  non-overlapping content; narrow windows offer a visible **Back to computers**.
- [ ] At 1024×680, left navigation is readable and selecting a computer uses
  the center details view; at 700×560 navigation becomes a compact toolbar.
- [ ] Diagnostics uses the center content area, not a sliver on the right;
  service status is truthful and local status is not presented as enrollment.
- [ ] Long errors appear as dismissible banners, not clipped in the status bar.
  Footer shows a short security state with full explanation on hover.
- [ ] Light/dark themes remain legible: no white-on-white or black-on-black;
  no unsupported Unicode glyph boxes.
- [ ] Add/Edit dialog has readable labels, wide fields, validation, and
  Cancel/Save. Device edits preserve favorites and prevent invalid endpoints.
- [ ] Host and Quick Support use their own independent, unclipped screens.
  Neither falsely offers a working remote-control connection.
- [ ] Windows DPI at 100%, 125%, and 150% remains legible at the three sizes.

**Commercial acceptance remains NO-GO** until native build, visual acceptance,
authorized two-machine remote sessions, and G0–G7 independent gates pass.
