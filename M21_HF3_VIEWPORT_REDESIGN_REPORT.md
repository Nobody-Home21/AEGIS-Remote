# AEGIS M21 HF3 — Corrected desktop layout, not a color-only patch

**Status:** Complete cumulative Rust and Go engineering source. Native Windows
compilation, screenshot inspection and two-machine remote-control acceptance are
**NOT** claimed to have passed in the package authoring environment.

## 1. Defect confirmed from the 1283 × 785 Windows screenshot

The previous `aegis-ui/src/lib.rs` rendered three tall allocated child UIs
inside `egui::Ui::horizontal()`. In egui 0.37, that container centers children
along its vertical cross-axis; oversized children and overflowing scroll
regions therefore caused navigation, tabs and text to render in a compressed
strip halfway down a largely empty white viewport. A separate device-detail
pane was shown even when no computer was selected. User-visible unsupported
Unicode icon glyphs sometimes rendered as boxes, and the footer could overflow.

**The root layout architecture was replaced**, rather than repositioning those
text labels or tweaking margins.

## 2. Actual Rust code changed

- `egui::Panel::top` owns a fixed global header; `Panel::bottom` owns the short
  status strip. Both remain present independently of center content.
- `Panel::left` provides a top-aligned, full-height **workspace navigation**
  rail for standard windows.
- `CentralPanel` now owns the actual Devices/Favorites/Diagnostics content.
- The right-side `Panel::right` is rendered **only** when a saved computer is
  selected AND the window is sufficiently wide; there is no empty detail panel
  on a fresh install.
- Breakpoints: <760 px (stacked), 760–1249 px (two-column navigation/list or
  selected details), ≥1250 px (optional three-column details). For selected
  computers at smaller widths the center becomes a detail view with a real
  **Back to computers** button.
- A fresh computer library displays three accurate **saved computers,
  favorites, collections** metrics (when space permits), a **Get started**
  message, and an actionable **Add your first computer** control.
- Add/Edit uses wide labeled fields, sample endpoint formatting, validation,
  and visible read-only errors. Existing transactional save and favorite
  preservation are retained.
- Errors are dismissible within the content area; footer displays a short
  status with extended explanation on hover instead of overflowing the bar.
- Unsupported icon glyphs were removed from workspace navigation and device
  actions; standard egui text remains legible without custom icon fonts.
- Application header visibly states `ENGINEERING M21 HF3 | v3.6.0` so a Windows
  tester can prove the new binary was actually rebuilt rather than repackaged.

## 3. Existing practical functionality retained

- Local device CRUD, favorites, collections, search and edit conflict detection.
- Asynchronous private-LAN TCP reachability check (not device authentication).
- Local service health polling and diagnostics, desktop capture preflight.
- Transactional personal settings, themes and dedicated Host/Quick Support UIs.
- Quick Support remains portable without permanent service state.
- Independent Full/Host NSIS installers and portable Quick Support output.

**No fake remote sessions or synthetic online presence were added.** The
installed applications still lack the production integrated desktop-control
and authorized unattended session engines. Commercial approval remains NO-GO.

## 4. How to build and verify the real UI on Windows

Extract the HF3 ZIP into a completely fresh directory. Execute from the
extracted project root (not an older M20/M21 source tree):

```powershell
.\Run-UI-Quality.cmd
```

That command initializes an **unreviewed development** lockfile only if needed,
then runs Rustfmt, `cargo check -p aegis-ui --all-targets`, strict UI Clippy
and native-workspace Clippy. The lockfile must still be reviewed for a release.

Build the **actual new UI** by recompiling Rust, not by using `-PackageOnly`
with old binaries:

```powershell
.\Build-Installer.cmd
```

Run native visual evidence collection on a disposable interactive Windows
machine (using the newly compiled `target\x86_64-pc-windows-msvc\release`
files):

```powershell
.\installer\Capture-UI-Visual-Acceptance.ps1 -ConfirmInteractiveDesktop -Edition Full `
    -Executable '.\target\x86_64-pc-windows-msvc\release\aegis-remote.exe'
```

Repeat with `-Edition Host` / `aegis-host.exe` and `-Edition QuickSupport` /
`aegis-quicksupport.exe`. The script captures and hashes real window images
at 1280×760, 1024×680 and 700×560 (clamped to display bounds), but always
reports **CAPTURED_REVIEW_REQUIRED**, never a false visual PASS. Apply the
manual checklist at `quality/M21_HF3_VISUAL_ACCEPTANCE.md` including
empty/selected device states, search, settings, dark mode and DPI scaling.

## 5. Verification limitations and release status

- 341 source regression tests passed, one toolchain-dependent skip.
- Go signaling `go test -race -count=1 ./...` and `go vet ./...` passed in the
  Linux authoring environment (its Go version is below the production baseline).
- Rust cargo/rustfmt, Windows GUI and NSIS were **unavailable here**. Native
  binary correctness and visual results are not asserted. Windows validation
  is mandatory, not optional.
- This HF3 addresses the screenshot's root layout defect but **does not clear
  G0–G7** or deliver a working TeamViewer-class remote-control product.
