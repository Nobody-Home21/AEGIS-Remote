# AEGIS M20 — Edition separation and UX redesign

**Status: ENGINEERING SOURCE — NOT PRODUCTION-APPROVED.** This milestone resolves specific packaging and UI structural problems, not the still-missing remote-control product. It contains compilable-intended Rust sources and NSIS scripts; **Rust compilation, NSIS compilation, Windows UI rendering, and Windows VM installation are not verified in this source-authoring environment.** Do not ship as a commercial SaaS release on the basis of source regression tests.

## 1. Why the previous installed product was unacceptable

The supplied Windows screenshots showed overlapping widget labels, black-on-black content, default theme misapplication, insufficient spacing, and largely empty Host/QuickSupport workflows. The earlier **single bundled NSIS installer** installed `aegis-remote.exe`, `aegis-host.exe`, `aegis-quicksupport.exe`, `aegis-service.exe`, and `aegis-tray.exe` together. That wrongly conflated a technician workstation, managed endpoint host, and a portable attended client. A running service is not a remote-control engine.

## 2. Edition architecture — built separately

| Product | Windows or web artifact | Windows payload | Boundaries |
|---|---|---|---|
| AEGIS Full | `dist/M20-Engineering-Editions/Full/AEGISFull-3.6.0-Engineering-Setup.exe` | `aegis-remote.exe`, `aegis-service.exe`, `aegis-tray.exe` | Technician device library and local diagnostics; **no Host UI or Quick Support EXE** |
| AEGIS Host | `dist/M20-Engineering-Editions/Host/AEGISHost-3.6.0-Engineering-Setup.exe` | `aegis-host.exe`, `aegis-service.exe`, `aegis-tray.exe` | Dedicated managed endpoint UI; **no technician UI or Quick Support EXE** |
| AEGIS Quick Support | `dist/M20-Engineering-Editions/QuickSupport/AEGISQuickSupport-3.6.0-Portable.zip` | One `AEGISQuickSupport-3.6.0.exe` only | No service, installer, logon task, device library, or permanent preferences |
| AEGIS Web | `dist/Web` (via `installer/Build-Web.ps1`) | HTML + Rust/WASM + JS glue | Standalone HTTPS-hosted browser console; **not included** in any Windows installer |
| SaaS signaling backend | `services/aegis-signaling` | Separate Go service build/deployment | Server infrastructure is not bundled into endpoint installers |

**Important collision:** Full and Host have **independent installers and registered products**, but currently share the underlying Windows SCM service name `AegisRemoteService` and local health endpoint. Therefore they are intentionally **mutually exclusive on a single machine**; the installer checks existing service/edition ownership and refuses mixed installation. These are distinct product outputs, not simultaneously co-installable roles. Proper shared service modularization is a future design/acceptance task.

The separate managed installers are generated from one guarded compile-time NSIS template using `/DAEGIS_FULL` or `/DAEGIS_HOST`; build flags cannot enable both. The original combined installer entrypoint was retired. Quick Support is copied and compressed directly without an NSIS installer.

### Transactional publication

The builder creates all selected editions inside `dist/M20-Engineering-Editions.pending`. It validates PE architecture and source-to-staged SHA-256 hashes, performs strict NSIS `/WX` version-resource preflights for both managed editions, and writes SHA-256 build evidence before a same-volume rename publishes `dist/M20-Engineering-Editions`. An interrupted set stays **pending**, never presented as complete. Existing output and pending folders must be examined rather than overwritten. Only an explicit engineering build is supported; `-Production` fails closed.

## 3. Product interface changes

- Both light and dark modes explicitly paint the viewport, cards, border, input/widget backgrounds and text colors. This addresses the black-on-black appearance in the supplied images without relying on graphics driver defaults.
- Enlarged display typography, larger hit targets, generous consistent spacing, elevated card surfaces, dashboard header, service indicator, footers, responsive 3/2/1-column desktop layout, and readable dialog forms.
- **Full**: discoverability-first computer list, filter/search, favorites, grouping, status page, detail editor and deletion confirmations. These existing operations retain the local transactional device store and concurrent-edit conflict detection. Asynchronous TCP reachability test is explicitly distinguished from trusted device identity or authorized control.
- **Host**: dedicated service health summary, local capture preflight and limitations, not the Full technician workspace.
- **Quick Support**: portable UI that does not read permanent settings/device data, does not monitor the installed service, and does not advertise a fabricated one-time support code or control session. Local capture capability can still be tested, without storing/transmitting pixels.
- **Web**: independently themed browser preview with visible authentication requirements, fail-closed session controls, and a visible startup error rather than an all-black canvas. It does not claim real WebSocket/WebRTC support.
- Style initialization only occurs when the selected theme changes. Existing health probes remain asynchronous, every 2 seconds, for managed editions; Quick Support does not start the service poller.

## 4. Run engineering builds on Windows

From a freshly extracted **complete source** directory:

```powershell
# Build all three separate Windows products from source (requires Rust/MSVC/NSIS)
.\Build-Installer.cmd

# Or build an individual edition
.\installer\Build-Windows.ps1 -Edition Full -Strict -GenerateDevelopmentLockfile -ApplyFormatting
.\installer\Build-Windows.ps1 -Edition Host -Strict -GenerateDevelopmentLockfile -ApplyFormatting
.\installer\Build-Windows.ps1 -Edition QuickSupport -Strict -GenerateDevelopmentLockfile -ApplyFormatting

# Reuse previously compiled x64 binaries ONLY (no Cargo.lock required)
.\installer\Build-Windows.ps1 -Edition All -PackageOnly -Strict -BinaryDirectory 'C:\path\to\target\x86_64-pc-windows-msvc\release'

# Validate managed installer syntax and 1033 Windows metadata with disposable placeholders
.\installer\Build-Windows.ps1 -Edition All -PreflightOnly -Strict

# Independently build the browser WASM assets (requires reviewed Cargo.lock and wasm-bindgen)
.\installer\Build-Web.ps1
```

All three Windows editions share the same Rust workspace, but their output directories and installer file inventories are separate. Compiled output is **not included** in the source ZIP.

## 5. Mandatory Windows acceptance gates

Use **fresh disposable Windows VMs only**. Test Full and Host separately, in order; the test installs, probes service/SCM recovery/health, rejects unsafe reinstall, uninstalls and verifies cleanup. Quick Support must be run without administrative installation or newly registered service. Browser preview must render on an HTTPS test origin without accessible unauthenticated remote endpoints.

```powershell
.\installer\Test-NSIS-OnWindows.ps1 -Edition Full -ConfirmDisposableVm -InstallerPath '.\dist\M20-Engineering-Editions\Full\AEGISFull-3.6.0-Engineering-Setup.exe'
.\installer\Test-NSIS-OnWindows.ps1 -Edition Host -ConfirmDisposableVm -InstallerPath '.\dist\M20-Engineering-Editions\Host\AEGISHost-3.6.0-Engineering-Setup.exe'
```

**Not complete:** G2 actual Windows-to-Windows remote control, G3 live encrypted HTML5 control, G4 unattended session broker, G5 production coordinator/relays/HA, G6 signed upgrade/repair/install/uninstall lifecycle, G7 three deployment modes end-to-end and production support/SRE acceptance. There is no release OK claim.

## 6. Verification boundary

The source regression suite, product-boundary checks, source manifest, and ZIP/TAR consistency can be executed without Rust/NSIS. They **cannot** prove correct egui visual rendering, compiler compatibility, service creation, remote desktop behavior, or security of a complete commercial SaaS product. Those tests must be run in native Windows CI/VM and across two physical or virtual Windows machines before the application can be called functional or release-ready.
