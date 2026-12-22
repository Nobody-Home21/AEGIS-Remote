# AEGIS M24 — Host edition redesign and reference MSI analysis

**Engineering milestone: source implemented, native Windows visual/build acceptance not yet executed.** Commercial remote-access release remains **NO-GO**.

## Design and deployment direction

The user-provided `TeamViewer_Host.msi` was analyzed **read-only**, including MSI Property, Feature, ServiceInstall, ServiceControl, Shortcut, Directory, LaunchCondition and FirewallException tables. Both Host and Full reference MSIs identify version **15.84.7.0**, x64, English (1033), with separate edition features. See `docs/M24_TEAMVIEWER_HOST_MSI_READONLY_STUDY.md` for a detailed comparison and bounded conclusions. No vendor code, installers or executable payloads were copied.

M24 separates the **endpoint** product from the **technician** product. The installed Host does not show the Full client's contacts, quick actions or partner-address control UI. Quick Support uses a separate portable-only screen and does not load the Host profile or install a persistent service.

## Implemented Host screens

- **Overview:** actual Windows computer name; local display label and site; loopback service health; current service identity; unprovisioned Support ID; managed-access readiness. 1050 × 720 initial window, with top-aligned 2-column cards and responsive compact navigation.
- **Device identity:** per-user local display name, site/building label and optional administrator note; always distinguish these local labels from device enrollment or trusted organization assignment.
- **Security & access:** visible readiness matrix (enrollment, coordinator-signed grant, consent/revocation, user-session broker, firewall listener and unattended policy). Does not pretend that service-online means remote-ready.
- **Diagnostics:** real local health status, copyable sanitized support summary and asynchronous Windows local capture preflight; no pixels stored or streamed. Research-lab controls remain behind the previous explicit isolated-LAN opt-in.
- **Host Settings:** own General, Device identity, Security, Network and Advanced sections with separate saved preferences and label actions; no fake account sign-in or access-enable toggle. Reload labels after external repair.

## Local label persistence and validation

`aegis-common::host_profile` provides `HostProfile` with schema version `1`, three bounded string fields, deny-unknown-fields JSON decoding, strict character validation, and `write_host_profile_checked` with a persistent per-user file lock and stale-write rejection. The file lives at `%APPDATA%\AEGISRemote\host-profile.json` on Windows. **This is not machine-level service enrollment and must not be mistaken for a Host security configuration.** A corrupted file is not reset or overwritten automatically. All three labels are non-secret display metadata; no API tokens, pairing secrets, certificates or network control permissions are stored there.

### What is actually connected

The Host service-health status uses the existing `aegis_common::probe_service()` (the actual local SCM/loopback health path), polled every two seconds. Screen-capture preflight invokes the existing local Windows capture probe in a worker thread. The diagnostic-summary button copies text to the Windows clipboard via egui's `Context::copy_text`, excluding secrets and screen content. Labels persist using the shared transactional file-lock helper. Theme/tray preferences persist independently.

### What is not yet functional

The existing service is a **status-only LocalService**, not an unattended control broker. No production support ID, password, cloud assignment, authenticated inbound transport, remote desktop control, session approval, LAN/WAN relay, file transfer, chat, driver/VPN integration, tenant-wide policy, signed upgrade or HA is claimed. The reference MSI's TeamViewer TCP/UDP 5938 rules and proprietary custom-action binaries were **not** reproduced. The existing Rust research toolkit remains separate and opt-in.

## Product isolation and install lifecycle

The NSIS builder continues to package each managed edition independently:

| Edition | Contents in the engineering installer |
|---|---|
| Full | `aegis-service.exe`, `aegis-tray.exe`, `aegis-remote.exe` |
| Host | `aegis-service.exe`, `aegis-tray.exe`, `aegis-host.exe` |
| Quick Support | Portable `aegis-quicksupport.exe` without service, settings registration or Host profile |
| Web | Independent WASM build, no NSIS managed-edition bundle |

Full and Host are mutually exclusive on one Windows installation because the engineering builds share `AegisRemoteService`. The shared registry ownership marker, failure rollback and uninstaller continue to reject existing conflicting installs rather than silently replace them. The NSIS output path and Windows CI have advanced to `M24-Engineering-Editions`, including an edition-specific package verifier.

## Windows acceptance steps

From a **new** source extraction, with NSIS 3 and Rust/MSVC/Cargo:

```powershell
.\Build-Host.cmd
.\installer\Verify-M24-Edition-Isolation.ps1 -Edition Host
```

Host-only output (after successful native compilation):

`dist\M24-Engineering-Editions\Host\AEGISHost-3.6.0-Engineering-Setup.exe`

For interactive Host screenshots at 1050 × 720, 900 × 660, and 640 × 520, while running on a disposable Windows GUI VM:

```powershell
.\installer\Capture-UI-Visual-Acceptance.ps1 -Edition Host -ConfirmInteractiveDesktop `
  -Executable '.\target\x86_64-pc-windows-msvc\release\aegis-host.exe'
```

On an **elevated disposable Windows test VM with no existing AEGIS edition**, validate the installer lifecycle:

```powershell
.\installer\Test-NSIS-OnWindows.ps1 -Edition Host -ConfirmDisposableVm `
  -InstallerPath '.\dist\M24-Engineering-Editions\Host\AEGISHost-3.6.0-Engineering-Setup.exe'
```

The installed Host must be visually reviewed at all three sizes and settings sections, including save, concurrent-edit rejection, corrupt-profile preservation, disabled remote-control controls and safe diagnostics. The capture script creates evidence but **does not automatically approve its own screenshots**.

## Verification boundaries and next milestone

Source tests and Go mTLS race/vet checks are executable in the authoring environment. Rust compilation, strict Clippy, NSIS compile, GUI render and VM install/start/uninstall are **not executable in this environment**. They remain outstanding release gates. M24 does **not** mark G2–G7 complete. The next architecture milestone is a service-owned, machine-scoped Host enrollment/consent broker and production-authorized Full-to-Host sessions, not additional mock settings or cosmetic buttons.
