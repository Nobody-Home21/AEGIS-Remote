# AEGIS M24 — Read-only technical study of the supplied TeamViewer Host MSI

**Input verified:** `TeamViewer_Host.msi` (user-provided, 59,150,336 bytes; SHA-256 `49aaaba52443c9557f3ffb0c0924c38a839e61a3201ad1da5adb8d64b90df85b`). **Comparison:** previously supplied `TeamViewer_Full.msi` (SHA-256 `9df6a2e6e831b85cf83a2b50a31bb74bbf91587713c840fb02d7d5c8c23a9a2c`). Both databases were inspected in memory, read-only; neither was installed or executed. No vendor executables, resources, logo, drivers, DLLs, certificates, or original installer were repackaged into AEGIS. This is a functional/installer feature study, not a claim about runtime behavior beyond what MSI tables disclose.

## Identity, architecture and relative editions

| MSI evidence | Host | Full |
|---|---:|---:|
| ProductName | TeamViewer Host | TeamViewer |
| ProductVersion | 15.84.7.0 | 15.84.7.0 |
| Architecture / locale | x64 / 1033-English | x64 / 1033-English |
| Feature table entries | 4 | 6 |
| File table entries | 74 | 79 |
| Component table entries | 83 | 106 |
| Custom-action table entries | 152 | 156 |
| ServiceInstall entries | 1 | 1 |
| Firewall-exception entries | 4 | 4 |
| Installer dialogs | 21 | 21 |

Both reference MSIs identify the authoring application as WiX Toolset 5.0.2.0. **AEGIS continues to use NSIS for its own Windows installers.** Matching Wix, MSI identifiers, DLLs, or proprietary service behavior is neither required nor intended.

**Host feature titles:**
- Program Menu shortcut
- TeamViewer
- Desktop shortcut
- New user interface

**Full-only additional feature titles (relative to Host):**
- Start TeamViewer with Windows
- Outlook plugin

**Engineering consequence:** A Host should not show the Full technician workspace, saved-contact library, technician chat, or Full-only integration installer options. AEGIS Host uses a distinct Host console; Quick Support remains portable.

## Windows service and startup

The Host MSI's `ServiceInstall` table registers a service named `TeamViewer`, display name `TeamViewer`, `ServiceType=16` (own process) and `StartType=2` (automatic). The `ServiceControl` table contains service start/stop/removal lifecycle entries, while the installer includes upgrade/conflict conditions. The reference service's `StartName` field is empty (no explicit account in that row). **This does not establish the runtime token without an actual service installation.**

AEGIS deliberately installs its separate engineering service as **`AegisRemoteService` running as `NT AUTHORITY\LocalService`**, not as a copy of the reference. It reports loopback health only. Full and Host are mutually exclusive on one device while they share that service identity; their separate packages do not include the other's UI.

## Selected Host MSI properties

| Name | Host default | Interpretation |
|---|---|---|
| `ALLUSERS` | `1` | Installer property only. |
| `ALWAYS_ONLINE` | `1` | Installer default or option; NOT evidence that an AEGIS capability exists. |
| `AUTOSTART_GUI` | `1` | Installer default or option; NOT evidence that an AEGIS capability exists. |
| `MINIMIZE_TO_TRAY` | `1` | Installer default or option; NOT evidence that an AEGIS capability exists. |
| `STARTWITHWINDOWS64` | `0` | Installer property only. |
| `INSTALLDRIVERS` | `1` | Installer default or option; NOT evidence that an AEGIS capability exists. |
| `INSTALLVPN` | `0` | Installer default or option; NOT evidence that an AEGIS capability exists. |
| `INSTALLPRINTER` | `0` | Installer default or option; NOT evidence that an AEGIS capability exists. |
| `INSTALLSECURITYKEYREDIRECTION` | `0` | Installer default or option; NOT evidence that an AEGIS capability exists. |
| `INSTALLVIRTUALAUDIO` | `0` | Installer default or option; NOT evidence that an AEGIS capability exists. |
| `REMOVE_TVSETTINGS` | `0` | Installer property only. |
| `UI_VERSION` | `4` | Installer property only. |

These are **installation defaults and public MSI properties**, not proof that every option is active or implemented at runtime. In particular `ALWAYS_ONLINE=1` must not be represented by AEGIS as consented remote-control readiness.

## Inbound transport and deployment options

The reference `Wix5FirewallException` table declares four entries: TCP and UDP **5938** for the main application and the service. `RegLocator`/`AppSearch`, `LaunchCondition`, `Upgrade` and `CustomAction` tables describe prior-install and cross-edition conflict handling. `SecureCustomProperties` includes assignment-related names such as `APITOKEN` and `ASSIGNMENTID`; `MsiHiddenProperties` also marks assignment fields as hidden from logs. **No live assignment secret was extracted, copied, or used.**

AEGIS **must not** enable port 5938, copy reference firewall rules, or accept assignment tokens via unprotected per-user JSON. It needs an AEGIS-owned authenticated protocol, coordinator identity, device credential lifecycle, explicit consent, and revocation before any Host listener is authorized.

### Reference Host incompatible-install checks

The Host MSI contains 11 LaunchCondition rows, including detection/rejection of conflicting Full x86/x64/ARM64 installations, Host ARM64, incompatible MSI/NSIS footprints, newer/equal NSIS builds and downgrades. Key examples (from the MSI conditions, not runtime behavior):
- NOT WIX_DOWNGRADE_DETECTED — A newer version of TeamViewer is already installed.
- Installed OR NOT NSISINSTALLATION OR NSIS_HOST — Error 25001: An incompatible TeamViewer package was detected that conflicts with the current MSI package: TeamViewer_Setup.exe Full 32-bit. Please manually uninstall this package: [NSISINSTALLATION]
- Installed OR NOT NSISINSTALLATION64 OR NSIS_HOST — Error 25001: An incompatible TeamViewer package was detected that conflicts with the current MSI package: TeamViewer_Setup.exe Full 64-bit. Please manually uninstall this package: [NSISINSTALLATION64]
- Installed OR NOT NSISINSTALLATION OR NOT NSIS_HOST — Error 25001: An incompatible TeamViewer package was detected that conflicts with the current MSI package: TeamViewer_Setup.exe Host 32-bit. Please manually uninstall this package: [NSISINSTALLATION]
- Installed OR NOT NEWER_OR_SAME_NSIS_INSTALLED — Error 25001: An equal or newer version of TeamViewer (installed via NSIS package) was detected. Please use a newer version of this MSI or manually uninstall the existing package first.
- Installed OR NOT TEAMVIEWER_WRAPPER_MSI_FOUND — Error 25001: An incompatible TeamViewer package was detected that conflicts with the current MSI package: Incompatible MSI version. Please manually uninstall this package: [TEAMVIEWER_WRAPPER_MSI_FOUND]
- Installed OR NOT TEAMVIEWER_FULL32_FOUND — Error 25001: An incompatible TeamViewer package was detected that conflicts with the current MSI package: TeamViewer_Full 32-bit. Please manually uninstall this package: [TEAMVIEWER_FULL32_FOUND]
- Installed OR NOT TEAMVIEWER_FULL64_FOUND — Error 25001: An incompatible TeamViewer package was detected that conflicts with the current MSI package: TeamViewer_Full 64-bit. Please manually uninstall this package: [TEAMVIEWER_FULL64_FOUND]
- Installed OR NOT TEAMVIEWER_FULLARM64_FOUND — Error 25001: An incompatible TeamViewer package was detected that conflicts with the current MSI package: TeamViewer_Full ARM 64-bit. Please manually uninstall this package: [TEAMVIEWER_FULLARM64_FOUND]
- Installed OR NOT TEAMVIEWER_HOSTARM64_FOUND — Error 25001: An incompatible TeamViewer package was detected that conflicts with the current MSI package: TeamViewer_Host ARM 64-bit. Please manually uninstall this package: [TEAMVIEWER_HOSTARM64_FOUND]
- NOT NEWER_TVHOST32_VERSION_FOUND — Error 25001: There is already a newer 32-bit MSI installed. You need a newer version of this MSI and install that one instead or uninstall the old MSI manually.

AEGIS's engineering installer currently rejects any existing `AegisRemoteService` and checks a shared ownership marker with an explicit Full/Host edition. It intentionally supports no silent cross-edition upgrade or data migration at this stage. Those must be designed and tested before commercial release.

## Translation into AEGIS M24 (implementation status)

| Reference-derived requirement | AEGIS M24 implementation | State |
|---|---|---|
| Separate Host experience | Dedicated Host overview, device identity, Security & access, diagnostics, responsive navigation and Host-specific settings | Source implemented; native Windows visual check outstanding |
| Host local device identity | Per-user display name, site label, administrator note; strict length/schema validation and stale-write protection | Source implemented; not coordinator enrollment |
| Persistent background service | Existing LocalService service health in UI and independent Host installer | Implemented previously; installer acceptance pending |
| Startup/tray | Existing installed tray and per-user startup/visibility preferences; no app-side privileged service switch | Existing behavior; Windows lifecycle testing pending |
| Security configuration | Explicit readiness matrix, no fake unattended toggle or support ID | Source implemented; remote authorization still blocked |
| Diagnostics | Loopback health, asynchronous local capture preflight, clipboard-safe sanitized status summary | Source implemented; runtime acceptance pending |
| Enterprise assignment | No token field or unverified online assignment; future AEGIS coordinator + device enrollment required | Not implemented |
| Remote desktop input and media | Existing isolated attended lab is separate; installed Host remains fail-closed | Not implemented in shipping Host |
| Port/driver/printer/VPN integrations | Not copied or exposed; no public inbound firewall changes | Not implemented by design |
| Upgrade/repair/rollback | Separate Host NSIS lifecycle with conflict rejection; no in-place upgrade | Partially implemented; full release gate not accepted |

## Functional Host experience and data model

M24 introduces `HostProfile` in `aegis-common` as **local user-only presentation metadata**, not a machine-owned identity store. Its separate `host-profile.json` supports validation and stale-write checks, preserving corrupted data rather than silently overwriting it. The Host console can copy a diagnostic summary that omits secrets, credentials, screen pixels and saved controller addresses.

**Architecture still required:** machine-scoped service-owned enrollment, secret protection, signed grants, connection intent validation, per-session authorization, visible user consent, trusted notification overlay, secure desktop/session brokering, immediate revocation, and coordinator HA. The reference MSI alone cannot supply these capabilities or justify claiming their implementation.

## Verification restrictions

This was a read-only structural MSI table analysis and functional translation. Vendor executables, custom-action binaries, drivers, service behavior, licensing and GUI runtime have **not** been disassembled or executed. Native Rust and NSIS compilers are unavailable in the current authoring environment; Windows compilation and screenshot/installer acceptance are required before claiming the new AEGIS Host UI is working.
