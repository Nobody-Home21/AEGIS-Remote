# AEGIS M22 — Full-client reference study and independent implementation

**Scope:** the four user-supplied TeamViewer screenshots and a *read-only, static
inspection* of the supplied `TeamViewer_Full.msi`. No vendor binaries, UI assets,
cryptographic material, trademarks, registry entries, drivers, or protocols are
included in or linked into AEGIS. This is not a decompilation of proprietary code.

## Evidence from the supplied reference MSI

| Field | Read-only finding |
|---|---|
| Media | Windows Installer structured storage (.msi), x64 package, English 1033 |
| Subject and author | TeamViewer |
| Product version | 15.84.7.0 |
| Authoring tool | WiX Toolset 5.0.2.0 — **not** adopted in AEGIS; AEGIS remains NSIS-based |
| Optional installer flags confirmed in string metadata | STARTWITHWINDOWS, DESKTOPSHORTCUTS, UI_VERSION, INSTALLPRINTER, INSTALLVPN, INSTALLVIRTUALAUDIO, INSTALLSECURITYKEYREDIRECTION, SKRD_Installed, AUTOSTART_GUI, MINIMIZE_TO_TRAY |
| Feature table keywords | New user interface, program menu shortcut, desktop shortcut, Start with Windows, Outlook plugin |
| Component inventory indicators | Service, application GUI, device assignment, optional virtual audio/VPN/printer/security-key integration, runtime resources |
| Compatibility checks | Detects conflicting editions and prior installer installations (source feature strings) |

The feature names above are labels extracted from installer metadata. They do
not establish that a feature is installed by default, licensed, or working in
a particular deployment. Static MSI strings do not reveal the network protocol
implementation, private algorithms, or runtime service authorization flow.

SHA-256 of inspected MSI: `9df6a2e6e831b85cf83a2b50a31bb74bbf91587713c840fb02d7d5c8c23a9a2c`.

## Screenshot UX patterns used as information architecture (not copied assets)

1. **Full-client navigation**: clear left-hand choices for remote assistance,
   computers and contacts, recent checks, favorites and diagnostics.
2. **Remote-control home**: two distinct jobs side by side — receiving support
   and reaching another device — with upfront identity and authorization status.
3. **Computer library**: search, favorites, group hierarchy, selected computer
   details and actions, with an actual persisted local address book.
4. **Settings**: General, Account, Security, Remote control, Network, Advanced
   sections with working user preferences and visible not-yet-available fields.
5. **Status and feedback**: always-visible local service state, bounded operation
   status, no deceptive connection success or fictitious support IDs/passwords.
6. **Responsive behavior**: desktop two-column home, compact stacked layout,
   selection-based detail pane, no giant blank areas.

The new AEGIS interface uses its own logo letterform, blue/teal palette,
card construction, copy, behavior and edition-specific layout. It does not
reproduce TeamViewer's layouts pixel-for-pixel or use its assets.

## What actually works in M22

- Full-client local device library (add/edit/remove with confirmation), notes,
  groups, favorites, refresh and search.
- General preferences with guarded, transactional persistence and Windows
  sign-in integration where supported.
- Local service-health monitoring and safe Windows capture preflight.
- Bounded, private-LAN TCP reachability diagnostics and clear feedback.
- In-memory recent diagnostics (NOT actual remote-session history).
- Separate Full, Host, Quick Support and Web products retained.

## What must NOT be misrepresented as available

- Enrollment-generated device IDs and temporary support passwords;
- Sign-in, tenant/cloud contacts, chat and meetings;
- Actual approved remote desktop data transport and input;
- NAT traversal, relays, remote file transfer and clipboard;
- Secure unattended access or automatic elevation;
- Driver features from the reference MSI (printer, VPN, virtual audio, etc.).

No proprietary TeamViewer payloads are redistributed. Implementing a real
remote support stack requires independent G1–G7 authorization, consent,
transport, device lifecycle, installer and infrastructure acceptance. An
attractive client interface is not proof of a secure functioning connection.

## Optional deeper Windows Installer table inventory

On a Windows computer, the included `tools/Inspect-ReferenceMSI.ps1` can
open the same MSI in **read-only** mode and export metadata from the Property,
Feature, ServiceInstall and Shortcut tables. It never executes or extracts
vendor binaries, and it exports Property *names* rather than values to avoid
accidental token/password disclosure. The script was not executed here because
Windows Installer COM is unavailable in this environment.

```powershell
.\tools\Inspect-ReferenceMSI.ps1 -MsiPath 'C:\path\to\TeamViewer_Full.msi' -OutputPath '.\Reference-MSI-Inventory.json'
```
