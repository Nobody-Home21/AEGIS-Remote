# AEGIS M22 — Full Client Reference-Informed Engineering Milestone

This milestone responds to the user-provided visual references and a read-only
examination of the supplied 64-bit TeamViewer Full MSI. It is a **distinct
AEGIS implementation**, not a clone of TeamViewer's copyrighted assets,
proprietary services, binaries, branding or protocol.

## Implemented source changes

- New startup view: **Remote control** with side-by-side "Allow remote
  assistance" and "Reach another computer" cards on wide layouts, stacked
  on compact windows. This is an engineering readiness dashboard, not an
  active remote-session application.
- This computer: actual Windows computer name and local service status,
  explicit "Not provisioned" support identity and "Not issued" password.
  Optional Windows local screen-capture preflight (no image transmission).
- Partner address: bounded, private-LAN-only TCP connectivity test with
  meaningful success/failure, strict private IPv4:port validation, and
  honest identity/authorization limitations.
- Full sidebar: Remote control, Computers & contacts, Favorites,
  Recent checks and Diagnostics, plus group navigation.
- Computer library: retain transactional local add/edit/delete with
  confirmation, favorites, notes, search and groups. Home-screen buttons
  open the real library or Add Computer modal in one click.
- Recent checks: bounded (40) in-memory TCP check results, with clear
  action, explicitly *not* an authenticated remote-session history.
- New settings window: General, Account, Security, Remote control,
  Network, Advanced. Only actual local startup/theme preferences are
  editable. Nonexistent network, account or session settings are shown
  as unavailable, not editable no-ops.
- Updated AEGIS-specific navy/cyan identity treatment. No TeamViewer
  files or proprietary art imported. Product edition and MSI/NSIS separation
  remain intact.

## How to build on Windows

1. Extract the entire source ZIP into a fresh directory. Do not merge prior
   builds. Set its working directory to `AEGIS_Remote_Rust_M18_v3.6.0`.
2. Run `Run-UI-Quality.cmd`; it normalizes formatting in the engineering checkout and, if no Cargo.lock is present, prepares an
   unreviewed **development-only** lockfile, then runs UI/compiler/Clippy.
3. Run `Build-Installer.cmd` to build separate Full, Host and Quick Support
   engineering outputs. Do not select PackageOnly against older binaries.
4. Verify `aegis-remote.exe` shows `ENGINEERING M22` in its header. Do not
   use earlier installed build output when assessing the UI.
5. Inspect at 925x623, 1280x760, 1920x1080 and compact 700x560 windows
   with Windows DPI at 100%, 125% and 150%. Confirm no overlaps/clipping.

## Interactive acceptance (requires real Windows build)

- Remote control: two cards on wide viewport; stack on compact viewport;
  support identity is **not fabricated**; `Connect securely` disabled.
- Address probe: valid private IPv4:port produces success/failure in the
  banner and in Recent checks; public/non-IP addresses are rejected without
  attempting a network connection; consecutive tests do not overlap.
- Computer library: add, edit, favorite, group, search, confirm deletion,
  close/relaunch to validate persistence; corrupt library remains read-only.
- Settings: modify General options and Save; verify readback and Windows
  logon registration; Cancel must not persist draft changes. All six tabs
  remain readable without scrolling horizontally.
- Account, Security, Remote control, Network and Advanced show accurate
  status; do not enable phantom capabilities or create user passwords.
- Host / Quick Support remain distinct, with their own entry points,
  functionality boundaries and separate packaging.

## Release blockers

Native Rust compilation, UI screenshot review, and NSIS installation cannot
be executed in this generating environment. G2/G3/G4 remote desktop,
consented input, authentication, NAT/relay, browser session, true device ID
and password lifecycle, cloud contacts and chat/meetings remain unimplemented
in the shipped interfaces. Production release remains **NO-GO**. Passing
source checks or the Go signaling tests does not change that status.

## Dedicated build entry points

- `Build-Full.cmd` — compile and package the Full technician edition only.
- `Build-Host.cmd` — compile and package the Host edition only.
- `Build-QuickSupport.cmd` — build the portable support client only.
- `Build-Web.cmd` — independently build WASM/Web assets.
- `Build-Installer.cmd` — compile **all three distinct Windows edition artifacts** in one release-set directory (does not blend the binaries into a single installer).

Each managed edition uses the retained NSIS ownership checks. Use an independent
fresh source/output checkout for successive builds if a prior `dist` release set
already exists, as the current engineering publisher refuses to overwrite it.
