# AEGIS M71

**Read [the M71 pilot guide](docs/M71-PILOT.md) first.** Details include strict identity mode, backups, pilot tests and release limits.

**Start with [Hub installation and team accounts](docs/M71-TEAM.md).** Run `sudo ./setup.sh` from the extracted Linux kit to install the Hub, relay and web console together. For an existing M62–M70 account server, first protect the data and use `sudo ./setup.sh --upgrade`. Sign in with an AEGIS username and password. **Computers** lists your own systems. **Members** manages your own users. A company administrator also has **Clients** for separate client companies and their members.

**M71 country access** supports an IP2Location DB1 server-side import and a single designated operator. Preview, monitor and enforce a country allow or block list from **Computers → Country access**. Read [Country access](docs/M71-COUNTRY-ACCESS.md) before enabling it. Keep the complete state directory on backup and restore.

**M71 desktop** opens Computers inside Full. Search your Hub directory with Ctrl+F, choose an availability filter, check the ID in the detail pane and open a separate session. The partner field remains visible. Saved LAN contacts have a separate tab. Full and Host use the Windows notification area when closed. The team console adds a security view, a redesigned directory and a direct Partner ID field. The web desk supports all file types via drag and drop, plus reviewed text in both directions. Personal sessions deliver verified files automatically. One-time sessions prompt for each incoming file. The account desk accepts files up to 5,000,000,000 bytes and UTF-8 text up to 20,000,000 bytes. The account Hub filters requests and applies a ten-minute IP ban to repeated offenders. Active bans keep the original deadline across restarts. Upgrade the Hub, web assets and clients together. See [Windows and web access](docs/M71-ACCESS.md) before setting a personal password. Exit AEGIS from its tray menu before updating. The [verification report](M71-VERIFICATION.md) includes open Windows acceptance checks.

The Windows and Linux native kits contain the M71 binaries. The Assist and mobile sources are retained separately. M61 Assist and mobile packages do not acquire tenant sign-in through this update.

## Separate Assist workflow

AEGIS Assist connects a helper and a consenting user through a private hub. In M71, the desktop host can approve a single drag, navigation keys and locally reviewed typing. In a view-only session, two M71 peers can resume large transfers after pairing again. Two Assist browser desks can exchange PDF or image print previews. The mobile clients use the same touch workspace.

**For browser-based support** Run the Windows Assist installer or Linux Assist kit for the foreground host, reference hub, reporting and administrator console. Use the **/assist/** page. The separate native Windows Full, Host and Quick Support editions and the **/web/** technician application have different workflows. They do not inherit these new host controls. The Rust **serve-assist** listener embeds the updated browser assets.

**Release decision — evaluation only.** Version 3.6.0.72 includes the native Windows editions, Rust hubs and browser assets. The source also includes Assist and mobile projects. The Windows products were cross-compiled and packaged on Linux. They remain unsigned and need Windows runtime acceptance. AEGIS uses its own protocol and cannot connect to TeamViewer.

## Verify a clean extraction

From this directory use `pwsh -NoProfile -File ./Verify-Full-Product.ps1` with PowerShell 7 or `python -B tools/verify_m71.py` with Python 3.12. First compare the archive to the separate SHA-256 file. The internal checks establish consistency only. Publisher signing remains open.

Use a fresh directory for M71. Keep earlier extracts intact. The M59 verifier required an exact Rust-only manifest value even though the source includes Python Assist and browser JavaScript. Verify the original M59 extraction with `pwsh -NoProfile -File ./tools/Verify-AEGIS-M59.ps1 -Root /path/to/M59`. Leave its tracked files intact. Use this M71 tree for new builds.

## Try it on one computer

Use CPython 3.12 with pip and venv. The source launchers create a private environment and need a package index the first time. Tk is also needed for the desktop host. For Linux x64 with CPython 3.12, the separate offline kit includes the Python packages.

| Platform | Start the local hub and browser | Optional desktop host |
| --- | --- | --- |
| Windows offline Assist | Start menu → AEGIS Assist → Local practice | Desktop host |
| Windows source | Double-click Start-AEGIS.cmd | Start-Desktop-Host.cmd |
| Linux source | `bash start-aegis.sh` | `bash start-aegis.sh host` |
| Linux offline kit | `./aegis` | `./aegis host` |

Visit http://127.0.0.1:8765/assist/ if the browser does not open. Choose **Open second desk**. Enter the first desk’s ID on the second desk, leave **Request remote input** off and select **Connect**. Approve on the first desk. Compare all five fingerprint groups, then enter the single-use code on the second desk. Select **Choose what to share** on the first desk and choose a test window. End the session before closing either desk. Stop the hub with Ctrl+C.

Practice listens on loopback and gives each desk a temporary identity. It is only for an isolated computer you control. Never forward this port. For separate computers use the client certificate setup in the operations guide.

## Project map

- [Mobile clients](mobile/README.md) covers the Android evaluation APK, Swift project and system browser workflow.
- [Feature coverage](docs/M71-FEATURE-COVERAGE.md) distinguishes browser, desktop and hub functionality from outstanding work.
- [Operations and builds](docs/M71-OPERATIONS.md) covers the private hub, certificates, Windows NSIS packaging, Linux host, recovery and Rust build commands.
- [Native hub](docs/M71-HUB.md) covers Windows and Linux enrollment, browser roles and the Linux service rehearsal.
- [Verification and limitations](M71-VERIFICATION.md) lists test coverage and the remaining release work. [Decision record](M71_RELEASE_GATES.json) is machine-readable.
- [Assist](assist/) contains the runnable Python reference hub, foreground desktop host, locally served web application and tests.
- [Rust workspace](crates/) contains all 18 crates, including the optional Hub listener with the same web assets. The primary account deployment uses the Rust Hub and Windows native clients.
- [Source verification](tools/verify_m71.py) checks the package and reconstructs the M57 baseline in a temporary directory. Run `python -B tools/verify_m71.py` before editing files.

The older milestone documents, test reports, packaging instructions and workflows describe their own snapshots. Use this page and the M71 guide for this delivery.

## Earlier browser preview

These earlier M60 screenshots illustrate the Linux WebKitGTK test with temporary lab identities and a generated screen. The display names, support ID and connection values are test data.

![Host waiting for a remote support request](docs/m60/host.png)

![Technician workspace in dark mode](docs/m60/technician.png)

![Session tools beside the shared test surface](docs/m60/session.png)

The administrator console below runs on the certificate-based Python hub. An administrator can limit sessions, suspend devices and end active sessions for one tenant. This Chromium capture uses disposable identities.

![Administrator console](docs/m60/admin.png)
