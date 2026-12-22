# M31 Windows pilot

Use two authorized test PCs or disposable VMs with interactive console sessions. Take a clean snapshot first. Use an ordinary Windows account for sharing and elevate only the installer. The service runs as LocalService. Do not test on production endpoints or across an untrusted network. Do not bypass endpoint security to run unsigned files.

## Preflight

1. Compare the SHA-256 of the downloaded ZIP with the digest supplied separately. Extract it to a short path. In the clean extraction run **Check-This-PC.cmd** from a normal account before installation. It needs PowerShell 7.2 or later under Program Files. Read any network or previous installation warnings. The default test starts the bundled portable client only for a synthetic loopback check. Stop if verification fails. Never disable execution policy or endpoint controls to continue.
2. On A, install Full. On B, run Quick Support. Neither app should start sharing automatically. Use Settings → Security in Full to allow attended access. Confirm that the diagnostics service and screen-sharing status are shown separately.
3. Use physical consoles or hypervisor consoles. The interactive capture guard refuses RDP, locked desktops and secure desktops. A suitable graphics driver with OpenGL support is required for the desktop UI.
4. Use M31 on both PCs. The installers and desktop applications show file version 3.6.0.31. Run **Test this PC** on each computer. Expect an encrypted round trip with synthetic pixels, no permission prompt for an invitation and no remote access. Close private windows. On B, choose **Run local capture test** in Quick Support or **Test local screen capture** in Full or Host diagnostics to check the monitor separately.
5. For the repeatable local check below, run PowerShell 7 from the extracted package root on the portable PC. The same flag works on installed aegis-remote.exe and aegis-host.exe. It needs no elevation. A successful test exits with code 0. Code 5 means the local test failed.

~~~powershell
$exe = Resolve-Path '.\Windows\QuickSupport\AEGISQuickSupport-3.6.0.exe'
$test = Start-Process -FilePath $exe.Path -ArgumentList '--check-transport' -PassThru
if (-not $test.WaitForExit(30000)) { throw 'Local transport check timed out.' }
if ($test.ExitCode -ne 0) { throw "Local transport check failed with exit $($test.ExitCode)" }
Write-Host 'Local transport passed'
~~~

## Optional check report

The launcher writes no report by default. From the extracted package root in PowerShell 7.2 or later, choose a new file outside that folder to record results. A previous report is never replaced. Use an ordinary folder without links.

~~~powershell
$report = Join-Path $env:TEMP ("AEGIS-check-" + [guid]::NewGuid().ToString('N') + ".json")
.\Check-This-PC.ps1 -ReportPath $report
Get-Content -LiteralPath $report
~~~

For package integrity alone run `.\Check-This-PC.ps1 -VerifyOnly`. It checks both the external and the zipped Quick Support executables against each other. A verification-only report leaves machine and local transport checks at NOT_RUN. A private address is a hint, not proof that the other PC is reachable. The JSON omits usernames, adapter names, IP addresses, screen contents, keys and pairing codes. Real screen and two-PC trials always need separate evidence.

## M31 session checks

Use harmless sample data and a test browser profile. Repeat with the optional Hub on a separate trial. Keep one operator at each console. Restart the pairing flow whenever a new permission is needed.

| Trial | Expected result |
| --- | --- |
| Start a view-only session in Full without enabling browser access | Browser view is disabled until the sharing PC opts in. |
| Enable **Allow browser view on helper PC**, choose **Browser view** in Full | A tab on the helper PC shows the same image. Check Fit, Actual size and full screen. View-only clicks are ignored. A reload cannot reuse the launch link. |
| Retry with Host or Full granting pointer access | Left and right clicks apply only to the current image. Withdraw permission, pause and stop in separate calls. Stale and paused images clear. After **End browser tab**, the approved native session can continue. |
| Use **Copy text** on an incoming chat message | The local clipboard changes only on request. Clear any test text from clipboard history after the trial. |
| Try **Files** before pausing, then pause and offer a small UTF-8 log | No data moves before acceptance. Verify the offered name and size. Decline, retry, choose **Accept into memory** and then **Save a copy…**. Compare Get-FileHash results on both PCs. |
| Exchange a text file and PNG in opposite directions at different times | Each copy requires separate consent. Try an existing output name, a changed extension, an empty file, an oversized file and a linked folder. No existing file should change. |
| Resume while an offer or picker is open, then immediately pause again | No prior offer, stale selection or unsaved buffer should be available. Clear a completed transfer before trying another. Confirm the host must grant browser access again. |
| Pair M31 with M30 on an isolated test subnet in both directions | Expect images and chat. File handoff and the companion tab require M31 at both ends. |

If the browser fails to open, verify that permission is still enabled, close any old tab from Full and reopen with a fresh link on the helper PC. A tab must attach within 30 seconds. Background throttling or a 12-second loss of contact can expire access. Use the native viewer if local browser policy blocks loopback. Never forward the link. The Web folder and the Hub dashboard cannot start a browser session.

File offers are limited to 1 byte through 2 MiB. Choose simple names up to 96 characters including one .txt, .log or .png extension. Use a regular local fixed drive folder without links. Text must be UTF-8. PNG headers and end markers are checked, with at most 8192 pixels per side and 16,777,216 pixels total. These checks do not scan content. Save only expected files. Save before resuming or disconnecting. Pausing withdraws pointer permission for the rest of the session.

## Acceptance matrix

| Test | Expected result |
| --- | --- |
| Decline consent in Quick Support | The sharing button stays disabled. There is no permanent service or startup task. |
| Start sharing, wait two minutes | Invitation is retired. A fresh one has a new code and identity. |
| Change a target while lookup is in progress | The previous response cannot replace the new target. The previous code and approval clear. |
| Test a bad code using a disposable invitation | Authentication fails. No pixels or input are exchanged. Start a fresh invitation. |
| Pair by temporary ID and then by private IP | The two matching fingerprints must be independently confirmed. Both routes display the primary screen. |
| View-only trial | The helper sees a harmless test window. Clicks have no effect. No background session survives closure. |
| Replace the portable app on B with Host and allow pointer clicks | Reconfirm consent. Left and right clicks work only on current frames. Check 100%, 125% and 150% scaling and a second monitor. |
| Resize or lock B, show UAC, remove the network and press STOP in separate trials | Stale input is rejected. Lock and STOP end access. No new session starts without another invitation. Record actual stop latency. |
| Send a short message on each side, then a 240-character line | Messages display as plain text. No URL opens. Empty messages cannot be sent. On disconnect the chat disappears. |
| Pause from B during pointer sharing | The helper sees the pause screen and no new pixels. Chat continues. Resume sends a fresh image with no pointer permission. Only a new invitation may restore clicks. |
| Remove pointer access without pausing | B continues sharing. Clicks are blocked for the rest of the session. During a separate pointer-enabled test the helper cannot click AEGIS controls on B. |
| Hold a static window, change one line, then maximize and resize it | Verify unchanged and patch counters, correct colors, complete redraw and no stale regions. Compare Fit and Actual size. Toggle Save data and full screen. Escape exits full screen. |
| Interrupt networking during a large update, pause and stop from B in separate runs | Record stop latency. Expect a clean end or recovery without a stale click. Previously sent frames cannot be recalled. |
| Minimize the viewer and restore it | Screen updates recover without a growing backlog. A frame older than 1.1 seconds cannot send a GUI click. |
| Managed enrollment | Test denied approval, wrong role, certificate mismatch and revoke. The session closes at both ends. Test a session lasting past the two-minute invitation cutoff. |
| Stay paused across the five-minute session cutoff | No new frames appear. A new invitation is required to reconnect. |
| Reserve local port 34918 with a benign test listener on a fresh disposable VM before setup | Setup reports failure. Verify rollback of the service, Windows startup value, shortcuts and owned files. No existing application or listener should be removed. Record anything left behind. |
| Reopen and uninstall | Confirm that the service and tray settings match preferences. Close the client and exit the tray, uninstall, then check service, shortcut and startup removal. Preserve any user profile data deliberately. |

Record the version, binary hash, Windows build, GPU, screen size, DPI, network route and pass or fail for each trial. Omit pairing codes, private keys and unrelated screen contents. Do not count a successful service probe as a remote desktop pass.

## When a connection fails

- **No invitation found**. A temporary ID normally requires broadcast reachability on the same subnet. Try the private IPv4 address instead. On a multi-NIC host, expand Network adapter and enter the private IP of the sharing interface. Verify that the invitation is open.
- **Network policy**. Foreground sessions use signed UDP discovery and an interactive TCP listener selected from 34920–34927. The installer makes no firewall changes. Use only the approved application, private interface and authorized subnet. Never expose these ports publicly. The diagnostic endpoint stays on 127.0.0.1:34918.
- **Wrong fingerprint or expired code**. Stop. Start a fresh invitation and use a trusted voice call. Saved names and addresses do not establish identity.
- **No picture**. Check the primary monitor and local capture test. Return to an unlocked normal console. Try a conventional 1080p display to isolate GPU, DPI or capture-limit issues.
- **Existing installation**. Full and Host share one service name. Use Windows Installed apps to remove the old edition before switching. Do not delete ownership markers to force an overwrite.
- **Signing**. An organization that requires a trusted publisher should build, review and sign through its approved process. This package has no publisher signature.

## Optional automated checks

The existing NSIS smoke test installs and removes the selected edition. Use an elevated PowerShell 7 shell only on a clean disposable Windows VM with no existing AEGIS installation. Run from the Windows package root. Use separate snapshots for each test.

~~~powershell
.\Source\installer\Test-NSIS-OnWindows.ps1 -InstallerPath .\Windows\Full\AEGISFull-3.6.0-Engineering-Setup.exe -Edition Full -ConfirmDisposableVm
.\Source\installer\Test-NSIS-OnWindows.ps1 -InstallerPath .\Windows\Host\AEGISHost-3.6.0-Engineering-Setup.exe -Edition Host -ConfirmDisposableVm
.\Source\installer\Test-M21-PortableQuickSupport.ps1 -PortableExe .\Windows\QuickSupport\AEGISQuickSupport-3.6.0.exe -ConfirmDisposableVm
~~~

The scripts record local transport separately from the installation or portable launch. The portable check launches and closes Quick Support and verifies the absence of managed installation state. Real screen and input tests still require the two operators.
