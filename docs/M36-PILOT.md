# M67 Windows pilot

First review [Set up remote access](../docs/M67-ACCESS.md) for the native invitation and personal-password workflows. The following checks exercise attended sharing.

Use two authorized test PCs or disposable VMs with interactive console sessions. Take a clean snapshot first. Use an ordinary Windows account for sharing and elevate only the installer. The service runs as LocalService. Do not test on production endpoints or across an untrusted network. Do not bypass endpoint security to run unsigned files.

In the full Windows download, open **Verification/Windows-trial.html** in a browser to record the trial. Use **Export JSON** to save your progress. Choose **Resume trial** to preview and restore a saved report. The printed report includes all checks, even with a filter active. Save output outside the extracted package. Entries describe observed results only. Skipped or untested items remain open.

## Preflight

1. Compare the SHA-256 of the downloaded ZIP with the digest supplied separately. Extract it to a short local path private to your account. Open **Start-AEGIS.exe** as a standard user. All three hashes should pass. This checks the payloads only. Use **Test this PC** for an optional loopback test. No PowerShell is needed for these actions. In the complete download you can also run **Check-This-PC.cmd** from a normal account before installation. It needs PowerShell 7.2 or later under Program Files. Read any network or previous installation warnings. The default test starts the bundled portable client only for a synthetic loopback check. Stop if verification fails. Never disable execution policy or endpoint controls to continue.
2. On A, choose **Give help → Install Full**. On B, choose **Get help now → Open Quick Support**. For a later Host trial, select **Set up a host → Install Host** on a clean PC. An eligible PC can start an invitation automatically. Confirm there is no viewer before pairing. Stop sharing to change the source. Use Settings → Security in Full to control automatic access. Confirm that the diagnostics service and screen-sharing status are shown separately.
3. Use physical consoles or hypervisor consoles. The interactive capture guard refuses RDP, locked desktops and secure desktops. A suitable graphics driver with OpenGL support is required for the desktop UI.
4. Use M67 on both PCs. The installers and desktop applications show file version 3.6.0.67. Run **Test this PC** on each computer. Expect an encrypted round trip with synthetic pixels, no permission prompt for an invitation and no remote access. Close private windows. On B, choose **Run local capture test** in Quick Support or **Test local screen capture** in Full or Host diagnostics to check the monitor separately.
5. For the repeatable local check below, run PowerShell 7 from the extracted package root on the portable PC. The same flag works on installed aegis-remote.exe and aegis-host.exe. It needs no elevation. A successful test exits with code 0. Code 5 means the local test failed.

~~~powershell
$exe = Resolve-Path '.\Windows\QuickSupport\AEGISQuickSupport-3.6.0.exe'
$test = Start-Process -FilePath $exe.Path -ArgumentList '--check-transport' -PassThru
if (-not $test.WaitForExit(30000)) { throw 'Local transport check timed out.' }
if ($test.ExitCode -ne 0) { throw "Local transport check failed with exit $($test.ExitCode)" }
Write-Host 'Local transport passed'
~~~

## Optional check report

Double-click **Check-This-PC.cmd** on each computer in the complete download. Answer **Y** at the end to save a uniquely named AEGIS-M67-Check JSON file in your Windows profile folder. Press Enter to skip saving. Use **Load PC report** on the corresponding card in the worksheet. Check the time and result before confirming. The reports omit device identifiers, so you must identify the correct PC. A matching check time cannot be assigned to both PCs.

A failed local check stays visible until corrected or removed. Verification alone only checks files. Neither operation marks a live test as passed. Keep the two reports and the combined export outside the verified folder. Choose **Export JSON** again after changes and confirm the download succeeded. Imports accept M67 reports up to 64 KiB. Files are unsigned. Use only your own test records. An import replaces current results only after confirmation.

The optional PowerShell check writes no report by default. From the extracted package root in PowerShell 7.2 or later, choose a new file outside that folder to record results. A previous report is never replaced. Use an ordinary folder without links.

~~~powershell
$report = Join-Path $env:TEMP ("AEGIS-check-" + [guid]::NewGuid().ToString('N') + ".json")
.\Check-This-PC.ps1 -ReportPath $report
Get-Content -LiteralPath $report
~~~

For package integrity alone run `.\Check-This-PC.ps1 -VerifyOnly`. It checks both the external and the zipped Quick Support executables against each other. A verification-only report leaves machine and local transport checks at NOT_RUN. A private address is a hint, not proof that the other PC is reachable. The JSON omits usernames, adapter names, IP addresses, screen contents, keys and pairing codes. Real screen and two-PC trials always need separate evidence.

## Guided Windows checks for M67

On the sharing computer, open **Verification/Display-check.html** in a local browser. Use **Full screen** if appropriate. Keep other windows private. This page is a test pattern and cannot observe the other PC. Use the [manual worksheet](../Verification/Windows-trial.html) in the packaged edition. For the source ZIP open M67-SCREEN.html and M67-TRIAL.html in the docs folder.

| Trial | Expected result |
| --- | --- |
| Save two test PCs in Full. On Direct LAN, try an exact name, a group and a partial private address. Try an unrelated note. | Up to three matching devices appear. Notes are excluded. Selecting one fills the address only. No connection begins without an explicit action. |
| Use a temporary ID grouped in fours with spaces. Choose Change invitation during verification. | The old host, code and approval clear. Compare the new fingerprint over a trusted call. Confirm that a badly formatted code cannot start an attempt. |
| Share just inside the teal frame. Start the corner test with a local click on the sharing PC. | Both markers agree in number and shape. No orange outside label enters the selected area. If the window moves, stop and repeat with a fresh invitation. |
| Keep other pixels still. On the helper, open Session details. Then request Refresh picture. | M67 shows Multiple regions. The grouped count should rise for separated edits, with unchanged updates between them. Refresh increments Full images without re-pairing. Try the same on a compact window. Other animation or dense changes can cause a single-image fallback. |
| Give separate, explicit browser approval and open the browser tab from Full. | Verify both corners and the Refresh action. Zoom and pan. The tab must clear on pause or withdrawal. Closing the tab must leave Full connected. |
| Run a separate invitation with approved pointer clicks on the entire primary display in Host or Full. Use a test PC only. | Click each crosshair with corner animation stopped. The page identifies the target, button and offset in browser pixels. A press held across a picture change must not click. Confirm view-only never accepts a click. |
| Copy the live summary, end the session, check Last session and choose Clear. | Confirm only route, times and image counts appear. No endpoint labels, addresses, fingerprint, code, filenames, text or images should appear. Repeat without clearing to confirm the summary disappears after five minutes. |
| Repeat using an older client on an isolated test network. | M30 through M33 should keep single-region delivery. Check the first frame, pause behavior and recovery. No new permissions should appear. |

## M67 checks on Windows

These are acceptance steps for two test operators. The automated build used synthetic desktops on Linux. Keep the first trial on a trusted network without a Hub. Test the Hub separately after the direct trial.

| Trial | Expected result |
| --- | --- |
| Place different test cards on a primary and extended display. Place the second display to the left of the primary, then repeat above it. Include two monitors of equal size. | Display cards show the correct sizes. Click each and choose **Preview display…**. Confirm the selected test card appears. No invitation starts. |
| Select the second display and **Run local capture test**. Then select **Area only**, preview, drag a small box and repeat the local test. | Confirm three updates complete and dimensions match the selected display or exact area. Repeat on the primary. Close private windows before testing. No screen image should be saved. |
| Select an extended monitor in Host or Full. Toggle between monitors and modes. Refresh after unplugging the chosen monitor. | An entire primary can allow optional clicks. An extended display and every cropped area are view-only. After a missing choice, sharing stays unavailable until a valid one is chosen. Permission never carries over. |
| Pair a view-only session for each monitor. Change the selected monitor's origin, scale or rotation. Repeat when it is unplugged, reattached and changed to primary. | A detected change stops delivery. The viewer must never switch to another display. Use a fresh invitation after a change and test the new selection before connecting. |
| Start an invitation in Quick Support. Compare fingerprints before choosing **Show code**. Click another window, then repeat after returning. | No code appears by default. It hides when focus leaves or in at most 30 seconds. Showing it again never extends the original two-minute deadline. Claiming it clears the local secret. |
| In Full choose **Copy setup instructions** on an idle Direct LAN screen. Paste into a local blank document. | Only general instructions appear. No clipboard read or message delivery occurs. |
| On Full zoom in and out, use Actual size, drag and scroll. Move through the map and toggle it off. Repeat with Pan on during a separately approved pointer session. | The map is local. No drag, map selection or Pan click sends a click. With Pan off, deliberate clicks in the picture reach the correct pixel. Test with mixed DPI and a narrow window. |
| Hide the picture in Full while the browser is viewing. Show again. Test Escape in a window and in full screen. | The desktop picture clears and the browser session ends. The native call stays connected. Restoring the picture waits for a new update. Escape first exits full screen. Hiding just the browser tab leaves Full visible. |
| In a permitted browser tab, choose Actual size, zoom to 125%, enable Pan, drag and release, disable Pan and click a test target. | Verify the drag does not control the remote desktop. Only the subsequent deliberate click reaches the target. Verify Fit and dismissal on inactivity. |
| Use a five-minute attended test with Windows Task Manager showing GDI objects, CPU and memory. Repeat twice, alternating area and full screen. | Record baseline, peak and after-disconnect counts. Investigate a growing GDI handle count or sustained memory increase before deployment. Use actual observations for CPU, latency and monitor accuracy. |

## Start screen and display checks

Record the Windows version, display scale, graphics driver, endpoint policy and result of each trial. Keep screenshots free of real data and codes. Use a fresh, complete extraction for each installation.

| Trial | Expected result |
| --- | --- |
| Open the launcher in a private local path with spaces. Check all roles at 100%, 150% and 200% scaling. Use Tab and Enter. | The correct program and steps appear, with a scrollable layout in small windows. Only the chosen action launches. |
| In a disposable duplicate, remove Quick Support before opening the launcher. Restore from the verified ZIP and use **Check again**. | All launch actions stay unavailable until all three programs match. No program starts during verification. |
| After a successful check, move the selected EXE aside in the duplicate, then try the corresponding action. | The second check refuses it. Restore the original before checking again. |
| Cancel a Full installation prompt. Then try **Check again** and **Test this PC**. | No elevated application remains. The launcher stays usable. Check Windows policy if a program cannot start. |
| On the sharing PC, choose **Area only → Preview and choose area…**. Try Escape, Cancel, Reset and a tiny selection. Leave the preview open for 60 seconds. | No listener starts from the preview. Invalid or expired selections cannot start an area invitation. A confirmed, unused selection expires after 120 seconds. |
| Place one test pattern inside the selection and a differently colored border just outside. Drag both ways, including at fractional scaling. Choose **Use this area**, confirm consent, then **Share selected area**. | Both desktop and approved browser view should show the inside only. Verify all four boundaries. Pointer rights must stay off. Moving another window into the rectangle makes its contents visible. |
| Change primary monitor, rotation, scale or resolution between choice and sharing, then during a new area session. Try lock, stop and resume separately. | A detected layout change blocks the old rectangle or ends the stream. It never widens to the entire display. Confirm the next invitation requires a new choice. |
| Leave a LAN lookup open for 90 seconds. Then repeat after changing the target. | Confirmation, code and discovered identity clear. An expired invitation cannot be reused. Confirm new discovery entries omit addresses and temporary IDs. |
| Keep the image still in a view-only session. Then move the test window. | Requests slow while idle and recover after the next change. Compare recent median and P95 in a wide viewer. Measure actual CPU and traffic on both PCs. |
| Hide the browser picture with the button and Escape. Switch tabs. Stay hidden for more than 12 seconds. | A hidden canvas is blank. Show restores a recent image only while approved. After expiry use Full to request another tab. The native connection continues. |
| Close a session during chat and again during a file handoff. | No late packet restores chat or pending file state. The next call starts clean. |

## M67 session checks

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
| Pair M67 with M30, M31, M32 and M33 in each direction on an isolated subnet | Expect images and chat. Browser and file features need M31 or later on both ends. Test area selection on M67. |

If the browser fails to open, verify that permission is still enabled, close any old tab from Full and reopen with a fresh link on the helper PC. A tab must attach within 30 seconds. Background throttling or a 12-second loss of contact can expire access. Use the native viewer if local browser policy blocks loopback. Never forward the link. The Web folder and the Hub dashboard cannot start a browser session.

File offers are limited to 1 byte through 2 MiB. Choose simple names up to 96 characters including one .txt, .log or .png extension. Use a regular local fixed drive folder without links. Text must be UTF-8. PNG headers and end markers are checked, with at most 8192 pixels per side and 16,777,216 pixels total. These checks do not scan content. Save only expected files. Save before resuming or disconnecting. Pausing withdraws pointer permission for the rest of the session.

## Acceptance matrix

| Test | Expected result |
| --- | --- |
| Decline consent in Quick Support | The sharing button stays disabled. There is no permanent service or startup task. |
| Start an unused invitation, wait ten minutes | Invitation is retired. A fresh one has a new code and identity. |
| Change a target while lookup is in progress | The previous response cannot replace the new target. The previous code and approval clear. |
| Test a bad code using a disposable invitation | Authentication fails. No pixels or input are exchanged. Start a fresh invitation. |
| Pair by temporary ID and then by private IP | The two matching fingerprints must be independently confirmed. Both routes respect the selected scope. |
| View-only trial | The helper sees a harmless test window. Clicks have no effect. Close Full or Host and verify the main window hides while the session stays active. Restore from the tray. Closing Quick Support ends its session. |
| Replace the portable app on B with Host and allow pointer clicks | Reconfirm consent. Left and right clicks work only on current frames. Check 100%, 125% and 150% scaling and a second monitor. |
| Resize or lock B, show UAC, remove the network and press STOP in separate trials | Stale input is rejected. Lock and STOP end access. No new session starts without another invitation. Record actual stop latency. |
| Send a short message on each side, then a 240-character line | Messages display as plain text. No URL opens. Empty messages cannot be sent. On disconnect the chat disappears. |
| Pause from B during pointer sharing | The helper sees the pause screen and no new pixels. Chat continues. Resume sends a fresh image with no pointer permission. Only a new invitation may restore clicks. |
| Remove pointer access without pausing | B continues sharing. Clicks are blocked for the rest of the session. During a separate pointer-enabled test the helper cannot click AEGIS controls on B. |
| Hold a static window, change one line, then maximize and resize it | Verify unchanged and patch counters, correct colors, complete redraw and no stale regions. Compare Fit and Actual size. Toggle Save data and full screen. Escape exits full screen. |
| Interrupt networking during a large update, pause and stop from B in separate runs | Record stop latency. Expect a clean end or recovery without a stale click. Previously sent frames cannot be recalled. |
| Minimize the viewer and restore it | Screen updates recover without a growing backlog. A frame older than 1.1 seconds cannot send a GUI click. |
| Managed enrollment | Test denied approval, wrong role, certificate mismatch and revoke. The session closes at both ends. Test a session lasting past the two-minute invitation cutoff. |
| Pause before minute five and resume after minute six | No new image appears while paused. Resume produces a fresh picture and permits viewing only. |
| Reserve local port 34918 with a benign test listener on a fresh disposable VM before setup | Setup reports failure. Verify rollback of the service, Windows startup value, shortcuts and owned files. No existing application or listener should be removed. Record anything left behind. |
| Reopen and uninstall | Confirm that the service and tray settings match preferences. Close the client and exit the tray, uninstall, then check service, shortcut and startup removal. Preserve any user profile data deliberately. |

Record the version, binary hash, Windows build, GPU, screen size, DPI, network route and pass or fail for each trial. Omit pairing codes, private keys and unrelated screen contents. Do not count a successful service probe as a remote desktop pass.

## When a connection fails

- **No invitation found**. A temporary ID normally requires broadcast reachability on the same subnet. Try the private IPv4 address instead. On a multi-NIC host, expand Network adapter and enter the private IP of the sharing interface. Verify that the invitation is open.
- **Network policy**. Foreground sessions use signed UDP discovery and an interactive TCP listener selected from 34920–34927. The installer makes no firewall changes. Use only the approved application, private interface and authorized subnet. Never expose these ports publicly. The diagnostic endpoint stays on 127.0.0.1:34918.
- **Wrong fingerprint or expired code**. Stop. Start a fresh invitation and use a trusted voice call. Saved names and addresses do not establish identity.
- **No picture**. Check the chosen display and run the local capture test for that selection. Use Refresh after display changes. Return to an unlocked normal console. Try a conventional 1080p display to isolate GPU, DPI or capture-limit issues.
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

## Independent Web Client acceptance

The earlier Browser view checks exercise the desktop companion. For the Hub-hosted Web Client use the matching M67 server, the technician certificate in a managed browser and a Windows M67 Host or Full invitation. Record evidence on authorized test systems with synthetic content. Keep private IDs, certificates and one-time codes out of reports.

| Action | Required result |
| --- | --- |
| Visit /web/ with no credential, a host credential, then a technician credential | Only the enrolled technician reaches the workspace. Verify the exact origin and account. |
| Compare technician key, selected host, access and all five fingerprint groups | Only the intended approval and code establish the session. Decline or mismatch ends the attempt. |
| Try the primary desktop and a separate area selection | Check corner marks and scaling. The area stays view-only. |
| Test zoom, right-click, pause, hidden tab and foreground restore | A stale image is blank. Dragging never clicks. Restoring the tab requires a full frame. Resume after pause stays view-only. |
| Stop from each end, then disconnect the network | Check clearance of pixels and chat. No silent reconnect, replay or permission restoration. |
| Restart the server and exercise a disabled test technician | Old approvals stay revoked, new requests need new consent and the disabled identity is refused. |
| Repeat over the intended WAN and after a service reboot | Record CPU, memory, throughput, display delay, errors and recovery. Do not treat local test timings as an SLA. |

## Owner-authorized access and endurance

Use the access guide included in this package. Record the Windows build, display layout, route, operator role and test result. Never record private keys, codes or screen contents.

| Test | Expected result |
| --- | --- |
| Start a newly installed Host and then restart Windows | No unattended grant is active. The local service alone cannot share. |
| Enroll one Host and two separate technicians | Only the authorized technician sees the preauthorized host online. The second technician cannot join with a copied access key. |
| Grant viewing only, try a click request, then connect from both clients separately | The Hub rejects elevation. Both the Web Client and Full can view. An incorrect key never reveals a frame. |
| Disconnect remotely and visit again | A fresh handshake succeeds without a local prompt. No second simultaneous session can take over. |
| Repeat with approved clicks on a disposable desktop | Clicks require a fresh frame. Pause, resume and verify clicks remain off for this connection. |
| Press STOP during a session, disable while idle and test a replaced key | The old key fails after each revocation. The new key only works with the permitted certificate. |
| Minimize Host, lock Windows, wait and unlock | The old grant cannot be reused. Repeat with a primary monitor change and after exiting Host. |
| Stay active across 5 and 30 minutes, then run a full shift with changes and pauses | Confirm elapsed time continues, chat and new images arrive and resources remain acceptable. Record latency, reconnects, memory, GDI handles and actual interface byte counts. |
| Drop the network and restart the Hub independently | The session ends. Reconnection requires a new request and handshake. Check the audit history. |
