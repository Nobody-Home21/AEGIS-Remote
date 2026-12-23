# AEGIS M67 • Set up remote access

**Windows x64 evaluation | December 22, 2026**

Use **Full** on the Windows helper PC. Use **Full** or **Host** on the receiving PC. Quick Support offers a portable attended invitation. Its portable ID is separate from the Hub account directory.

## Sign in with an account

Install the [combined Linux Hub and console](M67-TEAM.md). On Windows open **Full → Settings → Account** or **Host overview → Managed Hub**. Enter the Hub address, AEGIS username, password and computer name. Choose **Sign in and link this PC**. AEGIS resolves the company automatically. Use `username@company` if necessary. Open **Computers** in the web console or **Computers → Hub directory** in Full.

## Receive and provide support

Full and Host start a receiver on a usable, unlocked Windows desktop with a private IPv4 address. When automatic personal access is enabled and a password exists, the receiver uses that password. Otherwise a fresh invitation supplies a LAN ID and a one-time code. Full and Host can accept Hub requests when linked. The separate portable Quick Support edition offers a local attended invitation and exits when closed.

- In Full, use the **Partner ID** bar above the workspace. Pick **Hub** for a permanent 16-digit ID or **LAN** for a private address or local ID. **Connect** opens a dedicated viewer. **Computers** opens the directory in the main workspace. Search by name or ID, switch between all and ready machines, then select the PC to check its ID, availability and access options. Select Connect or double-click a ready computer. During an active incoming session the directory opens separately to preserve local controls. **Saved contacts** contains private LAN entries. Complete the credential and fingerprint steps in the new window. Repeat for up to eight viewer windows per Full instance. Only one incoming session can reserve a PC at once.
- Use **×** on Full or Host to hide the main window. With a working tray there is no small window or main taskbar button. Incoming access and established sessions continue. Independent Full viewers stay open. Closing a viewer ends that connection. Minimize remains a separate action.
- Check the notification area, including hidden icons. Click the AEGIS icon to restore the window. Right-click for **Open AEGIS Remote**, **Computers & contacts** in Full, **Personal access**, **Settings**, **Diagnostics**, status and exit controls. Stop sharing before changing protected access settings. Amber indicates an incoming request and red indicates an active share. Open the app to review a request. Hiding the app never grants approval.
- If the tray cannot be established or goes away, AEGIS keeps or restores a visible way to stop access. Check the tray after signing in to Windows or restarting Explorer.
- **Stop incoming sharing** in the tray stops incoming access for this run. **Exit AEGIS** closes the desktop app and its support windows. The separate diagnostics service does not take over desktop access. Use **Settings → Security** to disable automatic sharing persistently. Use `--no-share` for a single launch with no automatic receiver. Windows sign-out, shutdown and termination can stop the app.
- On lock, the current session ends. With automatic access enabled a new receiver can start after unlock. It needs a fresh proof. Pausing or removing input access can require local reactivation. A 24-hour personal permit is renewed as a fresh receiver. After five failed password attempts automatic renewal waits 15 minutes.

## Web control

Open **Computers**, select a ready PC and choose **Connect**. You can also open `/web/` and enter the partner’s exact ID. Control is selected for eligible attended requests. The owner must choose **Allow mouse and keyboard** on the full primary display. Choose **View only** for a restricted session. Compare the fingerprint over a trusted call. Use **Show code** or **Copy code**. The code is valid for one attempt within ten minutes. Concealing it after 30 seconds or losing focus does not expire it. Clear any clipboard history after sharing it.

Click the remote display to focus it. The normal arrow cursor, left and right clicks, wheel and a left drag on release are supported. Text, Enter, Backspace, Tab, Delete, arrows, Home, End and Page Up/Down work on eligible desktops. Use **Pan** to stop sending input. **Esc** hides the picture. The viewer drops pending actions on lost focus, display size change or stale imagery. OS shortcuts and interaction with AEGIS approval windows are restricted. A locked desktop, UAC or an elevated target can block input. A legacy managed device key can grant clicks only.

## Files & clipboard

Use the M67 web desk with a matching M67 Full or Host receiver and Hub. Pair an attended or personal session. The old preapproved managed-key route does not offer this channel. Keep the person at the receiving computer available for each handoff.

1. Drop **one file** onto the connected web display or open **Files & clipboard** to choose it. In the other direction use **Choose a file to offer** on the PC. The receiver checks the name and size and accepts or declines. Small files travel in encrypted 32 KiB chunks. Save the verified copy or discard it. Above 16 MiB the sender checks the contents before making the offer. Select a new destination to accept. Matching M67 peers negotiate 768 KiB blocks. The legacy stream uses 128 KiB blocks. The receiver checks each block in sequence and verifies the final digest before publishing. A large browser download requires a secure context and a browser with a save picker such as current desktop Chrome or Edge. A large Windows download requires a local destination supporting hard links, such as NTFS. Use a private folder with sufficient free space. Check for leftover .aegis-*.part files after a crash. Closing the session discards pending transfers. An interrupted transfer must start again.
2. Use a file from 1 byte through **5 GB** (5,000,000,000 bytes). Supported extensions are `.txt`, `.log`, `.png`, `.jpg`, `.jpeg` and `.pdf`. Use UTF-8 for text and logs. Keep the filename within 96 ASCII characters, with one dot before the extension. Use letters, digits, spaces, parentheses, hyphens and underscores in the base name. Avoid Windows device names. SHA-256 confirms the received bytes. Inspect files before opening them.
3. To share plain text, paste into the clipboard panel, review it and select **Send text**. The recipient explicitly copies or dismisses it. Limit each item to **20 MB** of UTF-8 text (20,000,000 bytes). Large pastes show a preview. Editing the preview replaces the pending text. When the browser denies clipboard permission use manual paste or select and copy the text. Avoid secrets. Clear local clipboard history as appropriate. There is no background synchronization.

The separate Assist workflow has [its own transfer rules](M67-OPERATIONS.md). Its large resumable transfers do not apply to this web desk.

## Use a personal password with or without the Hub

1. Stop sharing on the receiving PC. Open **Settings → Advanced**. Choose **Keep personal access available while AEGIS runs**. Enable **Allow mouse control and web typing** if the password should authorize input. Personal passwords are view-only until the owner grants input. Saved opt-outs are preserved during an upgrade.
2. For access through the Hub, enable **Allow my Hub technicians to connect using this PC’s personal password**. The computer must be linked. Keep this unchecked for local password use only. Attended Hub invitations are controlled separately.
3. Set and repeat a unique 15–128 character passphrase with at least five distinct characters. Select **Save password and preferences**. Keep the password separate from the Windows and Hub passwords. To change it, first stop the receiver. Replacing it rotates the personal ID and fingerprint.
4. Through the Hub, choose the computer and **Use personal password**. Compare its saved fingerprint before entering the device password. For direct LAN access, enter the personal ID or private IP in Full and verify the same fingerprint. The password proof is checked by the endpoint.
5. For a different helper, select **Ask for a one-time code instead** when available. The owner selects **Prepare one-time code** and explicitly approves after checking the request. The new invitation replaces the waiting password receiver for that attempt. Normal automatic access returns when the invitation ends. The owner can also select **Switch to a one-time invitation** locally.
6. To block outside requests, clear **Accept attended requests by exact ID from other companies on this Hub** and save. An exact ID alone never approves a viewer. External requests require a signed-in technician on this Hub, the host's affirmative decision, the one-time code and the matching endpoint identity. The caller never receives a directory of another company’s computers.

### Optional Windows setup file

For an installation on a fresh profile, run the following from the Windows kit as the same Windows user who will run AEGIS. The secure prompts create a Windows DPAPI file for that user and PC. Use a private folder. No plaintext password goes in the command. This flow requires the same identity through elevation. For installations under SYSTEM or another administrator, provision through Advanced as the intended user instead.

```powershell
$profileFile = Join-Path $env:LOCALAPPDATA 'AEGIS-personal.setup'
.\New-PersonalSetup.ps1 -Path $profileFile
$installer = Resolve-Path '.\Windows\Host\AEGISHost-3.6.0-Engineering-Setup.exe'
$arguments = '/S /PERSONALFILE="' + $profileFile + '" /HUBPASSWORD=1'
$process = Start-Process -FilePath $installer.Path -ArgumentList $arguments -Wait -PassThru
if ($process.ExitCode -ne 0) { throw 'Check the installed app and personal access settings.' }
Remove-Item -LiteralPath $profileFile
```

Use `Windows\Full\AEGISFull-3.6.0-Engineering-Setup.exe` for Full. Omit `/HUBPASSWORD=1` for LAN-only access. The option enables the Hub route only after sign-in. It does not enroll the machine or set a company password. Setup refuses to overwrite a personal profile. If setup reports a problem, check the installed program and Advanced settings, then delete any remaining setup file.

## Alternative for a certificate-based Hub

Use this section only with the separate invitation listener. In the client choose **Use an invitation file instead**.

1. Ask IT for your own `.aegis` invitation. Save it on this PC. Obtain the 16-character activation code separately, for example by calling your usual IT number. The invitation expires 24 hours after issuance.
2. In Full, open **Remote control → Join your Hub**. In Host, open **Host overview → Managed Hub**. Choose **Open invitation (.aegis)**. If you already have an enrolled identity, use **Reload enrolled Hub identity**.
3. Enter the activation code and choose **Review invitation**. Before continuing, confirm the exact HTTPS address, organization, role and device name with IT. Cancel if anything differs.
4. Check the confirmation box, then select **Join Hub**. Wait for identity verification. No manual certificate import is needed. Remove the invitation and code from your downloads after success.
5. For an attended session, enable **Settings → Security → Allow attended sessions on this computer** and save preferences. The host starts sharing. The helper uses **Managed Hub** and the Host’s Hub Support ID. Continue with local approval and fingerprint comparison.

A Hub invitation enrolls a device. It never authorizes screen access on its own. If the network drops, repeat enrollment from the same Windows account. IT must replace an expired, revoked or previously redeemed invitation. Existing certificates and administrator-provided configuration are preserved.

## Troubleshooting

| What you see | What to check |
| --- | --- |
| No personal password setting | Open native Windows Full or Host, version 3.6.0.67. Standard installation requires an administrator. Launch the app as the intended Windows user. |
| The invitation belongs to another edition | Ask IT for a technician invitation for Full or a host invitation for Host. |
| The site is unreachable | Confirm private routing, DNS, time, the HTTPS port and that the native M67 Hub is running with the updated registry. |
| The controller asks for a one-time code | The selected PC is sharing an attended invitation. Check that personal access is on and select the correct ID. Never enter a persistent password in an invitation field. |
| Personal PC not found | Check the active network adapter and use the private IPv4 address. Discovery uses UDP and the encrypted session uses TCP on one port in 34920–34927. Ask IT to check private firewall and VPN rules. Keep these ports off the public Internet. |
| Fingerprint differs | Disconnect and check the PC locally. Replacing a password rotates the fingerprint. |
| A previous engineering version is installed | Back up the existing identity and configuration according to your IT policy. The installer refuses an in-place replacement. Use a clean VM for testing. |

## For IT • issue an invitation for a certificate deployment

Use the native Windows or Linux Hub kit. Keep the signing CA offline and use the latest authoritative ledger. Stop the writer before offline maintenance. Back up the ledger and configuration, make changes against that latest state, then deploy the updated ledger before restarting the Hub. Restoring stale state can undo revocations or allow reuse. For a new installation, first run the native `bootstrap` procedure in `docs/M67-HUB.md` and verify the DNS name, private HTTPS origin and port in `server/server.json`. The issuer’s absolute configuration paths must point to its own current copy.

On the offline issuer with PowerShell 7, choose a protected NTFS working folder. Use a new alias and fresh output filenames. The example assumes the existing issuer is at `D:\AEGIS\Issuer` and that both restricted output directories already exist.

```powershell
$hub = '.\Hub\aegis-hub.exe'
$issuer = 'D:\AEGIS\Issuer'
& $hub invite -dir $issuer -tenant Lab -role technician -alias Help01 -output 'D:\AEGIS\Out\Help01.aegis' -code-file 'D:\AEGIS\Codes\Help01.code'
if ($LASTEXITCODE) { throw 'Invitation failed' }
```

For Host change the role to `host` and use the target PC’s alias and unique filenames. On Linux use a protected directory, `umask 077` and the same flags with absolute paths.

```sh
./Hub/aegis-hub invite -dir /srv/issuer -tenant Lab -role host -alias PC01 \
  -output /srv/out/PC01.aegis -code-file /srv/codes/PC01.code
```

Record the device key ID printed at issuance. **Deliver only the .aegis file to the intended user, then communicate the code over a different verified channel.** Anyone who gets both before activation could claim the identity first. Never include the code file, CA key or issuer directory in a package. Keep the CA key away from the running server. The Hub only needs its server files. Configure the server’s own absolute paths, verify its ledger and run `aegis-hub serve -config ABSOLUTE_SERVER_JSON`. To revoke an invitation or enrolled identity, use `aegis-hub disable -dir ABSOLUTE_ISSUER -pin DEVICE_KEY_ID` during the same controlled offline update process.

Linux command-line clients can use `aegis-link join -hub https://assist.example.test:8443 -invite /private/PC01.aegis -code-file /private/PC01.code -destination /private/identity -role host`. Use a new destination under an owner-only directory. Verify using `aegis-link status -config /private/identity/client.json`. This creates a native client identity. The GUI personal-password receiver is Windows Full only.
