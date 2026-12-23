# AEGIS Assist M67 operations

For **native Full or Host** setup, open [Set up remote access](M67-ACCESS.md). It covers joining a private Hub, offline issuance and Full’s personal password. The Assist workflow below is separate.

Use an isolated evaluation network and non-sensitive test windows. There are two implementations of the hub. Follow the reference path first. The Linux Rust listener passed a Chromium pairing exercise. The Windows build still needs native acceptance. Do not mix server directories, certificate authorities or registries between them.

## Start locally

For the full source, use a standard user with CPython 3.12, pip and venv. Use `Start-AEGIS.cmd` from Windows or `bash start-aegis.sh` on Linux. The launchers prepare a versioned environment under the user's local application data and install binary packages from the configured pip index. They do not install a service. If dependencies are already installed in a trusted environment, run `python -B assist/application.py` directly. The desktop host and the full tests need Tk.

For the unsigned Windows x64 offline installer, start in an isolated Windows VM. Compare the downloaded file with the separate SHA-256 list. Install as a standard user and choose **Start → AEGIS Assist M67 → Local practice**. Use the **Desktop host** shortcut only when you want to test attended sharing. The installer includes its private Python runtime. From Command Prompt run `"%LOCALAPPDATA%\Programs\AEGIS-Assist-M67\Start-AEGIS.cmd"` with the same arguments as the reference commands below. Preserve the separate server data and close all running Assist processes before uninstalling via Start. An existing M67 installation blocks a second installation.

For the Linux x86-64 offline kit, extract the archive into a new directory and use `./aegis` in place of `./start-aegis.sh` in all reference commands. It includes Python packages for CPython 3.12. Supply CPython itself and compatible system libraries. In Windows Command Prompt use `Start-AEGIS.cmd` with the same arguments. In PowerShell use `.\Start-AEGIS.cmd`.

1. Start the launcher. Keep its terminal open. Load http://127.0.0.1:8765/assist/ on that computer. Use the exact loopback address. The temporary identity in each practice desk is local to this test.
2. Select **Open second desk**. On the second desk enter the other desk’s 16 digits. Leave **Request remote input** off and select **Connect**. A browser host can approve viewing only.
3. On the first desk verify the helper’s identity and select **Approve request**. Compare all five fingerprint groups over a separate trusted call. Cancel on any mismatch. Give the helper the 16-character code only after the comparison. Enter it promptly. Pending requests expire in 90 seconds and there are about 45 seconds to pair after approval.
4. Select **Choose what to share** on the first desk and choose a non-sensitive application window. Use a browser with Web Crypto, WebSockets and display capture permissions. The operator can change the view, chat or end the session. Test pause and resume, decline a file, then accept a small text file. The receiving desk verifies the transfer before offering a download. Review downloaded content before opening it.
5. End the session, check **Session history**, then stop the hub with Ctrl+C. An alternate loopback port can be set with `practice --port 8766`. Start the corresponding host with `host --origin http://127.0.0.1:8766`.

Use only the isolated loopback setup for practice. The HTTP listener has no certificate login. Never forward or proxy this port. Reopening a practice desk can change its support ID.

## Desktop host

Use the **Desktop host** shortcut, `Start-Desktop-Host.cmd` or `./start-aegis.sh host` while the local hub is running. For a separate device use the enrolled host below.

- Run as a standard user. Windows uses the chosen monitor on the interactive desktop. Linux needs X11, Tk, XTest, libX11, /usr/bin/xrandr (x11-xserver-utils on Ubuntu), TrueType fonts, Pillow with XCB support and an active, unlocked local logind session matching the user and display. A Wayland desktop can use browser sharing if its browser provides a display chooser.
- The helper enters the desktop host ID. A helper who needs clicks must request them before connecting. The host chooses a screen from the local list before permitting the request. The host sees either **Allow view only** or **Allow sharing and clicks**. Decline if the requested rights are wrong. Pair as described above.
- Desktop sharing starts after verification and includes the entire selected monitor. Pause to select another available monitor and resume in view-only mode. Reconnect after changing the physical display layout. Close private material before approving. Keep the host window visible. The helper selects **Clicks** to activate left and right clicks and vertical scrolling. Use **Double click** to arm one double click. A click on an old frame or in the host control panel is refused. The screen can still disclose sensitive information elsewhere.
- **Switch to view only** removes all remote input permission for the session. **Pause sharing** also removes it. Resume returns to viewing only. A fresh approval is needed to grant clicks again. Press Escape with the host window focused or click **End session** to stop. Closing the host stops the session. The lock checks depend on the OS reporting the session correctly.
- The desktop host supports chat. View-only sessions also offer file exchange and manually reviewed text. Paste text into the host message box and choose **Offer text**. Review incoming text before selecting **Copy text**. Requests that included mouse access disable both transfers and text offers, even after switching to view only. Continuous clipboard sync, login-screen access, privileged input and unattended control remain unavailable.

### Using extended input

1. Enter the ID shown in the **Assist desktop host**, enable **Request remote input** and connect. A browser host can only approve viewing. On the desktop, review the helper and selected screen. **Also allow drag, navigation and reviewed typing** is off by default. Enable it only for a trusted helper before selecting **Allow sharing and clicks**. Confirm the fingerprint and code.
2. Select **Clicks** on the helper's screen. **Drag** arms one straight movement on the displayed frame. Release within three seconds. Gestures across the host controls are refused. **Keys** provides four arrows, Home, End, Page Up and Page Down. Wait for the next frame after a command. On X11, navigation and text require one active monitor and a compatible keyboard layout.
3. Enter at most 80 printable ASCII characters and submit for review. Use a disposable text editor. The desktop user checks the exact string and can decline or choose **Approve once** within 30 seconds. Return focus to the same application and field within four seconds. The application window is checked again. Field identity cannot be guaranteed. Never enter secrets or use an interpreter, terminal or elevated application. No Enter key, system shortcuts, raw key stream or background typing is sent.
4. Pause, revoke input, lock or end the session to stop. To restore input after revocation, pair again with fresh approval. If input is refused, check focus, held modifiers, stale frames, the selected monitor, window visibility and OS lock state. A session originally requesting input never gains file privileges when input is disabled.

## Session tools in the browser

- In **Tools**, choose Save data, Balanced, Detailed or Ultra. Quality may fall automatically as the scene changes. The 3840 × 2160 option is a ceiling. Compression and the 2 MiB frame budget limit detail and frame rate. An older peer can expose fewer controls.
- **Share clipboard text** lets you paste up to 1,200 characters into a review box. The other person must choose to copy the text. There is no background access to the clipboard.
- Between two current browsers, **Draw** adds marks to the shared image. Use the pen, arrow or rectangle and undo or clear marks as needed. **Switch presenting sides** requests a handoff. Acceptance stops the old stream. The new presenter must choose a fresh surface.
- **Start voice or video call** invites the other person. After acceptance, each person chooses whether to enable the mic and camera. Use headphones. If audio playback is suspended, select **Enable sound**. Pausing screen sharing leaves the call connected. Hang up to stop both media tracks or end the session.
- **Request screen recording** is available to a viewer in a compatible browser. The presenter can decline or approve. An indicator on both desks lets either person stop the recording. Screen pause and switching also stop recording. Save the offered video locally or discard it. The limit is ten minutes or approximately 128 MiB. Audio, chat and camera are excluded as separate tracks. Anything visible within the chosen screen may still be recorded. These controls govern the built-in recorder only.
- **Export chat** and **Save session report** save local files. Treat all downloads as private. End the session when finished. Room-specific history disappears from the chat window.
- An enrolled technician may open up to four separate session tabs on the reference hub for four different hosts. Each host still handles one request at a time and each request requires fresh approval. Browser performance and media availability vary in background tabs.

### Exchanging files

Use **view only** for files. All offers need recipient approval. Choose 1 byte through 4 GiB per file with M67 peers. Older peers are limited to 16 MiB. Between browsers, queue up to six offers. Download each verified file before leaving. At most six live download links are held by one receiving desk. With a desktop host send one file at a time and wait for the recipient to save or discard it. An unaccepted offer or stalled transfer expires after two minutes. Session duration, disk space, browser quotas and network throughput may impose lower limits.

Files up to 16 MiB use a memory buffer and a whole-file SHA-256. Larger files are indexed in 1 MiB blocks and sent in encrypted records. A receiver acknowledges each full block and the final short block. The content ID is SHA-256 over the ordered binary SHA-256 block digests. On resume the sender checks the digest of the saved prefix before sending additional data. To compare to an external download checksum, hash the final file itself.

Use **Pause** within the transfer panel to keep progress. After disconnect, pair again with the same identities, device roles and receiving browser profile or desktop account. Reoffer the same unchanged file. The recipient must select **Resume**. Local practice identities change on reload, so use enrolled identities for testing recovery across reloads. A new file, role, certificate or profile may start from zero. On errors discard progress and retry. A completion message confirms receipt and verification. It cannot confirm that the other person saved a copy.

**Partial bytes are plaintext on each recipient device.** Use an encrypted private profile. Browser IndexedDB and the desktop's AEGIS-Assist-61-parts directory under LOCALAPPDATA or ~/.local/share hold resumable data. Expired entries become eligible for cleanup after 24 hours of inactivity. Cleanup occurs on subsequent use. Ending a session alone leaves partial files in place. After all transfers stop, use **Settings → Clear partial files** in the browser or **Clear partial downloads** on the desktop home screen. Also remove any downloaded copies. Allow space for both the partial and the saved copy.

The desktop host can select **Send a file** to offer a local file or **Accept** to receive a file. After verification select **Save a copy** or **Discard**. The local file chooser pauses sharing. Resume it manually after closing the chooser. Choose a new name for each save. The host uses a neutral suggested filename, refuses to overwrite existing files and never opens the result. Review all files before use. In a browser use the chat attachment button, accept an incoming offer and select the verified download link. Ending a session drops in-memory download links. Review partial storage separately.

### Printing on the partner’s device

Open two current Assist browser desks in a view-only session. Ensure the recipient permits incoming files. In **Tools**, choose **Print on partner’s device**. Select an ordinary PDF, JPEG or PNG. Verify every page in the preview before **Send print request**. The other person chooses **Accept preview**, checks the pages and selects **Choose printer**. They can choose a local printer, save as PDF if available or cancel. Native mobile clients use **Print** in the app toolbar. Only the local user can confirm the print job. A preview acknowledgement is not a print receipt.

The sender renders bounded JPEG pages locally using the bundled PDF.js legacy build 6.5.438 for PDFs. Pictures go over the paired channel. No original PDF or printer commands are sent by this workflow. Source limit 32 MiB, up to 12 pages, rendered package at most 16 MiB and 24 megapixels combined. The longest edge is up to 1,650 pixels. Individual source photos are limited to 16 megapixels. Complex fonts, password-protected files, forms, annotations, transparency and unusual page sizes may be unsupported or render differently. Compare the preview before sending and printing. This is raster output and cannot preserve selectable text. The Assist desktop host and the classic clients do not provide printer redirection.

### Phones and tablets

Use the HTTPS **/assist/** address on a private network with a dedicated technician identity and verified lab CA. Android uses KeyChain. The iOS source client imports a password-protected client identity for the session. Both use the hub's touch interface. For file downloads, calls, recording or exports choose the system browser before pairing. See mobile/README.md in the complete source for build commands, identity handling and limitations. Browser support varies. Mobile clients operate as helpers and cannot control a phone's operating system.

## Separate devices using the reference hub

Start from a fresh, private directory on an offline provisioning computer. Replace the example hostname and documentation IP with your internal lab DNS name and the matching local server IP. Use one provisioning operator at a time. On Windows protect the destination with private NTFS permissions before creation. On Linux use a private parent directory. The initial commands prompt for a CA password and separate PFX passwords, each at least 16 characters.

```bash
./start-aegis.sh provision init "$HOME/assist-lab" --host assist.example.test --bind 192.0.2.48 --port 8443
./start-aegis.sh provision issue "$HOME/assist-lab" Lab host PC01
./start-aegis.sh provision issue "$HOME/assist-lab" Lab technician Help01
./start-aegis.sh provision issue "$HOME/assist-lab" Lab administrator Admin01
```

1. Retain the entire provisioning tree in protected offline storage. Copy **only** the server subdirectory to the server, for example to `$HOME/assist-server`. Restrict this directory to the account running the hub. The server's PEM key is unencrypted. The offline CA signer must stay off the server.
2. Start `./start-aegis.sh server "$HOME/assist-server"`. Permit the chosen TCP port only between the participating test machines. Connect directly with TLS 1.3. There is no proxy authentication path.
3. Deliver only `clients/Lab-host-PC01` privately to the host. Its PEM key is unencrypted and the PFX contains the same identity in encrypted form. For the desktop host keep ca.pem, client-cert.pem, client-key.pem and origin.txt together in the host's private directory. Run `./start-aegis.sh host "$HOME/Lab-host-PC01"` there with the correct path. Windows example in Command Prompt is `Start-Desktop-Host.cmd "%USERPROFILE%\Lab-host-PC01"`.
4. Deliver only the technician’s `clients/Lab-technician-Help01` bundle to the helper. Use an isolated lab browser profile or a disposable VM if the browser uses the OS certificate store. Verify the CA fingerprint with the provisioning operator. Trust ca.pem in the lab profile and import identity.pfx as a personal client certificate. Visit https://assist.example.test:8443/assist/ with the actual lab hostname. Choose the enrolled identity when prompted. Use a separate host identity and browser profile for a browser host. Do not run two hosts with one identity.
5. Verify the host alias and ID under **Devices**. Request a session, verify both people by phone, pair, test pause and end, then verify that a subsequent request requires approval again. Keep clocks synchronized.

### Tenant administration on the reference hub

Keep `clients/Lab-administrator-Admin01` separate from the other clients. Import its identity.pfx and the verified lab CA into a dedicated, isolated test browser profile. Open the same HTTPS `/assist/` URL and select that certificate. The administrator gets **Support overview** in place of a support desk. The role is limited to its own tenant and cannot join or watch a session. The practice listener and Rust listener do not provide this console.

- Check registered devices, available hosts and open sessions. Confirm the identity and purpose before ending a session or suspending a device. Suspension interrupts access. Restoring a suspended device does not clear a registry revocation or resume its session. Administrator credentials are managed offline.
- Set the maximum simultaneous sessions per technician from 1 to 4 and the duration from 5 to 480 minutes. Defaults are 4 sessions and 240 minutes. Mouse access requests are enabled by default. They still require a separate host approval. Tightening the policy can terminate active sessions. Refresh after conflicting edits.
- Review the latest 100 administrative events and recent requests. This is an operational history. Archive required evidence separately. Policies, device suspensions and events live in the reference server database. Keep this database and the current device registry together when recovering.

## Revocation, recovery and cleanup

Use the full 64-digit hexadecimal public-key fingerprint printed by provisioning, distinct from the short session fingerprint. On the hub computer run the following with the actual value.

```bash
./start-aegis.sh provision disable "$HOME/assist-server" FULL_DEVICE_FINGERPRINT
```

The reference hub reads devices.json on authenticated requests and about once a second during housekeeping. A disabled device loses access and its active session is closed. Verify this with the two clients. If the registry becomes unreadable, the service denies requests. Restore the last known valid registry **including all revocations**. Apply the same disable to the offline server directory before any subsequent enrollment. Maintain one authoritative record of changes. Provision a replacement using a new alias, securely replace devices.json as one file and test both the retired and replacement identities. Reissue clients before 90 days and the server before 180 days, or earlier if the CA expires. This evaluation flow has no automatic rollover.

### Reports, storage and backups

Use **Devices** to set a display name, group and device note for your technician identity. These details do not alter the name on the certificate. Use **Session history** for recent activity. Select **Reports** to view up to 500 most recent requests on your identity, filter by name, date, status or ticket, expand a row and export CSV. Dates in the interface use the browser’s local time. CSV timestamps use UTC. Duration sums completed relay connections, which can include time before screen sharing.

After a request closes, the original technician can add, change or clear its ticket and work summary in the expanded row. The host and other technicians cannot access these fields through the app. Notes are excluded from CSV unless explicitly selected. Simultaneous edits return a conflict. Reopen the report or device details to see the latest values. A new certificate key creates a separate identity.

The Python reference server stores these records in assist-reports.db in its server directory. A single process takes an exclusive SQLite lock. Closed or interrupted session metadata and associated work notes are pruned 90 days after request creation during startup and periodic cleanup. Device details persist separately until cleared or removed during maintenance. Practice uses in-memory storage only with a one-day history limit. The live session list is volatile in both cases. A restart never resumes sessions. Unfinished records are marked interrupted and omitted from duration totals.

The database contains identifiers and plaintext notes. Do not enter secrets or sensitive support content. No screen frames, chat, audio, video, transfer payloads or pairing codes are saved by this journal. Protect the directory with OS permissions and volume encryption. Stop the hub before taking a consistent, access-controlled backup of the server directory. Keep offline signing material separate. Never overwrite the live directory with an old enrollment copy. On recovery check current revocations before starting. If a journal write fails, the hub refuses further service. Check free space, directory ownership, permissions, database integrity and competing processes before a restart. Keep the existing database for diagnosis.

The hub logs participant key prefixes, tenant, scope, session ID and actions to the terminal. Protect any captured logs. The web app keeps preferences and favorites locally. The hub forwards encrypted payloads, but the server that supplies the web code is still trusted. The session protocol has not had independent review.

End sessions before stopping the foreground hub. To roll back, stop this separate instance, remove its lab identities and CA from the test profiles, retire the registry, and remove the extracted program and any evaluation-only environment after preserving required records. No production service or firewall change is part of startup.

## Build and verify from the source ZIP

Run commands at the top of a fresh extraction. Use Python 3.12, Node.js 24 and the packages in assist/requirements.txt. Use an environment outside the source tree. The ordinary reference application has no Node dependency.

```bash
pwsh -NoProfile -File ./Verify-Full-Product.ps1
python -B tools/verify_m67.py
python -B assist/application.py test
python -B tools/verify_m67.py --require-production
```

The last command intentionally exits 3 after a valid source check. A corrupted package fails with exit 1. To run the browser integration with a private Linux display, GTK 3 and WebKitGTK 4.1, run `python -B assist/tests/webkit_gui.py`. It uses a generated canvas and a temporary download. Add `--mtls` to repeat the browser workflow using two isolated WebKit contexts with generated client certificates. To check recording, calls and track cleanup use both --mtls and --media with working GStreamer plugins and ffprobe. On a virtual display set ALSOFT_DRIVERS=null and GST_AUDIO_SINK=fakesink. The media input is generated for testing. To generate another Linux kit on Linux x86-64 with the exact pinned Python distribution versions use `python -B tools/pack-m67-linux.py ../fresh-kit.tar.gz`. The destination must be new.

### Browser and regression checks

Install Playwright and its Chromium browser in the Assist test environment. Run `python -B assist/tests/chromium_gui.py` for the Python hub. Repeat with `AEGIS_TEST_RUST_HUB` set to the absolute path of the compiled Assist-enabled hub. Set `AEGIS_TEST_WEB` to the absolute Web directory alongside that variable for the technician-only WebAssembly test. The tests use temporary identities and generated pictures. They relax server certificate trust in the test browser. Test the actual CA trust path separately.

Run `python -B assist/tests/feature_gui.py` to exercise mobile widths, transfer recovery and print preview with two generated identities. Run `python -B assist/tests/desktop_gui.py` to exercise the actual browser against the Assist desktop session with synthetic screen and input destinations. These are isolated tests using temporary data. Do not use optimized Python for test scripts.

The managed control lab pins different dependencies. Use a separate Python 3.12 virtual environment outside the project on Linux, install `-r managed_control/requirements.txt pytest pyyaml pexpect playwright` via pip, and install Chromium. Have PowerShell 7, Node 24 and GnuPG on PATH. Set `AEGIS_BROWSER_REQUIRED=1`, `AEGIS_CHROMIUM` to the absolute Chromium executable, and `AEGIS_PWSH` to pwsh's absolute path. Run `python -B -m pytest -p no:cacheprovider -q quality/tests managed_control/tests`. The historical package checks reconstruct the M57 input in temporary storage. Use the current M67 preflight as the acceptance check for the current files.

### Windows installer for Assist

The offline NSIS build uses the x64 MSVC install-only archive of [CPython 3.12.16 from python-build-standalone](https://github.com/astral-sh/python-build-standalone/releases/download/20261211/cpython-3.12.16%2B20261211-x86_64-pc-windows-msvc-install_only.tar.gz). Extract the runtime to a new build directory. Download the 14 Windows wheels listed in `installer/windows-inputs.json` into a second directory. The builder verifies the selected runtime files and wheel hashes, then compares the unpacked installer to staging when given 7-Zip. Use an unused output path.

```bash
python -B tools/pack-m67-windows.py --runtime ../runtime/python --wheels ../wheels --nsis makensis --sevenzip 7z --output ../Assist-Evaluation.exe
```

#### Alternative Windows PyInstaller build

Use PowerShell 7, 64-bit CPython 3.12 including Tk, Node.js 24 and NSIS 3 on a clean Windows VM. The following creates a disposable build environment outside the checkout.

```powershell
$build = Join-Path $env:TEMP ("aegis-build-" + [guid]::NewGuid())
py -3.12 -m venv $build
$python = Join-Path $build 'Scripts\python.exe'
& $python -m pip install --only-binary=:all: -r assist\requirements.txt pyinstaller
if ($LASTEXITCODE -ne 0) { throw 'Build dependency install failed' }
.\installer\Build-Assist.ps1 -Python $python
```

This builder runs the reference checks, freezes the application, checks the executable help and invokes NSIS with warnings treated as errors. Look under the new dist/assist-* directory. The intended installer is per-user with Start menu shortcuts and an uninstaller. Outputs are unsigned. Verify clean install, update, uninstall, original asset licenses and publisher signatures before distributing. No WiX bootstrapper is involved. The historical native installer is separate.

### Optional native Rust hub

This implementation needs its own isolated deployment. The optional Rust listener serves the web tools, but the new journal, multi-session limit and directory editing belong to the Python hub. The web client hides unavailable report and directory actions. The prebuilt kits include an Assist-enabled native hub and the separate technician web assets. Use a stable Rust toolchain with Cargo and Clippy, a native C/C++ build environment, CMake and the platform GUI prerequisites. Use MSVC x64 on Windows. The CI workflow lists the Linux build packages. Add the WebAssembly target with `rustup target add wasm32-unknown-unknown` before running the full build. Use the locked dependency graph.

```bash
python -B tools/build-m67.py
python -B tools/build-m67.py --all
```

The first command checks and builds the default and Assist hub variants. The second also requests the full native workspace, WebAssembly, strict linting, formatting checks and the legacy experimental relay tests. The M67 CI workflow supersedes the M58 workflow. It retains the separation from the 21 earlier snapshot-specific workflows, archived in docs/history/m57/input/.github/workflows. Their original checks can be reconstructed with the baseline input. Run on Windows and Linux separately. For a focused build use `cargo build --release --locked -p aegis-hub --features attended-assist --bin aegis-hub --bin aegis-link`.

With a new absolute private root, provision using the compiled binary on an offline test system. The commands below are examples for Linux.

```bash
HUB="$PWD/Hub/aegis-hub"  # For a source build use "$PWD/target/release/aegis-hub"
ROOT="$HOME/assist-rust-lab"
"$HUB" bootstrap -dir "$ROOT" -server-name assist.example.test -tenant Lab
"$HUB" enroll -dir "$ROOT" -tenant Lab -role host -alias PC01
"$HUB" enroll -dir "$ROOT" -tenant Lab -role technician -alias Help01
```

Deploy only the private server directory. Keep pki/ca-key.pem offline. Preserve or update the absolute file locations in server/server.json. The bootstrap listener is loopback by default. For a lab network listener use the private server IP and port matching public_url and DNS. Leave managed registration, quick access and the experimental managed relay disabled. Run `"$HUB" serve-assist -config "$ROOT/server/server.json"` on the machine with only the server files. Import the CA in a disposable test profile. In the technician's bundle directory create a password-protected browser identity using `openssl pkcs12 -export -in client-cert.pem -inkey client-key.pem -certfile ca.pem -out identity.pfx`. Use a separate browser profile per identity. For the Python desktop host with a Rust-issued bundle use `./start-aegis.sh host --client /absolute/client-folder --origin https://assist.example.test:8443`. Test this configuration independently before relying on interoperability.

Use `/assist/` for both participants with `serve-assist`. To evaluate the separate technician-only WebAssembly application, stop the other listener first and use `"$HUB" serve-web -config "$ROOT/server/server.json" -assets "$PWD/Web"` from the kit directory. Browse to `/web/` using an enrolled technician identity. The Web assets and executable must be from the same kit. The Windows hub executable has the .exe extension. A Linux Chromium session reached both clients. WebKitGTK interoperability with the native hub remains unresolved.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Source launcher fails before a window opens | Confirm CPython 3.12, venv and pip access to binary wheels. For the offline Linux kit check the CPU, interpreter version and native system libraries. |
| Hub connected but no device appears | Confirm separate identities in the same tenant, a running host and the correct support ID. Registration can take a few seconds. |
| Browser connection fails | Verify the exact URL, port, trusted CA, client certificate selection, time, DNS and devices.json. Avoid a reverse proxy that terminates client TLS. |
| Pairing expires | Cancel, compare the helper identity again and request a fresh session. The old code cannot be reused. |
| No picture | Use a supported browser with permission to choose a display. Check that the source window is visible and the OS capture portal is available. |
| Desktop refuses capture | Check the active unlocked local session, DISPLAY and logind. Use browser sharing if the desktop cannot report its state. |
| Click ignored | Check explicit approval, Clicks mode, current frame and whether the target is outside the local host controls. Pause permanently withdraws click access. |
