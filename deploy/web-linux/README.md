# AEGIS Remote M36 · Web Client on Linux x64

This kit runs the private Hub and the live Web Client on one server. A technician uses a managed browser. Windows x64 Host supports attended invitations and optional preauthorization. Full also accepts attended invitations. Quick Support remains a Direct LAN client. The Linux server does not capture a Linux desktop.

**Pilot scope.** Use an isolated, authorized deployment with test data. The unsigned release ran as a foreground service in Debian 13 with a staged filesystem. The service unit was checked with systemd-analyze using the staged executable. Boot, installation as root, Ubuntu and real Windows sessions still require acceptance. This is a single writer on local disk. Automatic failover and account federation are unavailable.

## 1. Prepare two environments

Use x86-64 Ubuntu Server 24.04 LTS or Debian 12/13 with systemd for the target. Use a separate, encrypted offline Linux environment to issue the initial identities. Keep the issuer offline after provisioning. The same archive supplies both environments. Install the necessary packages from your approved repositories before isolating the issuer.

~~~sh
sudo apt-get update
sudo apt-get install --no-install-recommends ca-certificates openssl python3 curl coreutils passwd util-linux
~~~

Compare the archive digest with the separate release digest through a trusted channel. The file inside the archive detects corruption only. Extract the kit in a directory that other users cannot modify. Use a root-controlled extraction for privileged commands. Review the installer and service unit first.

~~~sh
sha256sum AEGIS-M36-Linux-x64.tar.gz
tar -xzf AEGIS-M36-Linux-x64.tar.gz
cd AEGIS-M36-Linux-x64
sha256sum --strict -c SHA256SUMS
~~~

Use one dedicated DNS name such as aegis.securegatewaylabs.com, mapped to the server's specific private address, for example 10.20.30.40. Replace both examples throughout. Limit TCP 443 on the server and network firewall to authorized hosts and technician networks. The installer makes no firewall changes. Allow direct HTTPS and WebSocket connections. Never terminate TLS upstream, substitute a certificate, enable TLS inspection or disable verification. The browser and Host must reach the exact same origin. Use a dedicated hostname because HSTS is enabled for one year. Confirm DNS and time synchronization on all machines.

## Upgrade an existing M35 Linux server

Skip fresh provisioning for an existing deployment. Use this procedure only with the original M35 Linux x64 kit, standard paths, original service unit and local filesystem. The upgrade checks the installed M35 Hub and Web asset hashes. Custom builds, edited units and unknown state files require a separate review. Do not delete a lock file to force this check.

1. Schedule downtime, end live sessions and restrict new connections. Verify the M36 archive against the trusted release digest. Extract the kit as root into a new root-only directory and work there. Keep prior packages separately. Never run a privileged command from a user-writable kit.
2. Stop the service with the first command below. Before proceeding, save a protected offline copy of /etc/aegis-web, /var/lib/aegis-web, /opt/aegis-web and the service unit, preserving owners and permissions. Check the backup. The offline issuing CA stays off this server.
3. Run preflight without --apply. Only apply if it succeeds. Use a filesystem with Linux atomic directory exchange. Each command must succeed before continuing.

~~~sh
sudo systemctl stop aegis-web.service
# Complete and verify the offline backup before continuing.
sudo ./upgrade.sh
sudo ./upgrade.sh --apply
sudo systemctl start aegis-web.service
sudo systemctl is-active aegis-web.service
~~~

The upgrade exchanges the program directory and leaves the certificates, configuration, service account, systemd unit and current ledger in place. The original unit can still display the M35 service description. The private backup directory printed by the command holds the preceding program tree and pre-upgrade ledger. Protect this copy as sensitive data. The service remains stopped until started explicitly. A startup failure needs review before any further operation.

4. Check the journal, run check.sh from the enrolled technician workstation and verify the same permanent support ID. Confirm prior activity appears and old pending sessions are closed. Update both Windows endpoints and reload browser tabs for M36. Unattended access requires a new local authorization.
5. If reverting before any M36 use, keep the service stopped. Restore the matched M35 program and state snapshot from your protected offline backup with original ownership and permissions. If M36 accepted changes, preserve the current ledger and reconcile disablements, approvals and audit history before recovery. Restoring older data can reactivate revoked identities. Never reuse an earlier ledger after admitting new connections without that review.

The non-root migration test is in quality/web_linux_upgrade.py in the source archive. Supply the absolute paths of the extracted M35 and M36 kits in that order. It operates on disposable trees with 127.0.0.1 port 8443 (legacy isolated regression harness).

## 2. Issue the first host and technician offline

The following creates a new directory under an existing private parent. The arguments are the directory, server DNS name, tenant, host alias and technician alias. Use simple identifiers with letters, digits, dots, hyphens or underscores. Pick a strong unique PFX password of 16–128 printable ASCII characters in the terminal. Never put it in a command.

~~~sh
umask 077
mkdir -m 700 "$HOME/ae-issuer"
./provision.sh "$HOME/ae-issuer/pilot" aegis.securegatewaylabs.com Pilot Desk01 Alex
~~~

Record the issuer certificate SHA-256 and the two distinct enrollment key fingerprints privately. Keep an encrypted offline recovery copy of the issuing directory. The root CA can issue certificates trusted by clients. Restrict trust to an isolated test environment. Do not distribute the issuer tree, pki, raw clients directory or signing key.

Transfer the three subdirectories under pilot/exports separately using authenticated encrypted channels. Restrict directories to 0700 and files to 0600. Clear temporary copies according to your key-handling procedure.

| Export | Recipient | Contents |
| --- | --- | --- |
| server | Linux service administrator | Server key and certificate, public client CA, initial registry and configuration |
| host | The user of Desk01 | Only this host's PEM certificate, key and public CA |
| technician | Alex's managed browser | Password-protected technician.pfx and public ca.pem |

Use the public issuer fingerprint to verify the transferred CA independently. Communicate the PFX password separately. Use one unique identity per technician. Do not share a certificate or use the host identity as a technician.

## 3. Install the server

Put the server export at /root/ae-import/server in a root-only directory. Ensure the files are root-owned with the original private permissions. Never use a shared or linked import path. The install script checks for extra files, links, permissions, the certificate and key, hostname, state and listener. It refuses an existing installation, a wildcard or a public address. It creates the service account and enables the service after its initial startup check. The separate bin/aegis-link diagnostic executable stays in the kit.

~~~sh
sudo ./install.sh /root/ae-import/server 10.20.30.40
sudo systemctl status aegis-web.service --no-pager
sudo journalctl -u aegis-web.service -n 40 --no-pager
sudo systemd-analyze security aegis-web.service
~~~

| Location | Role |
| --- | --- |
| /opt/aegis-web | Root-owned executable and the two pinned browser assets |
| /etc/aegis-web | Service-readable server.json, leaf certificate, key and client CA |
| /var/lib/aegis-web | Private ledger and writer lock on a local filesystem |
| /etc/systemd/system/aegis-web.service | Restricted service unit with restart on failure |

An optional non-root rehearsal uses a new, nonexistent destination, a server export owned by the current account and a local, available address. It never enables systemd. Keep the rehearsal isolated and destroy the disposable material afterward. For loopback testing provision a separate issuer with 127.0.0.1 as the server name.

~~~sh
./install.sh "$HOME/ae-issuer/pilot/exports/server" 127.0.0.1 --stage "$HOME/ae-stage"
"$HOME/ae-stage/opt/aegis-web/bin/aegis-hub" serve-web -config "$HOME/ae-stage/etc/aegis-web/server.json" -assets "$HOME/ae-stage/opt/aegis-web/web"
~~~

## 4. Connect the two endpoints

On the **Windows sharing PC**, open the complete M36 Windows package. Use PowerShell 7.2 or later as the interactive user. The importer refuses an existing identity. Substitute the actual host folder and URL.

~~~powershell
.\Source\installer\Install-M26-ClientIdentity.ps1 -SourceDirectory 'E:\Issued\host' -ServerUrl 'https://aegis.securegatewaylabs.com'
$config = Join-Path $env:LOCALAPPDATA 'AEGISRemote\HubIdentity\client.json'
.\Hub\aegis-link.exe status -config $config
~~~

Confirm tenant, host role and alias. For unattended access, skip creating an invitation and follow the preauthorization steps below. For attended access, open Host or Full, enable attended sessions under Settings → Security and start a view-only invitation. Keep the Managed Hub section open. The support ID there is separate from a temporary Direct LAN ID. Check that the app has the intended display selected.

On the **technician PC**, use a dedicated, managed profile on an isolated pilot account. Verify ca.pem against the recorded issuer certificate digest. Install the public pilot CA in the trust store used by that profile and import technician.pfx into the user's personal certificate store. Keep the private key non-exportable where supported. Chromium on Windows uses the Windows certificate store. Isolate the account or VM because CA trust may extend beyond one browser profile. Remove the pilot trust and credentials when the trial ends. Never click through a warning.

The optional Linux check below can run from an authorized technician workstation with the verified kit, an OpenSSL-backed curl and the technician export. It prompts for the PFX password. Do not move technician material onto the server to test it.

~~~sh
./check.sh /secure/technician aegis.securegatewaylabs.com
~~~

### Test an attended session

1. Open https://aegis.securegatewaylabs.com/web/ and select the enrolled **technician** certificate. The root path provides a separate read-only dashboard. Opening Web/index.html as a local file will not start a remote session.
2. Verify your identity under the account icon. Search for the host by alias or permanent ID, select **View only** and choose **Request session**. Refresh the directory after host changes. The list does not poll in the background.
3. Call the host using a trusted number. The host compares the requesting technician key with the independently recorded enrollment key, checks the scope and chooses **Approve Web view**. Decline any unexpected request. An approval binds that invitation to this request and technician.
4. Compare every one of the five fingerprint groups verbally. If they match, the host reads the one-time code. Enter it within the pairing window. On mismatch, refusal, failed pairing, stop or expiry, cancel the old invitation and start a fresh one.
5. Check Fit, 1:1, zoom, chat, Save data and Connection details. For an independent click trial, use a new invitation on the entire primary display with matching pointer scope. The host chooses **Approve Web + pointer**. The technician must switch **Pan** to **Click**. Dragging pans locally. Web sessions do not accept remote typing, clipboard or file transfers.
6. Escape or switching tabs clears the displayed picture. **Show picture** requests a fresh full image. Host pause removes clicks for that invitation. Resume is view-only. Use **End session** or **Stop sharing** to finish. Verify closure in Activity. A new connection requires a new approval. Close the browser profile after use because the browser can retain its certificate selection.

## Choose the access mode

| Mode | Windows computer receiving support | Technician | How a session starts |
| --- | --- | --- | --- |
| Attended | Host or Full on a Managed Hub | Web Client or Full | Someone at the computer approves each request. Compare fingerprints and enter a one-time code. |
| Attended on a private LAN | Host, Full or portable Quick Support | Full | A local invitation and one-time code are required. Quick Support accepts viewing only. |
| Unattended on a Managed Hub | Host on an unlocked console | Web Client or Full | The owner preauthorizes one enrolled technician. Each connection requires that certificate and the Host-issued access key. |

**No fixed duration applies to an active M36 session in either mode.** Upgrade the Hub, matching Web assets and both Windows endpoints together. Older endpoints can still end sessions on their own timer. Opening or pairing a session is time-limited. Locking the desktop, stopping sharing, losing connectivity or an authorization failure can end it.

### Set up unattended access

1. Enroll a Windows Host and a separate technician in the same tenant. Finish the identity setup first. In the Web Client open the account menu and find **Your certificate key (SHA-256)**. In Full, enable the session feature in Settings → Security and select **Managed Hub → Copy technician key ID**. Confirm the 64 hexadecimal characters independently with the enrollment administrator. The permanent support ID and the short attended fingerprint serve different purposes.
2. On the sharing PC, close private windows. Use the normal local Windows console. Open **Host overview → Managed Hub → Set up unattended access** while no invitation is open. Enter the verified technician key ID. View-only is the default. Enable clicks only when the technician should be able to interact with anything visible on the entire primary display.
3. Choose **Create private access key** and **Copy private access key**. Transfer the A36 key through an approved secret-sharing channel. Keep it separate from the certificate. Avoid shared clipboard history and sync, clear the clipboard after transfer and keep the key out of tickets, chat, command lines and screenshots. Host keeps the grant in memory. If the key is lost, revoke it and create a new one.
4. Confirm the scope locally and select **Enable unattended access**. Wait for Host to report registration with the Hub. Leave Host running. Refresh **Computers** in the Web Client or select the computer under **Managed Hub** in Full. Choose the permitted scope, request unattended access and promptly enter the A36 key. A new request requires a fresh handshake. No person at the remote PC needs to approve this connection.
5. The technician can end a session and reconnect with the same authorization while it remains enabled. The owner can press **STOP sharing** or **Disable unattended access** to end the connection and invalidate the key. Closing Host, locking Windows or losing the selected primary display also removes the grant. Create a new key before the next unattended visit. Never disable the operating system's lock policy to keep access available.

**Scope and revocation.** Only one session at a time can use a Host. A managed unattended connection supports viewing, chat and optional pointer clicks. File handoff, a second helper tab and remote typing are unavailable in this mode. Pause or removal of click permission downgrades the current connection. Use Stop to revoke future access as well. A remote disconnect alone leaves the grant enabled. The local diagnostics service cannot log anyone in, unlock Windows, persist access across reboot or control UAC. Secure desktops, RDP sessions and logged-out computers are outside the supported scope.

**If the host appears offline**, check tenant, enrollment, selected browser certificate, local desktop, Host status and device time. The Hub hides unattended availability from other technicians. A stale listing is insufficient to connect. A rejected or late attempt requires a fresh request. An existing grant can be retried until the owner revokes it. A compromised certificate needs administrative disablement as well as local revocation.

## 5. Operations and recovery

- Hub requests and unpaired approvals each have a 90-second window. The native Host relay waits up to 35 seconds for the first viewer message. Active sessions have no elapsed-time or aggregate byte cutoff. There is no silent reconnect. The Web Client waits for a response before requesting another update. It backs off on still or hidden screens, blanks stale pictures, and terminates an unanswered exchange. Browser sleep or timer throttling can end a session. Recheck approvals instead of attempting to replay inputs.
- Use encrypted disks, separately protected backups, time monitoring and minimal journal access. Bootstrap keys and ledger metadata are permission-protected files, without built-in volume encryption. The Hub sees tenant, addresses, enrollment, timing and byte counts. A compromised server could replace the browser program. The inner cipher cannot protect against a compromised delivery server, browser, operator or endpoint. Verify packages out of band, lock down the service and keep extensions to a minimum.
- Stop the service before copying state. Back up /etc/aegis-web and /var/lib/aegis-web together with permissions, ownership and the release digest. Verify a private copy with bin/aegis-hub inspect-state -state /absolute/path/ledger.json. Keep the latest committed ledger including revocations and replay records. Never replace it with the original export or an earlier snapshot. Never run concurrent writers, delete an unknown lock, place the state on NFS or start the same ledger on two servers.
- Check certificate expiry ahead of each pilot. Generated client leaves last 90 days, server leaves 365 days and the CA 1,825 days from issuance. Schedule review well before expiry. This kit provisions the first pair. Additional enrollment or rotation requires an offline maintenance window using the **latest stopped ledger** with the original authority. There is no automated renewal or online CA. Never reissue by bootstrapping over live state. For an isolated pilot, a fresh parallel tenant with new trust and a controlled cutover is safer than ad hoc state edits.
- To disable a compromised identity, isolate the affected endpoint first. From the matching root-controlled kit use the lower-case 64-hex **enrollment key** fingerprint, not the short session fingerprint. The command stops all sessions and creates a sensitive pre-change backup under /var/backups. An administrative failure keeps the service stopped. Secure that backup offline and verify the disabled identity is refused. Restoring the pre-change backup would undo the disable.

~~~sh
sudo ./disable.sh "$ENROLLMENT_KEY_SHA256"
~~~

- If startup fails, inspect the journal for the first error. Check private permissions, exact DNS, port availability, disk space and asset integrity. A failed root installation can leave the service account or directories in place. Inspect before recovery. Do not weaken the checks or force an overwrite. For rollback, stop and disable the service, preserve current state and restore a previously approved matching binary, asset pair and unit only after schema compatibility review. Run daemon-reload and repeat enrollment and revocation checks. Otherwise leave it isolated. To decommission, disable and stop the unit, remove network access, revoke client trust, and archive or destroy sensitive records under policy.
- The engineering ledger has finite bounds including 10,000 session records. It is not an HA database. Plan capacity and stop before exhaustion. The current kit does not automatically purge audit and replay history.

## Rebuild and acceptance

The source kit includes deploy/web-linux/build.sh. Use a clean tree with Rust, Cargo, musl-tools, CMake, build-essential, the wasm32-unknown-unknown and x86_64-unknown-linux-musl targets, and wasm-bindgen-cli 0.2.130 matching the lockfile. Run bash deploy/web-linux/build.sh /absolute/new-output. Use builds from a trusted machine. Build outputs may differ from the supplied release. The Web assets' SHA-256 hashes are compiled into their matching Hub. Build the pair together.

Before any live rollout, test a fresh install and reboot on the chosen distribution, run two real Windows endpoints, confirm signed artifacts and supply-chain review, independently review the cryptographic protocol, verify access revocation and backup recovery, test lossy WAN behavior and measure resource use at the intended concurrency. The included verification report describes only the checks actually run.

## M38 HF3 integrated Linux compilation (new)

The Windows `All` build now **also** builds the Linux x64 server kit through a WSL2 Ubuntu/Debian distribution, while `Build-Linux.cmd -LinuxDistro Ubuntu` builds only the Linux edition. This is a distinct MUSL ELF build, not the Windows Hub `.exe`. It generates the native `bin/aegis-hub`, `bin/aegis-link` and matching browser `web/codec.js` / `web/codec_bg.wasm` from the same pinned source and lockfile. The kit is unsigned and not production approved. See `docs/M38-HF3-LINUX-BUILD.md` in the complete source for WSL2 setup, CI instructions, source-integrity gates and deployment prerequisites.

## M38 HF5 unified Hub + Web deployment

The compiled Linux kit now includes **`AEGIS-Deploy.sh`**, a single interactive installer for offline issuance, fresh one-pass pilot deployment on encrypted removable issuer storage, existing-export install, and read-only checks. Run `sudo ./AEGIS-Deploy.sh` from the compiled Linux kit root, or copy the standalone HF5 script next to an existing HF4 compiled `.tar.gz` and let the wizard safely extract it. See `DEPLOYMENT.md` in the Linux kit, or `docs/M38-HF5-UNIFIED-DEPLOYMENT.md` in this source. A source ZIP alone cannot install without compiled Linux ELF binaries.
