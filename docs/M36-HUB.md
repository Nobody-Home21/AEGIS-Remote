# Optional M36 managed Hub pilot

Direct LAN needs no central server. For a managed trial, use **Host** for the person sharing and **Full** for the technician. Quick Support uses Direct LAN only. The Hub is a single-writer engineering service with a private CA. There is no public signup or automated certificate issuance.

## Choose the Hub operating system

Use [the Linux kit guide](../deploy/web-linux/README.md) for the Ubuntu or Debian service, offline provisioning and technician PFX. The following commands use the Windows package instead. The private Hub supports one writer. Never run both copies with a shared or copied active ledger.

## Provision a test tenant

Use a controlled Windows x64 environment with an existing private parent directory whose NTFS ACLs restrict access to the designated administrators and service identity. The Rust Windows build does not validate NTFS ACLs for you. The new root itself must not exist. Replace the example name with the DNS name on the server certificate. Use a stable absolute path. The generated configuration embeds absolute paths.

~~~powershell
$root = 'D:\Restricted\AegisPilot'
.\Hub\aegis-hub.exe bootstrap -dir $root -server-name hub.example.test -tenant pilot
.\Hub\aegis-hub.exe enroll -dir $root -tenant pilot -role host -alias workstation01
.\Hub\aegis-hub.exe enroll -dir $root -tenant pilot -role technician -alias helper01
~~~

Stop if any command reports an error. Keep the signing key and the enrollment authority offline. The private pki folder and the clients directory must never be distributed as a set. Move each client bundle through a trusted, access-controlled channel to its one intended recipient. Independently check the CA fingerprint and protect all private keys.

The network service needs only the server folder at the configured paths. Keep the current ledger and audit data together. Back up the whole state offline before changing enrollment or rotating a certificate. Never operate two writers against the same ledger. Shut the Hub down cleanly before administrative changes.

## Start the Hub

The generated server/server.json listens on 127.0.0.1:8443 by default. For two PCs, set listen to the server's specific private IPv4 and port, for example 192.168.10.15:8443. Keep public_url on the corresponding HTTPS name. Confirm name resolution, certificate validity, clock sync and private-network reachability. Keep it off the public Internet. Do not disable certificate validation or use an intercepting proxy.

~~~powershell
.\Hub\aegis-hub.exe serve -config 'D:\Restricted\AegisPilot\server\server.json'
~~~

This is an interactive launch. The browser dashboard at the configured origin is read-only. It requires a correctly enrolled browser client certificate and trust in the server certificate. The Windows client import below does not install certificates into a browser or the system trust store.

## Start a Web-enabled Windows Hub

Use this command **instead of** the native-only serve command above. Run from the extracted Windows package, protect the folder with ACLs, and keep the matching Web assets together with the Hub executable.

~~~powershell
$assets = (Resolve-Path .\Web).Path
.\Hub\aegis-hub.exe serve-web -config 'D:\Restricted\AegisPilot\server\server.json' -assets $assets
~~~

On the private issuing machine, use an approved OpenSSL 3 installation to export only the technician identity to a password-protected PFX. Run in the specific technician credential directory. Use a new destination. Enter a strong password at the prompt and send it separately.

~~~powershell
openssl pkcs12 -export -in client-cert.pem -inkey client-key.pem -iter 200000 -macalg sha256 -out technician.pfx
~~~

Verify the CA certificate out of band. Use a dedicated pilot profile or test account to trust the public CA and import the technician identity to its personal store. Do not install the signing key. Use the host import below only for the Windows sharing PC. Then follow step 4 of the Linux kit guide for browser approval, fingerprint verification and pairing at https://hub.example.test:8443/web/. That browser workflow is identical for both Hub operating systems.

## Dashboard and privacy

The authenticated dashboard shows the hosts and requests that the enrolled identity can see. A host sees its own record. Technicians see enabled hosts in their tenant. Use **Online** or **Offline** for computers and **Open only** for active requests. History and computer lists page separately, with up to 16 requests and 24 computers per page. Opt into **Update every 15s** if desired. Refreshing the dashboard never starts or approves a session. Avoid sharing pages or screenshots that show device identities.

In the Full desktop app, search by alias or permanent ID. Verify the expected computer and person independently. The static Web/index.html page provides a local readiness checklist. Open /web/ on a Web-enabled Hub for attended or preauthorized access.

## Import one identity per Windows account

Use PowerShell 7.2 or later as the person who will run the app. In this example, E:\Issued\pilot-host-workstation01 contains only the host's own client-cert.pem, client-key.pem and ca.pem. On the other computer, use the technician's pilot-technician-helper01 bundle. Keep the same HTTPS server URL on both computers.

~~~powershell
.\Source\installer\Install-M26-ClientIdentity.ps1 -SourceDirectory 'E:\Issued\pilot-host-workstation01' -ServerUrl 'https://hub.example.test:8443'
$config = Join-Path $env:LOCALAPPDATA 'AEGISRemote\HubIdentity\client.json'
.\Hub\aegis-link.exe status -config $config
~~~

The importer stages and validates the certificate, key and private CA before publishing the user profile. It refuses to overwrite existing enrollment. Confirm the expected alias, tenant and role. Restart the client or reload its Hub identity. The helper's result must say technician. The sharing PC's result must say host.

## Connect

1. Enable attended access under Settings → Security on both clients. In Host, start sharing with the chosen permission. Scroll to Managed Hub and give the permanent ID to the helper. The temporary ID in the sharing panel belongs to Direct LAN.
2. In Full, select Managed Hub, select the online host or type its permanent ID and request the same permission. A helper requesting pointer access cannot override a view-only invitation.
3. At the host, verify who is requesting access and approve or deny it. Approve only a request you expect. Compare the fingerprint over a trusted call. If it matches, give the one-time code to the helper. In Full, confirm the fingerprint, enter the code and choose Connect encrypted desktop.
4. Finish promptly. An invitation admits one attempt within two minutes. A pending Hub request expires after 90 seconds. The host bridge waits up to 35 seconds for the first encrypted viewer message once connected to the relay. A timeout needs a fresh request or invitation.
5. Test STOP and revocation. Paired M36 sessions have no fixed duration or lifetime byte quota. A stalled connection can still end.

For the first pilot, use Start-AEGIS.exe to install Full on the technician PC and Host on the other PC. Enroll each with the correct role. Quick Support uses Direct LAN only. Test **Area only** and an extended display in separate view-only trials. For approved pointer access, choose the entire primary display and grant pointer permission locally. After comparing the fingerprint, use **Show code** on the sharing PC. Check that the selected region stays bounded even after a pause.

Use M36 on both PCs for pause, view-only resume and chat inside the encrypted desktop connection. Chat stays open while the screen is paused. Avoid sending sensitive content. There is no five-minute session cutoff. In a controlled trial, check the host's pause screen, confirm the viewer clears and ensure that pointer access stays off after resuming.

## Session tools

Use the paired native clients for **Files** and **Chat**. The host pauses screen sharing first. A file offer discloses the name, size and checksum. Review those details and accept only an expected file. Save the verified copy locally before resuming. One UTF-8 .txt, .log or .png file up to 2 MiB can be offered at a time. Resuming discards unsaved data and does not restore pointer access.

For a browser view, the host enables **Allow browser view on helper PC** during a session. In Full the technician selects **Browser view**. A single tab on that same PC uses the existing desktop connection and its permissions. Keep Full running. Hide picture clears only the tab. A tab that stops communicating for 12 seconds expires. Stop the tab from Full or withdraw consent on the host. The dashboard does not handle this connection. Do not open any additional network ports or distribute the one-time local address.

For an optional role check, run the following from the package root with Host on the sharing PC or Full on the helper PC. It writes local evidence and leaves real desktop acceptance unverified.

~~~powershell
.\Source\installer\Invoke-M28-TwoPC-Acceptance.ps1 -Role Host -LinkExecutable .\Hub\aegis-link.exe
~~~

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

## Diagnose an approved call

In Full open **Session details** after connecting. Confirm the route is **Managed Hub**. **Refresh picture** requests a full update through the existing connection. A pause, stop, loss of permission or timeout remains effective. Use **Copy summary** only if needed. The summary contains image counters and timing, with no identifiers or messages. The dashboard and the temporary browser view on the helper PC remain separate features.
