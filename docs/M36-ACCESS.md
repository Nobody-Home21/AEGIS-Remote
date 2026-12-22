# AEGIS Remote M66 · Access guide

For a personal password in **Full → Settings → Advanced**, or to join a Hub with an invitation, use [Set up remote access](../docs/M66-ACCESS.md). The following instructions cover the managed and one-time invitation modes. The included installers are unsigned pilot builds.

## Choose the access mode

| Mode | Windows computer receiving support | Technician | How a session starts |
| --- | --- | --- | --- |
| Attended | Host or Full on a Managed Hub | Web Client or Full | Someone at the computer approves each request. Compare fingerprints and enter a one-time code. |
| Attended on a private LAN | Host, Full or portable Quick Support | Full | A local invitation and one-time code are required. Quick Support accepts viewing only. |
| Unattended on a Managed Hub | Host on an unlocked console | Web Client or Full | The owner preauthorizes one enrolled technician. Each connection requires that certificate and the Host-issued access key. |

**The three modes above are separate from personal access, which has a 24-hour limit.** Upgrade the Hub, matching Web assets and both Windows endpoints together. Older endpoints can still end sessions on their own timer. Opening or pairing a session is time-limited. Locking the desktop, stopping sharing, losing connectivity or an authorization failure can end it.

### Set up unattended access

1. Enroll a Windows Host and a separate technician in the same tenant. Finish the identity setup first. In the Web Client open the account menu and find **Your certificate key (SHA-256)**. In Full, enable the session feature in Settings → Security and select **Managed Hub → Copy technician key ID**. Confirm the 64 hexadecimal characters independently with the enrollment administrator. The permanent support ID and the short attended fingerprint serve different purposes.
2. On the sharing PC, close private windows. Use the normal local Windows console. Open **Host overview → Managed Hub → Set up unattended access** while no invitation is open. Enter the verified technician key ID. View-only is the default. Enable clicks only when the technician should be able to interact with anything visible on the entire primary display.
3. Choose **Create private access key** and **Copy private access key**. Transfer the A36 key through an approved secret-sharing channel. Keep it separate from the certificate. Avoid shared clipboard history and sync, clear the clipboard after transfer and keep the key out of tickets, chat, command lines and screenshots. Host keeps the grant in memory. If the key is lost, revoke it and create a new one.
4. Confirm the scope locally and select **Enable unattended access**. Wait for Host to report registration with the Hub. Leave Host running. Refresh **Computers** in the Web Client or select the computer under **Managed Hub** in Full. Choose the permitted scope, request unattended access and promptly enter the A36 key. A new request requires a fresh handshake. No person at the remote PC needs to approve this connection.
5. The technician can end a session and reconnect with the same authorization while it remains enabled. The owner can press **STOP sharing** or **Disable unattended access** to end the connection and invalidate the key. Closing Host, locking Windows or losing the selected primary display also removes the grant. Create a new key before the next unattended visit. Never disable the operating system's lock policy to keep access available.

**Scope and revocation.** Only one session at a time can use a Host. A managed unattended connection supports viewing, chat and optional pointer clicks. File handoff, a second helper tab and remote typing are unavailable in this mode. Pause or removal of click permission downgrades the current connection. Use Stop to revoke future access as well. A remote disconnect alone leaves the grant enabled. The local diagnostics service cannot log anyone in, unlock Windows, persist access across reboot or control UAC. Secure desktops, RDP sessions and logged-out computers are outside the supported scope.

**If the host appears offline**, check tenant, enrollment, selected browser certificate, local desktop, Host status and device time. The Hub hides unattended availability from other technicians. A stale listing is insufficient to connect. A rejected or late attempt requires a fresh request. An existing grant can be retried until the owner revokes it. A compromised certificate needs administrative disablement as well as local revocation.

