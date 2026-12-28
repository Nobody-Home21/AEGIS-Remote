# AEGIS M71 • One-shot Hub and team accounts

**December 28, 2026 · Engineering evaluation only**

Use the Linux **native** kit for the server and the Windows **native** kit for the PCs. This is a separate installation from the Assist server, the old certificate Hub and the presence-only managed service. Keep existing deployments and their data intact. Use a new service address or a separate port. No TeamViewer account or other vendor service is involved.

## 1. Install the Linux server

For a first installation use an x86-64 Linux server with systemd, glibc 2.38 or newer, Python 3.9 or newer, OpenSSL, system CA roots, useradd, libgcc and libm. A recent Ubuntu Server 24.04 installation is a reasonable starting point. Check the package digest against the supplied download list before running anything as root. Choose a DNS name that resolves to this server from the test PCs. Use the actual name throughout. The example below assumes the archive is in the current directory.

```bash
tar -xzf AEGIS-M71-Native-Linux-x64.tar.gz
cd AEGIS-M71-Native-Linux-x64
sha256sum --strict --quiet -c SHA256SUMS.txt
sudo ./setup.sh
```

**Existing M62 through M70 account server** — Read section 5 before installing and run `sudo ./setup.sh --upgrade` from the new kit. Rerunning setup with no options keeps the installed version.

The installer asks for the DNS name, one server TLS option, the tenant ID, initial administrator username and a hidden password. Default HTTPS is TCP 443. Use `sudo ./setup.sh --port 8443` if 443 is in use, and include the port in the client address. Permit only the required test networks. The installer leaves firewall, DNS and trust settings alone.

- **Automatic certificate** uses an installed Certbot, a public DNS name and an available inbound HTTP challenge on TCP 80. Certbot handles its own registration prompts. The installer adds a deploy hook for that certificate. Check the server's Certbot renewal schedule separately. This option contacts a certificate authority and can make the DNS name public. For an isolated pilot choose the existing certificate option.
- **Existing certificate** takes a PEM full chain with the server certificate first, plus the matching unencrypted PEM private key. Use a certificate with the DNS name in its SAN and a chain already trusted by the Linux server and client computers. Keep the source key private. Installation verifies the chain, hostname and key pair. The operator handles one server identity. End users never import certificates.

Choose a short tenant ID such as `Palace`. Tenant IDs are case-sensitive at sign-in. Usernames ignore case. Names use 1–64 ASCII letters, digits, dots, underscores or hyphens and begin with a letter or digit. Use a unique password of 14–256 characters. The Hub uses its own accounts. Do not enter your Microsoft 365 or Windows password.

After startup the installer probes the service locally using the configured DNS name for TLS verification and prints the URL. The service runs as `aegis-team`. The Hub, directory, browser desk, API and relay use the same HTTPS listener. Keep TLS end-to-end with the Hub and use a recent browser supporting TLS 1.3 and X25519MLKEM768. No browser plug-in is needed.

### Country filtering

Follow [Country access](M71-COUNTRY-ACCESS.md) to import IP2Location DB1 data, designate a firewall administrator and preview country allow or block lists. Keep the team.geo-* indexes with the protected ledger on backup and recovery.

## 2. Set up the team

These steps describe local account mode. Before switching to federated sign-in, review the Host-only enrollment restriction in [Pilot operations](M71-PILOT.md).

Open the printed base URL in a current Chromium browser, for example `https://support.example.org`. Sign in with your AEGIS username and password. The Hub finds your company. A qualified username such as `alex@Palace` selects a company explicitly when identical credentials appear twice or more than eight accounts share a username. Use the exact company ID after the @ sign. Select **Members → Add member**. Give each person a distinct account. Send credentials over an approved private channel. Use **Host only** for PCs that only receive support. Do not distribute the administrator login.

| Role | Sign in on Host | Sign in on Full | Web directory and session requests | Manage members and devices |
| --- | --- | --- | --- | --- |
| Host only | Yes | No | No | No |
| Technician | Yes | Yes | Yes | No |
| Administrator | Yes | Yes | Yes | Yes |

By default technicians can see their own company’s computers. In the optional strict federation profile, grants limit the computers each web operator can access. See [pilot controls](M71-PILOT.md). Administrators can rename or unlink a computer from its **•••** menu. Use **Members** to disable, enable or reset another account. Select your username to change your password. Changing a password or disabling an account ends its sessions, revokes device credentials and removes its active device links. Enabling it requires the PCs to sign in again. Sign out closes sessions started by that browser login. Sign out all browsers also stops other browser sessions for this account. A browser login can span several tabs.

### Manage client companies

1. Sign in as an administrator of an independent company. **Computers** and **Members** always refer to that company. Select **Clients → Add client**, choose the client company ID and create its first administrator.
2. Select **Members** on a client row. The page and confirmation identify the client. You can create, disable, enable, reset and remove its users. Keep at least one enabled administrator. Clients can administer their own members. They cannot create more companies, change a sibling company or see your computers.
3. **Suspend** ends the client’s sessions, revokes its device links and signs out its users. **Resume** restores users who were enabled before suspension. The computers must be linked again. **Remove** is permanent. The Hub invalidates credentials and retains reserved identifiers, revoked records and audit history. Removal does not erase historical records or backups.
4. Select **Computers** to work with your own fleet without changing sign-ins. Managing client accounts gives no automatic right to view client desktops. To support a client, use an authorized technician identity in that client company. Existing independent companies stay independent. The server operator can still use `--new-tenant` to create a separate top-level company.

## 3. Link the Windows computers

Extract the Windows native kit to a short local path. Run `Check-This-PC.cmd` for the package check on the target PC. Open `Start-AEGIS.exe` and install one edition per machine. Keep the launcher with its Windows folder. The included NSIS installers are unsigned evaluation builds. Respect your organization's application control policy.

1. On a technician PC, install **Full**. Choose **Remote control → Join your Hub** or **Settings → Account**.
2. On a receiving PC, install **Host** and open **Host overview → Managed Hub**. A second **Full** PC can also receive help.
3. Enter the Hub DNS name or HTTPS URL, username and account password. Check the computer name. Select **Sign in and link this PC**.
4. Open **Computers** in the web console. Both editions appear with their names, linked user, edition, Support ID and status. Search by name, user or number. Full also has a **Managed Hub** list. It omits itself.
5. To sign out on a PC, open **Account and computer → Sign out → Sign out and unlink**. In Full you can also use **Settings → Account**. Sign in again after expiration or revocation. The same account, edition, Hub URL and local Windows profile reuse the ID as long as the local identity file is retained. A different Windows profile has its own device link. A policy-specified `AEGIS_HUB_CLIENT_CONFIG` takes priority. An ordinary certificate profile can be retained while using a separate account profile.

The account password is used to authenticate the account over HTTPS. The Hub stores a salted PBKDF2-HMAC-SHA256 verifier with 600,000 iterations and a digest of each random device token. Browser sessions use secure HttpOnly SameSite cookies, expire after eight hours and end on server restart. Device credentials last 30 days and are protected by the current Windows user's DPAPI profile. Signing out removes the saved token. Keep the profile private and do not clone it to another PC.

If the old server cannot be reached or the saved profile is damaged, stop sharing and choose **Forget this PC**. Confirm the local removal. This keeps the local identity, clears the device credential and allows sign-in again. Have the old administrator unlink that computer separately. The CLI equivalent is `./Hub/aegis-link team-forget -config "$HOME/.aegis-team/team.device" -confirm local-only`. Re-linking with the same identity updates the display name supplied at sign-in.

## 4. Request a session

**Online** includes computers with recent activity, including **Ready** and online **Busy** devices. **Ready** accepts a request. **Busy** means an outstanding request or session has reserved the computer. Only one request at a time can proceed. An expired device requires a new sign-in. The search box accepts bare digits, spaces or hyphens. Use the Hub Support ID for Hub sessions.

1. Start Full or Host on an unlocked Windows desktop. The receiver offers an attended code when no active password is configured. Full’s **Partner ID** bar remains accessible when receiving support. Closing the main window hides it in the notification area. Click the AEGIS icon to reopen it. Right-click to check activity, stop sharing or open settings. Use **Exit AEGIS** in the tray before updating.
2. Choose **Connect** on a ready computer. Full also offers the **Managed Hub** list. For attended help, request only the scope needed. The person at the PC must review and approve it. Verify the fingerprint before entering the code. **Copy code** works next to **Show code**. The clipboard may retain the code, so clear it after use.
3. A fresh native invitation lasts ten minutes for one attempt. An unused automatic invitation rotates. The visible code hides after 30 seconds or when focus moves away. Browser and native Hub requests allow up to five minutes for approval and up to five minutes to pair after approval, subject to the host invitation still being valid. Start a fresh share if time runs out.
4. With **Personal password** active, confirm the fingerprint against the owner’s saved record, then use the separate device password. See [personal setup](M71-ACCESS.md). The Hub account still controls directory access. End the session when finished. Stop sharing on the host to disable further connections.

### Exact-ID invitations

In Full or the web desk, enter a permanent 16-digit partner ID on the same Hub. Matching devices in your directory retain their ordinary permissions. For another company's PC the Hub can forward a one-time request when that PC accepts invitations. Verify the requester’s company and name before approving. A free-form name, partial ID, personal password or managed key cannot be used to look up an external computer. The Hub limits external requests to three per destination and six per technician in five minutes. Additional request budgets and single-host reservations still apply.

Upgrade both the Hub and clients to M71 for the current web desk, input and file controls. The WebAssembly assets and Hub must come from the same distribution. Keep the original service folder, ledger, history files, HTTPS material and configuration together in a protected backup. An older Hub cannot read a ledger that contains the new external-session field. Restore matching software and data for a rollback.

### Security panel and request protection

On the account server, the designated operator can open **Computers → Country access** to manage the Hub-wide country rule. Open **Security** to check the active policy for your connection. The request filter is built into `serve-team`. It rejects unexpected methods and method overrides, ambiguous critical headers, absolute request URLs, queries, encoded or ambiguous paths, oversized declared bodies and unsupported encodings. It limits paths to 256 bytes and headers to 64 entries. Route-specific body and authorization checks remain in effect. This is an application-specific WAF. There is no perimeter traffic scrubbing or managed rule feed.

| Scope | Consequence |
| --- | --- |
| Same technician and computer | Three new session records within 30 seconds. Additional starts are throttled. Retrying the same committed request does not create another record. |
| Account sign-in | Eight attempts per account key per minute, with a separate address limit. |
| Protected requests from one IP within a rolling 60 seconds | Five failed or malformed requests, a sixteenth session request or three repeated throttles trigger a fixed ten-minute block. |
| Portal requests | More than 160 requests in a fixed ten-second window triggers a ten-minute IP block. Routine desktop heartbeats are outside this burst counter. Repeated invalid routes and unsupported methods also count toward the failure limit. |
| During the block | The sign-in page, static assets, directory, device requests and new sessions return HTTP 429 with `Retry-After`. Refresh the block page to see remaining minutes and seconds. Retrying never extends the deadline. Logout, device unlink, session termination and local health probes remain available. Existing upgraded streams stay connected. |

Direct mode uses the TLS peer. For Cloudflare use [verified visitor addresses](M71-PORTAL.md). Use direct TLS in the pilot. A proxy or shared NAT can put many users behind a single limit. The IP table holds up to 16,384 peers in one running process. A full table with no expired entries temporarily refuses new peers. The Hub commits active blocks to the private account ledger before it returns the penalty. Restarting resets only the short attempt counters. Expiry uses the original UTC deadline, including offline time. Retries never extend it. Keep system time synchronized and protect backups containing IP addresses. The Hub prunes expired blocks. An invalid ledger or implausible future deadline stops startup. Correct the clock or recover a consistent ledger before retrying. Separate invitation, account and local personal-password rules still apply. This protection does not extend to separate Assist or certificate listeners.

## 5. Operate and recover

Run the following from the extracted Linux kit. The first two commands are read-only. The later commands change service state. Schedule any stop or restart since it interrupts active support sessions.

```bash
sudo systemctl status aegis-team --no-pager
sudo journalctl -u aegis-team -n 80 --no-pager
sudo ./setup.sh
sudo ./setup.sh --upgrade
sudo ./setup.sh --change-port --port 8443
sudo ./setup.sh --new-tenant
sudo ./setup.sh --reset-admin
sudo ./setup.sh --rotate --cert /secure/fullchain.pem --key /secure/privkey.pem
```

A plain rerun preserves the installed binaries, database and certificates, starts the service if necessary and checks HTTPS. It is not an upgrade. **New tenant** creates another directory with its own administrator. **Reset admin** changes the password of an existing enabled administrator in the selected tenant. Its linked PCs must sign in again. **Rotate** verifies and replaces the server files, restarts, checks HTTPS and restores the old pair if startup fails. Automatic renewal uses the same check.

### Upgrades, backups and recovery

- Stop the service for a consistent backup. Protect the entire `/var/lib/aegis-team` and `/opt/aegis-team` directories, the systemd unit and any renewal configuration. Preserve ownership and permissions. Store a copy offline. These files include credential material.
- Run `sudo ./setup.sh --upgrade` from the new kit. Setup stops the service, protects the old program and ledger under `/opt/aegis-before-m71-*`, swaps the binaries and Web assets and checks the service. The staged Hub validates a stopped copy including referenced history before the swap. If readiness fails, setup stops the service and compares the complete current ledger and history with the backup. When unchanged it restores the previous runtime and restarts it. If state changed it retains M71 for diagnosis. It never overwrites current data with a stale snapshot. Restore an old runtime only with the matching pre-upgrade state in an isolated test. A rollback loses later changes and may reinstate revoked credentials. Reconcile those before allowing clients back.
- The installer shows the current address. An ordinary rerun rejects a different port or DNS name. Use `--change-port --port 8443` to actually change ports. It rolls the configuration back if restart or HTTPS verification fails. Re-link computers to a changed address. Certificate replacement uses `--rotate`.
- Monitor HTTPS `/livez` for the running process and `/readyz` or `/healthz` for Hub readiness. A failed durable commit can stop further writes. On a failed logout, close the browser, check free space, permissions and logs, and restart after repair. Startup revokes still-open sessions. Do not delete the ledger to clear an error.
- The account Hub has one writer. It archives audit records at 24,000 events and eligible completed sessions at 9,000 session records. It retains active sessions, recent requests and the newest 256 terminal sessions. **Keep `team.json` and every `aegis-history-*.json` file together.** Startup verifies linked files and rejects missing or corrupt history. The registry remains bounded at 10,000 records, including retained records. Monitor disk and memory use as history grows.
- To recover, stop `aegis-team`, preserve the failing state, then restore a consistent backup including all linked history with the original service ownership and modes. Verify the address, certificate, time and logs. Start it on a restricted network, check readiness, sign in, verify tenant boundaries and revoke stale links before reopening access. The installer’s `--reset-admin` is for a forgotten administrator password after the ledger is readable.

| Symptom | First check |
| --- | --- |
| Browser asks for a client certificate | Confirm you opened the new base URL and that the unit runs `serve-team`. The previous `serve-web` listener is separate. |
| TLS or health check fails | Confirm the DNS SAN, chain, trusted root, time and configured port. Check the service log. Do not bypass verification. |
| Login rejected | Check the role and username. For ambiguous credentials try `username@company`. After repeated failures wait for the displayed countdown. Host-only accounts cannot use Full or the browser. |
| Computer shows Online without Connect | Start sharing in Full or Host and allow a few seconds for its heartbeat. Refresh the list. |
| No machine after switching profiles | Sign in in the intended Windows account. Old invitation enrollments do not migrate automatically. |
| Windows policy blocks an installer | Keep protection enabled. Use a controlled test VM and obtain the organization's release approval before deployment. |

## Optional Linux checks

For an unprivileged, temporary loopback rehearsal use `./setup.sh --lab "$HOME/aegis-test" --check-only` with a fresh directory. It creates an isolated short-lived test CA, removes the signing key, starts the real Hub, validates HTTPS with its own test root and stops. It leaves the private lab files for reuse and never installs trust. Omit `--check-only` to run in the foreground. This rehearsal does not prepare a server for other devices.

For command-line device binding on a Linux test PC the following Bash example reads the password without displaying it. Use an address trusted by that PC.

```bash
umask 077
read -rs -p 'AEGIS password  ' secret
printf '\n'
printf '%s\n' "$secret" | ./Hub/aegis-link team-login \
  -hub https://support.example.org -user helpdesk \
  -edition full -alias Desk01 -destination "$HOME/.aegis-team"
unset secret
./Hub/aegis-link devices -config "$HOME/.aegis-team/team.device"
```

Linux CLI credentials use owner-only permissions. Use `team-logout -config` with the same path to unlink. The CLI is a connector. Linux operators can use the browser desk. The Windows Full and Host screen-sharing UI does not run on Linux.
