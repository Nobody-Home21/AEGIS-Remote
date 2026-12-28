# AEGIS M71 • Pilot operations

**3.6.0.72 · December 28, 2026 · Isolated engineering evaluation**

Use a disposable test network, two Windows test machines, a Linux x64 server, fictitious organizations and non-sensitive files. This build is unsigned. Keep operating-system and endpoint protections enabled. The separate verification report lists the checks that still require physical equipment, authorized credentials or external approval.

## 1. Install a matching set

1. Check the external SHA-256 list against the files you downloaded. Use a trusted channel for the expected values. On Windows, verify the One-Shot archive with `Get-FileHash .\AEGIS-M71-One-Shot.zip -Algorithm SHA256`. Extract to a short private path, with no prior installation files in it.
2. Follow [Hub and team setup](M71-TEAM.md). An existing account Hub needs a protected backup and the explicit `--upgrade` option. Use the same revision of Hub, web codec, starter and Windows clients. The Linux service serves the web UI itself.
3. On Windows, keep `AEGIS-M71-Win` together. Run `Check-This-PC.cmd` from that directory. Use `Start-AEGIS.exe` to choose Full, Host or portable Quick Support. Full and Host are alternative installations on a given PC. Exit from the tray before upgrading. Check received-file paths and settings with [Windows and web access](M71-ACCESS.md).
4. In local account mode, link a PC using an account in its own company. Enter the hostname and credentials. Use `user@company` only to disambiguate a shared login or explicitly select a company. A machine password controls remote access to that machine. It is separate from the operator's account password.
5. In **Computers**, search by name or partner ID, select a computer and review the target, access mode and permissions. Full keeps its partner field visible while the directory is open. Review the remote identity and obtain authorization before sending a request. **Sign out** ends work from the current browser login, including shared tabs. **Sign out all browsers** revokes other browser logins on the same account.

**Windows session checks.** Verify the close button, notification badge, tray restore and explicit exit. Test both options for receiving support while Full supplies support. Check opt-out persistence through a restart, Explorer restart, scale changes, sleep and lock. Do not assume access at the Windows sign-in screen or elevation prompt. The screen-sharing desktop must be available. Quick Support is foreground and attended.

**Exchange checks.** In the account remote desk, drop a nonempty regular file or choose one using the file picker. Both paths use the same filename and size validation. One-time sessions require acceptance before delivery. An authenticated personal session can publish the verified file under Downloads/AEGIS Inbox automatically. Treat all received files as untrusted. Nothing should auto-execute. The limit is 5,000,000,000 bytes per file. A receiving stream has a 10,000,000,000-byte and 256-offer budget. Keep 256 MiB free beyond the incoming data on the native receiver. Use a browser with a streaming file destination for large returns. Clipboard exchange uses reviewed, explicit actions with a 20,000,000-byte UTF-8 limit. The account desk does not resume interrupted transfers across sessions. The separate Assist workflow has different rules.

## 2. Keep tenant administration separate from network policy

**Members** manages accounts in the selected company. Independent company administrators can create one level of client companies from **Clients**. Suspending a client ends work, revokes device links and blocks sign-in. Resume requires new device enrollment. Another company's membership never grants automatic access to its computers.

Concurrent administration uses the directory version captured when opening a change. If a save conflicts, retain a copy of the draft, review the latest value, refresh and resubmit only if appropriate. **Activity** pages through verified live and archived events, up to 100 at a time. Use the date filters to export up to 10,000 matching events at once. Administrators see user-attributed records for their own tenant, other operators see their own. The paged export supplies the event hash, time, tenant, user, action, outcome and correlation where available. Legacy events can lack attribution and may be omitted if their original account no longer exists. GET remains a compatibility feed for the latest 100 live events. Keep the protected ledger and archives for investigation. This export excludes many system events and does not replace long-term audit storage.

Before enabling country enforcement, read [Country access](M71-COUNTRY-ACCESS.md). Run the read-only CSV check and review **Computers → Country access** after import. The operator must be an enabled administrator of an independent company. Confirm that a successor can sign in, then use **Members → Delegate policy** and reauthenticate. Verify access from the new account before changing the old account.

One country rule protects all companies on this listener. It evaluates the direct peer or the authenticated Cloudflare visitor address. See [Portal operations](M71-PORTAL.md) before enabling public traffic. An upstream proxy or NAT can collapse clients into the same rate limit and location. Use direct HTTPS for this test. Direct private and loopback peers are exempt from geography only. See [Portal operations](M71-PORTAL.md). Other unknown addresses are blocked under enforcement, including public IPv6 clients when using IPv4-only data. Keep an authorized local administrator with shell access to the server for recovery. Use `sudo ./country-access.sh monitor` from the verified kit if the policy blocks administration. That operation interrupts service. Ban expiry keeps its original deadline across restarts.

## 3. Optional strict enterprise browser sign-in

**Test with a disposable instance first.** Default local sign-in remains available until an administrator installs a federation policy. Strict mode is service-wide. It requires an OpenID Connect public client that accepts authorization code flow with S256 PKCE, fragment response mode, `openid`, `max_age=300` and a redirect to the exact public HTTPS origin with a trailing slash. Configure the issuer to enforce MFA for the selected assurance value. Confirm the provider returns the expected `acr`, `auth_time`, `nonce`, singular audience and a current RS256 ID token with an approved key ID. An organization that does not meet these requirements cannot use this profile unchanged.

| Policy field | Required input |
| --- | --- |
| `issuer`, `authorization_endpoint`, `token_endpoint` | Fixed HTTPS endpoints for the authorized provider, without queries or fragments |
| `client_id`, `required_acr` | Public client identifier and exact approved assurance value |
| `tls_ca_pem` | PEM CA certificate for token endpoint trust |
| `keys` | Map from signing key ID to a public RSA JWK subset with `n` and `e`. Use unpadded base64url and `AQAB` for the exponent |
| `sites` | Map from named sites to arrays of 16-digit support ID strings |
| `memberships` | List of objects containing `sub`, `tenant`, `user`, `sites`, `devices` and `until`. The two arrays contain site names and explicit support IDs. Expiry is UTC Unix seconds |

Pre-create local accounts. Each issuer subject maps to exactly one eligible local account. Map two distinct active administrators per independent tenant with more than 24 hours of validity each. Include the country operator. The console warns within 14 days of expiry. Stagger renewals and keep the emergency mapping and provider recovery procedures offline. Expired credentials will be denied. Use explicit device grants. An empty grant set gives no devices. See `tools/tests/m71_federation.py` in Source for an executable example with temporary local keys. Never install its sample identities. Keep the reviewed configuration outside the kit in a private service-owned directory with file mode 0600. Store only public keys and approved identifiers in the policy.

During a planned interruption, stop the service, take a snapshot as described below, then apply the policy using the service account.

```bash
sudo -u aegis-team /opt/aegis-team/Hub/aegis-hub team-check-federation -config /opt/aegis-team/server.json -policy /var/lib/aegis-team/identity.json || exit 1
sudo -u aegis-team /opt/aegis-team/Hub/aegis-hub team-federate \
  -config /opt/aegis-team/server.json \
  -policy /var/lib/aegis-team/identity.json
sudo systemctl start aegis-team
sudo systemctl is-active aegis-team
```

Confirm sign-in, mapped devices, denial of unassigned IDs, Host enrollment and country management before approving a test. Password-only console and native technician sign-in are intentionally unavailable in strict mode. New native password enrollment is limited to Host-only identities on Host. Existing receiver credentials must be inventoried and unlinked when access should end. External exact-ID invitations are disabled in strict mode. The local administrator password is still required for country changes. Browser access ends by the earliest of token expiry, grant expiry and eight hours. Changes made solely at the identity provider do not instantly revoke existing sessions. Disable the account on the Hub for immediate action.

Plan overlapping signing keys before provider rollover. Keep an offline copy of a previously tested policy. To recover, correct and replace the mapping offline using the same command. A password reset does not turn off strict sign-in. There is no automatic fallback. Before reverting to a pre-enrollment snapshot, isolate the service and reconcile newer records and revocations.

## 4. Cold recovery and rollback

The recovery helper operates on the standard Linux installation. It holds the same directory lock as the Hub. It checks the ledger, history files, country indexes, runtime, codec, active server certificate and private key, server configuration and unit as a single inventory. It does not copy external renewal accounts, CA stores, network settings or external identity provider configuration. Back those up separately. The identity policy in use is embedded in the protected ledger. Protect its separately managed source file as well.

Install age and age-keygen. Generate an X25519 key on an isolated machine using `age-keygen -o /secure/offline/aegis.key` in a root-owned 0700 directory. Keep the identity offline with mode 0600. Give the backup host only the verified public recipient beginning with age1. Snapshots stream to age. Local upgrade rollback data and verification and staging areas still require encrypted storage. Use `stage-legacy` with the M68 inventory fingerprint for earlier folders. Stop writers and pause certificate rotation before starting. Use a new destination for each snapshot.

```bash
sudo install -d -m 700 /mnt/private/aegis
read -r -p "Verified public age recipient " RECIPIENT
sudo systemctl stop aegis-team
sudo python3 -I -B ./recovery.py snapshot /mnt/private/aegis/before-m71.age --recipient "$RECIPIENT"
```

Record the printed fingerprint separately. Start the service again after a successful backup, or proceed with the planned maintenance. If backup fails, preserve the original installation, resolve the reported error and restore availability before rescheduling. On an isolated replacement, verify the independently recorded value and stage into a new directory.

```bash
read -r -p "Trusted encrypted file SHA-256 " PIN
sudo python3 -I -B ./recovery.py verify /mnt/private/aegis/before-m71.age "$PIN" --identity /secure/offline/aegis.key --scratch /mnt/private/aegis
sudo python3 -I -B ./recovery.py stage /mnt/private/aegis/before-m71.age "$PIN" /mnt/private/aegis/recovered --identity /secure/offline/aegis.key
```

Staging never starts a service or overwrites the live installation. Review the saved runtime against its trusted release, validate the restored ledger with the matching Hub's `inspect-state -state` command, and restore standard absolute paths, permissions and service ownership on an isolated replacement. The application directory and executable files remain root-managed. The service account needs private read access to its certificate, key and configuration and exclusive write access to its state directory. Restore the unit, renewals and local DNS. Check the full TLS chain and time before opening ingress.

Verify an enabled login, rejected suspended account, rejected old cookie and device credential, surviving IP ban, country rule and latest audit sequence. Fence the old server before any cutover. Do not start two writers. Never replace newer state with an earlier snapshot without reconciling intervening changes, especially revocations. The setup upgrade path restores the old runtime on a readiness failure only when its state comparison permits it. Retain both generations for incident review. A stopped copy does not establish a five-minute recovery point.

## 5. Acceptance record

Keep the exact archive SHA-256, test date, OS and browser builds, tester, observed outcome and evidence location for each case. Keep secrets, real desktop contents and customer files out of evidence. Use the offline **Verification/Windows-trial.html** and **Verification/Display-check.html** in the Windows kit. Save exported records outside the extraction. Collect native windows with **Verification/Capture-UI-Visual-Acceptance.ps1** on an isolated interactive Windows desktop.

The evaluation includes source, a test workflow, a locked dependency inventory, notices and unsigned builds. An approved release process needs a reviewed lockfile, MSVC rebuild, authorized signing identity, timestamps, verification of the signed inner files, installers and launcher, and regression on those exact bytes. The source includes **installer/Build-Editions.ps1**, **installer/Build-Start.ps1** and **installer/Verify-ReleaseAuthenticode.ps1**. Do not edit a pinned installer in place. The Linux archive has independent byte checks but still needs publisher attestation. An independent security review, physical acceptance, recovery sign-off, mixed load and soak testing and an approved pilot are outstanding.


## Endpoint file acceptance

Use disposable machines and a private folder with ample space for browser staging and the final copy. Browser quotas can be smaller than free disk space. The 5 GB limit applies to the account desk. Assist is a separate workflow. From the source root, create a new random test file with PowerShell 7.2 or later.

```powershell
pwsh -NoProfile -File ./tools/tests/Test-EndpointFile.ps1 -Generate -File ./trial.bin
```

Record the SHA-256 separately. Transfer trial.bin on an authorized session. From the receiving source root run the following command and supply the received path and recorded digest.

```powershell
$received = Read-Host 'Path to the received file'
$expected = Read-Host 'SHA-256 from sender'
pwsh -NoProfile -File ./tools/tests/Test-EndpointFile.ps1 -File $received -ExpectedSHA256 $expected
```

Repeat with the endpoints reversed and a new file. Check rejection of an offer, cancellation, insufficient storage, duplicate names and absence of leftover partial files. A matched hash does not demonstrate the route, authorization or encryption by itself. Retain session evidence with test data only. The optional -Smoke flag on both commands is a 1,049,601-byte script check.
