# AEGIS M71 • Country access

The account Hub applies one policy to all companies. Only the administrator designated by the server operator can change it in **Computers → Country access** or **Security → Manage country access**. Other signed-in users can see their own connection classification. No file upload endpoint is exposed to remote users.

## Prepare the data

Use the [IP2Location DB1 IP-Country](https://www.ip2location.com/databases/db1-ip-country) CSV product. Obtain the files under your own license, verify their origin and vendor checksum, and extract them before importing. Retain the release date, checksum and license with the backup. No vendor data ships with AEGIS.

Use the separate DB1 IPv4 and IPv6 files with four fields in this order.

| Field | Required form |
| --- | --- |
| ip_from | First address as an unsigned decimal integer |
| ip_to | Last address as an unsigned decimal integer, inclusive |
| country_code | Two uppercase letters or a dash for an unknown range |
| country_name | Name, quoted if it contains a comma. A dash or blank is accepted for an unassigned range |

The parser accepts UTF-8, optional byte order mark, optional column header, LF or CRLF, and quoted or plain fields. Use commas, tabs or semicolons as separators. Empty trailing columns are allowed. Extra data columns are refused. Use ascending nonoverlapping ranges. The IPv4 input is required. IPv4-mapped IPv6 addresses use that input. The optional IPv6 input supplies native IPv6 coverage. AEGIS excludes unknown rows from the index. A maximum of 12 million combined records uses up to 408 MB for the fixed-width index. Allow extra memory for the importer and service. Other DB products, CIDR, ZIP, XLSX and BIN files are outside this format.

## Diagnose a row-one error before downtime

From the extracted M71 kit, run the read-only check as your normal user with the original, extracted CSV. It builds the same index in memory as the importer. It does not open the live ledger or restart anything.

```sh
sha256sum /srv/db1/IP2LOCATION-LITE-DB1.CSV
./country-access.sh check /srv/db1/IP2LOCATION-LITE-DB1.CSV
```

The old importer could reject an empty name in the first unassigned range. A first row of `"0","16777215","-","-"` or `"0","16777215","-",""` is valid in R1. Do not remove ranges or invent countries. A ZIP, wrong edition, spreadsheet conversion, bad quotes or nonempty extra columns need the original four-field file. Compare the file SHA-256, not the separate index digest. Check both paths if using two CSV files.

## Install or refresh on Linux

1. For an existing deployment, back up first and run `sudo ./setup.sh --upgrade` from M71 during a maintenance window. On a new server, install the account service first. Verify the extracted Linux kit. Keep a server console open for local recovery. Check that the service receives direct peer IPs. A proxy or VPN changes which address the Hub sees. Direct mode rejects forwarded requests when enforcing a policy. For Cloudflare verify the visitor path before enforcing. Read [Portal operations](M71-PORTAL.md) for proxy restrictions.
2. Schedule downtime. The helper stages and validates the whole CSV before stopping the service. After successful preflight, it stops an active service and requests a restart when it exits. Connected sessions will end. Back up the complete private data directory and the matching runtime and configuration while the service is stopped. Include all history and country index files.
3. From the verified kit, replace the two account examples with your existing top-level tenant ID and its administrator username. The helper stages the files privately in /run for the service user, so check that filesystem has room. The second CSV is optional.

```sh
sha256sum --strict --quiet -c SHA256SUMS.txt
sudo ./country-access.sh import ExampleCompany owner /srv/db1/ipv4.csv /srv/db1/ipv6.csv
sudo systemctl status aegis-team.service
```

4. Verify the actual HTTPS console. Sign in to the designated administrator account. Open **Computers → Country access**. Check the import time, IPv4 and IPv6 range counts and the database digest in the details tooltip. First import starts in **Monitor only**. A refresh preserves the current rules and enforcement state. A new database can change the operator's classification, so consider switching to monitoring before a refresh and verify access afterward.

With no import the country filter is inactive. The existing application firewall and account throttles remain enabled. The import utility refuses non-admin and client-company operators. It writes a private, content-addressed index beside the ledger, then records the digest and owner in the ledger. A missing or altered required index prevents startup. Re-import only from verified data. Retain prior indexes as long as a backup depends on them.

## Set an allow list

1. Open **Computers → Country access** or **Security → Manage country access**. Pick **Allow only selected countries**. Search names or two-letter codes and check the countries that should have access. **Selected only** reviews your draft. **Clear selection** resets the draft without applying it. For a deny list choose **Block selected countries** instead.
2. Choose **Monitor only**. Enter a representative public IP or leave the field empty to test your current peer. Choose **Preview rule**. The result shows both the test address and your current connection. An allow list requires at least one country.
3. Confirm your password and apply. Inspect the request counts and repeat the preview for each office, mobile egress, technician and managed host network. The counters count HTTP requests since service start. They do not count unique people.
4. Reopen the dialog, choose **Enforce on new requests**, preview again and apply. The server prevents a change that would immediately block your own peer. Verify new logins from allowed and denied networks. A stale editor must reload before it can save.

**Direct private and loopback peers are exempt from country rules.** This covers RFC 1918 IPv4, 127/8, ::1, IPv6 unique-local addresses and IPv4-mapped equivalents. Other unmapped addresses are denied in both enforcement modes. Authenticate as usual and verify every public path first.

The rule covers incoming HTTP requests to the account listener, including sign-in, the console and assets, native account API, web desk and new WebSocket handshakes. Local GET health probes, sign-out, device unlink and session termination remain available. A policy edit does not kill already upgraded streams. Use the session controls to end active sessions. Other listeners and direct LAN access are separate.

## Change the operator

Create a second administrator in the same independent company and confirm the replacement can authenticate. The current owner opens **Members → Delegate policy** for that administrator and confirms their own password. Verify **Country access** in the new account before retiring the old account. An imported database and its rule cover every company on the service.

## Recovery and validation

To return to monitoring locally with an intact database, run from the verified Linux kit.

```sh
sudo ./country-access.sh monitor
sudo systemctl status aegis-team.service
```

If a required database is missing or corrupt, restore the matching private ledger, indexes and history together from a verified backup. Preserve the failed state for diagnosis. Monitoring mode still requires an intact index. For a custom deployment, stop the account writer and run the following as the service account with absolute paths. Restrict data files to that account.

```sh
aegis-hub geo-install -config /opt/aegis-team/server.json -tenant ExampleCompany -user owner -ipv4 /srv/db1/ipv4.csv -ipv6 /srv/db1/ipv6.csv
aegis-hub geo-monitor -config /opt/aegis-team/server.json
```

The second command is a separate recovery operation. Reassign policy ownership by reimporting with the new designated administrator. Operator edits require a current session, password confirmation and the expected revision. The ledger records changes with an actor, timestamp and policy digest. Avoid assuming country accuracy for travelers, VPNs, NAT, stale data or shared networks. Retain identity checks and perimeter protection. This filter does not inspect encrypted desktop content or provide upstream DDoS mitigation.
