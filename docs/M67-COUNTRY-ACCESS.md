# AEGIS M67 • Country access

The account Hub applies one policy to all companies. Only the administrator designated by the server operator can change it in **Security → Manage country access**. Other signed-in users can see their own connection classification. No file upload endpoint is exposed to remote users.

## Prepare the data

Use the [IP2Location DB1 IP-Country](https://www.ip2location.com/databases/db1-ip-country) CSV product. Obtain the files under your own license, verify their origin and vendor checksum, and extract them before importing. Retain the release date, checksum and license with the backup. No vendor data ships with AEGIS.

Use the separate DB1 IPv4 and IPv6 files with four fields in this order.

| Field | Required form |
| --- | --- |
| ip_from | First address as an unsigned decimal integer |
| ip_to | Last address as an unsigned decimal integer, inclusive |
| country_code | Two uppercase letters or a dash for an unknown range |
| country_name | Nonempty name, quoted if it contains a comma |

The parser accepts UTF-8, optional byte order mark, optional column header, LF or CRLF, and quoted or plain fields. Use ascending nonoverlapping ranges. The IPv4 input is required. IPv4-mapped IPv6 addresses use that input. The optional IPv6 input supplies native IPv6 coverage. AEGIS excludes unknown rows from the index. A maximum of 12 million combined records uses up to 408 MB for the fixed-width index. Allow extra memory for the importer and service. Other DB products, CIDR, ZIP, XLSX and BIN files are outside this format.

## Install or refresh on Linux

1. Finish installing the M67 account service. Verify the extracted Linux kit. Keep a server console open for local recovery. Check that the service receives direct peer IPs. A proxy or VPN changes which address the Hub sees. Forwarding headers are ignored.
2. Schedule downtime. The helper stops an active service and requests a restart when it exits. Connected sessions will end. Back up the complete private data directory and the matching runtime and configuration while the service is stopped. Include all history and country index files.
3. From the verified kit, replace the two account examples with your existing top-level tenant ID and its administrator username. The helper stages the files privately in /run for the service user, so check that filesystem has room. The second CSV is optional.

```sh
sha256sum --strict --quiet -c SHA256SUMS.txt
sudo ./country-access.sh import ExampleCompany owner /srv/db1/ipv4.csv /srv/db1/ipv6.csv
sudo systemctl status aegis-team.service
```

4. Verify the actual HTTPS console. Open **Security** in the designated account. Check the import time, IPv4 and IPv6 range counts and the database digest in the details tooltip. First import starts in **Monitor only**. A refresh preserves the current rules and enforcement state. A new database can change the operator's classification, so consider switching to monitoring before a refresh and verify access afterward.

With no import the country filter is inactive. The existing application firewall and account throttles remain enabled. The import utility refuses non-admin and client-company operators. It writes a private, content-addressed index beside the ledger, then records the digest and owner in the ledger. A missing or altered required index prevents startup. Re-import only from verified data. Retain prior indexes as long as a backup depends on them.

## Set an allow list

1. Open **Security → Manage country access**. Pick **Allow only selected countries**. Search names or two-letter codes and check the countries that should have access. For a deny list choose **Block selected countries** instead.
2. Choose **Monitor only**. Enter a representative public IP or leave the field empty to test your current peer. Choose **Preview rule**. The result shows both the test address and your current connection. An allow list requires at least one country.
3. Confirm your password and apply. Inspect the request counts and repeat the preview for each office, mobile egress, technician and managed host network. The counters count HTTP requests since service start. They do not count unique people.
4. Reopen the dialog, choose **Enforce on new requests**, preview again and apply. The server prevents a change that would immediately block your own peer. Verify new logins from allowed and denied networks. A stale editor must reload before it can save.

**Unmapped addresses are denied in both enforcement modes.** This includes missing IPv6 coverage, many private networks and gaps in the database. A private management address may only be able to preview rules in monitoring mode. Never enable enforcement until the operator and intended networks are mapped.

The rule covers incoming HTTP requests to the account listener, including sign-in, the console and assets, native account API, web desk and new WebSocket handshakes. Local GET health probes, sign-out, device unlink and session termination remain available. A policy edit does not kill already upgraded streams. Use the session controls to end active sessions. Other listeners and direct LAN access are separate.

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
