# Portal operations · M71

Use the native **serve-team** listener for this workflow. The legacy Assist server is separate. Keep the kit and its scripts in a trusted administrator-controlled directory. Verify the external package digest before running anything. Use a lab before rolling out to a site.

## Watch requests

Run from the verified native Linux kit on the Hub. Read journal entries as an authorized operator. A user with journal access can omit sudo.

```sh
sudo python3 -I -B ./traffic.py --follow --since "2 minutes ago"
sudo python3 -I -B ./traffic.py --summary --since "1 hour ago"
sudo python3 -I -B ./traffic.py --status 403 --summary
sudo python3 -I -B ./traffic.py --peer 192.168.1.50
sudo python3 -I -B ./traffic.py --reason tls_failed
sudo journalctl -u aegis-team.service --since "15 minutes ago" -o cat --no-pager
```

Use Ctrl+C to stop following. Change the example IP to a real peer. The summary shows the top 20 peers, routes, outcomes and statuses. Counts beyond 16,384 distinct values per category share a bucket. Use smaller intervals for high traffic. Check service startup messages with the last command if the viewer is empty. For a foreground Hub, secure stderr with OS access controls. To inspect an exported journal use `python3 -I -B traffic.py --stdin --summary < saved.jsonl`.

| Event | What it shows |
| --- | --- |
| request | UTC, direct socket peer, internal classification, method, route template, response code, elapsed milliseconds to response and reason. The upgrade line records a WebSocket opening. |
| transport | Connection capacity, TLS failure or timeout, interrupted HTTP. Some clients cancel speculative connections. TLS failures alone do not identify ECH. |
| queue_overflow | Count of events lost before the next writable opportunity. The viewer always shows these notices, even with filters. |

Inspect `geo_block`, `ambiguous_proxy`, `crawler`, `unauthorized`, `rate_limited`, `invalid_request` and `service_error` together. HTTP status is the application response before streaming completes. A 429 can be a shared network limit. The log omits raw unknown paths, query strings, usernames, cookies, tokens, user agents, message contents and file names. Unmatched requests are grouped. Check the account Activity feed separately for authorized administrative history.

The queue holds 2,048 entries. A busy host, blocked stderr, shutdown, systemd journal rate limits or log rotation can lose entries. No guarantee of complete audit retention. Restrict IP access, test journal persistence across a reboot, set a site-appropriate retention and disk budget, monitor dropped events and forward to protected logging if required. Do not expose the journal over the portal. Requests stopped at an upstream firewall or CDN, and some errors before HTTP parsing, never appear as ordinary requests.

## Direct LAN access and Cloudflare

Geo rules skip direct peers in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, ::1 and fc00::/7. IPv4-mapped IPv6 is normalized first. Link-local, shared carrier space and other unknown addresses have no blanket exception. The exemption changes only the country decision. Authentication, authorization, throttling and persistent bans still apply. A VPN or NAT that assigns private addresses also places its clients inside this boundary.

Direct mode uses the TLS peer. With country enforcement enabled, ordinary requests arriving from a known Cloudflare network or carrying common forwarding headers are refused as `ambiguous_proxy`. With monitoring enabled such requests increment the would-block count. This change closes a path where the edge country could be evaluated instead of the visitor. A proxy stripping all identifying headers on a private connection would look like a local device. Do not place such a proxy on the LAN exception path.

### Verified Cloudflare access

Use this mode only when **every public client** connects via the proxied hostname, including native clients. Test native TLS, WebSockets and long transfers on a lab zone first. Direct public sessions, clients on unlisted edge networks, Cloudflare Tunnel and other proxies are unsupported in this mode. Direct LAN clients can continue using the private DNS record. If your installation serves native clients directly over public IPs, keep the direct design and separate the deployment paths before moving to this mode.

1. Back up the ledger and configuration, confirm direct LAN admin access and keep a local shell open. Put an existing country policy into **Monitor only** before upgrading. Keep equivalent restrictions at the network edge throughout this step. Maintain the visitor rules and rate limiting there as defense in depth.
2. Compare the ranges in `crates/aegis-hub/src/server/edge.rs` with the [published Cloudflare networks](https://www.cloudflare.com/ips/). Restrict origin ingress accordingly without exposing the private route. Changes require a reviewed rebuild. Check the origin supports Full (strict), HTTP/1.1, TLS 1.3 and X25519MLKEM768. Bypass caching on **all paths** of the AEGIS hostname. Never serve a previously allowed page from a shared cache.
3. Generate a fresh random 32-byte origin secret as 64 lowercase hexadecimal characters in a password manager. In [Modify Request Header](https://developers.cloudflare.com/rules/transform/examples/add-request-header-static-value/) use a rule scoped to this exact hostname, for example `http.host eq "support.example.org"`. **Set static** `X-Aegis-Origin` to the secret, overwriting any visitor value on every path. Keep this rule, origin logs and credentials private. Do not echo this header or send it to another origin. Keep [CF-Connecting-IP](https://developers.cloudflare.com/fundamentals/reference/http-headers/) intact. Disable Pseudo IPv4 overwrite and visitor-IP removal. Do not use Workers that can modify the visitor identity. This checks a shared secret and the ingress network. It does not provide per-request signatures.
4. On the M71 Linux Hub with systemd 247 or newer, verify the kit, stage the matching secret interactively and schedule a service restart. The helper refuses to replace existing credentials or a previous drop-in. Read both paths below before continuing. Restart disconnects sessions.

```sh
sha256sum --strict --quiet -c SHA256SUMS.txt
sudo python3 -I -B ./configure-cloudflare.py --stage
sudo systemctl daemon-reload
sudo systemctl restart aegis-team.service
sudo systemctl is-active aegis-team.service
sudo python3 -I -B ./traffic.py --since "10 minutes ago" --follow
```

5. From a separate external connection open **Security**. Require **Cloudflare verified** and the real visitor address. HTTP logs use `peer` for this address, `via` for the CDN socket, and `country` for the DB1 match if loaded. Transport errors always use the socket address. An invalid key, missing or duplicate visitor IP, edge-as-visitor, private visitor or direct public attempt returns 403 `unverified_edge` before country filtering, including during monitoring. LAN traffic with forwarded identity headers is rejected. Never trust X-Forwarded-For or a header alone to establish a LAN exemption.
6. In **Country access** check the IPv4 and IPv6 counts. **Without the IPv6 DB1 input, unmapped public IPv6 visitors will be denied by enforcement.** Monitor, preview an allowed and a denied IP, select **Enforce on new requests**, preview again, confirm the password and apply. Reopen the policy. Compare two real external networks with different expected outcomes and a direct LAN request. Check for HTTP 403 `geo_block` and review the journal after restart. Existing WebSocket sessions are not retrospectively reevaluated.
7. For recovery block public ingress first. From a local shell disable only `/etc/systemd/system/aegis-team.service.d/71-aegis-origin.conf` by moving it out of the drop-in directory. Reload systemd and restart as above. This restores direct mode. Store `/etc/aegis-team-edge/origin.key` as a secret separately from Hub data. For rotation coordinate replacing the key and edge rule during maintenance, preserve root-only permissions, restart and repeat these checks. A missing or invalid configured key prevents normal service startup.

### Distinguish TLS errors from country decisions

```sh
sudo python3 -I -B ./traffic.py --peer 192.168.10.51 --reason tls_failed --since "30 minutes ago"
sudo python3 -I -B ./traffic.py --detail no_common_group --since today --summary
```

M71 adds `detail` and elapsed milliseconds to failed handshakes. A disconnect before HTTP cannot be a Hub country-policy denial. `peer_closed` or `peer_reset` alone does not identify a certificate failure. For `peer_unknown_ca` or `peer_rejected_certificate` verify the issuer, full chain, validity, DNS name and TLS interception. Check `version_mismatch`, `no_common_group` and `alpn_mismatch` against client and edge capabilities. The Hub retains hybrid-only key exchange. A client without that group cannot validate the listener. Use the packaged hybrid diagnostic and current Chromium to compare the same hostname and private route. The old generic event cannot be reclassified retroactively.

## Intermittent certificate errors

Replace the sample hostname in all commands. From an affected Windows client use PowerShell 7.2 or later. The script also runs on Linux with PowerShell and connects only to the addresses returned for the supplied hostname. It preserves normal trust checks.

```powershell
pwsh -NoProfile -File ./Test-AegisPortal.ps1 -DnsName support.example.com
```

Compare each address, issuer, expiry, certificate digest and failure stage at a working and a failing time. Keep the output internal. A validated ordinary TLS connection does not establish that Chromium selected the same resolver or used the same encrypted ClientHello (ECH) configuration.

Using an approved DNS diagnostic host on the affected segment, compare every internal resolver individually and a working external view. Replace the sample resolver with its actual address. Use a recent dig with HTTPS record support, or query TYPE65.

```sh
for rr in A AAAA HTTPS; do
  dig @192.168.1.53 support.example.com "$rr" +noall +comments +answer +authority
done
```

1. If clients must connect directly to a private origin, keep A and AAAA consistent across sites. Use a certificate trusted by the endpoints with the actual portal hostname on every selected listener. A certificate trusted only by the CDN is insufficient for a direct browser. Check both IPv4 and IPv6.
2. If that private endpoint does not implement ECH, use an authoritative internal view for the hostname with no HTTPS type 65 answer (NOERROR/NODATA) instead of mixing private addresses with the CDN's HTTPS record, ECH configuration or address hints. Keep DNSSEC validation consistent. Review managed browser Secure DNS, proxy and TLS inspection policy. An internal-only hostname with a matching certificate is another option if the application origin and SSO callback are provisioned for it.
3. If clients should reach the CDN, keep its public address and HTTPS records together. Remove conflicting private overrides only after confirming routing and the desired policy. Allow TTLs to expire, restart a test browser and compare again. Keep certificate validation and browser security enabled.
4. For an HTTP 522, record UTC and the Cloudflare Ray ID. Check the configured origin address, TCP port, NAT, firewall drops and service health at that time. Correlate edge and server logs. A timeout before the Hub sees a connection cannot be fixed by a country exemption.

## Search visibility

Only a successful GET or HEAD of the exact root without a query, authorization or cookie is marked indexable. Other team responses receive X-Robots-Tag noindex. The crawler policy allows the homepage for Googlebot, Bingbot, DuckDuckBot and Applebot, and otherwise requests no crawling. Common self-identified bots are denied by the listener. The robots file remains readable. Check CDN caching, error pages and any CDN-managed robots file independently. Never cache authenticated content.

Names can be spoofed. Robots rules cannot stop a determined scraper or guarantee removal of a previously indexed URL. Use verified bot controls at the edge, identity checks on all restricted resources and the search engine removal tools for old listings. Crawlers denied access may never see the noindex response.

Further reading · [Cloudflare ECH](https://developers.cloudflare.com/ssl/edge-certificates/ech/) · [Origin timeouts](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-5xx-errors/error-522/) · [Robots directives](https://developers.google.com/search/docs/crawling-indexing/robots-meta-tag)
