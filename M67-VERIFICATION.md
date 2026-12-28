# AEGIS M67 R1 verification

**26 December 2026 · Windows resources 3.6.0.68 · Unsigned engineering build**

**Decision — isolated evaluation only.** R1 passed the supplied DB1 import, the portal ban and restart tests, and an encrypted 5 GB drop into the automatic inbox. An interactive Windows installation and a live server deployment still need acceptance. No production server, country policy or user account was changed by these tests.

## What to do first

1. Verify the download hashes. In a fresh Linux kit, run `sha256sum --strict --quiet -c SHA256SUMS.txt` followed by `./country-access.sh check /path/to/IP2LOCATION-LITE-DB1.CSV` as an ordinary user. This check needs no running service.
2. Back up the complete installation and data in a maintenance window. Use `sudo ./setup.sh --upgrade` for an existing account Hub. Run the import from the same R1 kit. Use the offline quick start to build the command for your existing top-level company and administrator. Upgrade Full or Host and refresh the web desk as well.
3. Confirm HTTPS and open **Computers → Country access → Manage countries**. Start with **Monitor only**, preview your current address and every required network, then confirm the selected allow or block rule. A database refresh retains the active policy. Keep a local server console available for recovery.

## DB1 import and country policy

The original M67 importer accepted the exact file tested here. It produced the reported row-one country-name error when the unassigned range had an empty display name. The precise bytes that reached the installed service are unknown. R1 accepts both `"-","-"` and `"-",""` for unassigned ranges. It still rejects missing names for assigned codes, malformed quotes, extra data fields, overlapping ranges and reversed bounds.

| Input or check | Result |
| --- | --- |
| Supplied IPv4 CSV | 13,825,304 bytes, 284,067 rows, 7,622 unassigned, 276,445 indexed, 245 country codes, zero IPv6 ranges |
| File SHA-256 | `4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428` |
| Built index SHA-256 | `5e04f9e76c67b9565471efb7d01444798b3915a49bae2de2bcecd2fd57142def` |
| Real input | Import, 17 independent boundary samples, selection in Chromium, save in monitoring mode and restart passed |
| Synthetic coverage | One million rows, IPv6, mapped IPv4, unknown peers, both policy types, operator protection, wrong company, stale revisions, incorrect password, index corruption and local recovery passed |
| Import workflow | Real CLI with a simulated service manager. A malformed file stopped before any service operation. A failed reimport preserved the prior state. |

The designated administrator manages a policy covering all companies on this account listener. Enforcement denies unmapped addresses in both modes. The supplied data leaves native IPv6 and many private addresses unmapped. Import matching IPv6 data if needed. Check what the Hub actually sees behind NAT, VPNs and proxies. AEGIS uses the direct peer and ignores forwarded client IP headers. The CSV stays outside the package. Verify licensing and vendor authenticity separately.

## Encrypted transfer results

Chromium used the packaged WebAssembly codec and the account Hub on loopback over TLS. A synthetic Rust host supplied the desktop, credentials and disposable file destination. An enforced synthetic country rule admitted the test peer and rejected a second address. The file was sparse at its source and contained nonzero markers at MiB intervals and on both sides of the 2 GiB and 4 GiB boundaries. Each run sent every byte and verified the published file on disk.

| Case | Result |
| --- | --- |
| Personal password, final R1 Hub | Chromium dispatched drag and drop to the live session with `capacity.v2.bin`. The receiver published 5,000,000,000 bytes to the test profile’s AEGIS Inbox without a receipt prompt. Delivery observed at 1116.2 seconds. |
| One-time code, earlier R1 Hub | Browser picker and approved receiver, 5,000,000,000 bytes. Delivery observed at 1206.5 seconds. Separate tests exercised drag and drop and rejection before payload. |
| Both files | Exact length, matching SHA-256, no remaining transfer partial and clean session termination. Timings include browser preparation and periodic polling. |
| Source and each destination SHA-256 | `8fb75cc5e6bdacf694c15084ae622861510f332f91859be4be0a9a995de3e3dc` |
| Final Linux Hub SHA-256 | `9906775fa50000bad0f41269080de87937b2c6e3e68e3243fe1d4bce3dbeefd6` |
| WebAssembly SHA-256 | `500f4e9a0ce5e8cb68e9617c467e48b28ffce5152f4520c015d12145ae060433` |
| Smaller round trips | 17,000,123 bytes both ways for attended and personal sessions, binary data, Unicode names, a reserved name rejection and 20,000,000 bytes of reviewed text each way. A separate native personal test exercised automatic transfers in both directions including an extensionless file. |

A personal session requires proof of the device password. Signing in to the Hub alone does not activate automatic delivery. Use one-time sessions when each file needs a decision. R1 sends one nonempty file at a time, with a portable name up to 180 UTF-8 bytes. On the PC, verified files go into `Downloads/AEGIS Inbox` with no overwrite or launch. Browser download permissions, free space, temporary storage and endpoint scanning still apply.

The 5 GB evidence covers uploads. The reverse direction was exercised at 17,000,123 bytes. WAN performance, physical Windows drag events, NTFS zone marking and a 5 GB browser download remain unverified. Interrupted account desk transfers must restart. Legacy native attended handoff retains a separate 16 MiB limit. The separate Assist workflow has its own transfer rules.

## Portal protection

The account listener rejected invalid methods and routes, rate-limited repeated traffic, and blocked the same IP across the sign-in page, assets, accounts, API and new connection paths. A blocked browser displayed a decreasing wait from 600 to 539 seconds. Tests observed HTTP 429 with Retry-After, an intact ledger after immediate termination, the same deadline through restarts, continued access for a second address, successful sign-in after ten real minutes, automatic cleanup and no restored penalty on the next restart. Country denials returned HTTP 403.

Sign-out, unlink, session termination and local health checks remain available. Already upgraded streams require separate termination. These controls cover the account listener. Upstream traffic filtering, other listeners, shared NAT effects, volumetric attacks and inspection of encrypted desktop contents fall outside this test.

## Regression and remaining release gates

| Area | Evidence |
| --- | --- |
| Source | 919 hashed entries, 18 Rust crates, original negative release gate, pinned lockfile and independent PowerShell and Python checks |
| Quality suite | 984 passed plus 39 subtests. One dependency warning from the AnyIO pytest plugin. |
| Rust | 309 passed, zero failed, three opt-in fixtures excluded from the regular run. All three opt-in tests ran separately, including the standalone 5 GB disk receiver. A separate Wasm test hashed 5 billion bytes over 38,147 blocks and matched an independent digest. Formatting and Clippy passed. |
| Desktop and console | Three headless directory tests, renders at 100%, 125%, 150% and 200%, Chromium country editor at widths 390, 932 and 1,240 pixels. The offline guide also passed three layout checks. |
| Platforms | Linux x64 and WebAssembly builds, Windows x64 GNU cross-build, installer payload comparisons and package digest checks. Staged service installation, HTTPS, account isolation, device linking, invitation redemption, revocation and restart tests passed. |

**Windows acceptance remains open.** Verify installation, signed publisher identity, display scaling, PC input, tray restoration, DPAPI, inbox permissions and markers, simultaneous sessions, upgrade and removal on actual Windows machines.

**Deployment acceptance remains open.** Rehearse systemd startup, trusted certificates and renewals, backups and restoration, external access from allowed and denied networks, shared-IP behavior and load on the intended servers. The account Hub has a single writer.

**Commercial approval remains open.** Signing, independent security and dependency review, redistribution checks, failover and hardware acceptance are outstanding. Native mobile delivery, remote printing and full feature parity remain outside this revision.

For operator instructions see `docs/M67-COUNTRY-ACCESS.md`, `docs/M67-TEAM.md` and `docs/M67-ACCESS.md`. Machine-readable status is in `M67_RELEASE_GATES.json`.
