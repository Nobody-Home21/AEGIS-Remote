# AEGIS Remote M35 · Engineering validation

**Release decision — controlled, attended pilot only.** This is a complete engineering package for isolated testing. Production authorization, security certification and a service-level guarantee are outside this result. No user endpoint, live network, system certificate store or production service was changed.

## What changed from M34

- A technician can open **/web/** on a Web-enabled Hub, sign in with an enrolled client certificate and ask a Windows M35 Host or Full operator for a session. The host must be sharing, verify the technician's enrollment key and explicitly approve the requested access. The technician compares all five groups of the host fingerprint by trusted call and enters the one-time code.
- The live browser workspace includes search by name or permanent ID, availability filters, recent requests, cancellation, dark and light themes, screen fit, zoom, local pan, optional clicks, plain-text chat, a time limit, data saver and live connection metrics. It serves its own fonts, icons, JavaScript and WASM. The local desktop companion, standalone Web readiness check and read-only Hub dashboard remain separate.
- The Linux x64 kit contains the static PIE Hub and Link executables, paired Web assets, offline issuer, installer, systemd unit, technician connectivity check and an offline identity-disable command. It targets Debian and Ubuntu Server with systemd. It requires one dedicated private address, DNS name and a local state directory. A Linux server hosts the application. The sharing endpoint remains Windows.
- Web sessions use a view-only default. The primary-display click mode requires matching approval, then the technician must explicitly turn clicks on. File exchange, remote text injection, clipboard synchronization, unattended access and secure desktop control are unavailable through the Web Client. Pausing revokes clicks for the rest of the session.

## Rebuilt and exercised

The input was the M34 source ZIP with SHA-256 bfe9c6ed7083b2dca594d38bae9e31950df0ce65128a7f24bd80c31c3c681dd3. Builds used the locked dependency graph with Rust 1.100.1 and wasm-bindgen 0.2.130. Tests used a Debian 13 x64 container and Chromium 156.0.8078.79. Windows builds used x86_64-pc-windows-gnu and NSIS 3.11.

| Check | Result and scope |
| --- | --- |
| Rust workspace | 239 tests passed, zero failures or ignored tests. Formatting and strict Clippy passed on native Linux, Windows GNU targets and the two WASM crates for wasm32. |
| Source regressions | 562 pytest checks passed. These include structural checks and do not substitute for execution on target hardware. |
| PowerShell and packaging | 51 scripts parsed without errors. Publication hashes, collision rejection and cleanup passed. Windows-native tool prerequisites were unavailable on this Linux host. |
| Windows products | Built Full and Host NSIS installers with warnings as errors, portable Quick Support executable and single-file ZIP, launcher, Hub and Link. Verified the four edition hashes, edition boundaries and three digests embedded in the launcher. The static readiness page launched in Chromium. Offline guides and trial pages loaded with local links and script digests checked. |
| Linux installation rehearsal | Generated isolated, disposable CA, leaf certificates and a password-protected technician PFX. Rejected wildcard/public binds, extra link, broad permissions, mismatched key and overwrite. Verified the systemd unit with a staged executable path. Ran the actual staged Hub in the foreground. A PFX HTTPS check and native Host status succeeded. After disabling the technician and restarting, the same identity was refused. |
| Server integrity | Modified JS and WASM were each refused. A concurrent ledger writer was rejected. A killed Hub restarted with the previous live approval revoked. Unknown legacy lock markers fail closed on Linux. |
| Browser and identity | Required TLS 1.3 and an enrolled technician. Rejected missing certificates, TLS 1.2, host-role Web access, missing API marker, invalid Host, missing or cross-origin writes and another technician's session lookup. Verified no-store, no cookie, framing denial and rotating CSP nonce. Unit tests covered ticket identity and one-time redemption. |
| Browser workflow | Exercised filtering, support ID lookup, paging, legacy host disabled, refusal, cancellation, incorrect code, approved pairing, chat, synthetic point and click, right click, view-only, explicit pointer withdrawal, pause, view-only resume, host stop, technician end and history. A deliberately damaged encrypted response closed the session and cleared the display. |
| Display and privacy | Checked the final pixel after a complete image and three partial updates, zoom, 1:1, fit, manual full refresh, local hiding and fresh restore. Checked widths from 320 through 1440 CSS pixels, including narrow and landscape session controls. No off-origin HTTP requests or application cookies, localStorage or sessionStorage entries were observed during the test. |
| Delayed response | Browser test inserted 60–125 ms delivery delays and split messages across the protocol header and body. A 5.25-second stall blanked the display. A fresh image restored the session with clicks off. This simulates delivery interruption at the browser boundary, not WAN packet loss. |
| Session lifetime | The host and browser cap a session at five minutes. The enclosed test uses disposable local identities and an explicitly synthetic host. The first lifetime trial reached expiry. Its subsequent request initially saw the expired host advertisement. The repeat passed after waiting for the new advertisement and refreshing, including fresh requests and restart checks. |

## Traffic and stability measurements

The host fixture draws a 960 × 540 test card and changes two corners. One request is outstanding at a time. The browser requests changes against its current image, slows down on a still picture, and uses periodic pings with the picture hidden. The directory refresh is explicit. An uncertain delivery never causes an input command to be resent automatically. A terminated session needs fresh consent.

| Workload | Recorded result |
| --- | --- |
| Still image after settling | Approximately 823–883 bytes/s combined WebSocket payload in short six-second trials |
| Picture hidden | Approximately 84–112 bytes/s combined payload in 5.7-second trials |
| Lifetime trial | 299.19 seconds sampled after initial pairing and display checks, 510,302 cumulative WebSocket payload bytes. The Linux Hub peaked at 7.25 MiB sampled resident memory and averaged 0.13% of one CPU core over this interval. |
| Two distant edits on a generated 1920 × 1080 dashboard, 120 refreshes | Grouped updates used 452,367 PNG bytes versus 36,646,860 with a single bounding rectangle, a 98.77% reduction |
| Completely changing dashboard, 120 refreshes | Incremental and full encoding both used 36,598,609 PNG bytes. There was no compression benefit from change tracking. |

WebSocket figures include both directions and exclude TCP, TLS, IP, framing, HTTP, host control traffic and initial downloads. PNG figures cover the encoder alone. Chromium logged connection errors on forced transport closure and during the intentional server outage. The safety checks verified clearance rather than requiring a clean WebSocket closing handshake. The Hub sample covers only the server process. It does not include Chromium, the Windows host, desktop capture, GPU use or concurrent tenants. Timings and traffic will change with workload, timer throttling and network conditions.

## Security boundaries

- TLS 1.3 requires client certificates. The Hub restricts technician and host roles, tenant scope, origin, request ownership and upgrade tickets. Tickets are short lived, bound to one principal and session, and omitted from URLs. The M35 build binds SHA-256 digests of both browser codec files into each server executable.
- The separate attended protocol uses P-384 ECDH with ML-KEM-1024, P-384 host signatures, transcript-bound HKDF-SHA-384, directional AES-256-GCM keys, sequence checks, mutual key confirmation and an encrypted one-time proof. The browser handshake binds the specific request session and technician key. The short manual fingerprint check is 80 bits. This is a custom protocol. Algorithm names do not constitute an independent audit, end-to-end post-quantum authentication, a FIPS validation or a security rating.
- The browser trusts the server delivering its code. A compromised Hub capable of substituting executable content, a compromised browser, an extension, screen recording or an untrusted endpoint can defeat privacy. The relay can observe routing, time, volume and identities. Browser cleanup reduces exposure without guaranteeing erasure of all browser-managed memory. Close the managed profile to end certificate reuse.
- The issuer key stays offline. Protect all raw keys, state and backups with host access controls and encrypted disks. Ledger checksums detect accidental corruption. They provide no independent defense against a privileged writer or rollback to an older valid snapshot. Preserve revocations and replay records during recovery.
- The dependency inventory in M35-CARGO.cdx.json lists all 508 registry packages across Cargo targets including builds and tests. It records lockfile checksums and declared license strings. It excludes operating system and toolchain packages. It is not a vulnerability clearance or a license determination. Inter font terms are included separately.

## Remaining release gates

1. Test privileged installation, startup after reboot, service confinement and disable/restore on clean Ubuntu Server and Debian machines. The staged test did not invoke useradd, change system directories, launch systemd as PID 1 or test a live firewall.
2. Install and uninstall on clean Windows x64 machines, run the native MSVC build and verify real capture, monitor change, DPI, input, stop, UAC behavior and rejection of unapproved desktop contexts. The automated Web test used the real Hub, browser WASM and attended protocol with synthetic pixels and a synthetic input backend.
3. Validate Chrome and Edge profiles with enterprise certificate selection, all target networks, long-lived repeated use, lossy WAN, concurrent users, disk pressure, monitoring, certificate renewal, capacity limits and a restore drill. The current one-writer Hub does not provide HA or transparent session recovery.
4. Complete independent protocol and application review, dependency advisory and license checks, signing, provenance verification and approval of key custody. Keep the engineering packages private. Do not expose them directly to the public Internet.

## Repeat the main checks from source

Use a clean tree with the prerequisites in README.md and the Linux guide. The test fixture generates disposable keys and automatically handles synthetic approvals on loopback only. No fixture executable is shipped in the runtime kits.

~~~sh
cargo fmt --all -- --check
cargo test --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --target wasm32-unknown-unknown --locked -p aegis-web -p aegis-browser-session --all-targets -- -D warnings
python3 -B -m pytest -q -p no:cacheprovider quality/tests
python3 -B quality/full_product_sanity.py
cargo run --release --locked -p aegis-host-engine --example frame_cost
cargo build --locked -p aegis-ui --example web_fixture
python3 -B quality/web_linux_acceptance.py /absolute/extracted-linux-kit
python3 -B quality/web_session_acceptance.py --fixture target/debug/examples/web_fixture --hub /absolute/extracted-linux-kit/bin/aegis-hub --assets /absolute/extracted-linux-kit/web --delay
~~~

Run the browser check separately with --extra and --soak in place of --delay. Set CHROMIUM to the local browser executable or use Playwright's installed Chromium. The Python tests require Playwright and pexpect. Use an isolated workstation with no production credentials, and leave loopback port 8443 available for the Linux kit test.
