# M25 Windows two-machine engineering acceptance (manual, not yet executed)

## Before beginning

Use **two disposable, isolated Windows 11 VMs** with working console desktops, same trusted test subnet, no public port forwards, and a compatible Rust MSVC toolchain. Do not deploy M25 on an operational network without independent security review. Record Windows version, NIC/IP, firewall profile, executable SHA256, Rust/Cargo versions and `Cargo.lock` SHA256.

### 1. Fresh source + dependency preparation

Extract the full M25 ZIP to a new source folder (do not mix M24 binaries/source). M25 adds `aegis-lan`; **do not reuse an unmodified M24 Cargo.lock**. If there is an M24 lockfile, back it up first; for engineering evaluation regenerate it with `cargo generate-lockfile` and review the diff. This new lockfile is NOT production reviewed. Do not remove `--locked` or bypass warnings during subsequent checks.

PowerShell from the fresh source root:

```powershell
cargo generate-lockfile
if ($LASTEXITCODE -ne 0) { throw 'M25 dependency resolution failed' }
cargo fmt --all
if ($LASTEXITCODE -ne 0) { throw 'Rust syntax or formatting failed' }
cargo check --locked --workspace --exclude aegis-web --all-targets
if ($LASTEXITCODE -ne 0) { throw 'Native compilation failed' }
cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { throw 'Strict Clippy failed' }
cargo test --locked --workspace --exclude aegis-web
if ($LASTEXITCODE -ne 0) { throw 'Native Rust tests failed' }
```

If clean, build Full and Host on separate disposable VM checkouts using `Build-Full.cmd` and `Build-Host.cmd`. Their engineering outputs belong under `dist/M25-Engineering-Editions/{Full,Host}/`. Quick Support remains a portable standalone edition; it does not provide this M25 host listener. Run separately as appropriate.

### 2. Explicit opt-in/private firewall only

On host VM, open AEGIS Host **Settings > Security > Permit explicit foreground attended LAN sessions > Save security preferences**. Do the equivalent Full **Settings > Security > Save preferences** on controller VM. The host user clicks **Start attended LAN sharing**; verify it displays a temporary LAN Support ID, one-time pairing code and exact private host IP. By default view-only; to test input explicitly choose pointer control before starting.

No firewall rules are installed automatically. For a specific approved isolated test subnet, open an elevated PowerShell terminal and explicitly apply **only** test VM executable rule, using real path:

```powershell
.\installer\Configure-M25-AttendedLanFirewall.ps1 -Action Enable -Executable 'C:\Program Files\AEGIS Host\aegis-host.exe' -ConfirmPrivateLanRisk -Confirm:$false
```

The example path is illustrative. Confirm it points at the **signed actual Host executable** in your VM. Rules must be LocalSubnet-only, Domain/Private, TCP/UDP 34920-34927. If network profile is Public, the rules must NOT permit incoming traffic. Remove immediately after tests:

```powershell
.\installer\Configure-M25-AttendedLanFirewall.ps1 -Action Disable -Confirm:$false
```

### 3. Positive path - Support ID first

1. On Host VM inspect temporary LAN Support ID `XXXX-XXXX-XXXX-XXXX`, 16-character one-time code and fingerprint. Confirm the local user physically initiated the invitation; capture test evidence **without recording the secret**.
2. On Full VM enter the host's Support ID (with or without hyphens) and click **Find secure LAN endpoint**. Verify only UDP ports 34920–34927 are attempted, never arbitrary port scanning.
3. Verify discovered IP and port. Call the host user separately to read/compare the displayed fingerprint. Do NOT check the verification box without comparing.
4. Check verified-fingerprint box, enter the one-time pairing code, click **Connect with host consent**.
5. Verify the real primary Windows desktop is shown (not synthetic), and no simulated fallback; record resolution and frames **without capturing confidential content**. For view-only, verify clicks are blocked. For pointer-control case, verify clicks occur only after that mode was selected at the host.
6. Use STOP at host and controller. Verify both close and no further frame/input is accepted. New invitation must produce a new key/ID/code; old ID and code must fail.

### 4. No-port IP path / offline behavior

- Revoke previous invitation; start a new one. Enter only the host's private IPv4 (e.g. `192.168.56.20`), **no `:port`**. Controller should find signed responder and auto-select advertised TCP port from 34920-34927.
- Disconnect WAN/Internet interfaces on both VMs but retain isolated LAN and a fixed RFC1918 IP. If auto NIC selection fails without default route, enter the host's local private IPv4 manually under the invitation bind field. Verify direct IP discovery works without public DNS.
- Try Support ID from different routed subnets (without multicast/broadcast relay): expect failure if broadcasts are not forwarded. Use known private host IP instead. Cached-ID fallback may use **only a previously verified IP and matching Support ID**, and should refuse a different identity.
- A browser proxy-only network may report Internet egress unavailable; egress hint must not grant session or issue a globally registered Support ID.

### 5. Required negative cases (each independently logged)

| Case | Expected |
|---|---|
| Wrong/expired one-time code | No authenticated session, code consumed or expired, no screenshots/input |
| Altered signed reply, changed fingerprint or nonce | Signed discovery rejects, or user refuses changed fingerprint; never auto-trust |
| Public IP (`8.8.8.8`) or IP:port input | Rejected by input parser; no public/port-scanning connection |
| Public or wildcard (`0.0.0.0`) host bind | Rejected before session listener |
| No Windows desktop/locked console/UAC secure desktop | Capture/input denied and session stops safely |
| Host never clicks Start | No listener and no code, remote discovery cannot authorize |
| Host presses STOP during handshake and during live session | Session terminates and no late reconnect |
| Host unchecks opt-in and saves while sharing | Local invitation/session revoked |
| Host starts view-only invitation | Controller pointer input disabled even if clicked |
| Second client with copied ID and valid code | One attempt only; no concurrent session |
| Same support ID now points at different key/IP | Fingerprint mismatch / refusal, no cached-IP fail-open |
| Firewall rule absent or public-profile only | App remains fail-closed; no permanent service listener |
| Full/Host installation and Quick Support portable | Exclusive managed Full/Host ownership and no Quick Support service |
| NSIS upgrade/uninstall | No unwanted duplicate service, no lost unrelated settings; rollbacks still need G6 acceptance |

### 6. Evidence and final decision

Collect compile and Clippy exit codes, SHA256 of binaries, at least 1280×800 and 900×700 actual Windows screenshots, two-PC session recordings with sensitive content masked, STOP and negative test traces, network capture proving fixed limited port range, Windows Defender firewall rule inventories, and two independent reviewer sign-offs.

A source regression pass or successful build is not a G2 acceptance. Record G2 **NOT_ACCEPTED** until this manual matrix passes and is independently reviewed. Production G0–G7 remain **NO-GO** regardless.
