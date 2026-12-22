# AEGIS M66 | Verification and release decision

**December 22, 2026 · 3.6.0.66 · Unsigned engineering build**

**Decision — isolated evaluation only.** The Windows binaries were cross-compiled. Native Windows execution, publisher signatures, production systemd deployment, independent review and full commercial feature parity remain open. Use authorized test devices. Back up the Hub before upgrading and deploy the matching Hub, web assets and Windows clients together.

## What changed for the operator

- **Full** now opens Computers inside the workspace. Search a company directory, filter by readiness, check a selected computer's ID and access options, and open its own session window. Saved LAN contacts are separate. While receiving live support, opening Computers uses an independent window to preserve the local stop controls.
- **Remote control** places incoming and outgoing actions together at desktop widths. A single toolbar carries partner entry, Hub or LAN mode, Computers and Settings. Pending approvals are visible from other workspace pages. The viewer fills its background even before authentication.
- **Files** have a decimal 5 GB maximum (5,000,000,000 bytes) in the account web desk. Above 16 MiB each file uses 128 KiB encrypted blocks and 64-bit offsets. The receiver chooses a destination before streaming. Native receipt uses a temporary file and refuses to replace an existing destination. Choose a local hard-link-capable volume such as NTFS. Large browser downloads require a browser with a file save picker. Interrupted web-desk transfers require a new offer.
- **Clipboard** accepts up to 20 MB (20,000,000 UTF-8 bytes) of plain text per item. Review before sending and explicitly copy received text. Oversized paste clears the pending draft. Session cleanup discards pending content. No automatic clipboard mirroring is enabled.
- **Account Hub** commits a ten-minute IP block to the private account ledger before reporting it. A running Hub counts down on a monotonic clock. Restart uses the original UTC deadline, including downtime. Retries do not extend it. Keep the clock synchronized. Short attempt counters reset on restart.

## Review findings and disposition

| Area | Finding and change | What still needs checking |
| --- | --- | --- |
| Desktop navigation | Computers previously launched the old request form. Both navigation paths now share a directory. Saved-contact and shortcut actions use independent LAN viewers. A failed directory refresh clears stale rows. | Live Windows account refresh, scaling, accessibility, tray restore and multiple simultaneous support windows. |
| Persistence | Penalties disappeared on restart. The Hub now canonicalizes the peer address, rejects implausible deadlines and prunes expired records. Persistence failure refuses admission. Forwarded addresses are ignored. | Single-writer account listener only. A shared proxy or NAT can affect multiple users. No cluster replication or perimeter protection. |
| Installer | A failed post-upgrade probe could leave an unusable runtime. Setup verifies the stopped snapshot and its history before swapping. It restores software automatically only if ledger and history are unchanged. | If state changed, preserve both copies and diagnose the current runtime. Test recovery with representative production-sized history. |
| Handoff | A whole-file memory path and 32-bit offsets would not cover the new range. The large-file path streams, requires a matching digest and checks sequence and type. Stale paste drafts are cleared on size rejection. | File type checks are limited. Inspect downloads before opening. Protect the receiving directory and check free space. A crash may leave a temporary file. |
| Packaging | Refreshed the offline trial script digest, manifest, recovery checks, CI references and static expectations for the new panels and HTTP deadlines. The original M57 baseline is verified separately. | SHA-256 inventories provide integrity checks. Publisher identity still requires release signing. |

## Regression record

| Check | Result and scope |
| --- | --- |
| Project | 18 Rust crates, 99 Rust source files and 914 hashed inventory entries. Python, PowerShell and source sanity validation. The production gate remains closed. |
| Regression | 984 quality and managed-control checks plus 39 subtests. The first run flagged 12 issues including outdated source assertions, module order and a stale offline trial script digest. Corrected and rerun. A dependency emitted a pytest deprecation warning. |
| Rust | 300 workspace checks. Separate overlapping Hub feature runs passed with attended Assist (61), experimental managed relay (74) and both features (76). Formatting and strict Clippy on Linux, Windows GNU and the two WebAssembly crates. The optional 5 GB disk case ran separately. |
| Windows and browser builds | Windows x64 GNU applications, native Linux x64 Hub and link, WebAssembly client, Full and Host NSIS installers. Extracted installer payloads compared to build outputs. |
| Interface | Native egui test rendered six scenarios including light, dark, signed out, narrow and 932 × 625. Simulated clicks tested Computers and both tabs. The guide contains desktop renders with test data. Chromium exercised sign-in, client administration, directory, partner ID, security and narrow session layouts. |
| Session exchange | Chromium, real loopback TLS Hub, WebAssembly and a synthetic Rust desktop peer. Delivery and checksum checks at 131,075 and 17,000,123 bytes, downloads at 99,999 and 17,000,123 bytes, unsupported extension denial and two-way 20,000,000-byte clipboard exchange. Browser automation substitutes a private file handle for the native chooser. |
| Maximum file | The browser codec processed 38,147 blocks totaling 5,000,000,000 bytes. Its SHA-256 matched an independent calculation. Separately the native receiver accepted a synthetic stream of the same size, wrote and verified the full file, published it and checked its size. No full 5 GB encrypted end-to-end session or WAN throughput claim. |
| Block lifetime | Real forced kill, graceful restart, distinct loopback peer and original deadline. Followed a live block for the full ten minutes. The original peer could sign in after expiry and the penalty stayed cleared on restart. Browser feedback dropped from 600 to 539 seconds without resetting. |
| Accounts | Tenant isolation, client administration, password and one-time modes, stable IDs, invitations, revocation, browser logout, throttles, failed ledger commit, restore and restart. |
| Linux installer | Unprivileged staged service manager with actual loopback HTTPS. Verified repeat install, port conflict, certificate mismatch and rollback, upgrade preflight, simulated readiness failure, restored software and preserved data. |
| Separate Assist mode | 33 Python tests plus Node protocol checks. Chromium paired against reference and Rust listeners. The feature exercise resumed a 68,157,443-byte file, rendered two PDF pages and tested print preview and mobile layouts. Physical printing and mobile builds remain unverified. |

## Reproducing the large cases

Use a private test directory on a local disk with more than 5 GB free. The release-mode Rust test deletes its own fixture. The browser scripts expect the test environment used by the included Linux CI workflow, with KIT pointing to the extracted Linux directory.

```sh
cargo test --locked --release -p aegis-attended --lib receive_five_gb_to_disk -- --ignored
python -B tools/tests/m66_capacity.py "$KIT"
AEGIS_TEST_LARGE=1 python -B tools/tests/m66_exchange.py "$KIT"
AEGIS_EXPIRY_CLOCK=1 python -B tools/tests/m66_persistence.py "$KIT"
```

## Recheck a clean extraction

Use PowerShell 7.2 or later on the Windows kit and Python 3.12 in a prepared source environment. Run from the respective directories. Compare the outer SHA-256 list first. Internal hashes check consistency, not publisher identity.

```powershell
pwsh -NoProfile -File ./Check-This-PC.ps1 -VerifyOnly
Set-Location ./Source
pwsh -NoProfile -File ./Verify-Full-Product.ps1
```

```sh
python -B tools/verify_m66.py
python -B quality/full_product_sanity.py
python -B -m pytest -p no:cacheprovider -q quality/tests managed_control/tests
cargo test --locked --workspace --all-targets --no-fail-fast
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
```

Test scripts for a prepared Linux runner are in tools/tests. Use team_setup.py, team_accounts.py, m66_accounts.py, m66_shield.py, m66_persistence.py, m66_capacity.py and m66_exchange.py with a disposable copy of the matching Linux kit and isolated test identities. The fixture builds and browser tests need the corresponding Cargo examples, Playwright and Chromium. Avoid running rate or enrollment tests against a live company. The production gate intentionally remains closed.

## Required acceptance before rollout

1. Protect a consistent copy of the Hub service, ledger, history, certificates, configuration and systemd unit. Test restore with matching software in an isolated environment. Upgrade with **sudo ./setup.sh --upgrade** and keep the matching web assets and clients together.
2. On clean Windows x64 snapshots, check both installers separately, upgrade behavior, access settings, Windows account data protection, uninstall and Quick Support. Record OS build, scaling and hardware. Do not disable endpoint protection.
3. With Full and Host separately, close the main window while idle, awaiting approval and connected. Verify no taskbar button or small window remains, check tray activity, incoming approvals, single-click restore, each menu action, Explorer restart recovery and explicit Exit. Confirm closing one outbound viewer leaves other sessions intact. Lock must end desktop access.
4. At 100%, 125%, 150% and 200% scaling, inspect labels, contrast, keyboard navigation, focus, right click, drag, typing, monitor changes and privacy behavior on two physical PCs. Test file accept, decline, occupied destination, cancellation, disconnect and clipboard permission denial. Confirm local control of every save and copy.
5. Check a real systemd restart, trusted certificate renewal, backup restore, network loss, multiple NAT users and load. Active IP penalties persist in the local account ledger. Check that the same deadline survives restart, and plan for shared IP addresses. The built-in application filter covers serve-team only. It does not provide perimeter DDoS defense, shared rate-limit storage or high availability.
6. Obtain independent security and privacy review, dependency and license review, publisher signing, recovery exercises and measured deployment approval before any commercial rollout. No physical mobile, printer or secure-desktop validation is claimed.
