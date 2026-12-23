# AEGIS M67 verification and release decision

**December 22, 2026 · 3.6.0.67 · Unsigned engineering build**

**Use this package for isolated evaluation only. Commercial release remains blocked.** The full-size browser upload passed with country enforcement active. Windows desktop executables were cross-compiled and inspected on Linux. The interactive Windows, signing, external review, live deployment and hardware gates are open.

## Release blockers

| Priority | Required evidence | Current status |
| --- | --- | --- |
| 1 | Installed Windows 10/11 on clean machines and physical remote control | No native Windows runner was available. The Linux compatibility environment could not initialize local sockets. Installation, rendering by the OS, input, DPAPI, tray restoration, Explorer restart, simultaneous sessions and uninstall remain open. |
| 2 | Signed and reviewed distribution | No publisher credentials supplied. Sign and timestamp final components, regenerate the installer and launcher integrity pins in signing order and repeat verification. Independent security, dependency, privacy and redistribution review remain open. |
| 3 | Deployment and recovery | The systemd tests are staged. Verify real service startup, CA renewal, backup restoration, multi-user internet load, ingress filtering and recovery on the intended infrastructure. The account Hub remains a single writer with no HA failover. |
| 4 | Product coverage | No claim of full TeamViewer parity. The separate Assist clients, printing and mobile sources require additional feature work and hardware qualification. Physical printing, native mobile distribution, secure desktop and unattended pre-login control are outside the validated scope. |

## Encrypted file transfer

Two loopback browser-to-native runs completed. The first exercised M67 before the country filter was added. The second used the shipping Linux account Hub with the allow list enforced. A synthetic DB1 mapping admitted the browser and native host and denied a second peer. Chromium loaded the packaged WebAssembly codec. The session passed through the real TLS listener and application encryption to the Rust receiver. The fixture provided synthetic desktop data, input handling, approval and a disposable destination.

| Measurement | Observed result |
| --- | --- |
| File | 5,000,000,000 bytes, decimal 5 GB |
| Source | Sparse test file with PDF delimiters, nonzero markers at MiB intervals and across the 2 GiB and 4 GiB boundaries. Every byte was processed. |
| Source and final file SHA-256 | `8fb75cc5e6bdacf694c15084ae622861510f332f91859be4be0a9a995de3e3dc` |
| Published destination | Exact length, matching digest, no leftover partial transfer, clean session termination |
| Delivery seen with enforcement | About 662.6 seconds including browser file checks and polling. The test samples about every nine seconds. This is a local observation only. |
| Tested Linux account Hub SHA-256 | `10cb1898e9643b78bb53e51920f6f041826939f32ee09d58f819de38bdc75bbd` |
| Reverse direction | Browser download verified at 17,000,123 bytes with a test file handle. A full 5 GB download, live Windows picker and WAN transfer remain unverified. |

Matching M67 peers can negotiate 768 KiB encrypted blocks above 16 MiB. Older stream peers use 128 KiB. The receiver checks order, approval, destination and digest. The web desk requires a new offer after interruption. Large files need a suitable local volume and free space. The separate Assist workflow has its own resumption rules and size limit.

## Country access and request firewall

- The designated operator imports IP2Location DB1 CSV data offline and manages country lists in **Security → Manage country access**. The first import begins in monitoring mode. See `docs/M67-COUNTRY-ACCESS.md` in either native kit.
- The Hub matches the direct peer IP before dispatching a request. Unmapped addresses are denied under enforcement. A local health probe and shutdown actions remain available. A policy change does not terminate existing streams. Forwarded address headers do not affect classification.
- Tests covered IPv4, IPv6, mapped IPv4, boundary lookups, unknown addresses, monitor and enforce modes, both policy types, spoofed headers, foreign-company denial, stale edits, password confirmation, lockout prevention, restart, refresh, corrupted or missing indexes and operator recovery. Chromium exercised the dialog at 390, 932 and 1,240 pixels.
- A separate synthetic one-million-row CSV produced a 34,000,000-byte index. Reload and sampled lookups passed. The service helper was rehearsed with a simulated service manager and the real CLI and HTTPS Hub. The vendor database and the organization's network paths still require validation.
- This is an application firewall on the account listener. It does not provide upstream DDoS filtering, shared cluster policy, independent WAF certification or inspection of encrypted session content. Keep the Hub clock synchronized and plan for NAT, VPN and private network addresses. Update the DB1 files under a valid license.

## Regression record

| Check | Result |
| --- | --- |
| Integrity | 919 SHA-256 source entries, 100 Rust files and 18 crates. PowerShell, Python and preserved baseline validators passed. The production gate correctly returned no-go. |
| Regression | 984 tests and 39 subtests passed. A test dependency emitted one deprecation warning. |
| Rust | 304 workspace tests passed. The optional 5 GB disk case passed separately. Overlapping feature runs passed with attended Assist (63), managed relay (76) and both features (78). Rust formatting and strict Clippy passed for Linux, Windows GNU and both browser WASM crates. |
| Windows | x64 GUI and console subsystem checks, NSIS Full and Host extraction and byte comparisons, launcher hash pins, and parsing of 65 PowerShell scripts. The capture script refused invocation on an unsupported host. |
| Desktop UI | 19 synthetic application renders across Full, Host, Quick Support and Settings. Directory scaling at 100%, 125%, 150% and 200%. Clicks, search, filters, selection after refresh and removal, 2,500-row fixture, tabs, mesh and unpainted-band checks. These are headless tests. |
| Browser exchange | Drop, rejection, 131,075-byte upload, 99,999-byte download, both directions at 17,000,123 bytes and 20,000,000 UTF-8 bytes of reviewed text each way. Oversized paste cleared the draft. The codec independently processed 38,147 blocks totaling 5 GB. |
| Throttling | The observed browser countdown fell from 600 to 538 seconds. Forced stop and graceful restart kept the original deadline. A separate peer remained eligible. Login succeeded after ten minutes and the expired block stayed cleared after restart. Short attempt counters reset on restart. |
| Accounts | Tenant isolation, administrative actions, invitations, single redemption, one-time and personal modes, persistent IDs, session revocation, sign-out, failed commits and recovery. |
| Linux | Staged unit, actual local HTTPS, certificate mismatch, rotation, repeat setup, upgrade preflight, simulated readiness failure and rollback. |
| Assist | 33 Python tests, Node checks, Chromium pairing with reference and Rust listeners, 68,157,443-byte resumed file, PDF rendering and print preview, and mobile layouts. |

## Repeat the tests

Use the Linux CI dependencies and isolated test identities. Set KIT to the extracted matching Linux kit. Keep at least 6 GB free for each maximum-size test and run them sequentially.

```sh
cargo build --locked -p aegis-attended -p aegis-hub --examples
cargo build --locked --release -p aegis-hub --example exchange_relay
cargo build --locked --release -p aegis-attended --example exchange_fixture
AEGIS_TEST_GEO_SCALE=1 python -B tools/tests/m67_geo.py "$KIT"
AEGIS_TEST_FIVE_GB=1 python -Bu tools/tests/m67_exchange.py "$KIT"
AEGIS_TEST_LARGE=1 python -B tools/tests/m67_exchange.py "$KIT"
python -B tools/tests/m67_capacity.py "$KIT"
cargo test --locked --release -p aegis-attended --lib receive_five_gb_to_disk -- --ignored
AEGIS_EXPIRY_CLOCK=1 python -B tools/tests/m67_persistence.py "$KIT"
```

### Collect native Windows evidence

Use a clean isolated interactive Windows account with no live connections, linked accounts or private application data. Exit the edition from the tray first. Use PowerShell 7 from AEGIS-M67-Win. Repeat each capture at the intended Windows scale. The capture starts with sharing disabled, rejects a hidden or misidentified foreground window, samples for black bands and saves local PNGs and a JSON record. Inspect each image manually and perform the acceptance steps below. The script stops its own test process.

```powershell
$test = '.\Verification\Capture-UI-Visual-Acceptance.ps1'
$full = Join-Path $env:ProgramFiles 'AEGIS\Full\aegis-remote.exe'
foreach ($page in 'Home','Computers','Settings') {
  & $test -Executable $full -Edition Full -Page $page -ConfirmInteractiveDesktop
}
```

On a separate Host installation use the Host executable in AEGIS\Host for Home and Settings. Quick Support uses Windows\QuickSupport\AEGISQuickSupport-3.6.0.exe and Home only.

## Recheck a clean extraction

Use PowerShell 7.2 or later on the Windows kit and Python 3.12 in a prepared source environment. Run from the respective directories. Compare the outer SHA-256 list first. Internal hashes check consistency, not publisher identity.

```powershell
pwsh -NoProfile -File ./Check-This-PC.ps1 -VerifyOnly
Set-Location ./Source
pwsh -NoProfile -File ./Verify-Full-Product.ps1
```

```sh
python -B tools/verify_m67.py
python -B quality/full_product_sanity.py
python -B -m pytest -p no:cacheprovider -q quality/tests managed_control/tests
cargo test --locked --workspace --all-targets --no-fail-fast
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
```

Test scripts for a prepared Linux runner are in tools/tests. Use team_setup.py, team_accounts.py, m67_accounts.py, m67_shield.py, m67_persistence.py, m67_capacity.py and m67_exchange.py with a disposable copy of the matching Linux kit and isolated test identities. The fixture builds and browser tests need the corresponding Cargo examples, Playwright and Chromium. Avoid running rate or enrollment tests against a live company. The production gate intentionally remains closed.

## Required acceptance before rollout

1. Protect a consistent copy of the Hub service, ledger, history, certificates, configuration and systemd unit. Test restore with matching software in an isolated environment. Upgrade with **sudo ./setup.sh --upgrade** and keep the matching web assets and clients together.
2. On clean Windows x64 snapshots, check both installers separately, upgrade behavior, access settings, Windows account data protection, uninstall and Quick Support. Record OS build, scaling and hardware. Do not disable endpoint protection.
3. With Full and Host separately, close the main window while idle, awaiting approval and connected. Verify no taskbar button or small window remains, check tray activity, incoming approvals, single-click restore, each menu action, Explorer restart recovery and explicit Exit. Confirm closing one outbound viewer leaves other sessions intact. Lock must end desktop access.
4. At 100%, 125%, 150% and 200% scaling, inspect labels, contrast, keyboard navigation, focus, right click, drag, typing, monitor changes and privacy behavior on two physical PCs. Test file accept, decline, occupied destination, cancellation, disconnect and clipboard permission denial. Confirm local control of every save and copy.
5. Check a real systemd restart, trusted certificate renewal, backup restore, network loss, multiple NAT users and load. Active IP penalties persist in the local account ledger. Check that the same deadline survives restart, and plan for shared IP addresses. The built-in application filter covers serve-team only. It does not provide perimeter DDoS defense, shared rate-limit storage or high availability.
6. Obtain independent security and privacy review, dependency and license review, publisher signing, recovery exercises and measured deployment approval before any commercial rollout. No physical mobile, printer or secure-desktop validation is claimed.
