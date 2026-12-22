# AEGIS Remote M36 | Release validation

**Decision for December 14, 2026 · Authorized private pilot only**

M36 adds owner-preauthorized access and removes the fixed duration of paired Windows and browser sessions. The release is unsigned. Windows executables were cross-compiled on Linux. No production endpoint, public server or customer device was used.

## What changed

| Area | M36 behavior |
| --- | --- |
| Attended | Host and Full retain local approval, host fingerprint checks and one-time pairing. Portable Quick Support is view-only on a private LAN. |
| Unattended | A local Host owner authorizes one technician certificate and one primary display. Repeat visits require both that certificate and an independent A36 key. Browser and Full support this mode. The default is viewing only. |
| Scope | The host grants an upper bound on clicks. Unattended sessions exclude remote typing, file handoff and helper tabs. The operator can disconnect and return. Local Stop revokes the authorization. |
| Lifetime | No elapsed-time limit or lifetime traffic quota on paired M36 calls. Join windows, message rates, stale-picture checks, transport stalls, cryptographic counters and revocation remain effective. The older experimental coordinator path still honors its signed grant expiry. |
| Visibility | Host must stay running on an unlocked interactive Windows console. Closing Host, disabling access or losing the authorized desktop invalidates the local grant. The service remains diagnostic only. No remote sign-in, unlock, secure-desktop control or reboot persistence. |
| Linux | The x64 package contains the private Hub, live Web Client assets, provisioning, fresh install, a separate offline M35 upgrade, identity disablement and verification. Linux is the server, Windows is the shared desktop. |

## Evidence

| Check | Observed result |
| --- | --- |
| Locked Rust workspace | 244 passed, 0 failed, 0 ignored on Linux with all targets. Formatting and strict Clippy passed for the workspace. Strict Windows GNU target Clippy and WASM checks also passed. |
| Regression suite | 562 passed. The suite includes source contracts. Superseded duration checks now require per-minute budgets, signed expiry enforcement and bounded relay operations. The manual worksheet tracks 27 observations, including revocation and repeat authorization. |
| Native viewer | Two loopback connections through the Hub with the shared Windows viewer authorization code. Received an encrypted synthetic image first in view-only mode and then with approved pointer rights. Substituted host authorization rejected. After local disablement the old request failed. |
| Browser | Chromium to Linux Hub and Rust synthetic Host. Verified both modes, actual decoded fixture pixels, chat, pause, resume without clicks, mobile and desktop layout, refresh, zoom, privacy blanking, directory search, history and no off-origin requests in the tested flow. |
| Authorization failures | Tested different technician, missing or substituted rule, wrong access key, incorrect host pin, view-only escalation, changing modes, invalid code and revocation. Damaged encrypted data closed the session. The wrong key did not expose a picture. |
| Interrupted transport | Tested split packets and a simulated 5.25-second response stall. The picture cleared before recovery and clicks remained off. A terminated Hub ended the session and restart revoked its prior session. Intentional failure cases produce browser connection errors. |
| Linux deployment | Debian 13 x64, non-root staged install and foreground process. Checked private exports, bind restrictions, permissions, link rejection, mismatched key, overwrite refusal, systemd unit verification, client PFX with TLS 1.3, modified asset rejection and certificate disablement. |
| M35 upgrade | Tested the original M35 kit and disposable credentials. Upgrade rejected an active writer, a changed asset and repeat application. Atomic exchange and protected backup passed. Both identities, support ID and the prior history survived. The old pending request was revoked on M36 restart. |
| Windows packaging | Full and Host built with NSIS warnings treated as errors. Verified edition boundaries, portable single-executable ZIP, launcher pins, Hub asset hashes, local readiness WASM and offline guides. PowerShell parser and build tooling checks passed. No Windows installer was executed. |

### Connection measurements

These measurements come from loopback trials on separate disposable Hubs using generated 960 × 540 pixels. The elapsed times are observed checkpoints. Each test then sent chat, received a reply, requested a new picture, checked the active relay and explicitly ended the session.

| Mode | Live checkpoint | Still screen | Hidden screen | Sampled Hub peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Attended | 326.70 s | 827.4 B/s | 111.6 B/s | 6.94 MiB |
| Unattended | 327.26 s | 828.2 B/s | 111.4 B/s | 7.13 MiB |

The final unattended run was repeated separately after repairing a reporting-variable collision in the test harness. The first concurrent unattended run also passed the live checkpoint at 327.54 seconds. Traffic numbers are two-way WebSocket payloads for short still and hidden intervals. They exclude connection setup, lower-layer overhead, the control plane and unrelated traffic. They are not rates for a moving desktop or a WAN. RSS covers the sampled Hub process. No performance guarantee follows from these samples.

The host rate window was tested with 61 simulated minutes. The admission gate was checked at 301 seconds, 1,801 seconds, a day and a year. The paired relay was checked at 90 simulated days and again after revocation. These clock-based tests do not replace a full-shift Windows soak. The old five-minute, 30-minute and 2 GiB active-session cutoffs were removed from the interactive path. There was no physical multi-gigabyte transfer test.

### Security boundaries

The Hub requires a trusted client certificate over TLS 1.3. The application handshake uses P-384, ML-KEM-1024, HKDF-SHA384 and AES-256-GCM, with directional sequence checks. The unattended request derives a session-specific secret from the random 256-bit access key, scoped to the pinned host, support ID, technician, session, route and requested permission. The relay receives the public authorization ID. The private key material is intended for the endpoints only. The browser also trusts the Hub to deliver the correct client code. The custom protocol has no independent audit or FIPS validation.

The Windows owner must deliver the access key securely and prevent exposure through clipboard history, sync and screen content. Hub records include identities and session metadata. Protect state, backups, keys and logs with operating-system access control and encrypted storage. No built-in full-volume encryption is supplied. Session traffic remains visible to normal network monitoring.

Active sessions can end on a local stop, desktop change, lost connection, stalled operation, permission failure or key exhaustion. Each direction stops before 2^32 encrypted records. Automatic in-session rekeying is unavailable. The pilot ledger holds a maximum of 10,000 session records. Do not rely on unlimited history, automatic reconnection or high availability.

## Reproduce critical checks

Run the following from a private clean source extraction with locked Rust dependencies and the test tools installed. Use paths to extracted kits. The Linux installation exercises reserve 127.0.0.1 port 8443 and run sequentially. Browser tests use Python Playwright with an installed Chromium. Linux scripts also require OpenSSL, curl, systemd-analyze and pexpect. Set CHROMIUM to the executable if the Playwright default is unavailable.

~~~sh
cargo fmt --all -- --check
cargo test --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
python3 -B -m pytest -q -p no:cacheprovider quality/tests
python3 -B quality/web_linux_acceptance.py "$M36_KIT"
python3 -B quality/web_linux_upgrade.py "$M35_KIT" "$M36_KIT"
cargo build --locked -p aegis-ui --example web_fixture
set -- --fixture target/debug/examples/web_fixture --hub "$M36_KIT/bin/aegis-hub" --assets "$M36_KIT/web"
python3 -B quality/native_managed_acceptance.py "$@"
python3 -B quality/web_session_acceptance.py "$@" --soak
python3 -B quality/web_session_acceptance.py "$@" --managed --soak
python3 -B quality/web_session_acceptance.py "$@" --managed --view
python3 -B quality/web_session_acceptance.py "$@" --managed --extra
python3 -B quality/web_session_acceptance.py "$@" --managed --delay
~~~

## Remaining acceptance work

Before broader use, run the Windows worksheet on two physical or console VMs. Check an installation, update, uninstall, actual capture, pointer mapping, monitor changes, UAC, lock while minimized, local Stop, remote reconnect and reboot. Rehearse an unattended full shift on the intended WAN. Run a privileged install, upgrade and reboot on the intended Ubuntu or Debian release. Validate recovery and identity rotation. Obtain code signing, independent security review, vulnerability review of dependencies and production capacity testing.

Build lineage is the complete M35 source ZIP with SHA-256 234550d8c5bc68271b3a58505f204623659a27b8d906e4627248402432714fb2. The release uses Rust 1.100.1, the Windows GNU x64 and Linux musl x64 targets and a matching WebAssembly asset pair. Checksums identify the supplied build. They do not authenticate its publisher.
