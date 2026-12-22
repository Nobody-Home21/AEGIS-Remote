# AEGIS M23 — Functional technician workspace & isolated attended-LAN milestone

## Engineering summary

M23 builds on M22's Full-client layout with *working local productivity features*, not fictitious remote sessions. It also provides a separately compiled, opt-in two-VM attended-session research kit. The isolated laboratory uses existing Rust encrypted framing, host identity pinning, one-time pairing, local approval, controlled input, and revocation paths. **None of the research tooling is included in Full/Host/Quick Support installers.**

The commercial release status is **NO-GO**. No remote-session endpoint, enrollment credential or unattended access is enabled by these UI changes. Native Windows Rust/NSIS compilation and rendered UI acceptance were not available in the authoring environment; they remain mandatory external gates.

## Full-client features implemented

| Feature | Real behavior | Important limits |
|---|---|---|
| Command palette (`Ctrl+K`) | Navigate Remote Control, computers, favorites, recent diagnostics and service status; select a saved device; open Add Computer or backup tools | No remote-control session can be started from the palette. |
| Saved computer library | Existing transactional add/edit/delete/favorites, search and collections | Entries are untrusted private IP addresses, not enrolled identities. |
| Library export | Writes a uniquely named JSON backup of the *committed* library to the current user's app-data `AEGISRemote\Exports` directory | Names/IPs/notes are local sensitive metadata; no password, pairing code or JWT included. |
| Library import | Preview versioned JSON, validate structure/private IPs/unique IDs, report unchanged/added/conflicting records, fail if source changes after preview, merge by cross-process compare-and-swap | Conflicting IDs or duplicate addresses skipped; does not overwrite existing computers or grant trust. |
| Persistent diagnostic history | Saves TCP reachability results to a bounded per-user `local-checks.json`; display success/failure/relative time; refresh and conflict-safe clear | At most 80 local TCP events, not remote-session history. Does not log frame data or credentials. |
| Device action | Selecting “Use address in Remote control” fills the partner field; TCP check uses the same private-LAN validation and background thread | A TCP socket opening does not authenticate or authorize the device. |
| Host & Full isolated lab entry | Only when the explicit `AEGIS_ENABLE_ISOLATED_LAB=I_UNDERSTAND_LAB_ONLY` environment variable is present *and* separately built research executable is a sibling to the running engineering executable | Host opens **foreground console** with explicit per-session approval; Full opens separate viewer. Never installed by NSIS or enabled by QuickSupport. |

## Security/availability corrections

- Import refuses unknown backup schema, extra fields, malformed payloads, oversized files, symlinks and public IP addresses. It never silently overwrites matching IDs.
- Import checks that the selected file is byte-identical to the preview at the moment of merge; persistent library writes use the original compare-and-swap API.
- Export refuses to overwrite a preexisting backup, limits file size to 1 MiB, checks the destination directory and uses owner-only permissions on Unix. Windows exports live under the user's profile ACL.
- Diagnostic history is bounded and transactional, preserving invalid existing data read-only rather than overwriting it. Clearing checks for concurrent changes.
- QuickSupport still avoids persistent settings and device-library state, and cannot access the research launchers.
- CI continues to require a reviewed Cargo.lock and execute strict Rust/NSIS validation. M23 changes edition artifact directory naming to `M23-Engineering-Editions` and adds SHA-256 verification of all product outputs.

## Separate engineering research kit

`Build-Attended-Lab.cmd` builds only `aegis-attended-lab.exe` and `aegis-viewer-lab.exe`, emitting `dist\AEGIS-M23-Isolated-Attended-Lab.zip`. The tools remain an explicit development experiment for disposable Windows VMs on an isolated private VLAN, with host-local approval and exact peer binding. See `docs/M23_ISOLATED_ATTENDED_LAB.md` for negative tests (wrong pin/secret/peer, lock, stop, expiry).

**No claim of live acceptance is made.** Existing library tests demonstrate cryptographic primitives and local control policy, but a new foreground kit does not prove end-to-end operation until it runs on two independent Windows machines with signed evidence.

## Acceptance / release gates

| Gate | Current assessment | Evidence still required |
|---|---|---|
| G0 build quality | **PARTIAL** | Native `cargo check`, Clippy `-D warnings`, native/WASM tests, reviewed Cargo.lock, NSIS compilation, visual acceptance on Windows. |
| G1 enrolled device identity | **PARTIAL** | Coordinator-issued identity and persistent revocation enforced by Full/Host, not just lab crates/Go ledger. |
| G2 attended Windows control | **LAB PATH AVAILABLE; NOT ACCEPTED** | Two-machine capture/consent/input/stop/locked-desktop acceptance with no cross-tenant/session bypass. |
| G3 browser control | **NOT ACCEPTED** | Live web transport, authenticated encrypted frames/input, cross-browser testing. |
| G4 unattended Host | **NOT ACCEPTED** | Hardened user-session broker, protected enrollment, revocation and privilege boundary tests. |
| G5 coordinator/SaaS | **PARTIAL** | Durable multi-node tenancy, HA, IdP key rotation, grants/revocation E2E, production relay operations. |
| G6 installers | **PARTIAL** | Separate edition build/packaging tests exist; require real Windows install/upgrade/repair/uninstall/reboot/signing acceptance. |
| G7 hosting modes | **NOT ACCEPTED** | Self-hosted/hybrid/cloud release deployment and load/failover testing. |

**Commercial release: NO-GO.** Passing source regression tests or local Go race tests is necessary, not sufficient.

## Windows verification

1. Extract to a **fresh directory**; do not merge an older build. From the root, run `Run-UI-Quality.cmd` (Cargo.lock bootstrap is development-only) and then `Build-Full.cmd`.
2. Verify the header displays `ENGINEERING M23`, inspect the UI at 800x600, 1280x760 and 1920x1080 using `installer\Capture-UI-Visual-Acceptance.ps1` and the provided visual checklist. A source-only test is never a visual pass.
3. Verify Ctrl+K works, import/export duplicate/conflict previews, corrupt JSON and symlink rejection, history after restart, history clear with two simultaneous windows, and QuickSupport portable isolation.
4. Build All separately via `Build-Installer.cmd`, then run `installer\Verify-M23-Edition-Isolation.ps1` against `dist\M23-Engineering-Editions` and disposable-VM installer lifecycle acceptance.
5. On *isolated disposable VMs only*, build `Build-Attended-Lab.cmd`, then execute the two-machine lab instructions; record host and controller logs and explicit human consent before any G2 claim.
