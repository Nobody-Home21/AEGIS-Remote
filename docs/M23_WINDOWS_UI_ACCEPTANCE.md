# M23 Full-client UI: human visual and functional acceptance

Only mark a case PASS after observing it in **compiled Windows binaries**. Retain dated screenshots and test notes, not pairing secrets or JWTs.

| Case | Steps | Required outcome |
|---|---|---|
| 1. Visual hierarchy 1280x760 | Open Full edition, check header/nav/home/cards | Top alignment, readable typography, no overlap/truncation, consistent card spacing. |
| 2. Narrow 800x600 | Resize and navigate all sections | Adaptive navigation, usable scrollers, no offscreen Save/Cancel. |
| 3. Large 1920x1080 | Resize and select device | Device details fill separate pane only when selected; legible spacing. |
| 4. Keyboard Ctrl+K | Open quick palette, enter group/name, select saved device | Correct device opens without a network request; command entries navigate. |
| 5. Fresh library backup | Save two private-LAN computers, export from Library tools | Unique `.json` appears in current user's export folder, correct count, no credentials. |
| 6. Safe import | Export on A, import on B, preview, merge | Count shows added/unchanged/conflicts; no silent overwrites. |
| 7. Conflict & drift | Change existing ID after export or edit backup after preview | Import skips conflicts and rejects changed file. Existing library remains intact. |
| 8. Malformed backup | Feed corrupt/oversized/schema mismatch and public IP | Import refused and local data unchanged; actionable error. |
| 9. Diagnostics persistence | Test private LAN and unreachable targets, restart client | Both results visible with relative ages. No session history is fabricated. |
| 10. Multi-window clear | Open two windows, produce new event, clear from stale copy | Stale clear fails without deleting other window's result. |
| 11. QuickSupport privacy | Start portable client after Full has settings/history | No persistent Full devices, favorites, labs or secret data is shown. |
| 12. Research opt-in | Run normal Full/Host with env unset | No research launcher shown, no listener opened, no binaries bundled. |
| 13. Isolated attended test | Explicitly opt in on disposable VMs and build lab kit | Full launches lab viewer, Host opens foreground host console; local approval and pinned pairing required. |
| 14. Security negative cases | Wrong pin, expired code, peer mismatch, host STOP/lock | Fail closed, stop streaming/input, no silent unattended reconnect. |

Capture actual Windows UI evidence with:

```powershell
.\installer\Capture-UI-Visual-Acceptance.ps1 -Edition Full -ConfirmInteractiveDesktop -Executable '.\target\x86_64-pc-windows-msvc\release\aegis-remote.exe'
```

After building **all three** editions:

```powershell
.\installer\Verify-M23-Edition-Isolation.ps1
```

## Explicit research-only opt-in

From a fresh engineering build in a disposable isolated VM (not an installed production directory):

```powershell
$env:AEGIS_ENABLE_ISOLATED_LAB = 'I_UNDERSTAND_LAB_ONLY'
# The attended lab research tools and Full/Host binaries must be built in the
# same target\x86_64-pc-windows-msvc\release directory for the UI button to find them.
.\target\x86_64-pc-windows-msvc\release\aegis-remote.exe
```

For Host, launch `aegis-host.exe` from that same directory with the same opt-in. Enter an isolated host bind IP:port and the exact controller IP, and click the *foreground* lab host control. It prints a host identity pin and pairing secret in the visible console and demands manual approval.

**Never** copy experimental lab binaries into an installed production Full or Host directory, start them as a Windows service, or permit internet-facing test connections. This opt-in is not a production feature flag.
