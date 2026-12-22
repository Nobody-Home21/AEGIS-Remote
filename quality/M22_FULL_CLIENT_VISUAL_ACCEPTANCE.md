# M22 Full-client visual acceptance checklist

**Manual Windows review is mandatory.** Static tests and designer sketches do not constitute actual visual acceptance.

| Viewport | Expected layout |
|---|---|
| 925x623 at 100% DPI | Left navigation; two compact remote-assistance cards if content width permits, otherwise stacked; no overlapping labels |
| 1280x760 | Full navigation, two wide remote-assistance cards; settings and library readable |
| 700x560 | Compact navigation, stacked remote-assistance cards, vertical scrolling, no controls off-screen |
| 1920x1080 | Full navigation; content anchored to top with a deliberate maximum readable width |
| 1280x760 at 150% DPI | All content accessible by scrolling, no text clipped or illegible |

Test all Settings categories (General, Account, Security, Remote control, Network, Advanced), a populated group hierarchy, a long device name, device details, failed TCP diagnostics, light/dark palette, and both other editions separately. Record screenshots and reviewer name; do not automatically approve visual gates.

From a compiled Windows checkout, use `installer/Capture-UI-Visual-Acceptance.ps1` with explicit `-ConfirmInteractiveDesktop` for the Full executable, then complete manual Settings and navigation screenshots. The existing capture script is not a substitute for a reviewer.
