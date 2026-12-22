# AEGIS Rust migration matrix — M7 v2.5

| Capability | Prior v2.3 Python/JS lab | Rust v2.5 source | Verified on Windows? |
|---|---|---|---|
| Full Desktop 3-pane shell | Running Tkinter UI | Rust/egui shell; no active connection | No |
| Local saved devices | SQLite library | Rust JSON library with validation | No |
| HTML5 UI | Legacy JS local lab | Rust WASM preview with corrected canvas lookup | No |
| Host/Quick Support | Attended-only Python lab | Separate Rust egui UI shells | No |
| Windows service | Not available | Rust SCM LocalService status supervisor | No |
| Tray and preferences | Not available | Rust tray + per-user settings | No |
| Installer | Launch scripts | WiX MSI and optional Burn EXE definitions | No |
| Session authorization | Python reference tests | NEW Rust policy gate + 10 Rust unit tests | Not run |
| Post-quantum session encryption | Isolated legacy experimental proof | Not migrated into Rust runtime | No |
| Remote desktop control | Prototype, Windows acceptance never completed | Not implemented | No |
| Unattended Host | Not implemented | Not implemented | No |
| TeamViewer-like production infrastructure | Design only | Not implemented | No |

Do not install v2.5 over a v2.3 prototype assuming device enrollment, settings, passwords, or trusted identities migrate. Importing records would require a separate integrity-checked migration tool.
