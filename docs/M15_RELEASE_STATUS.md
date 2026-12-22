# M15 engineering release status (source-only)

- Release: v3.3.0, M15, **NOT PRODUCTION-READY**.
- Delivered: bounded opt-in coordinator pending-session snapshot, single-writer local file locking, startup corruption/tenant checks, fail-closed persistence errors, GUI frame-index binding and bounded queues, priority session cancellation, and MSI reboot-pending gate.
- Verified here: Python source-contract suite, lexical scan, TOML/XML/JSON parsing, ZIP/TAR per-file SHA-256 verification.
- Not verified: Rust compile or unit tests, Windows service/runtime/SCM, cross-machine remote viewing, cryptography security review, actual MSI/EXE build and lifecycle.
- Intentionally unavailable: production enrollment, signed authorization, unattended Windows session broker, browser transport and UI, production relays, high availability and three deployable hosting modes.
- Go/no-go: **NO-GO for production**. See `docs/M15_WINDOWS_ACCEPTANCE.md` for the mandatory Windows execution steps.
