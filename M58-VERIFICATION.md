# AEGIS M58 verification

**Decision — isolated attended evaluation only.** No production authorization, native Windows executable, signed installer or service deployment is included. The original 18-crate source has been retained. Assist adds a separate Python reference implementation and an opt-in Rust hub route. The existing Rust native viewers and the Assist clients speak different session protocols.

## Evidence from this Linux workspace

| Check | Result and scope |
| --- | --- |
| Original source | The M57 source manifest, exact Rust change set and negative release gate passed on the submitted files. The input archive SHA-256 is 73005f054995319ec3126df8abeb7d3317dfdd733f52e255e6ddc3c7d9f7b848. |
| Python reference suite | Eleven tests exercised temporary client identities, TLS, tenant and role separation, origin checks, expiration, malformed registry, revocation, click bounds, simulated Linux lock status and browser-to-desktop interoperation. A 150,013-byte file traveled in both directions between the Python desktop session and a Node peer using the browser channel. Simulated chooser results selected real temporary files. Tests also covered a bad digest, invalid name and refusal to overwrite. |
| Web protocol | Node.js 24 used the actual browser module over HTTP and WebSockets. Consent, decline, idempotency, wrong code, changed request binding, replay rejection, binary image, chat, file block, teardown and offline behavior were exercised. |
| Browser UI | Two WebKitGTK windows in local practice and in separate certificate-authenticated contexts paired, checked fingerprints, exchanged chat, played a generated canvas stream, paused and resumed, accepted and downloaded a byte-matched test file and ended the session. History, favorites, appearance and horizontal layout at 320, 390, 768, 1024 and 1310 pixels were checked. The OS display chooser was substituted with a synthetic stream. |
| Linux desktop | A separate isolated Xorg fixture sent real screen pixels to a Node peer and delivered one approved click to a Tk test button. Subsequent requests during pause and after view-only resume did not deliver additional clicks. This temporary fixture simulated the unlocked state because the virtual display lacked logind. The included repeatable unit tests use a synthetic desktop and separate simulated lock responses. |
| Rust | Source-only checks covered literal syntax patterns, integration preflight, test module placement, default field initialization and the hub Clippy preflight. They do not compile Rust or run Clippy. No Cargo, rustc or rustfmt toolchain was available. |

The mTLS test uses temporary certificates on the same machine. The certificate GUI test pins a temporary server leaf in two isolated WebKit contexts. These tests do not demonstrate a cross-network browser connection with client certificates. The scripts in the project describe the separate checks needed for that scenario. The historical test reports are preserved as historical records.

## Open release work

1. **Native build.** Build and test the locked default, Assist and managed variants on Linux and Windows, including the native UI, host, tray, relay, client and WebAssembly artifacts. Review the lock file, build failures and lint output. Run the full legacy Python quality suite with its dependencies. Windows packaging, first-run pip bootstrap and native installers are unverified here.
2. **Physical endpoints.** Test real browser capture selection in supported browsers and real Windows and Linux hosts. Verify multi-monitor and scaling behavior, X11 session locking, UAC transitions, network interruptions, credential removal, reconnect, degraded links, actual file sizes and accessibility. Validate certificate import and remote pairing across devices. Wayland native capture and secure desktop control are outside this pilot.
3. **Functional scope.** Assist offers foreground approval, viewing, chat, consented file exchange between browsers and individual clicks on supported desktops. It lacks full keyboard and pointer control, unattended access, clipboard sync, audio, recording, remote printing, file transfer while mouse clicks are enabled, mobile clients, commercial account administration and feature parity. Original experimental features are separate.
4. **Security and reliability.** Obtain an independent review of the new pairing protocol, code delivery, identity storage, authorization, dependencies and licensing. The web client trusts the hub to deliver the expected JavaScript. Test recovery, persistence, certificate rotation, traffic limits, scale, service supervision, upgrades, rollback and audit retention. The reference hub is a single process with volatile session metadata.
5. **Distribution.** Verify the installer on clean systems, review third-party notices, sign and verify the binaries and updates, and document acceptance. Package hashes and inventories are unsigned consistency checks.

The M58 release gate intentionally refuses production. See the operations guide for startup, scope, builds and reproducible checks.
