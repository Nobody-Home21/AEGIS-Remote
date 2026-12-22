# M23 — Explicitly attended encrypted LAN research lab

**NOT FOR PRODUCTION. Never include these binaries in the Full/Host NSIS editions, Quick Support portable package, or Web distribution.** The installed service is *not* a session broker.

## Why this separate lab exists

The source already has `aegis-attended-lab.exe` and `aegis-viewer-lab.exe` for a foreground-only, one-peer experiment. This bundle makes them independently buildable and auditable and supports the next concrete requirement: an actual Windows-to-Windows encrypted frame and locally consented input demonstration. This is not enrollment, session history, unattended support, Internet relay, or commercial authentication.

## Build on a Windows machine with MSVC Rust toolchain

From the source project root, run `Build-Attended-Lab.cmd`. This enables **only** the isolated research build. It creates `dist\AEGIS-M23-Isolated-Attended-Lab.zip` holding two executables, a readme and input/source checksum evidence. It does **not** install the service, open firewall rules, or publish a user-facing product installer.

## Two-machine test (disposable isolated VLAN ONLY)

1. Create two **disposable** Windows VMs on an isolated private VLAN. Deny WAN access and limit ingress to the exact controller IP and test TCP port. Do not use production endpoints.
2. Copy the lab ZIP to the test VMs; verify recorded SHA-256 values.
3. On the **host VM**, as the logged-on desktop user, launch an elevated? **No**: run in a **normal non-elevated console**, with:

   `aegis-attended-lab.exe --host-windows-private-lab 192.168.56.10:34920 192.168.56.20`

   Replace host and controller addresses with the isolated VMs' real RFC1918 IPs. Keep the foreground console visible. The host prints a fresh identity pin and pairing secret and requires the local user to type **APPROVE VIEW** or **APPROVE CONTROL**. Reject unapproved requests.
4. On the **viewer VM**, launch `aegis-viewer-lab.exe`, enter the host IP/port, select `Isolated private lab`, manually enter the exact host identity pin and one-time pairing secret from the host's local console, and click **Connect once**.
5. Verify the viewer displays *live frames* only after local approval and authentication; test consented control only if explicitly granted; type `STOP` in the host console and verify the view ends. Lock the host desktop and verify capture/control are revoked.
6. Repeat with a wrong identity pin, replayed pairing secret, expired permit, unauthorized controller IP, network interruption, and blocked input. All must fail closed. Record actual Windows logs and frame hashes without retaining sensitive frames.
7. For a centrally **authorized** lab, use the available `--host-windows-private-lab-authorized` and matching viewer grant mode. A separate configured coordinator and enrolled test identities are mandatory. The default local lab without a signed coordinator grant is not a production authorization path.

## Strict exit criteria

A passing build merely demonstrates compiled research tools. The G2 two-machine runtime gate remains *unaccepted* until the host and viewer are observed communicating with explicit consent, valid pin, bounded lifetime, revocation, failure recovery and OS lock behavior. G1 device enrollment, G4 unattended broker, G5 HA/SaaS, G6 signed upgrade, and G7 hosting modes are still out of scope.

Security controls: no service-side listener, no automatic startup, no code embedded in command lines, manual one-time pairing, exact peer IP, explicit local approval, stop path, and no lab binaries in commercial editions. Research VM firewall policy must be configured and verified separately.
