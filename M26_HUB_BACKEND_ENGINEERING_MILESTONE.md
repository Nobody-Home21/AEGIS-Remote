# AEGIS M26 - Permanent Support ID Hub and TLS relay

This cumulative source release adds `services/aegis-hub/`: a **running**
self-hosted single-node HTTPS mTLS control plane, certificate-bound enrollment,
stable registered device Support IDs, technician-scoped requests, host decisions,
restart-safe revocation, strict tenant isolation, and an opaque two-party relay.
A polished, dependency-free responsive web management console is included, with
real server data rather than sample data. `aegis-link` bridges the Hub to an
existing foreground M25 attended-LAN Host; it is not an unattended service.

The source also adds explicit Windows deployment scripts and secure identity
copying. `aegis-attended-lab` now accepts an actual 16-character human LAN code,
converting it locally into the existing encrypted protocol's proof secret.

There is still no production SSO/MFA, signed media grants, native GUI-to-Hub
integration, HA database, unattended Windows Session 0 broker, browser remote
viewer, approved installer lifecycle or two-PC Windows acceptance. This is
**partial delivery toward** a commercial remote support product, not completion.

Start here: `services/aegis-hub/README.md` and
`docs/M26_HUB_ENGINEERING_ACCEPTANCE.md`.
