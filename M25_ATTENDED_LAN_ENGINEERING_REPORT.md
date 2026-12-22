# AEGIS M25 - Attended LAN engineering milestone

**Status: UNCOMPILED NATIVE RUST / UNVERIFIED TWO-MACHINE SESSION / PRODUCTION NO-GO.**

## Requested features and evidence

| Request | Implementation in source | Limitation / acceptance gap |
|---|---|---|
| Use Support ID or LAN IP in one field | 16-digit temporary LAN Support ID or RFC1918 IPv4, no port entry | No public/global ID directory or federated support ID authority |
| Automatically discover active remote port | UDP signed challenge on **34920–34927**, signed identity reply advertises matching selected TCP port | Only AEGIS-attended-lab endpoint; not a generic port scan; firewall/private subnet restrictions apply |
| Prefer Support ID and fall back to IP | ID broadcast lookup first; IP direct lookup; IP fallback cached only after explicit human fingerprint confirmation and matching temporary Support ID | Cannot infer unknown IP without prior discovery; broadcast usually not routed between subnets |
| Verify Internet when Support ID is unavailable | Async DNS/TCP443 egress hint, recheck button | Internet != coordinator connectivity, external proxy may hide connectivity; cloud ID still not issued |
| Support ID and one-time password | Host foreground **Start attended LAN sharing** creates ephemeral P-384-bound ID and 16-character 80-bit temporary code | Only while invitation active, one attempt within 2 minutes; not a persistent device credential |
| Encrypted remote session | Integrated existing `aegis-attended` authenticated encryption engine with pinned ephemeral host identity, proof of code, Windows capture and view-only/pointer-control modes | Native build and real two-PC run unverified; no central grants or unattended Windows broker |
| Immediate STOP | Host local STOP, invitation expiry, viewer disconnect, teardown on permission disable | Need real-Windows desktop-lock and timeout acceptance; not a durable coordinator revocation broker |
| Quick Actions | Grouped searchable command palette, saved computers and LAN targets, Ctrl+K | Native visual quality remains unverified; no screenshots from compiled build |
| Settings | Full and Host security opt-in, Support ID preference, cached-IP fallback, egress hints, functional local settings saves | Account/tenant, relay, proxy, hosted SaaS, clipboard/file transfer/recording and unattended settings cannot be enabled honestly yet |
| Separate editions | M25 build outputs isolated Full/Host NSIS and portable Quick Support; Web independent | Real installer execution and native compile unverified |

## M25 security boundaries

1. **No always-on listener.** Foreground interactive sharing starts only when the local user explicitly clicks Start and when per-user opt-in is enabled. TCP binds to a specific private IPv4 interface, never `0.0.0.0`. UDP discovery listens wildcard only to receive LAN broadcast; replies are restricted to private peers.
2. **Temporary, self-issued LAN identity is not cloud enrollment.** A random P-384 key signs nonce- and port-bound discovery replies; a 16-digit display ID is derived from its public key. Human **out-of-band fingerprint verification** is required. Signed broadcast data by itself is not trusted authority.
3. **One-time secret stays off discovery.** A 16-character human code yields a domain-separated proof secret used by the attended engine. The network handshake uses fresh transcript-bound authenticated proof after the pinned-host key exchange; a wrong code cannot authorize input.
4. **Consent and scope.** Host selects view-only or view-and-pointer control explicitly before inviting one controller. Session is limited to a 2-minute admission window and 5 minutes of active work as enforced by the underlying transport; Windows console lock and local STOP are monitored by host backends.
5. **No production grant.** M25's direct LAN route uses the experimental `connect_private_lab` codepath and **does not supply centrally issued signed grants, tenant enrollment, durable revocation, remote auditing or session broker**. Neither service health nor a signed UDP response implies a production-authorized session.
6. **No automatic firewall changes.** Optional elevated script `installer/Configure-M25-AttendedLanFirewall.ps1` requires explicit `-ConfirmPrivateLanRisk` and a Full/Host executable path. It creates Domain/Private LocalSubnet-only TCP/UDP 34920–34927 rules. On enterprise networks use centrally managed firewall policy only after review. No public or WAN exposure.
7. **Quick Support and Web**: intentionally NOT given an inbound listener or secret issuer. These still require their own authentication/consent integration.
8. **Disabling LAN mode revokes local sharing and viewer UI state**, but does not substitute for centrally durable revocation or guarantee instant termination under every failure: test host STOP and timeouts on real Windows machines.

## Code deliverables

- `crates/aegis-lan`: strict ID/IP parser, ephemeral IDs and one-time codes, nonce/P-384 signed bounded discovery, same-interface TCP/UDP port binding, Internet egress hint.
- `crates/aegis-attended/src/lib.rs`: foreground, private-any authenticated attended host entry point (old exact-peer and loopback wrappers preserved); no Session-0 use.
- `crates/aegis-ui/src/lan_ui.rs`: Windows foreground sharing and viewer, signed lookup, limited remote PNG decoding, STOP and revocation.
- `crates/aegis-ui/src/lib.rs`: user workflow, Help/Remote Control, Host Overview, command palette, diagnostics, preferences.
- `crates/aegis-common/src/lib.rs`: per-user default-disabled LAN consent preference and saved-device ID/IP migration.
- `installer/Configure-M25-AttendedLanFirewall.ps1`: manual opt-in firewall policy only.
- `.github/workflows/windows-engineering.yml`: actual Rust/Windows/NSIS checks; no source-only tests declared as runtime acceptance.
- `quality/tests/test_m25_attended_lan_product.py`: 22 additional static contracts (source-only).

## Validation performed in this environment

- Source tests: 438 passed, one native-toolchain-dependent skipped (after 22 new M25 tests).
- Existing unchanged Go signaling service `go test -race -count=3 ./...`: PASS; `go vet ./...`: PASS.
- Source archive fresh extraction/manifest/hash cross-check: performed by the M25 archive packaging verifier; see external verification JSON accompanying the ZIP.
- **Not performed**: Rustfmt, Cargo check, Rust Clippy, Rust native tests, NSIS compilation, real Windows screen capture, real LAN/internet fallback, security penetration test, actual compiled UI pixel inspection.

## Remaining release blockers

G0 reviewed pinned dependency lockfile and compiled signed Windows products; G1 actual tenant/IdP grant issuance and revocation; G2 real attended session acceptance; G3 browser encrypted viewer; G4 Session0/user desktop bridge and unattended policy; G5 production coordinator/relay/BCDR; G6 signed installer lifecycle; G7 self-hosted/hybrid/cloud end-to-end stress and SLO. **Commercial release NO-GO.**

Review `docs/M25_LAN_WINDOWS_ACCEPTANCE.md` for an actionable two-machine acceptance matrix.
