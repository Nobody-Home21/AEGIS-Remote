# AEGIS Remote M37 — Security Hardening (source-only engineering candidate)

**Target origin:** `https://aegis.securegatewaylabs.com` (HTTPS / WSS, external TCP 443). **Scope:** original Host, Hub, Full, Quick Support, Web Client, Linux Hub deployment, signed endpoint policy, and release tooling. **Release decision:** **NO-GO for public production** pending mandatory native compilation, live hybrid TLS interoperability, endpoint security acceptance, credential hardening, independent protocol review and signed distribution.

## Threat model and what is actually protected

Adversaries include unauthenticated internet clients, legitimately enrolled but malicious users, a compromised browser session, a network on-path adversary, endpoint malware, a compromised distribution mirror, a future cryptographically relevant quantum computer and skilled binary analysts (including AI tooling). A privileged attacker who controls an endpoint can inspect RAM and patch client code. A compromised Hub can replace its served browser JavaScript/WASM. Neither ciphertext nor code obfuscation can conceal code that must execute on an adversary-controlled device. The key objective is to protect *session confidentiality, authorization decisions, secrets, trusted update paths and distributed artifact integrity*, not claim impossible unreverseability.

### Verified source changes in this candidate

| Surface | M37 engineering change | Limitation / acceptance condition |
| --- | --- | --- |
| Hub TLS 1.3 | AWS-LC rustls KX list is reduced to **X25519MLKEM768 only**. Classical-only X25519/P-256 fallback is intentionally rejected. | Browsers, endpoints and TLS probes **must** negotiate the group. Classical P-384 certificate authentication remains. Do not use a transparent TLS-inspecting proxy. |
| Native REST client | Global rustls provider is installed with the same single hybrid KX group; refuses an existing, permissive process provider. Private CA trust only; TLS 1.3, no redirects. | A third-party component initializing rustls first may cause a safe connection failure; address it without relaxing TLS. |
| Native WebSocket relay client | An explicit single hybrid KX provider, mTLS, enrolled server CA, and validated server name. | Requires live handshake and negative-classical-fallback tests. |
| Session API | Per-enrolled-key **20 request attempts per 60 seconds** in addition to existing authenticated, role/tenant/object checks, bounded request bodies and relay backpressure. | This bounds session creation, **not** session duration. Add per-route quotas and upstream flood protection before internet exposure. |
| HTTP response policy | HSTS, nosniff, no-store, frame denial, content and cross-origin restrictions. | HSTS requires dedicated trusted HTTPS hostname. Web application has its own CSP and browser restrictions. |
| Private PEM handling | Transient Hub and native client key PEM buffers are zeroed on drop. | Private keys still reside as readable PEM under operating-system ACLs. TPM/CNG/HSM-backed nonexportable keys remain future work. |
| Endpoint policy | Existing RSA-3072/SHA-256 signature **plus mandatory ML-DSA-87** signature over the exact same manifest; both verified before update. | Requires **OpenSSL 3.5+** on Hub and an administrator-approved Windows tool path, with both independently pinned public keys. No automatic distribution or multi-URL failover. |
| Distribution | New offline release verifier requires independent **ML-DSA-87 + ECDSA-P384/SHA384** signatures and validates every file's SHA-256 and size; rejects extra files, path traversal, symlinks and case conflicts. | This is a *publisher/admin verification gate*, not automatic endpoint runtime integrity. Keys must be distributed out-of-band, never shipped with the bundle. |
| Native reverse-engineering resistance | Release profile uses **fat LTO**, zero debug info, symbol stripping, panic abort, one codegen unit and overflow checks. | Raises analysis cost only. No unvetted native packer, VM protector, self-modifying executable, or misleading anti-AI code encryption. Real security stays server-side. |

## Cryptographic architecture and formula (accurate to source)

### Inner session encryption (already present in M36)

1. Each session uses ephemeral NIST **P-384 ECDH** and **ML-KEM-1024** (NIST FIPS 203, parameter set with category 5 security target). The handshake includes context, nonces, a pinned **P-384 ECDSA** host key and a host-signed transcript.
2. Compute `transcript_hash = SHA384(canonical_transcript)`; `IKM = ECDH_P384(48 bytes) || MLKEM1024(32 bytes)`.
3. `PRK = HKDF-Extract(salt=transcript_hash, IKM)`; `OKM = HKDF-Expand(PRK, "AEGIS-M10-c2s-s2c-key-and-nonce-prefix-v1", 72 bytes)`.
4. Split 72 bytes as 32-byte `client_to_server` key, 32-byte `server_to_client` key, and two 4-byte nonce prefixes. Each AES-256-GCM record uses a 12-byte nonce with a direction-specific prefix and 64-bit sequence number, authenticated associated data and replay checks. The implementation stops before `2^32` records per direction; **automatic rekeying is not implemented**.

This is an **experimental custom inner protocol** built from standardized primitives, not independently audited or FIPS-validated. The host authentication identity remains classical and therefore does **not** provide full post-quantum *authentication*. Do not advertise the solution as certified military grade or fully post-quantum secure.

### Outer transport (hardened in M37 candidate)

- **TLS 1.3 + mutual client certificates**, only `X25519MLKEM768` hybrid key establishment (RFC 10024).
- The session algorithm and the outer TLS group differ deliberately. The inner protocol uses **ML-KEM-1024**, whereas this standardized TLS group uses **ML-KEM-768** and X25519. The TLS handshake’s certificate authentication is **classical**. The Hub remains able to inspect routing and enrollment metadata but is designed to forward encrypted screen/control records without decrypting their inner payload.
- If a browser or client does not support `X25519MLKEM768`, it will be refused rather than downgrade. Run an actual browser-on-Windows and Linux-Hub acceptance test; provider-source inspection alone is not evidence of negotiation.

### Policy and release signatures

For each manifest byte sequence `M`, approval requires *both* `Verify_ML-DSA-87(M, signaturePQ, pinnedKeyPQ)` **AND** `Verify_RSA-3072-SHA256(M, signatureClassical, pinnedKeyClassical)` for endpoint policy updates, or **AND** `Verify_ECDSA-P384-SHA384(M, ...)` for published release manifests. No single family is sufficient. A compromised updater/binary or compromised **both** trust keys defeats this mechanism. We do **not** encrypt code with ML-KEM; KEMs establish keys for messages, they are not code-protection algorithms.

## Offline release-signing procedure

Requires Python 3.11+, OpenSSL 3.5+, a private build/signing environment, and trusted release operators. **Private keys do not belong in the source distribution, client packages or Hub filesystem.** Separate classical and PQ keys and store them under different administrative controls (offline HSMs where available). Example path names below are samples, not embedded credentials.

```sh
# One-time offline signing setup. DO NOT run on a client/Hub.
openssl genpkey -algorithm ML-DSA-87 -out /secure/release-pq-private.pem
openssl pkey -in /secure/release-pq-private.pem -pubout -out /trusted/release-pq-public.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 -out /secure/release-p384-private.pem
openssl pkey -in /secure/release-p384-private.pem -pubout -out /trusted/release-p384-public.pem

# After building binaries, outside of the release folder:
python3 tools/release_integrity.py inventory --root /build/AEGIS-release --release-id AEGIS-M37-pilot-1 --out /signatures/release.json
python3 tools/release_integrity.py sign --manifest /signatures/release.json --pq-private /secure/release-pq-private.pem --classical-private /secure/release-p384-private.pem --pq-signature /signatures/release.pqsig --classical-signature /signatures/release.ecsig

# Independently, using trusted pinned public keys from outside the untrusted bundle:
python3 tools/release_integrity.py verify --root /build/AEGIS-release --manifest /signatures/release.json --pq-public /trusted/release-pq-public.pem --classical-public /trusted/release-p384-public.pem --pq-signature /signatures/release.pqsig --classical-signature /signatures/release.ecsig
```

A source hash manifest (`SOURCE_MANIFEST.json`) has a different role: it is self-consistency metadata; without a signature from a trusted external key it is **not** publisher authentication. Linux server and native client deployment require their own build authenticity, code signing and secure distribution gates. On Windows use a trusted Authenticode publisher and enforce signed-publisher policies on managed systems. No private certificates/keys, PDBs, secrets or debug logs should be included in public release bundles.

## Required rollout acceptance (all MUST pass; not yet done)

1. Build `cargo fmt --all -- --check`, `cargo test --locked --workspace --all-targets` and `cargo clippy --locked --workspace --all-targets -- -D warnings` using the locked toolchain; verify Windows MSVC x64, Linux x64 and WebAssembly targets. Record compiler and dependency SBOM.
2. Test TLS 1.3 mutual authentication with a native Host and Full; inspect **negotiated** key-exchange group. **Negative:** a TLS client offering classical-only X25519 or P-256 MUST fail. On Chrome/Edge/Firefox, validate browser client-cert support and successful WebSocket handshake, or block unsupported browsers without downgrading.
3. Validate TLS certificate SAN, client key revocation, expired certificates, wrong tenant, cross-tenant identifiers, missing Role, dual-origin WebSocket and JSON ambiguity. Test API session creation at the 20/min threshold, and verify user STOP immediately revokes host and relay access.
4. Simulate loss of DNS, WAN loss, Hub restart, remote disablement, delayed/malformed frame, record-counter exhaustion, stale session picture, pressure on session ledger, rate-limit evasion and repeated reconnects. No silent reconnect or unlimited bandwidth guarantee exists.
5. Validate dual-signed endpoint policy update on Windows PowerShell 7.2+ with **approved OpenSSL 3.5+** binary and pinned key ACLs. Reject one-signature-only policies, forged key, stale revision and new URL with mismatched SAN. Preserve existing enrolled identities and require explicit authorization before switching domains.
6. On Windows, verify release executable and installer Authenticode signatures against an independently authorized publisher thumbprint. Do not ship PDB/ILK/MAP files or symbols; run malware false-positive screening and usability checks before adding optional third-party binary obfuscation.
7. Penetration test, fuzz request/relay parser, independently review cryptographic protocol and dependency/SBOM, validate secrets are not in client artifacts. Prefer TPM/Windows CNG, DPAPI and Linux kernel/HSM-backed hardware key custody for future production. Encrypt all server disks and verified offline backups separately; the application ledger is not encrypted itself.

## Prioritized unresolved security engineering

- **Critical:** Classical P-384-only identity/certificate signatures; migrate enrolled identity authentication and session-grant signatures to a PQ-capable, audited PKI or dual-signature protocol before claiming full post-quantum authentication. Certificate/attestation trust paths require careful interoperability design.
- **Critical:** Ship externally code-signed binaries and installers, enforce verified published-update signature and an authorized endpoint policy distribution channel on **every edition**. Avoid storing long-lived reusable private keys as exportable PEM on endpoints. Administrative code and signing keys must remain server/offline.
- **High:** Additional API per-route concurrency and memory limits; automated revocation and key rotation; server-side rate limiting at network edge; logging/monitoring without key leaks. Custom crypto design requires independent audit and upgrade/rekey protocol.
- **High:** Test managed Hub availability over port 443, DNS rotation, browser origin migration, and automatic signed policy delivery. Quick Support's current transport is **Direct LAN**; adding managed internet support requires its own security and operational acceptance.
- **High:** Linux/Windows native compilation, real Windows attended/unattended sessions and lossy WAN soak; Linux root install/reboot; disaster-recovery and key-rotation testing.

**Independent standards:** NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA); RFC 10024 (TLS hybrid groups); OWASP API Security Top 10 (authorization). Standards adoption by components does **not** mean a product is certified, proven invulnerable or authorized for military use.
