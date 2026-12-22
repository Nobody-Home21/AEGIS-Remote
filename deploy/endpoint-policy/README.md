# AEGIS signed endpoint updates (administrator-managed)

Production origin: `https://aegis.securegatewaylabs.com` (TCP 443).

## Initial key custody (run only on a secured, offline admin computer)

```
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out endpoint-policy-private.pem
openssl pkey -in endpoint-policy-private.pem -pubout -out endpoint-policy-public.pem
# OpenSSL 3.5+ is required for FIPS 204 ML-DSA-87 operations.
openssl genpkey -algorithm ML-DSA-87 -out endpoint-policy-pq-private.pem
openssl pkey -in endpoint-policy-pq-private.pem -pubout -out endpoint-policy-pq-public.pem
```

Keep **both private keys** (`endpoint-policy-private.pem` and `endpoint-policy-pq-private.pem`) offline. Install and protect the independently verified public PEM with endpoint management, not via a URL that the policy is supposed to authorize. Pin it via a privileged installation, protecting against non-admin modification. A new key requires an independently authorized key rotation.

## Publish a change

Create a new UTF-8 JSON file using `endpoints.example.json` with a strictly increasing `revision`. The first item is the active origin; at most 8 are recorded. **Both RSA-3072/SHA-256 and ML-DSA-87 signatures must verify.** RSA-only endpoint changes are rejected. Provision the **new Hub** with the same tenant identities and proper TLS certificates before deploying. Client certificate validation and server enrollment continuity must be verified; changing URL alone cannot migrate trust or ledger state. Sign exact bytes:

```
openssl dgst -sha256 -sign endpoint-policy-private.pem -out endpoints.sig endpoints.json
openssl dgst -sha256 -verify endpoint-policy-public.pem -signature endpoints.sig endpoints.json
openssl pkeyutl -sign -rawin -inkey endpoint-policy-pq-private.pem -in endpoints.json -out endpoints.pqsig
openssl pkeyutl -verify -rawin -pubin -inkey endpoint-policy-pq-public.pem -in endpoints.json -sigfile endpoints.pqsig
```

Stage `endpoints.json`, `endpoints.sig`, `endpoints.pqsig`, **both independently pinned public keys**, an administrator-approved OpenSSL 3.5+ executable and `Update-AegisEndpoints.ps1` through a trusted software deployment system. Run as the **interactive user** at logon or periodically in that user's context:

```
pwsh -NoProfile -File Update-AegisEndpoints.ps1 `
  -Manifest endpoints.json -Signature endpoints.sig `
  -TrustedPublicKey endpoint-policy-public.pem `
  -PostQuantumSignature endpoints.pqsig `
  -PostQuantumPublicKey endpoint-policy-pq-public.pem `
  -OpenSslExe 'C:\Program Files\AEGIS\Cryptography\openssl.exe' 
```

For multiple installed identities pass `-ClientConfigs` with explicit client.json paths. `-WhatIf` previews changes. This script updates config only; it never replaces credentials or bypasses certificate validation. The Windows Host and Full discover the same per-user `HubIdentity/client.json`. Quick Support's **Direct LAN** edition has no Managed Hub connection to update in M36. The Web Client runs at the Hub `/web/` origin and needs its bookmarked URL updated separately by browser management or redirect from the former valid origin.

**Limitations:** Endpoint priority after the first is stored as metadata only; automatic retry/failover among URLs and unattended remote push are **not implemented** in this release. The operator must deliver a signed policy via trusted management. Stop active sessions before transition; the client may need restart. Ensure the old URL remains accessible long enough to distribute the policy, or distribute out-of-band. Do not weaken TLS verification or introduce untrusted redirects. The service listener changes must be performed separately on the Linux Hub. A new hostname must be in the server certificate SAN and DNS must resolve appropriately.

## Hub-side origin update (offline and stopped)

The provided `Update-HubOrigin.py` validates the **same signed manifest** before editing the Linux Hub's `public_url`. It requires the new DNS name to already be in the Hub server certificate, keeps port 443 unchanged, refuses a running Hub, and rejects older policy revisions. It does not rewrite TLS keys or change the listener address. Run a nonmutating check before `--apply`:

```
sudo systemctl stop aegis-web.service
sudo python3 Update-HubOrigin.py --manifest endpoints.json --signature endpoints.sig --trusted-public-key /root/secure/endpoint-policy-public.pem --pq-signature endpoints.pqsig --pq-trusted-public-key /root/secure/endpoint-policy-pq-public.pem
sudo python3 Update-HubOrigin.py --manifest endpoints.json --signature endpoints.sig --trusted-public-key /root/secure/endpoint-policy-public.pem --pq-signature endpoints.pqsig --pq-trusted-public-key /root/secure/endpoint-policy-pq-public.pem --apply
sudo systemctl start aegis-web.service
```

This is an offline configuration operation, **not** an always-on Hub control-plane service. Take an encrypted backup first. Keep the trusted public key and signing-key custody protected from remote modification.

## Post-quantum authentication limitation

This is **dual-signature authorization for policy manifests**, not encryption of installed executables or an automatic remote-push feature. It protects against an adversary who can break one signature family, provided both independent private keys, pinned public keys and the updater remain trusted. ECDSA/RSA X.509 client/server certificates in this release remain classical authentication credentials and must eventually migrate to a PQ-capable PKI. Never distribute the private signing keys, and never accept a public key downloaded from an origin that is itself being changed. Use administrator-controlled paths with appropriate ACLs for OpenSSL and the trust anchors. The OpenSSL binary is a managed deployment prerequisite, not bundled by this source kit.
