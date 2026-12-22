# AEGIS M38 — Native code protection, key custody and signed release staging

**Engineering security candidate — NOT cleared for production.**

Target service: `https://aegis.securegatewaylabs.com` over HTTPS/WSS on TCP 443. This milestone strengthens protection for the Windows **Host**, **Full**, **Quick Support**, **Hub / Link**, **Start** and the Linux Hub/Web release. It does not change the existing session scope, duration policy, device permissions or unattended-access limitations.

## Security boundaries

A user who controls a Windows endpoint can inspect memory, intercept local calls and analyze native instructions. **No encryptor, packer, LLVM transform, AI-resistant obfuscation or post-quantum algorithm makes a distributable executable impossible to reverse engineer.** This update deliberately avoids executable packers and stealthy anti-debugging features that would undermine stability, antivirus compatibility and incident response. Code signing protects *origin and integrity*, not code secrecy. DPAPI protects Windows client keys at rest, not against malware running as the enrolled user. Browser-delivered JavaScript and WASM are inspectable by design.

| Control | Implemented | Boundary / acceptance |
| --- | --- | --- |
| Native optimization | Cargo release profile already enforces fat LTO, symbols stripped, `debug=0`, one codegen unit, panic abort and checked arithmetic. | Native target compilation and binary inspection remain required. |
| Windows Control Flow Guard | Secure-candidate Windows build entrypoints add rustc `-C control-flow-guard=yes`. | Validate MSVC/NSIS builds and PE Guard CF metadata on Windows. |
| Windows publisher identity | `-SecureCandidate` requires independently authorized 40-hex signing thumbprint, fresh strict build and SignTool; signs Hub and Link, Host/Full payloads, Quick Support portable executable, NSIS installers and Start launcher. | External signing certificate and RFC 3161 timestamp server are required. No signing private key is embedded. |
| Signer verification | Verifies signer thumbprint, Windows trust chain, timestamp and portable ZIP's actual executable. Rejects leaked PDB/ILK/MAP/DMP and private-key files. | Requires Windows PowerShell 7.2+, SDK SignTool and enterprise trust. App Control allowlisting must be separately deployed. |
| New Windows client credentials | Enrollment defaults to DPAPI **CurrentUser**: `client-key.dpapi` and NTFS DACLs restricted to user and SYSTEM. Native Hub connector decrypts in the same user context into transient zeroing buffers. | New installations only. Existing PEM clients are supported for migration. Changes to user context, roaming credentials or service accounts need real Windows acceptance. Hardware-backed non-exportable keys are not provided. |
| Linux Hub hardening | Existing systemd security sandbox, root-owned application files and service-user state. Linux build checks for stripped ELF sections and release credential leaks. | Requires Linux build/test, root installation, AppArmor/SELinux or other host policy as applicable, encrypted disks and backups. |
| Dual-signed update custody | `release_integrity.py` verifies ML-DSA-87 and P-384 signatures over an exact release inventory. New `secure_release_stage.py` demands out-of-band trust material, verifies the source, copies into a private directory, re-verifies the actual bytes, then atomically publishes the staged tree. | Offline signed staging only; not a remote self-updater, not automatic failover, not publisher trust without independently held public keys. |
| Secret/debug artifact gate | `hardened_artifact_gate.py` rejects common plaintext client/server keys, embedded PEM private keys, debug symbols and unsafe release paths. Windows PE debug directory and Linux ELF sections are inspected. | Pattern scanner is defense in depth, not a complete secret scanner or malware analyzer. SHA-256 inventory detects changes; the *external signatures* authenticate the publisher. |

## Build and sign the entire Windows engineering candidate

Use a secured **Windows x64/MSVC** build machine with PowerShell 7.2+, Rust toolchain, NSIS 3.x and Windows SDK SignTool. Use a code-signing certificate managed in a protected store or signing service, with an approved external issuer and timestamp server. Do not export the signing private key into the source tree. Set `<TRUSTED_CERT_THUMBPRINT>` to your actual 40-digit hexadecimal signing certificate SHA-1 thumbprint (the identifier, not a hash algorithm used for signatures).

```powershell
# Source checkout must pass its SOURCE_MANIFEST.json integrity gate.
.\Build-Verified-Isolated.ps1 -Component All -SecureCandidate `
  -SignThumbprint '<TRUSTED_CERT_THUMBPRINT>'

# Separately verify every executable plus the portable ZIP payload.
.\installer\Verify-ReleaseAuthenticode.ps1 `
  -ArtifactDirectory .\dist `
  -PublisherThumbprint '<TRUSTED_CERT_THUMBPRINT>' -RequireTimestamp
```

`-SecureCandidate` refuses `-PackageOnly`, builds that bypass strict tests, absent approval thumbprints, an explicitly unreviewed Cargo lockfile, unreviewed lockfile generation and inherited `RUSTFLAGS`. This source manifest currently records `cargo_lock_reviewed=false`: the secure build intentionally remains blocked until independent dependency review and controlled provenance approval. Do not simply toggle the field to bypass review. It does not set `-Production` or bypass release acceptance. All independent products should use the same approved publisher, but separate builder and signature-approval roles are recommended.

The `SignTool /fd SHA256 /tr ... /td SHA256` path enforces a signature digest and RFC 3161 timestamp digest. SignTool and `Get-AuthenticodeSignature` verify the signature and issuer identity. The source has no certificate password or service-account secret.

For managed fleets: prepare a **Microsoft App Control for Business** audit policy, narrow execution rules to trusted AEGIS publisher and signed file/version identity, verify boot/install/upgrade/repair/uninstall scenarios, and only then switch to enforced mode after completing endpoint acceptance. This source kit does **not** automatically deploy or disable security policies.

## New Windows enrollment: protect the key with DPAPI

```powershell
.\installer\Install-M26-ClientIdentity.ps1 `
  -SourceDirectory 'D:\AuthorizedEnrollment\host' `
  -ServerUrl 'https://aegis.securegatewaylabs.com' `
  -KeyProtection DpapiCurrentUser
```

Expected installed user-owned files include `client.json`, `client-cert.pem`, `ca.pem` and **`client-key.dpapi`**, not plaintext `client-key.pem`. The Rust connector recognizes the versioned DPAPI envelope and decrypts it using **the same Windows user** with fixed application-specific optional entropy. If run as a different user or without the correct Windows DPAPI master key, it rejects the connection. No machine-wide portable decryption secret is embedded.

**Original enrollment exports still contain the raw PEM private key**. Securely transfer them, keep them in an encrypted offline location or dispose of them under your key-management procedure after a successful enrollment and recovery test. A complete upgrade from an older plaintext profile requires explicit rotation/re-enrollment; do not silently rewrite a live key. The opt-in `-KeyProtection LegacyPem` preserves compatibility for engineering rehearsals and is not the recommended hardened path.

## Build the Linux Hub and Web candidate

```bash
bash deploy/web-linux/build.sh /secure/build-output/AEGIS-M38-Linux-x64
```

The native Linux build script now runs `python3 -B tools/hardened_artifact_gate.py --root ... --native linux` before finalizing SHA-256 inventory. It must reject binaries with ELF `.symtab` or `.debug_*` sections and known private-key material. It does not embed trust public keys or secret signing keys in the binary.

## Authenticated offline release issuance

**Run these steps on a separately trusted machine.** The signed manifest and detached signatures must be stored **outside** the release payload; verification public keys must be independently distributed and pinned by the enterprise. Use different operators / key custody for the classical and PQ approvals.

```bash
# The signing keys shown here already exist in the offline signing authority.
python3 tools/release_integrity.py inventory \
  --root /secure/build-output/AEGIS-M38-Linux-x64 \
  --release-id AEGIS-M38-candidate-1 \
  --out /secure/signatures/release.json

python3 tools/release_integrity.py sign \
  --manifest /secure/signatures/release.json \
  --classical-private /offline/p384-private.pem \
  --pq-private /offline/mldsa87-private.pem \
  --classical-signature /secure/signatures/release.ecsig \
  --pq-signature /secure/signatures/release.pqsig
```

On the destination server, install an **independently trusted** copy of the source's verifier tools and **out-of-band** trusted public keys. Before installing/updating, verify the full artifact tree and freeze it in a new `0700` administrative directory:

```bash
install -d -m 700 /root/aegis-release-stages
python3 /trusted/aegis/tools/secure_release_stage.py stage \
  --root /secure/incoming/AEGIS-M38-Linux-x64 \
  --manifest /secure/signatures/release.json \
  --pq-public /trusted/keys/mldsa87-public.pem \
  --classical-public /trusted/keys/p384-public.pem \
  --pq-signature /secure/signatures/release.pqsig \
  --classical-signature /secure/signatures/release.ecsig \
  --native linux \
  --expected-release-id AEGIS-M38-candidate-1 \
  --destination /root/aegis-release-stages/AEGIS-M38-candidate-1

cd /root/aegis-release-stages/AEGIS-M38-candidate-1
# Then run the kit's install.sh or upgrade.sh using the normal documented
# explicit state-backup, stop-service, and acceptance checks.
```

Both algorithms, the independently authorized release ID and every file must match on BOTH the original release tree and the staged private copy. If a file or key changes, staging fails and no destination is published. The staging program never automatically executes a newly downloaded file.

**Do not treat the kit's self-contained `SHA256SUMS` as authentication**. It protects against accidental corruption only; publisher trust comes from the dual-signed out-of-band manifest. For online self-update, a separate signed update metadata protocol with monotonic revision, expiration, threshold signatures and rollback resistance would be required, plus careful recovery behavior. That protocol is not claimed in this milestone.

## Tests and production criteria

Automated source / cryptographic test commands (run from the source root):

```bash
python3 -B -m pytest -q -p no:cacheprovider quality/tests
python3 -B -m quality.full_product_sanity --root .
```

Additional Windows acceptance (cannot be inferred from Linux source tests): build and run the full suite on physical Windows or console VMs; confirm DPAPI decryption, recovery, account isolation, correct NTFS DACLs, signer chain and RFC 3161 timestamp, embedded NSIS binaries, NSIS upgrade and uninstall, Quick Support portable ZIP, CFG metadata, Defender/Application Control in audit mode, false positives and pilot user experience. Linux acceptance: independent keys, signed staging, root install, reboot, upgrade with stopped ledger, rollback safety, systemd sandbox and encrypted storage.

The pre-existing API and hybrid TLS security controls remain in place; neither code signing nor code obfuscation upgrades the inner protocol's classical authentication to post-quantum identity assurance. An independent security assessment remains necessary before public production.

## Read-only post-install client audit

After installing a **signed** Host or Full build, validate the enrolled identity and actual on-disk executables without changing Windows policy or reading a decrypted key:

```powershell
.\installer\Test-EndpointSecurity.ps1 `
  -ProgramDirectory 'C:\Program Files\AEGIS Remote' `
  -PublisherThumbprint '<TRUSTED_CERT_THUMBPRINT>' `
  -IdentityDirectory (Join-Path $env:LOCALAPPDATA 'AEGISRemote\HubIdentity')
```

The audit checks trusted publisher and timestamp for every executable in the supplied program directory, the client HTTPS/443 origin, symlink and size restrictions, expected DPAPI envelope, and the explicit identity-file DACLs. It rejects a plaintext key next to a DPAPI profile. For portable Quick Support, omit `-IdentityDirectory` and point `-ProgramDirectory` at the single extracted executable's containing folder. **Windows code signing and endpoint policy enforcement are still required to block an attacker from replacing the verifier itself.**
