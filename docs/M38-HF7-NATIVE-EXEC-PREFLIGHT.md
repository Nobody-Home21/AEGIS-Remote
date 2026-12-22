# AEGIS M38 HF7 | Linux executable-permission and launch preflight

## Failure corrected

An earlier fresh-server deployment could pass the SHA-256/ELF checks and then fail during initial certificate issuance with `PermissionError: [Errno 13] Permission denied: './bin/aegis-hub'`. The checksum inventory covers file bytes, not POSIX executable-mode metadata. Transferring or extracting the compiled kit through a filesystem or utility that loses mode bits could make a valid ELF64 executable non-executable. A `noexec` mounted staging filesystem can cause the same symptom even if permissions are correct.

HF7 verifies content first, copies the verified kit to private staging, normalizes **only the approved Hub/Link native binaries and known `.sh` wrappers to mode `0700` inside staging**, checks the staging mount is not `noexec`, and launches each binary with NO command arguments. The expected harmless CLI usage errors demonstrate that the Linux kernel actually executed the correct binary. The new check runs before any identity provisioning, recovery archive creation, Hub installation or service modification. The original package and downloaded binaries are never edited.

**Never work around a security-enforced `noexec` mount by remounting or disabling protections.** Use an approved private execution-capable Linux filesystem for the staging directory, or review the operating-system hardening policy with an administrator.

## New-server deployment

Copy the compiled `AEGIS-M38-Linux-x64.tar.gz` and the standalone `AEGIS-M38-HF7-New-Server-Installer.sh` to the new Debian/Ubuntu server. Authenticate the package provenance through a trusted channel. The package's `SHA256SUMS` checks integrity relative to its own inventory and is not a publisher signature.

First, perform a non-destructive executable preflight:

```bash
sudo bash ./AEGIS-M38-HF7-New-Server-Installer.sh --preflight
```

Success requires all of these to pass:

- The package's full SHA-256 inventory, ELF x86-64 header, WebAssembly header and link/hardlink checks.
- Private, verified executable staging; no `noexec` mount option on staging.
- The `aegis-hub` no-input usage guard executes and returns the expected result.
- The `aegis-link` no-input guard executes and returns the expected result.

Then start interactive installation:

```bash
sudo bash ./AEGIS-M38-HF7-New-Server-Installer.sh
```

The installer performs the same launch preflight automatically before generating certificates. It continues the HF6 fresh-server workflow to provision initial identities, create a password-encrypted recovery archive, configure `/opt/aegis-web`, `/etc/aegis-web` and `/var/lib/aegis-web`, install the non-root systemd service, and serve both Web and Hub routes using a single TLS 1.3/mTLS listener on TCP 443.

## Diagnostics if the new preflight fails

Use these **read-only** checks from an extracted compiled kit directory:

```bash
ls -l ./bin/aegis-hub ./bin/aegis-link
stat -c '%A %a %U:%G %n' ./bin/aegis-hub ./bin/aegis-link
findmnt -no TARGET,FSTYPE,OPTIONS -T ./bin/aegis-hub
file ./bin/aegis-hub
sha256sum --strict --quiet -c SHA256SUMS
```

If original file mode is `0600` or `0644`, HF7 intentionally restores executable permissions in its **private staging copy only**. If the filesystem reports `noexec`, preserve the mount security policy and use an authorized execution-capable Linux location. If the ELF can't launch due to missing dependencies, incompatible CPU, or an LSM restriction, HF7 reports a native launch failure before provisioning.

Avoid using any previous `/root/aegis-deploy-kit.*` temporary staging path: the wizard removes them when it exits. Do not override existing Hub state, regenerate initial identities over a live tenant, or alter TLS verification to force an installation.

## Verification boundaries

The enhanced preflight proves that the two native programs can start and reach their documented harmless argument-validation paths. It does **not** establish that systemd, network routing, mutual TLS, the full Web Client, or real remote sessions work. The first server installation and authenticated browser connectivity must still be checked on the target Linux host. HF7 is an engineering candidate, not a signed production release.
