# AEGIS M38 HF6 | New Linux Server, One Wizard

**Engineering pilot only.** The source release is not a signed, independently security-reviewed production release. A compiled `AEGIS-M38-Linux-x64.tar.gz` containing the actual Linux x86-64 Hub, Link, and matching Web Client artifacts is required. A source ZIP alone cannot be installed as a Linux service.

## Single-command setup

Copy the compiled Linux kit tarball and `AEGIS-M38-HF6-New-Server-Installer.sh` onto a NEW Debian 12/13 or Ubuntu 24.04 LTS x64 machine (a dedicated VM is recommended). Establish release provenance through a trusted channel. A built-in `SHA256SUMS` is only a consistency check; it does not authenticate the publisher.

Run from a root shell or a sudo-authorized account with an interactive terminal:

```bash
sudo bash ./AEGIS-M38-HF6-New-Server-Installer.sh
```

Select **1 / New server**, the default. The wizard can locate the compiled tarball next to itself or ask for the absolute path. It safely extracts the kit, checks its SHA-256 inventory and native ELF/WASM headers, and copies approved installer scripts into a root-controlled staging directory.

It then asks only for deployment-specific details: public DNS hostname (defaults to `aegis.securegatewaylabs.com`), tenant label (`Pilot`), initial Windows Host alias (`Host01`), initial technician alias (`Tech01`), a hidden technician PFX password plus confirmation, and a separate hidden recovery-encryption passphrase plus confirmation. The private server IPv4 is auto-selected when exactly one interface is available; multiple interfaces require explicit selection. It confirms the install before changing the system and offers a narrowly scoped UFW rule only when UFW is already active.

The wizard offers an alternative **install from existing server export** mode when CA issuance has already been performed on an independent offline issuer. This is the preferred method for production security planning.

## Automatically created and verified

| Linux path | Ownership and permissions | Purpose |
| --- | --- | --- |
| `/opt/aegis-web` and `bin`, `web` | `root:root`, mode `0755` | Executable and pinned browser assets |
| `/opt/aegis-web/bin/aegis-hub` | `root:root`, mode `0755` | Rust Hub service executable |
| `/opt/aegis-web/web/codec.js`, `codec_bg.wasm` | `root:root`, mode `0644` | Matching Web Client crypto assets |
| `/etc/aegis-web` | `aegis-web:aegis-web`, `0500` | Restricted configuration directory |
| `/etc/aegis-web/server.json` | `aegis-web:aegis-web`, `0400` | Exact URL/listen configuration |
| `/etc/aegis-web/server-key.pem`, `server-cert.pem`, `client-ca.pem` | `aegis-web:aegis-web`, `0400` | Leaf TLS key and public CA (no issuer private key) |
| `/var/lib/aegis-web` | `aegis-web:aegis-web`, `0700` | Private ledger/state |
| `/var/lib/aegis-web/ledger.json` | `aegis-web:aegis-web`, `0600` | Enrollment and revocation ledger |
| `/etc/systemd/system/aegis-web.service` | `root:root`, `0644` | Automatic startup, restart-on-failure, hardening |
| `/root/aegis-recovery` | `root:root`, `0700` | Encrypted FIRST-RUN recovery output only, move offline |

The non-root `aegis-web` service account/group are created by the existing fail-closed installer. Existing installations or unexpected users/groups are not silently overwritten. Parent directories are created only when missing; unsafe or symlinked system directories cause a refusal.

## Hub and Web use the same TCP 443 listener

The installer binds to **one specific, locally assigned RFC1918 IPv4 address**. It configures the fixed public HTTPS origin and starts this ONE systemd command:

```text
/opt/aegis-web/bin/aegis-hub serve-web -config /etc/aegis-web/server.json -assets /opt/aegis-web/web
```

This Rust process serves both `/healthz`/`/v1/...` (Hub API) and `/web/` plus `/web/codec.js` (Web Client). No separate Nginx/Apache, additional Web port, or TLS-terminating reverse proxy is necessary. The listener requires TLS 1.3, a hybrid post-quantum key-exchange group, and an enrolled client certificate. `CAP_NET_BIND_SERVICE` is granted to the service for the privileged port without giving it root privileges.

The configured browser address is:

```text
https://aegis.securegatewaylabs.com/web/
```

Set external DNS for this name and forward **TCP 443 directly** to the chosen private server IP without replacing or intercepting TLS. The script does NOT silently change router/NAT, DNS, or system-wide firewall policy. For a controlled pilot, restrict permitted sources to the authorized technician and Host networks.

## Certificate recovery and first client enrollment

For fresh setup, the CA is created on a temporary root-only RAM-backed `tmpfs` filesystem. GnuPG AES-256 symmetric encryption (with S2K and an integrity check) protects an archive containing the issuer and initial Host/Technician exports; it is decrypted and validated in a pipeline before installation continues. The temporary unencrypted issuing tree is deleted when the wizard exits. The OS may swap RAM to disk; a physically isolated offline issuing machine is stronger.

The encrypted file is placed under `/root/aegis-recovery` with `0600` file permissions. **This is temporary staging, not an acceptable permanent CA store.** Transfer the `.tar.gpg` and matching `.sha256` to protected, offline storage immediately after installation and delete both copies from the Hub server. Preserve the recovery passphrase independently. Do not copy the unencrypted issuer tree or the CA signing key onto the Hub server again.

On a trusted offline Linux workstation, decrypt the archive into an owner-only directory (after independently checking the archive integrity). The `initial-issue/exports` directory contains separate `server`, `host`, and `technician` exports. Transfer only the Host credentials to the Host and the PFX plus public CA to the technician. Import the technician PFX and separately verified CA in a managed browser profile. **Do not send the entire encrypted recovery archive to an endpoint.**

The saved server leaf key and service identity are not post-quantum signatures. Existing certificate authentication remains classical. Independent security audit and real production user acceptance are still required.

## Post-install verification

```bash
sudo systemctl is-enabled aegis-web.service
sudo systemctl is-active aegis-web.service
sudo ss -lntp | grep ':443'
sudo journalctl -u aegis-web.service --no-pager -n 40
sudo bash ./AEGIS-M38-HF6-New-Server-Installer.sh --verify
```

On a fresh deployment the installer also attempts an authenticated TLS check of `/healthz`, `/web/`, and `/web/codec.js` using the temporary technician certificate and private IP address with the correct DNS name. The built-in `curl` of some distributions cannot negotiate the hybrid-only group; if so the result is marked **NOT VERIFIED**, not PASS. Confirm the browser route from an enrolled modern browser and perform end-to-end Host/Full session testing before extending access.

If the service fails to start, inspect the journal and leave the partial deployment untouched for diagnosis; the installer never deletes enrollment/ledger state blindly. The service refuses to start with untrusted Web codec hashes, invalid TLS materials, or a mismatched bound interface. Do not expose the service publicly until acceptance is complete.

## What the installer intentionally does NOT do

- Download, compile, or auto-upgrade Rust binaries; the native compiled kit must already exist.
- Create production-ready PKI, an automated renewal service, or public CA issuance.
- Expose the Hub without mutual TLS; the browser needs an enrolled certificate.
- Automatically change firewall/NAT/DNS on other systems.
- Replace an existing service, ledger, identity, CA, or active deployment.
- Promise a successful browser session when only a local TCP listener can be checked.
