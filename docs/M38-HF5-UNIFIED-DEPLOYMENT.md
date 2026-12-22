# AEGIS M38 HF5 | Unified Linux Hub + Web Client installer

## Purpose and release boundary

This is a guided installer built on the existing M38 Linux x64 deployment kit. It **does not contain Linux binaries** in the source archive. Build the Linux kit first with the HF5 source (`Build-Linux.cmd -LinuxDistro Debian`) or use a verified, already-compiled HF4 Linux x64 kit. The script does **not** compile Rust or import a Windows binary as a Linux service.

The Hub and Web Client share **one** TLS 1.3/mTLS listener at `https://aegis.securegatewaylabs.com` on TCP 443. This is an engineering/pilot deployment only. Verify independent publisher provenance; `SHA256SUMS` by itself is not a signature.

## One script, multiple safe choices

After transferring the compiled `AEGIS-M38-Linux-x64.tar.gz` to a dedicated Debian 12/13 or Ubuntu 24.04 LTS x64 Linux VM/server, there are two paths. **Easiest for an existing HF4 build:** copy the standalone `AEGIS-M38-HF5-Unified-Hub-Web-Installer.sh` next to the compiled `.tar.gz`, and run:

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends ca-certificates openssl python3 curl coreutils passwd util-linux iproute2
sudo bash ./AEGIS-M38-HF5-Unified-Hub-Web-Installer.sh
```

The wizard detects the local Linux kit archive, asks you to confirm the archive location, safely extracts into a private temporary directory, verifies its SHA-256 inventory and ELF/WASM headers, and removes staging files when finished. **You do not have to extract the tarball manually.** This does not establish publisher authenticity; verify the independently supplied archive hash/signatures before running.

Alternatively, the **new HF5 Linux build already contains the wizard**. After extracting its compiled kit:

```bash
tar -xzf AEGIS-M38-Linux-x64.tar.gz
cd AEGIS-M38-Linux-x64
sha256sum --strict -c SHA256SUMS
sudo ./AEGIS-Deploy.sh
```

Choose a menu option:

1. **Fresh pilot, single-pass setup.** Requires a *separately mounted, encrypted removable filesystem* with a root-owned, mode-0700 folder. The wizard asks for DNS name (default `aegis.securegatewaylabs.com`), tenant, initial Host alias, initial technician alias, PFX password (hidden input), and the server's *actual private* IPv4 binding address. It provisions the identities directly on the external storage, securely stages only the Hub server export, installs the Linux systemd service, and checks TCP 443. **Remove the external issuer medium when finished.** The script cannot attest to the external volume's encryption. External issuance on a separate offline machine is safer.
2. **Install using an existing server export (recommended).** The wizard asks for the absolute path to `exports/server`, confirms its public name, asks for a specific private Linux IPv4 binding address and installs the service. Never supply the root issuing CA folder for this operation.
3. **Issue initial identities on offline Linux.** Run the *same* script without sudo on a separate encrypted/offline Debian/Ubuntu system with the compiled kit. The private parent directory must already exist and be mode 0700. The script creates one new immutable issuing tree. Transfer only `exports/server` to the Linux Hub administrator, `exports/host` to its Windows user, and `exports/technician` to the technician.
4. **Verify installed Hub service.** Read-only checks of service state, local TCP 443 and ledger structure.
5. **Check compiled kit.** Verifies SHA-256 for every recorded file and native Linux ELF/WASM headers. No system changes.

You can bypass the menu:

```bash
sudo ./AEGIS-Deploy.sh --install  # existing server export
sudo ./AEGIS-Deploy.sh --fresh    # removable encrypted issuer and new pilot
./AEGIS-Deploy.sh --issue         # on separate offline Linux machine
./AEGIS-Deploy.sh --check
sudo ./AEGIS-Deploy.sh --verify
```

## What it automates

- Verifies compiled Linux ELF binaries and paired WASM assets against the kit SHA-256 inventory.
- Creates a root-controlled copy of the kit before running privileged installation commands, then deletes the temporary copy.
- Requires a brand-new installation. Refuses existing Hub files or an existing unit rather than overwriting state or regenerating identities.
- Validates the server export file layout, permissions and absence of links; creates a fresh root-only import directory; deletes staging copies on completion or failure.
- Checks that the requested RFC1918 IPv4 address is assigned to the Linux server. The original installer checks private address, TLS certificate hostname, key/certificate pairing, state integrity and port availability.
- Uses the existing fail-closed `install.sh`/`install.py` to create the non-root service account, install files and enable the service.
- Grants the service only `CAP_NET_BIND_SERVICE` for TCP port 443. The HF5 unit contains this directly. When running the standalone wizard on a compiled older HF4 kit, the wizard creates a narrowly scoped systemd drop-in *before first start* instead.
- Checks systemd `is-active`, ledger format and TCP 443 socket readiness. Optionally adds an authorized IPv4 CIDR allowance to an already-active UFW firewall only with explicit permission. It never enables UFW automatically and never adds an unrestricted public allow rule.
- Prints the Web Client URL and prompts for secure transfer of host and technician identities.

## What it does not automate

- Installing a trusted production code-signing or issuing CA, securing a DNS registrar, configuring NAT/edge firewall, or automatically distributing keys to Windows clients.
- Asserting that a TCP listener is a successful mTLS session. Run `./check.sh /absolute/technician aegis.securegatewaylabs.com` from a **separate enrolled workstation**, not from the Hub.
- Safely upgrading an existing instance. Use the supplied audited `upgrade.sh` path and take a verified offline backup first. No automated in-place overwrite is permitted.
- Production exposure, HA, secret escrow, automatic key rotation or independent crypto validation.

## Secure handling

Use separate encrypted offline storage for the issuer CA, and keep the PFX password separate from the certificate. Avoid shared clipboard history or tickets for secrets. Protect service state, backups and logs on encrypted local storage. The script does not intentionally write a new persistent issuing key on the Hub's system disk. A fresh one-pass issuance temporarily exposes the CA to the server process; a fully offline issuer is safer for production.

A failed privileged install may leave a service account or partial files created by the original installer; the wizard will **not** silently delete those or retry over them. Inspect `sudo journalctl -u aegis-web -n 60 --no-pager` and restore from a trusted recovery plan.

The actual DNS mapping must lead to your server through a **direct, unintercepted** TCP 443 path. No upstream HTTPS reverse proxy or TLS terminator is supported by this pilot's mutual-certificate transport. Keep external access limited to authorized networks until acceptance testing is complete.
