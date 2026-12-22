# M66 native private hub

**Account mode** is the simplest route for Full and Host. Follow [Install the Hub and team console](M66-TEAM.md). The native Linux kit includes the interactive `sudo ./setup.sh` installer, server and Web assets. Users sign in with tenant ID, username and password.

## Certificate and invitation deployments

The remaining provisioning instructions are for separate certificate installations. Use a private, disposable lab. These instructions apply to the native Windows and Linux kits. The separate Assist installer and Python Linux kit have their own authority, device registry, policies and reporting. Never combine the two registries. Each native deployment has one writer. Close one listener before starting another on the same address.

| Listener | Browser route | Use |
| --- | --- | --- |
| `serve-team` | `/` | Account sign-in, tenant administration and a linked remote desk at `/web/`. Use the dedicated setup guide. |
| `serve-assist` | `/assist/` | Host and technician with separate browser profiles. The Linux build completed a Chromium pairing exercise. |
| `serve-web` | `/web/` | Technician with the matching native assets. Test host admission separately on a Windows test PC. |
| `serve` | `/` | Native connections and certificate-protected dashboard. |

## Before starting

Verify the archive digest. Extract to a fresh, private directory outside your server data. On Windows, run `pwsh -NoProfile -File .\Check-This-PC.ps1 -VerifyOnly` from the package root. On Linux, run `sha256sum --strict --quiet -c SHA256SUMS.txt`. Linux binaries in this delivery use x86-64 glibc 2.38 or later, libgcc and libm. Check with `getconf GNU_LIBC_VERSION`. Ubuntu 24.04 and Debian 13 are intended lab targets. The earlier static MUSL instructions cover an alternative source build.

## Desktop invitations

For Full and Host, follow [Set up remote access](M66-ACCESS.md). The invitation carries the Hub address, trust anchor and assigned identity. No certificate folder or PFX import is needed on the desktop. Use the bootstrap command below on a new offline issuer. Issue an `invite` for each native app instead of using `enroll` for the same alias. Start the native `serve` listener after deploying only the server directory with the updated ledger. In Linux examples use `./Hub/aegis-hub`. In Windows examples use `.\Hub\aegis-hub.exe`.

## Foreground lab

Create a private working directory on the offline issuer. Restrict access using the OS. Use a new absolute subdirectory for the lab. Replace the sample DNS name with your private server DNS name. For a single machine, use 127.0.0.1 as the server name. Keep the signer offline and send each device only its own folder.

From the native Windows package root in PowerShell 7, under a parent folder with suitably restricted NTFS permissions, run the following. Stop if an exit code is nonzero.

```powershell
$lab = Join-Path $env:USERPROFILE 'AEGIS-M66-PrivateTest'
$hub = '.\Hub\aegis-hub.exe'
& $hub bootstrap -dir $lab -server-name assist.example.test -tenant Lab
if ($LASTEXITCODE) { throw 'Bootstrap failed' }
& $hub enroll -dir $lab -tenant Lab -role host -alias PC01
if ($LASTEXITCODE) { throw 'Host enrollment failed' }
& $hub enroll -dir $lab -tenant Lab -role technician -alias Help01
if ($LASTEXITCODE) { throw 'Technician enrollment failed' }
```

For Linux, use the `Hub/aegis-hub` binary and the commands under **Optional native Rust hub** in `docs/M66-OPERATIONS.md`. Deploy only the server directory. Keep the latest ledger intact, adjust absolute paths in server.json to match its location and leave all private keys restricted. The default listener is loopback on 8443. Keep it there for a single-machine lab. On a private network bind only the lab interface. Ensure the URL, port, DNS name and certificate agree. Use direct TLS with client certificates. Do not expose a public listener.

For each browser identity, run the following from that client's folder in the private provisioning environment. Use a unique, strong export password. Deliver the password separately. Keep the private PEM restricted.

```sh
openssl pkcs12 -export -in client-cert.pem -inkey client-key.pem -certfile ca.pem -iter 200000 -out identity.pfx
```

Confirm the public CA fingerprint out of band. Use a disposable test account or isolated profile per identity, trust the verified public CA there and import the corresponding PFX. On the Windows server, set the path below to the actual server directory and start one listener.

```powershell
$server = 'D:\Restricted\server\server.json'
.\Hub\aegis-hub.exe serve-assist -config $server
```

Visit `https://assist.example.test:8443/assist/` using the actual private hostname and both profiles. Follow the attended pairing instructions. To try the separate technician application, stop the first listener and start `.\Hub\aegis-hub.exe serve-web -config $server -assets .\Web`. Visit `/web/` with the technician certificate. The hub verifies the matched codec files. Native Windows runtime behavior remains an open acceptance item.

## Linux service rehearsal

The native Linux kit includes a separate `Service` folder for a fresh technician web deployment. This workflow uses the `serve-web` listener on 443. Keep its issuer and data separate from the foreground trial. Use Linux with Python 3, OpenSSL 3, coreutils, curl and an interactive terminal. The following rehearsal uses an isolated staging tree. It creates no service account, opens no listener and makes no changes to system directories.

```bash
set -eu
umask 077
cd Service
sha256sum --strict --quiet -c SHA256SUMS
base="$(mktemp -d "$HOME/aegis-rehearsal.XXXXXXXX")"
./provision.sh "$base/issuer" 127.0.0.1 Lab PC01 Help01
./install.sh "$base/issuer/exports/server" 127.0.0.1 --stage "$base/staged"
"$base/staged/opt/aegis-web/bin/aegis-hub" inspect-state -state "$base/staged/var/lib/aegis-web/ledger.json"
```

The generated rehearsal certificates and ledger are private. Keep the test directory protected and retire the credentials when the lab is finished. For a separate authorized systemd lab, provision against the private server name on the offline issuer. Transfer only `exports/server` to the host under root ownership with owner-only access. From a verified root-owned Service folder, `./install.sh /absolute/server-export PRIVATE_IPV4` installs and enables the unit on a fresh server. It refuses an existing deployment. The real installation requires root and systemd. Inspect `systemctl status aegis-web.service` and confirm the technician certificate with `./check.sh /absolute/technician-export PRIVATE_DNS_NAME` on the technician test system. Keep both the private issuer and client credentials off the server.

Before retirement, end all sessions, stop the service, revoke test identities and preserve any required records. Restore the disposable lab snapshot. Never reuse a stale ledger or CA. A staged installation does not establish reboot readiness, a live privileged installation, an upgrade or recovery.
