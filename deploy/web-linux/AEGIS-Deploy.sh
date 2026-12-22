#!/usr/bin/env bash
# AEGIS M38 HF7 - verified executable preflight + Hub/Web first-run installer.
# Run beside the compiled Linux kit, NOT from the Windows/source-only ZIP.
# This script intentionally wraps the original verified provision/install tools.
set -euo pipefail
set +x
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
readonly EXPECTED_DEFAULT_HOST='aegis.securegatewaylabs.com'
readonly SERVICE='aegis-web.service'
SCRIPT_DIR=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
WORK_KIT=''
IMPORT_DIR=''
EXTRACT_DIR=''
CREATED_OVERRIDE=0
INSTALL_COMPLETED=0
ISSUER_STAGE=''
RECOVERY_FILE=''
ISSUANCE_DIR=''

on_exit() {
  local rc=$?
  trap - EXIT
  if [[ -n "$ISSUER_STAGE" && -d "$ISSUER_STAGE" ]]; then
    # Initial authority material only lives on temporary RAM-backed storage.
    # Remove it regardless of success/failure; RAM may still have been swapped.
    rm -rf -- "$ISSUER_STAGE"
  fi
  if [[ -n "$EXTRACT_DIR" && -d "$EXTRACT_DIR" ]]; then
    rm -rf -- "$EXTRACT_DIR"
  fi
  if [[ -n "$IMPORT_DIR" && -d "$IMPORT_DIR" ]]; then
    rm -rf -- "$IMPORT_DIR"
  fi
  if [[ -n "$WORK_KIT" && -d "$WORK_KIT" ]]; then
    rm -rf -- "$WORK_KIT"
  fi
  if [[ "$rc" -ne 0 ]]; then
    printf '\nInstallation did not complete successfully (exit %s).\n' "$rc" >&2
    if [[ -n "$RECOVERY_FILE" ]]; then
      printf 'Recovery archive exists at: %s (move it offline).\n' "$RECOVERY_FILE" >&2
    fi
    if [[ "$INSTALL_COMPLETED" -eq 0 && -e /etc/systemd/system/aegis-web.service ]]; then
      echo 'Partial installation may exist. Do not re-run blindly; inspect the service journal.' >&2
    fi
    if [[ "$CREATED_OVERRIDE" -eq 1 && ! -e /etc/systemd/system/aegis-web.service ]]; then
      rm -f -- /etc/systemd/system/aegis-web.service.d/10-port443.conf
      rmdir -- /etc/systemd/system/aegis-web.service.d 2>/dev/null || true
    fi
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
notice() { printf '\n%s\n' "$*"; }
require_interactive() { [[ -t 0 && -t 1 ]] || fail 'An interactive terminal is required. Do not pipe answers or passwords.'; }
require_root() { [[ ${EUID:-$(id -u)} -eq 0 ]] || fail 'Install and fresh setup need root: sudo ./AEGIS-Deploy.sh'; }

usage() {
  cat <<'HELP'
AEGIS Hub + Web Client unified deployment wizard (Debian/Ubuntu x64)

  sudo ./AEGIS-Deploy.sh                Guided menu
  sudo ./AEGIS-Deploy.sh --install      Install with an existing server export
  sudo ./AEGIS-Deploy.sh --fresh        New server: generate, encrypt recovery, install + verify
       ./AEGIS-Deploy.sh --issue        Issue initial identities on a dedicated offline Linux machine
       ./AEGIS-Deploy.sh --check        Check compiled Linux kit and its SHA256SUMS
  sudo ./AEGIS-Deploy.sh --verify       Inspect installed Hub service (read-only)
       ./AEGIS-Deploy.sh --preflight    Check extracted binaries can ACTUALLY execute
       ./AEGIS-Deploy.sh --help         Help

The script can be placed beside a compiled Linux kit OR next to the
AEGIS-M38-Linux-x64.tar.gz archive. It can securely extract the archive after
asking you for its location. The Windows source-only ZIP has no Linux binaries.

Fresh setup uses temporary tmpfs to issue identities and GnuPG AES-256 to
create a PASSWORD-PROTECTED recovery archive. Move that archive OFF this
server and preserve it offline. Only server leaf credentials are installed;
no issuing CA private key is placed in the long-term server directories.
No existing service will be overwritten and firewall policy is opt-in.
Binary execution is checked BEFORE any new certificates are created.
This tool is for an authorized engineering pilot, not a production approval.
HELP
}

ask() {
  local prompt="$1" default="${2:-}" answer=''
  if [[ -n "$default" ]]; then
    read -r -p "$prompt [$default]: " answer
    printf '%s' "${answer:-$default}"
  else
    read -r -p "$prompt: " answer
    printf '%s' "$answer"
  fi
}

yes_no() {
  local prompt="$1" default="${2:-N}" answer=''
  local hint='[y/N]'
  [[ "$default" == 'Y' ]] && hint='[Y/n]'
  read -r -p "$prompt $hint: " answer
  answer=${answer:-$default}
  case "$answer" in y|Y|yes|YES|Yes) return 0;; n|N|no|NO|No) return 1;; *) echo 'Please enter yes or no.' >&2; return 1;; esac
}

check_platform() {
  [[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || fail 'Only x86-64 Linux is supported.'
  [[ -r /etc/os-release ]] || fail 'Cannot identify Linux distribution.'
  # shellcheck disable=SC1091
  . /etc/os-release
  case "${ID:-}" in debian|ubuntu) :;; *) fail 'Only Debian/Ubuntu with systemd are supported.';; esac
}

verify_kit() {
  local root="$1" file
  for file in SHA256SUMS install.sh provision.sh install.py provision.py \
      aegis-web.service bin/aegis-hub bin/aegis-link web/codec.js web/codec_bg.wasm; do
    [[ -f "$root/$file" && ! -L "$root/$file" ]] || fail "Missing compiled-kit component: $file"
  done
  [[ -z $(find "$root" \( -type l -o \( -type f -links +1 \) \) -print -quit) ]] || \
    fail 'Kit contains a symbolic link or hard-linked file; do not execute.'
  (cd -- "$root" && sha256sum --strict --quiet -c SHA256SUMS) || \
    fail 'Kit integrity verification failed (publisher authenticity is a separate check).'
  python3 -I - "$root" <<'PY'
from pathlib import Path
import struct,sys
root=Path(sys.argv[1])
for name in ('aegis-hub','aegis-link'):
    data=(root/'bin'/name).read_bytes()[:64]
    if len(data)<64 or data[:6]!=b'\x7fELF\x02\x01' or struct.unpack_from('<H',data,18)[0]!=62:
        raise SystemExit('Invalid Linux x86-64 ELF binary: '+name)
wasm=(root/'web/codec_bg.wasm').read_bytes()[:8]
if wasm != b'\x00asm\x01\x00\x00\x00':
    raise SystemExit('Invalid WebAssembly module header')
if not (root/'web/codec.js').stat().st_size:
    raise SystemExit('Missing browser JavaScript')
PY
  notice 'PASS: Linux x64 binaries, WebAssembly headers and full kit SHA-256 inventory.'
}

ensure_kit() {
  local archive='' proposed='' stage=''
  [[ -f "$SCRIPT_DIR/bin/aegis-hub" && -f "$SCRIPT_DIR/SHA256SUMS" ]] && return 0
  require_interactive
  if [[ -f "$SCRIPT_DIR/AEGIS-M38-Linux-x64.tar.gz" ]]; then
    proposed="$SCRIPT_DIR/AEGIS-M38-Linux-x64.tar.gz"
  fi
  notice 'The compiled Linux kit is not extracted beside this installer.'
  archive=$(ask 'Absolute path to the COMPILED AEGIS-M38-Linux-x64.tar.gz' "$proposed")
  [[ "$archive" == /* && -f "$archive" && ! -L "$archive" ]] || fail 'A regular compiled Linux .tar.gz archive is required.'
  if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
    stage=$(mktemp -d /root/aegis-extracted-kit.XXXXXXXX)
  else
    stage=$(mktemp -d "${TMPDIR:-/tmp}/aegis-extracted-kit.XXXXXXXX")
  fi
  EXTRACT_DIR="$stage"
  python3 -I - "$archive" "$stage" <<'PYEXTRACT'
from pathlib import Path,PurePosixPath
import os,sys,tarfile,shutil
archive=Path(sys.argv[1]); dest=Path(sys.argv[2]); rootname='AEGIS-M38-Linux-x64'
if archive.resolve()!=archive or archive.stat().st_size > 1_073_741_824:
    raise SystemExit('Unsafe or oversized Linux package path.')
with tarfile.open(archive,'r:gz') as src:
    members=src.getmembers(); seen=set(); total=0; extracted=0
    if not 10 <= len(members) <= 200:
        raise SystemExit('Unexpected Linux package member count')
    for item in members:
        name=item.name.rstrip('/')
        p=PurePosixPath(name)
        if (name.startswith('/') or '\\' in name or p.parts[0]!=rootname
            or any(part in ('.','..') for part in p.parts) or len(p.parts)>6
            or (not item.isfile() and not item.isdir())):
            raise SystemExit('Unsafe path/link/device in Linux package')
        if name in seen:raise SystemExit('Duplicate archive member')
        seen.add(name)
        if item.isfile():
            total+=item.size
            if item.size>100_000_000 or total>500_000_000:
                raise SystemExit('Archive member size exceeded')
    for item in members:
        name=item.name.rstrip('/'); out=dest.joinpath(*PurePosixPath(name).parts)
        if item.isdir():
            out.mkdir(mode=0o700,parents=True,exist_ok=True)
        else:
            out.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with src.extractfile(item) as inp, out.open('xb') as fd:
                shutil.copyfileobj(inp,fd,1024*1024)
            out.chmod(0o700 if out.suffix=='.sh' or out.parent.name=='bin' else 0o600)
            extracted+=1
    if extracted<10:raise SystemExit('Incomplete Linux package')
print('PASS: safely extracted',extracted,'compiled package files')
PYEXTRACT
  SCRIPT_DIR="$stage/AEGIS-M38-Linux-x64"
  verify_kit "$SCRIPT_DIR"
}

# The distributed file content is verified BEFORE altering any permission.
# SHA256SUMS authenticates contents only relative to the kit, not publisher
# identity; it does not protect Unix mode bits lost during Windows transfers.
# Normalize executable bits ONLY inside a private verified copy, never in the
# operator's original kit or on a filesystem declared noexec.
probe_staged_executables() {
  local mount_opts
  mount_opts=$(findmnt -n -o OPTIONS -T "$WORK_KIT/bin/aegis-hub") || \
    fail 'Cannot inspect the Linux staging mount; native executable validation blocked.'
  if [[ ",$mount_opts," == *,noexec,* ]]; then
    fail "The private Linux staging filesystem is mounted noexec: $WORK_KIT. Use an approved executable Linux filesystem; do not disable system security controls."
  fi
  python3 -I - "$WORK_KIT" <<'PYPROBE' || fail 'The verified Hub/Link binaries could not launch. No certificate was generated or service installed.'
from pathlib import Path
import os,stat,subprocess,sys
root=Path(sys.argv[1])
checks=(('aegis-hub',b'AEGIS Rust Hub ERROR: usage:'),
        ('aegis-link',b'AEGIS Rust Link ERROR: missing -config'))
for name,marker in checks:
    exe=root/'bin'/name
    mode=exe.stat().st_mode
    if not stat.S_ISREG(mode) or not (mode & stat.S_IXUSR) or not os.access(exe,os.X_OK):
        raise SystemExit('Native executable bit unavailable: '+str(exe))
    try:
        # Neither program receives a command, a key, or a network address.
        # These particular CLI entrypoints must return their harmless usage error.
        result=subprocess.run([str(exe)],cwd=root,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,timeout=12,
                              env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C'})
    except PermissionError as exc:
        raise SystemExit('OS denied executable launch for '+name+
                         ' (EACCES: check noexec mount, DAC/LSM policy): '+str(exc)) from exc
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise SystemExit('Cannot launch Linux executable '+name+
                         ' (architecture/interpreter/security policy): '+str(exc)) from exc
    if result.returncode != 1 or marker not in result.stderr:
        detail=result.stderr[:240].decode('utf-8',errors='replace').strip()
        raise SystemExit('Native launch probe failed for '+name+
                         ' (exit '+str(result.returncode)+'): '+detail)
    print('PASS: '+name+' executed its no-input usage guard')
PYPROBE
}

stage_verified_kit() {
  local stage_template="$1" stage
  # An untrusted or incomplete source must never be made executable.
  verify_kit "$SCRIPT_DIR"
  [[ -z $(find "$SCRIPT_DIR" ! -type f ! -type d -print -quit) ]] || \
    fail 'Refusing to stage a kit with links, devices, or special files.'
  stage=$(mktemp -d "$stage_template")
  chmod 700 "$stage"
  WORK_KIT="$stage"    # Registered for cleanup even if copying fails.
  cp -a -- "$SCRIPT_DIR"/. "$stage"/
  if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
    chown -R root:root "$stage"
  fi
  verify_kit "$WORK_KIT"
  # Lost Linux mode bits are repaired only for known, hash-verified paths in
  # the private stage. Never run chmod -R +x or mutate a user's source kit.
  chmod 0700 "$WORK_KIT/bin/aegis-hub" "$WORK_KIT/bin/aegis-link"
  local wrapper
  for wrapper in install.sh provision.sh check.sh disable.sh upgrade.sh AEGIS-Deploy.sh; do
    if [[ -f "$WORK_KIT/$wrapper" ]]; then
      chmod 0700 "$WORK_KIT/$wrapper"
    fi
  done
  probe_staged_executables
  notice 'PASS: verified private staging is executable; provisioning may begin.'
}

prepare_privileged_kit() {
  require_root
  stage_verified_kit '/root/aegis-deploy-kit.XXXXXXXX'
}

prepare_offline_kit() {
  [[ -d "${HOME:-}" && ! -L "${HOME:-}" ]] || fail 'Offline issuer home directory must be a real directory.'
  stage_verified_kit "${HOME%/}/aegis-issuer-kit.XXXXXXXX"
}

ensure_runtime() {
  local missing=() cmd
  for cmd in python3 openssl sha256sum systemctl useradd curl ip getent findmnt gpg; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
  done
  if ((${#missing[@]})); then
    notice "Missing runtime commands: ${missing[*]}"
    yes_no 'Install approved Debian/Ubuntu runtime packages using apt?' 'Y' || fail 'Runtime prerequisites missing.'
    apt-get update
    env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates openssl python3 curl coreutils passwd util-linux iproute2 gnupg
  fi
  for cmd in python3 openssl sha256sum systemctl useradd curl ip getent findmnt gpg; do
    command -v "$cmd" >/dev/null 2>&1 || fail "Missing runtime command: $cmd"
  done
  [[ -d /run/systemd/system ]] || fail 'systemd system service manager is not running (not a full Linux server).'
  if grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then
    notice 'WARNING: WSL detected; a dedicated Linux VM is recommended for a continuously available Hub.'
  fi
}

validate_domain() {
  python3 -I - "$1" <<'PY'
import ipaddress,re,sys
host=sys.argv[1]
if len(host)>253 or host.lower()!=host or not re.fullmatch(r'[a-z0-9.-]+',host):
    raise SystemExit('Use a lower-case ASCII DNS hostname (not a URL or IP).')
if '.' not in host or any(not 0<len(x)<=63 or x.startswith('-') or x.endswith('-') for x in host.split('.')):
    raise SystemExit('Invalid DNS hostname.')
try:ipaddress.ip_address(host)
except ValueError:pass
else:raise SystemExit('Specify a DNS hostname rather than an IP literal.')
PY
}

validate_alias() {
  python3 -I - "$1" <<'PY'
import re,sys
if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}',sys.argv[1]):
    raise SystemExit('Use 1-64 letters, digits, period, underscore or hyphen (leading alphanumeric).')
PY
}

choose_domain() {
  local domain
  domain=$(ask 'Hub public DNS hostname (TLS certificate name)' "$EXPECTED_DEFAULT_HOST")
  validate_domain "$domain" || fail 'Invalid public DNS hostname.'
  printf '%s' "$domain"
}

choose_bind_ip() {
  local value candidates count
  candidates=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | sort -u)
  [[ -n "$candidates" ]] || fail 'No IPv4 addresses found. Configure a private server IP first.'
  notice "Available server IPv4 addresses: $(echo "$candidates" | tr '\n' ' ')" >&2
  count=$(printf '%s\n' "$candidates" | grep -c .)
  if [[ "$count" -eq 1 ]]; then
    value=$(printf '%s\n' "$candidates" | head -1)
    notice "Automatically selected server address: $value" >&2
  else
    value=$(ask 'Specific PRIVATE IPv4 address on this Linux server' '')
  fi
  python3 -I - "$value" <<'PYIP' || fail 'Invalid/nonlocal or nonprivate bind address.'
import ipaddress,json,subprocess,sys
try:
    addr=ipaddress.IPv4Address(sys.argv[1])
    networks=('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')
    if not any(addr in ipaddress.ip_network(net) for net in networks):
        raise ValueError('RFC1918 address required')
    data=json.loads(subprocess.check_output(['ip','-j','-4','addr','show'],text=True))
    assigned={x['local'] for iface in data for x in iface.get('addr_info',[]) if x.get('family')=='inet'}
    if str(addr) not in assigned:
        raise ValueError('IP address is not configured on this server')
except (ValueError,KeyError,subprocess.SubprocessError) as exc:
    raise SystemExit(str(exc))
PYIP
  printf '%s' "$value"
}
check_new_install() {
  [[ ! -e /opt/aegis-web && ! -e /etc/aegis-web && ! -e /var/lib/aegis-web ]] || \
    fail 'Existing application/configuration/state detected. This wizard does not overwrite or upgrade.'
  [[ ! -e /etc/systemd/system/$SERVICE ]] || fail 'Service unit already installed. Do not overwrite.'
}

check_dns() {
  local host="$1" addrs
  addrs=$(getent ahostsv4 "$host" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ' || true)
  if [[ -n "$addrs" ]]; then
    notice "Current DNS IPv4 results for $host: $addrs"
  else
    notice "DNS for $host did not resolve yet. The server can install, but clients cannot connect until DNS is configured."
  fi
  notice 'External routing: TCP 443 must be forwarded DIRECTLY to this server; do not terminate or inspect TLS upstream.'
}

prepare_server_import() {
  local src="$1" base
  # Check expected payload, owner-only permissions and no symlinks BEFORE
  # copying into private root staging. The original installer rechecks all files.
  python3 -I - "$src" <<'PY'
from pathlib import Path
import os,stat,sys
src=Path(sys.argv[1])
expected={'server.json','server-cert.pem','server-key.pem','client-ca.pem','state','state/ledger.json'}
if not src.is_absolute() or src.resolve()!=src or not src.is_dir():
    raise SystemExit('Use an absolute non-linked server export path.')
if {str(p.relative_to(src)) for p in src.rglob('*')} != expected:
    raise SystemExit('Server export is incomplete or contains unexpected files.')
for path in (src,*[src/x for x in expected]):
    meta=path.lstat()
    if meta.st_mode & 0o077:
        raise SystemExit('Server export must be private (chmod 700 directories, 600 files): '+str(path))
    if meta.st_uid not in (0,int(os.environ.get('SUDO_UID','0'))):
        raise SystemExit('Server export has unexpected owner: '+str(path))
    if path.is_symlink() or (path.is_file() and (not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1)):
        raise SystemExit('Linked or nonregular server export file: '+str(path))
PY
  base=$(mktemp -d /root/aegis-import.XXXXXXXX)
  chmod 700 "$base"
  IMPORT_DIR="$base"
  mkdir -m 700 "$base/server" "$base/server/state"
  local name
  for name in server.json server-cert.pem server-key.pem client-ca.pem; do
    cp -- "$src/$name" "$base/server/$name"
    chmod 600 "$base/server/$name"
  done
  cp -- "$src/state/ledger.json" "$base/server/state/ledger.json"
  chmod 600 "$base/server/state/ledger.json"
  chown -R root:root "$base"
}

prepare_port443_unit() {
  local override='/etc/systemd/system/aegis-web.service.d/10-port443.conf'
  if grep -qx 'AmbientCapabilities=CAP_NET_BIND_SERVICE' "$WORK_KIT/aegis-web.service" && \
     grep -qx 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE' "$WORK_KIT/aegis-web.service"; then
    notice 'Service unit already restricts privileged port binding to CAP_NET_BIND_SERVICE.'
    return
  fi
  [[ ! -e "$override" ]] || fail "Unexpected existing service override: $override"
  install -d -m 755 /etc/systemd/system/aegis-web.service.d
  printf '%s\n' '[Service]' 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE' \
    'AmbientCapabilities=CAP_NET_BIND_SERVICE' > "$override"
  chmod 644 "$override"
  CREATED_OVERRIDE=1
  notice 'Installed minimal port-443 capability override for an older Linux kit.'
}

maybe_configure_ufw() {
  local bind_ip="$1" subnet
  if ! command -v ufw >/dev/null 2>&1; then
    notice 'No UFW installed. Configure your existing network firewall to admit authorized TCP 443 clients.'
    return
  fi
  if ! ufw status 2>/dev/null | grep -qx 'Status: active'; then
    notice 'UFW is not active; leaving its state unchanged to avoid unexpected SSH lockout.'
    return
  fi
  yes_no 'UFW is active. Add TCP 443 allow rule restricted to an authorized IPv4 subnet?' || return
  subnet=$(ask 'Authorized client CIDR (e.g. 10.20.0.0/16)' '')
  python3 -I - "$subnet" <<'PY' || fail 'Invalid or unrestricted firewall source range.'
import ipaddress,sys
n=ipaddress.ip_network(sys.argv[1],strict=False)
if n.version!=4 or n.prefixlen==0:raise SystemExit('Refusing 0.0.0.0/0 or IPv6 here')
PY
  ufw allow from "$subnet" to "$bind_ip" port 443 proto tcp
  notice 'UFW rule added. Review any existing broad allow rules and the upstream firewall.'
}

verify_installation() {
  require_root
  [[ -f /etc/aegis-web/server.json && -x /opt/aegis-web/bin/aegis-hub ]] || \
    fail 'Hub configuration or binary not installed.'
  systemctl is-active --quiet "$SERVICE" || {
    systemctl status "$SERVICE" --no-pager || true
    journalctl -u "$SERVICE" -n 35 --no-pager || true
    fail 'Hub service is not active.'
  }
  /opt/aegis-web/bin/aegis-hub inspect-state -state /var/lib/aegis-web/ledger.json
  python3 -I - <<'PY'
import json,socket
with open('/etc/aegis-web/server.json') as f:cfg=json.load(f)
if not cfg.get('public_url','').startswith('https://') or not cfg.get('listen','').endswith(':443'):
    raise SystemExit('Installed configuration does not match HTTPS port 443.')
host,port=cfg['listen'].rsplit(':',1)
with socket.create_connection((host,int(port)),timeout=3):pass
print('PASS: active service and TCP 443 listener on',cfg['listen'])
print('Web Client URL:',cfg['public_url']+'/web/')
PY
  notice 'Reminder: TCP reachability and service readiness are NOT a browser acceptance test.'
  notice 'An enrolled technician certificate is required to access the Web Client.'
}

issue_identities() {
  local parent issuance host tenant tech host_alias
  notice 'OFFLINE IDENTITY ISSUANCE (no existing identities are changed).'
  notice 'Use a physically separate, encrypted offline Linux system and preserve its private issuer directory.'
  host=$(choose_domain)
  tenant=$(ask 'Tenant identifier' 'Pilot')
  host_alias=$(ask 'First Windows Host alias' 'Host01')
  tech=$(ask 'First technician alias' 'Tech01')
  validate_alias "$tenant" && validate_alias "$host_alias" && validate_alias "$tech" || fail 'Invalid identity alias.'
  parent=$(ask 'ABSOLUTE path to private offline storage folder (already exists)' '')
  [[ -n "$parent" && "$parent" == /* && -d "$parent" && ! -L "$parent" ]] || fail 'An existing absolute offline parent directory is required.'
  parent=$(cd -P -- "$parent" && pwd -P)
  [[ $(stat -c %a "$parent") =~ ^[0-7]+$ ]] || fail 'Cannot read permissions of issuing directory.'
  python3 -I - "$parent" <<'PY' || fail 'Offline parent must be owner-only.'
from pathlib import Path
import os,sys
p=Path(sys.argv[1]); m=p.stat()
if m.st_uid!=os.geteuid() or m.st_mode & 0o077:
    raise SystemExit('Owner-only, mode 0700, required for issuer storage.')
PY
  issuance="$parent/aegis-issuer-$(date -u +%Y%m%dT%H%M%SZ)-$$"
  notice 'The original provisioner will securely ask for and confirm the technician PFX password.'
  (cd "$WORK_KIT" && ./provision.sh "$issuance" "$host" "$tenant" "$host_alias" "$tech")
  notice 'Identity exports created:'
  printf '  Hub server (transfer privately): %s\n' "$issuance/exports/server"
  printf '  Host (transfer privately):       %s\n' "$issuance/exports/host"
  printf '  Technician (transfer privately): %s\n' "$issuance/exports/technician"
  notice 'Never copy the original issuer tree or private signing authority onto the Hub server.'
}

# A first deployment must not require a prepared removable volume. Keep
# bootstrap CA files on temporary RAM-backed storage, and require an encrypted
# recovery copy BEFORE importing the server certificate into the service.
# A separate offline issuer remains the stronger production approach.
prepare_ephemeral_issuer() {
  require_root
  [[ -d /dev/shm && ! -L /dev/shm ]] || fail 'Temporary RAM storage /dev/shm is missing.'
  [[ $(findmnt -n -o FSTYPE -T /dev/shm) == tmpfs ]] || fail '/dev/shm must be tmpfs.'
  local free_kb
  free_kb=$(df -Pk /dev/shm | awk 'END {print $4}')
  [[ "$free_kb" =~ ^[0-9]+$ && "$free_kb" -ge 32768 ]] || fail 'At least 32 MiB free tmpfs is required for initial certificate issuance.'
  ISSUER_STAGE=$(mktemp -d /dev/shm/aegis-initial-issuer.XXXXXXXX)
  chmod 700 "$ISSUER_STAGE"
  [[ -O "$ISSUER_STAGE" ]] || fail 'Temporary issuer storage ownership is invalid.'
}

# Only root can read the ciphertext initially; the administrator must remove
# the recovery archive from the server into separately secured offline storage.
# GnuPG uses AES-256 symmetric encryption with S2K and integrity protection.
# Secrets are never passed on process command lines or written to a plaintext
# disk file; the password is delivered through a private file descriptor.
encrypt_recovery() {
  local origin="$1" host="$2" recovery_dir="/root/aegis-recovery" pass confirm archive temporary gnupg_home
  notice 'Creating a recovery archive containing the offline CA and initial client certificates.'
  notice 'You must transfer this ENCRYPTED archive to offline storage after installation.'
  read -r -s -p 'Create recovery encryption passphrase (minimum 20 characters): ' pass </dev/tty
  printf '\n' >&2
  read -r -s -p 'Confirm recovery encryption passphrase: ' confirm </dev/tty
  printf '\n' >&2
  [[ ${#pass} -ge 20 && "$pass" == "$confirm" ]] || fail 'Recovery passphrases do not match or are too short.'
  unset confirm
  if [[ -L "$recovery_dir" ]]; then fail 'Recovery directory must not be a symlink.'; fi
  install -d -o root -g root -m 0700 "$recovery_dir"
  [[ $(stat -c '%u:%a' "$recovery_dir") == '0:700' ]] || fail 'Recovery directory owner/mode mismatch.'
  archive="$recovery_dir/aegis-first-run-$(date -u +%Y%m%dT%H%M%SZ)-$$.tar.gpg"
  [[ ! -e "$archive" && ! -L "$archive" ]] || fail 'Recovery archive name already exists.'
  temporary=$(mktemp "$recovery_dir/.pending.XXXXXXXX")
  chmod 600 "$temporary"
  gnupg_home="$ISSUER_STAGE/.gnupg"
  install -d -m 700 "$gnupg_home"
  # No raw keys or passwords on the persistent filesystem.  GnuPG creates
  # its state on tmpfs, and --passphrase-fd avoids ps command-line disclosure.
  if ! (set -o pipefail; tar -C "$ISSUER_STAGE" -cf - "$(basename "$origin")" | \
       GNUPGHOME="$gnupg_home" gpg --quiet --batch --yes --pinentry-mode loopback \
       --no-symkey-cache --symmetric --cipher-algo AES256 --s2k-digest-algo SHA512 --s2k-mode 3 --s2k-count 65011712 --no-autostart \
       --output "$temporary" --passphrase-fd 3 3<<< "$pass"); then
    rm -f -- "$temporary"
    unset pass
    fail 'Cannot create encrypted recovery archive.'
  fi
  if ! (set -o pipefail; GNUPGHOME="$gnupg_home" gpg --quiet --batch --yes \
       --pinentry-mode loopback --no-symkey-cache --decrypt \
       --passphrase-fd 3 3<<< "$pass" "$temporary" | tar -tf - >/dev/null); then
    rm -f -- "$temporary"
    unset pass
    fail 'Encrypted recovery archive did not pass decryption verification.'
  fi
  unset pass
  mv -T -- "$temporary" "$archive"
  chmod 600 "$archive"
  sha256sum -- "$archive" > "${archive}.sha256"
  chmod 600 "${archive}.sha256"
  RECOVERY_FILE="$archive"
  notice "Verified encrypted recovery bundle: $RECOVERY_FILE"
}

fresh_issuer() {
  local issuance host tenant host_alias tech
  notice 'FRESH SERVER SETUP: first identities will be issued in RAM and saved only in an encrypted recovery archive.'
  notice 'This easy first-run path is for a controlled pilot; an isolated offline issuer is safer for production.'
  host=$(choose_domain)
  tenant=$(ask 'Tenant identifier' 'Pilot')
  host_alias=$(ask 'First Windows Host alias' 'Host01')
  tech=$(ask 'First technician alias' 'Tech01')
  validate_alias "$tenant" && validate_alias "$host_alias" && validate_alias "$tech" || fail 'Invalid identity alias.'
  prepare_ephemeral_issuer
  issuance="$ISSUER_STAGE/initial-issue"
  notice 'Generating the CA and initial Host/Technician identities in protected temporary RAM storage.'
  (cd "$WORK_KIT" && ./provision.sh "$issuance" "$host" "$tenant" "$host_alias" "$tech")
  ISSUANCE_DIR="$issuance"
  encrypt_recovery "$issuance" "$host"
  SERVER_EXPORT="$issuance/exports/server"
  PUBLIC_HOST="$host"
  notice 'Only the server leaf key will be imported into the active Hub configuration.'
}

# The standard Linux layout is created by install.py, but parent paths must
# be present on minimal new servers. Check ownership and writable permissions
# rather than trusting symlinked or user-writable parent directories.
prepare_system_parents() {
  local parent
  for parent in /opt /var /var/lib /etc/systemd /etc/systemd/system; do
    [[ ! -L "$parent" ]] || fail "Unsafe symlinked system directory: $parent"
    if [[ ! -e "$parent" ]]; then
      install -d -o root -g root -m 0755 "$parent"
    fi
    [[ -d "$parent" ]] || fail "Invalid system directory: $parent"
    python3 -I - "$parent" <<'PYPARENT' || fail "Unsafe directory permissions: $parent"
import os,stat,sys
p=sys.argv[1]
s=os.stat(p,follow_symlinks=False)
if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
    raise SystemExit('system parent must be root-owned, non-world/group writable')
PYPARENT
  done
}

# Verify all installation paths, the *same* server name/port, and the systemd
# invocation which binds the Hub API and the browser to one listener.
verify_installed_layout() {
  local expected_ip="$1" expected_host="$2" uid gid
  uid=$(id -u aegis-web) || fail 'Missing aegis-web service identity.'
  gid=$(id -g aegis-web) || fail 'Missing aegis-web service group.'
  python3 -I - "$uid" "$gid" "$expected_ip" "$expected_host" <<'PYLAYOUT' || fail 'Installed layout, binding, or ownership mismatch.'
import json,os,stat,sys
from pathlib import Path
uid,gid,bind,host=int(sys.argv[1]),int(sys.argv[2]),sys.argv[3],sys.argv[4]
rows={
 '/opt/aegis-web':(0,0,0o755,True),
 '/opt/aegis-web/bin':(0,0,0o755,True),
 '/opt/aegis-web/web':(0,0,0o755,True),
 '/opt/aegis-web/bin/aegis-hub':(0,0,0o755,False),
 '/opt/aegis-web/web/codec.js':(0,0,0o644,False),
 '/opt/aegis-web/web/codec_bg.wasm':(0,0,0o644,False),
 '/etc/aegis-web':(uid,gid,0o500,True),
 '/etc/aegis-web/server.json':(uid,gid,0o400,False),
 '/etc/aegis-web/server-key.pem':(uid,gid,0o400,False),
 '/etc/aegis-web/server-cert.pem':(uid,gid,0o400,False),
 '/etc/aegis-web/client-ca.pem':(uid,gid,0o400,False),
 '/var/lib/aegis-web':(uid,gid,0o700,True),
 '/var/lib/aegis-web/ledger.json':(uid,gid,0o600,False),
 '/etc/systemd/system/aegis-web.service':(0,0,0o644,False),
}
for pathname,(owner,group,mode,is_dir) in rows.items():
    p=Path(pathname)
    m=p.lstat()
    if m.st_uid!=owner or m.st_gid!=group or stat.S_IMODE(m.st_mode)!=mode:
        raise SystemExit('ownership/permissions mismatch: '+pathname)
    if is_dir != stat.S_ISDIR(m.st_mode):
        raise SystemExit('file/directory type mismatch: '+pathname)
    if p.is_symlink():raise SystemExit('symlink in installed service: '+pathname)
cfg=json.loads(Path('/etc/aegis-web/server.json').read_text())
if cfg['listen'] != bind+':443' or cfg['public_url']!='https://'+host:
    raise SystemExit('Hub bind or public Web origin differs from requested values')
if cfg['state_file']!='/var/lib/aegis-web/ledger.json':
    raise SystemExit('state path differs from systemd service path')
if 'managed_state_file' in cfg:
    if cfg['managed_state_file']!='/var/lib/aegis-web/managed.json':
        raise SystemExit('managed state path differs from isolated M43 ledger')
    m=Path(cfg['managed_state_file']).lstat()
    if m.st_uid!=uid or m.st_gid!=gid or stat.S_IMODE(m.st_mode)!=0o600 or not stat.S_ISREG(m.st_mode):
        raise SystemExit('managed ledger must be service-owned and mode 0600')
    if not Path('/root/aegis-managed-initial').is_dir():
        raise SystemExit('missing initial enrollment key delivery folder')
    token_dir=Path('/root/aegis-managed-initial').lstat()
    if token_dir.st_uid!=0 or stat.S_IMODE(token_dir.st_mode)!=0o700:
        raise SystemExit('initial enrollment keys must be root-only')
for f,basename in [('tls_cert','server-cert.pem'),('tls_key','server-key.pem'),('client_ca','client-ca.pem')]:
    if cfg[f]!='/etc/aegis-web/'+basename:raise SystemExit('TLS file not installed in expected location')
unit=Path('/etc/systemd/system/aegis-web.service').read_text()
if 'ExecStart=/opt/aegis-web/bin/aegis-hub serve-web -config /etc/aegis-web/server.json -assets /opt/aegis-web/web' not in unit:
    raise SystemExit('service is not running the combined Hub + Web Client mode')
if 'User=aegis-web' not in unit or 'NoNewPrivileges=yes' not in unit:
    raise SystemExit('service privilege boundary missing')
print('PASS: managed directories, private file permissions, Web/Hub shared HTTPS 443 configuration')
PYLAYOUT
}


# An optional, fully authenticated first-run network probe verifies that the
# same listener serves the API and browser. Existing host/technician certificates
# are never installed into the Linux service or its long-term directories.
# Older curl/OpenSSL builds may not implement X25519MLKEM768 and cannot probe
# a hybrid-only TLS endpoint; that is reported as untested, not success.
probe_fresh_web() {
  local host="$1" bind="$2" ca cert key base response status
  [[ -n "$ISSUANCE_DIR" ]] || return 0
  base="$ISSUANCE_DIR"
  ca="$base/exports/technician/ca.pem"
  # The issuer creates exactly one technician enrollment under clients/.
  local matches=()
  mapfile -t matches < <(find "$base/clients" -maxdepth 1 -mindepth 1 -type d -name '*-technician-*' -print)
  if [[ ${#matches[@]} -ne 1 ]]; then
    notice 'LIVE WEB PROBE PENDING: Expected exactly one issued technician identity.'
    return 0
  fi
  cert="${matches[0]}/client-cert.pem"
  key="${matches[0]}/client-key.pem"
  [[ -f "$cert" && -f "$key" && -f "$ca" ]] || fail 'Fresh-issued technician probe certificate missing.'
  local output
  output=$(mktemp "$ISSUER_STAGE/.probe.XXXXXXXX")
  notice 'Testing authenticated TLS 1.3 API and /web/ against the configured private listener...'
  if ! status=$(curl --silent --show-error --fail --max-time 10 --noproxy '*' \
      --tlsv1.3 --tls-max 1.3 --resolve "$host:443:$bind" \
      --cacert "$ca" --cert "$cert" --key "$key" \
      -o "$output" -w '%{http_code}' "https://$host/healthz" 2>&1); then
    notice 'LIVE HTTPS PROBE NOT VERIFIED: This system curl may lack hybrid post-quantum TLS support.'
    notice "Diagnostic: ${status:0:300}"
    notice 'Use an enrolled, compatible modern browser and confirm /web/ before opening access.'
    rm -f -- "$output"
    return 0
  fi
  [[ "$status" == 200 ]] || fail "mTLS API probe HTTP status was $status"
  grep -q '"status":"ok"' "$output" || fail 'Authenticated API health endpoint returned unexpected content.'
  if ! status=$(curl --silent --show-error --fail --max-time 10 --noproxy '*' \
      --tlsv1.3 --tls-max 1.3 --resolve "$host:443:$bind" \
      --cacert "$ca" --cert "$cert" --key "$key" \
      -o "$output" -w '%{http_code}' "https://$host/web/" 2>&1); then
    fail "API passed but Web Client HTTPS route failed: ${status:0:300}"
  fi
  [[ "$status" == 200 ]] || fail 'Web route returned an unexpected HTTP code.'
  grep -qi '<html' "$output" || fail 'Web route did not return HTML.'
  if ! status=$(curl --silent --show-error --fail --max-time 10 --noproxy '*' \
      --tlsv1.3 --tls-max 1.3 --resolve "$host:443:$bind" \
      --cacert "$ca" --cert "$cert" --key "$key" \
      -o "$output" -w '%{http_code}' "https://$host/web/codec.js" 2>&1); then
    fail "Web Client codec route failed: ${status:0:300}"
  fi
  [[ "$status" == 200 ]] || fail 'Web codec route returned an unexpected HTTP code.'
  grep -q 'BrowserCrypto' "$output" || fail 'Web Client codec.js payload unexpected.'
  rm -f -- "$output"
  notice 'PASS: authenticated mTLS API, Web HTML, and pinned Web codec are accessible through ONE HTTPS listener.'
}

install_flow() {
  local mode="$1" bind_ip export_path config_host
  require_interactive
  check_platform
  require_root
  ensure_runtime
  check_new_install
  ensure_kit
  prepare_privileged_kit
  if [[ "$mode" == fresh ]]; then
    fresh_issuer
    export_path="$SERVER_EXPORT"
    config_host="$PUBLIC_HOST"
  else
    notice 'EXISTING OFFLINE SERVER EXPORT: Do not supply the issuer directory.'
    export_path=$(ask 'Absolute path to exported server/ folder' '')
    [[ -n "$export_path" ]] || fail 'Server export path required.'
    config_host=$(python3 -I - "$export_path" <<'PY'
import json,sys
from pathlib import Path
from urllib.parse import urlsplit
cfg=json.loads((Path(sys.argv[1])/'server.json').read_text())
print(urlsplit(cfg['public_url']).hostname or '')
PY
) || fail 'Cannot inspect the server export configuration.'
    validate_domain "$config_host" || fail 'Invalid server certificate origin.'
    notice "Server export public HTTPS hostname: $config_host"
    yes_no 'Use exactly this hostname (changing it requires re-issuance)?' 'Y' || fail 'Reissue the server certificate using --issue.'
  fi
  check_dns "$config_host"
  bind_ip=$(choose_bind_ip)
  notice "Deployment plan: https://$config_host/web/ -> $bind_ip:443"
  notice 'The Hub API and Web Client are served by the SAME systemd unit (serve-web).'

  # An M43-compiled kit proves support for the opt-in native managed API.
  # Never offer the feature when an older HF7 compiled binary is supplied.
  local managed_args=() managed_tenant managed_hosts managed_full
  if [[ -f "$WORK_KIT/BUILD_EVIDENCE.json" ]] && python3 -I - "$WORK_KIT/BUILD_EVIDENCE.json" <<'PYM43'
import json,sys
try:
    e=json.load(open(sys.argv[1]))
    assert e.get('native_managed_enrollment')=='M43-native-v1-compiled'
except (OSError,ValueError,AssertionError):
    sys.exit(1)
PYM43
  then
    notice 'Native device-ID registration is available in this compiled M43 kit.'
    notice 'WARNING: Device enrollment and signed presence only; not live remote control, MFA, or a new public Web Portal.'
    if yes_no 'Enable opt-in M43 managed enrollment (engineering only)?' 'N'; then
      managed_tenant=$(ask 'Managed tenant identifier' 'Pilot')
      managed_hosts=$(ask 'Maximum Host enrollments on initial token (1-1000)' '25')
      managed_full=$(ask 'Maximum Full enrollments on initial token (1-1000)' '5')
      [[ "$managed_hosts" =~ ^[0-9]+$ && "$managed_full" =~ ^[0-9]+$ ]] || fail 'Enrollment counts must be digits.'
      (( managed_hosts >= 1 && managed_hosts <= 1000 && managed_full >= 1 && managed_full <= 1000 )) || fail 'Enrollment count out of range.'
      managed_args=(--enable-managed --managed-tenant "$managed_tenant" --managed-host-uses "$managed_hosts" --managed-full-uses "$managed_full")
    fi
  fi

  yes_no 'Install the initial Hub + Web Client and enable it at boot?' 'Y' || fail 'Installation cancelled without changes.' 
  prepare_server_import "$export_path"
  prepare_system_parents
  prepare_port443_unit
  notice 'Installing using the original fail-closed AEGIS installer...'
  (cd "$WORK_KIT" && ./install.sh "$IMPORT_DIR/server" "$bind_ip" "${managed_args[@]}")
  INSTALL_COMPLETED=1
  verify_installation
  verify_installed_layout "$bind_ip" "$config_host"
  if [[ "$mode" == fresh ]]; then
    probe_fresh_web "$config_host" "$bind_ip"
  fi
  maybe_configure_ufw "$bind_ip"
  notice 'COMPLETE: Hub and Web Client installed together, directory permissions checked, service enabled.'
  notice "Web: https://$config_host/web/"
  if [[ "$mode" == fresh ]]; then
    notice "MANDATORY: MOVE $RECOVERY_FILE and its SHA-256 file to ENCRYPTED OFFLINE storage."
    notice 'Then remove the server-side encrypted recovery copies; they contain the issuing CA.'
    notice 'Offline recovery contains initial Host and Technician exports and CA authority.'
  fi
  notice 'Technician browsers require the enrolled client certificate; no unauthenticated web access is enabled.'
}

main() {
  local action="${1:-}"
  case "$action" in
    --help|-h) usage; return 0;;
    --check)
      check_platform
      ensure_kit
      verify_kit "$SCRIPT_DIR"
      return 0;;
    --verify)
      check_platform
      verify_installation
      local bind host
      read -r bind host < <(python3 -I - <<'PYCONF'
import json
from urllib.parse import urlsplit
cfg=json.load(open('/etc/aegis-web/server.json'))
print(cfg['listen'].rsplit(':',1)[0],urlsplit(cfg['public_url']).hostname)
PYCONF
)
      verify_installed_layout "$bind" "$host"
      return 0;;
    --issue)
      require_interactive
      check_platform
      ensure_kit
      prepare_offline_kit
      issue_identities
      return 0;;
    --preflight)
      check_platform
      ensure_kit
      if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
        prepare_privileged_kit
      else
        prepare_offline_kit
      fi
      notice 'PASS: both Linux binaries can launch. No identities or system services were modified.'
      return 0;;
    --install) install_flow install; return 0;;
    --fresh) install_flow fresh; return 0;;
    '')
      require_interactive
      cat <<'MENU'

AEGIS Hub + Web Client unified installer
----------------------------------------
  1) NEW SERVER: generate identities, encrypt recovery + install everything
  2) Install from previously issued server export (recommended)
  3) Issue initial identities on an offline Linux machine
  4) Verify existing Hub service
  5) Check compiled Linux kit
MENU
      local selection
      selection=$(ask 'Choose 1-5' '1')
      case "$selection" in
        1) install_flow fresh;;
        2) install_flow install;;
        3) check_platform; ensure_kit; prepare_offline_kit; issue_identities;;
        4) main --verify;;
        5) check_platform; ensure_kit; verify_kit "$SCRIPT_DIR";;
        *) fail 'Invalid menu selection.';;
      esac;;
    *) usage; fail "Unknown argument: $action";;
  esac
}

main "$@"
