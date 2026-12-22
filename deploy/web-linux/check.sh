#!/bin/sh
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
test "$#" = 2 || { echo "Usage: ./check.sh /absolute/technician aegis.securegatewaylabs.com" >&2; exit 2; }
case "$2" in *[!a-zA-Z0-9.-]*|'') echo 'Invalid server name' >&2; exit 2;; esac
case "$1" in /*) ;; *) echo 'Use an absolute export directory' >&2; exit 2;; esac
cd -P -- "$(dirname -- "$0")"
sha256sum --strict --quiet -c SHA256SUMS
# Pass the passphrase via a private pipe, never argv, an environment variable or a disk file.
exec python3 -I - "$1" "$2" <<'PY'
import getpass, json, subprocess, sys
from pathlib import Path
tech=Path(sys.argv[1])
with open('/dev/tty','w') as tty:
    pw=getpass.getpass("Technician PFX password: ",stream=tty)
if not pw.isascii() or not pw.isprintable():
    raise SystemExit("invalid password characters")
r=subprocess.run(["curl","-q","--config","-","--noproxy","*","--silent","--show-error","--fail",
    "--proto","=https","--tlsv1.3","--connect-timeout","5","--max-time","30",
    "--cert-type","P12","--cert",tech/"technician.pfx","--cacert",tech/"ca.pem",
    "--output","/dev/null","--write-out","%{http_code}","https://"+sys.argv[2]+"/web/"],
    input=("pass = "+json.dumps(pw)+"\n").encode(),stdout=subprocess.PIPE)
if r.returncode or r.stdout!=b'200':
    raise SystemExit("Web check failed")
print("The Web workspace accepted the technician certificate over TLS 1.3.")
PY
