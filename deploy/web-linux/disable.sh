#!/bin/sh
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
test "$(id -u)" = 0 && test "$#" = 1 || { echo 'Run as root with one exact 64-character lower-case enrollment key fingerprint.' >&2; exit 2; }
case "$1" in *[!0-9a-f]*|'') exit 2;; esac
test "$(printf %s "$1" | wc -c)" = 64 || exit 2
cd -P -- "$(dirname -- "$0")"
sha256sum --strict --quiet -c SHA256SUMS
cmp bin/aegis-hub /opt/aegis-web/bin/aegis-hub
systemctl stop aegis-web.service
echo 'Service stopped. On any error it will stay stopped for investigation.'
backup=$(mktemp -d /var/backups/aegis-web-XXXXXXXX)
runuser -u aegis-web -- cat /var/lib/aegis-web/ledger.json >"$backup/ledger.json"
./bin/aegis-hub inspect-state -state "$backup/ledger.json"
echo "Sensitive pre-disable backup: $backup. Seal offline. Restoring it would undo this disable."
runuser -u aegis-web -- /bin/sh -eu -c '
  umask 077
  d=$(mktemp -d /var/lib/aegis-web/disable-XXXXXXXX)
  mkdir "$d/server"
  cp /etc/aegis-web/server.json "$d/server/server.json"
  /opt/aegis-web/bin/aegis-hub disable -dir "$d" -pin "$1"
  rm "$d/server/server.json"
  rmdir "$d/server" "$d"
' aegis-disable "$1"
systemctl start aegis-web.service
sleep 2
systemctl is-active --quiet aegis-web.service
