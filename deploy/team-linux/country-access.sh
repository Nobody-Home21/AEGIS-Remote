#!/bin/sh
# Run from a verified native kit. Never process CSV as root in the Hub.
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
usage(){
  printf '%s\n' 'Usage: ./country-access.sh check DB1-IPv4.CSV [DB1-IPv6.CSV]' \
    '       sudo ./country-access.sh import TENANT USER DB1-IPv4.CSV [DB1-IPv6.CSV]' \
    '       sudo ./country-access.sh monitor' \
    'Schedules an interruption on this server. An active service is restarted on exit.'
}
case "${1:-}" in
  help|-h|--help) usage; exit 0 ;;
  check)
    [ "$#" -eq 2 ] || [ "$#" -eq 3 ] || { usage >&2; exit 2; }
    kit=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
    v4=$(realpath -e -- "$2")
    if [ "$#" -eq 3 ]; then
      v6=$(realpath -e -- "$3")
      exec "$kit/Hub/aegis-hub" geo-check -ipv4 "$v4" -ipv6 "$v6"
    fi
    exec "$kit/Hub/aegis-hub" geo-check -ipv4 "$v4" ;;
  import) [ "$#" -eq 4 ] || [ "$#" -eq 5 ] || { usage >&2; exit 2; } ;;
  monitor) [ "$#" -eq 1 ] || { usage >&2; exit 2; } ;;
  *) usage >&2; exit 2 ;;
esac
[ "$(id -u)" -eq 0 ] || { echo 'Run as the local operator with sudo.' >&2; exit 2; }
app=/opt/aegis-team
hub="$app/Hub/aegis-hub"
conf="$app/server.json"
[ -x "$hub" ] && [ -f "$conf" ] && [ -f /var/lib/aegis-team/team.json ] || { echo 'Install the account Hub first.' >&2; exit 1; }
command -v runuser >/dev/null
id aegis-team >/dev/null
restart=0
work=$(mktemp -d /run/aegis-geo.XXXXXXXX)
finish(){
  result=$?
  trap - EXIT HUP INT TERM
  rm -f -- "$work/v4" "$work/v6"
  rmdir -- "$work"
  if [ "$restart" = 1 ]; then
    systemctl start aegis-team.service
    systemctl is-active --quiet aegis-team.service || exit 1
    if [ "$result" -eq 0 ]; then
      echo 'Hub restarted. Verify HTTPS readiness and the policy under Country access.'
    else
      echo 'The operation failed. The service was restarted. Review the preceding error.' >&2
    fi
  fi
  exit "$result"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
stage(){
  [ -f "$1" ] && [ ! -L "$1" ] && [ -s "$1" ] || { echo 'Use an extracted nonempty regular DB1 CSV.' >&2; exit 2; }
  install -o root -g aegis-team -m 0440 -- "$1" "$work/$2"
}
if [ "$1" = import ]; then
  tenant=$2
  user=$3
  stage "$4" v4
  if [ "$#" -eq 5 ]; then stage "$5" v6; fi
  chgrp aegis-team "$work"
  chmod 0750 "$work"
  set -- -ipv4 "$work/v4"
  if [ -f "$work/v6" ]; then set -- "$@" -ipv6 "$work/v6"; fi
  if ! runuser -u aegis-team -- "$hub" geo-check "$@"; then
    echo 'Import stopped before any service change. Check the CSV and that the installed Hub has the M71 update.' >&2
    exit 1
  fi
  set -- geo-install -config "$conf" -tenant "$tenant" -user "$user" "$@"
else
  set -- geo-monitor -config "$conf"
fi
if systemctl is-active --quiet aegis-team.service; then
  restart=1
  systemctl stop aegis-team.service
fi
cd "$app"
runuser -u aegis-team -- "$hub" "$@"
