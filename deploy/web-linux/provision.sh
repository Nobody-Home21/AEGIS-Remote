#!/bin/sh
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
cd -P -- "$(dirname -- "$0")"
sha256sum --quiet --strict -c SHA256SUMS
exec python3 -I ./provision.py "$@"
