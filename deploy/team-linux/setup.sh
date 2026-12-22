#!/bin/sh
set -eu
umask 077
base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
exec python3 -I "$base/setup.py" "$@"
