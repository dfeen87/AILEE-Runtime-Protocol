#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec python3 -B rehearsal_26.py "$@"
