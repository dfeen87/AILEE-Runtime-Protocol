#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec ./ailee-verify dashboard --companion "$PWD/pilot" "$@"
