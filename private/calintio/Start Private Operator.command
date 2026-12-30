#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec ./ailee-verify pilot operator "$@"
