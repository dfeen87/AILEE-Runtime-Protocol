#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec ./pilot/ailee-verify pilot operator "$@"
