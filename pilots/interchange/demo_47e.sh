#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
verify_root=""
if [ -z "${AILEE_VERIFY_BIN:-}" ]; then
  verify_root=$(mktemp -d "${TMPDIR:-/tmp}/ailee-v47-verify.XXXXXXXX")
  trap 'rm -rf "$verify_root"' EXIT
  cargo +1.93.1 install --offline --locked --path sdk/ailee-verify --root "$verify_root" >/dev/null
  export AILEE_VERIFY_BIN="$verify_root/bin/ailee-verify"
fi
export PYTHONPATH="$root:$root/sdk/ailee-interop"
python3 -B -m pilots.interchange.demo_47e
