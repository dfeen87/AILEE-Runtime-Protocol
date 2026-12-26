#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
export CARGO_TARGET_DIR="$root/sdk/ailee-verify/target"
cargo +1.93.1 build --offline --locked --manifest-path sdk/ailee-verify/Cargo.toml
export PYTHONPATH="$root/sdk/ailee-interop:$root"
export AILEE_VERIFY_BIN="$CARGO_TARGET_DIR/debug/ailee-verify"
exec python3 -B -m pilots.execution_history.demo
