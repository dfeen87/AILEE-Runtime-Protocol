#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

PYTHON_BIN="${PYTHON_BIN:-python3}"
: "${AILEE_MLDSA_BIN:?set AILEE_MLDSA_BIN to built ailee-phase40j-pq-lab}"
: "${AILEE_41D_WORKER:?set AILEE_41D_WORKER to built ailee_phase41d_worker}"
: "${AILEE_41D_AUTH:?set AILEE_41D_AUTH to built ailee_phase41d_auth}"
: "${AILEE_41D_WASMEDGE_LIB:?set AILEE_41D_WASMEDGE_LIB to verified WasmEdge 0.13.5 lib directory}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ailee-41f-repro.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

"$PYTHON_BIN" audit.py --mutations > "$TMP_DIR/independent.json"
cmp "$TMP_DIR/independent.json" independent-replay.json

"$PYTHON_BIN" campaign.py --check > "$TMP_DIR/check.json"
cmp "$TMP_DIR/check.json" independent-replay.json

"$PYTHON_BIN" campaign.py --fresh > "$TMP_DIR/fresh.json"
cmp "$TMP_DIR/fresh.json" independent-replay.json

cat "$TMP_DIR/independent.json"
echo ""
