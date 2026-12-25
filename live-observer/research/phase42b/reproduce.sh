#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

PYTHON_BIN="${PYTHON_BIN:-python3}"
: "${AILEE_MLDSA_BIN:?set AILEE_MLDSA_BIN to built ailee-phase40j-pq-lab}"
: "${AILEE_41D_WORKER:?set AILEE_41D_WORKER to built ailee_phase41d_worker}"
: "${AILEE_41D_AUTH:?set AILEE_41D_AUTH to built ailee_phase41d_auth}"
: "${AILEE_41D_WASMEDGE_LIB:?set AILEE_41D_WASMEDGE_LIB to WasmEdge 0.13.5 lib directory}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ailee-42b-repro.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Offline independent auditor against checked-in deterministic archive + 14 mutations
"$PYTHON_BIN" verify_phase42b_archive.py \
  --archive qualification.json \
  --context fixture-context.json \
  --mutations > "$TMP_DIR/offline.json"
cmp "$TMP_DIR/offline.json" independent-replay.json

# 2. Live two-node fixed-fixture campaign (13 scenarios + 14 mutations -> exact replay match)
"$PYTHON_BIN" campaign.py --check > "$TMP_DIR/check.json"
cmp "$TMP_DIR/check.json" independent-replay.json

# 3. Live fresh-key campaign (fresh Ed25519, ML-DSA-65, ECDSA certs & random nonces)
"$PYTHON_BIN" campaign.py --fresh > "$TMP_DIR/fresh.json"
"$PYTHON_BIN" - "$TMP_DIR/fresh.json" <<'PY'
import json, sys
v = json.load(open(sys.argv[1]))
assert v['all_scenarios_passed'] is True and v['scenario_count'] == 13
assert v['all_mutations_rejected'] is True and v['mutation_count'] == 14
assert v['max_spawn_count_per_slot'] == 1
assert v['total_executor_slots'] == 11 and v['total_worker_invocations'] == 11
assert v['splice_verdict_vector'] == [True, True, True, False]
PY

cat "$TMP_DIR/offline.json"
echo ""
