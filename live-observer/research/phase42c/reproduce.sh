#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

PYTHON_BIN="${PYTHON_BIN:-python3}"
: "${AILEE_MLDSA_BIN:?set AILEE_MLDSA_BIN to built ailee-phase40j-pq-lab}"
: "${AILEE_41D_WORKER:?set AILEE_41D_WORKER to built ailee_phase41d_worker}"
: "${AILEE_41D_AUTH:?set AILEE_41D_AUTH to built ailee_phase41d_auth}"
: "${AILEE_41D_WASMEDGE_LIB:?set AILEE_41D_WASMEDGE_LIB to WasmEdge 0.13.5 lib directory}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ailee-42c-repro.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Offline standalone 5-axis auditor against checked-in deterministic archive + 15 mutations
"$PYTHON_BIN" verify_phase42c_archive.py \
  --archive qualification.json \
  --context fixture-context.json \
  --mutations > "$TMP_DIR/offline.json"
cmp "$TMP_DIR/offline.json" independent-replay.json

# 2. Live 10-process fixed-fixture campaign (14 scenarios + 15 mutations -> exact replay match)
"$PYTHON_BIN" campaign.py --check > "$TMP_DIR/check.json"
cmp "$TMP_DIR/check.json" independent-replay.json

# 3. Live fresh-key campaign across issuer, executor, receipt-service, and all 7 witnesses
"$PYTHON_BIN" campaign.py --fresh > "$TMP_DIR/fresh.json"
"$PYTHON_BIN" - "$TMP_DIR/fresh.json" <<'PY'
import json, sys
v = json.load(open(sys.argv[1]))
assert v['all_scenarios_passed'] is True and v['scenario_count'] == 14
assert v['all_mutations_rejected'] is True and v['mutation_count'] == 15
assert v['separate_process_count'] == 10
assert v['max_spawn_count_per_slot'] == 1
assert v['total_executor_slots'] == 7 and v['total_worker_invocations'] == 7
assert v['bare_continuity_count'] == 7 and v['ts_leaf_count'] == 16
assert v['epistemic_a_retired_vec'] == [False, True, True, True, True]
assert v['epistemic_a_splice_vec'] == [True, True, True, False, True]
PY

cat "$TMP_DIR/offline.json"
echo ""
