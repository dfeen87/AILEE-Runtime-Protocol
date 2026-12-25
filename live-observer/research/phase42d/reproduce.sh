#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

PYTHON_BIN="${PYTHON_BIN:-python3}"
TOPOLOGY="${PHASE42D_TOPOLOGY:-auto}"
: "${AILEE_MLDSA_BIN:?set AILEE_MLDSA_BIN to built ailee-phase40j-pq-lab}"
: "${AILEE_41D_WORKER:?set AILEE_41D_WORKER to built ailee_phase41d_worker}"
: "${AILEE_41D_AUTH:?set AILEE_41D_AUTH to built ailee_phase41d_auth}"
: "${AILEE_41D_WASMEDGE_LIB:?set AILEE_41D_WASMEDGE_LIB to WasmEdge 0.13.5 lib directory}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ailee-42d-repro.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Standalone offline auditor against checked-in deterministic fixture archive + 13 mutations
"$PYTHON_BIN" verify_phase42d_archive.py \
  --archive qualification.json \
  --context fixture-context.json \
  --mutations > "$TMP_DIR/offline.json"

# 2. Live 12-scenario deterministic replay campaign
"$PYTHON_BIN" campaign.py --topology "$TOPOLOGY" --check > "$TMP_DIR/check.json"

# 3. Live fresh-key 12-scenario campaign + standalone verifier & 13 mutations over fresh archive
mkdir -p "$TMP_DIR/fresh"
"$PYTHON_BIN" campaign.py --topology "$TOPOLOGY" --fresh --out-dir "$TMP_DIR/fresh" > "$TMP_DIR/fresh_summary.json"
"$PYTHON_BIN" verify_phase42d_archive.py \
  --archive "$TMP_DIR/fresh/qualification.json" \
  --context "$TMP_DIR/fresh/fixture-context.json" \
  --mutations > "$TMP_DIR/fresh_audit.json"

"$PYTHON_BIN" - "$TMP_DIR/offline.json" "$TMP_DIR/check.json" "$TMP_DIR/fresh_summary.json" "$TMP_DIR/fresh_audit.json" <<'PY'
import json, sys
off = json.load(open(sys.argv[1]))
chk = json.load(open(sys.argv[2]))
fr_sum = json.load(open(sys.argv[3]))
fr_aud = json.load(open(sys.argv[4]))

assert off['baseline']['verified'] is True and off['mutations_rejected'] == 13
assert fr_aud['baseline']['verified'] is True and fr_aud['mutations_rejected'] == 13
for tag, d in (('check', chk), ('fresh', fr_sum)):
    s = d['summary']
    assert s['scenarios_passed'] == 12, (tag, s)
    assert s['dispatches_total'] == 12, (tag, s)
    assert s['executor_dispatches_total'] == 9, (tag, s)
    assert s['worker_spawns_total'] == 9, (tag, s)
    assert s['sigkills_injected'] == 2, (tag, s)
    assert s['witness_rounds_total'] == 6, (tag, s)
    assert s['mutations_rejected'] == 13, (tag, s)

print(json.dumps({
    'offline': off['baseline'],
    'check': chk,
    'fresh': fr_sum,
}, indent=2, sort_keys=True))
PY
