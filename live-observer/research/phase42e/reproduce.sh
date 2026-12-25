#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

PYTHON_BIN="${PYTHON_BIN:-python3}"
: "${AILEE_MLDSA_BIN:?set AILEE_MLDSA_BIN to built ailee-phase40j-pq-lab}"
: "${AILEE_41D_WORKER:?set AILEE_41D_WORKER to built ailee_phase41d_worker}"
: "${AILEE_41D_AUTH:?set AILEE_41D_AUTH to built ailee_phase41d_auth}"
: "${AILEE_41D_WASMEDGE_LIB:?set AILEE_41D_WASMEDGE_LIB to WasmEdge 0.13.5 lib directory}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ailee-42e-repro.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Offline standalone auditor + 13 archive mutations against checked-in archive
"$PYTHON_BIN" verify_phase42e_archive.py \
  --archive qualification.json \
  --context fixture-context.json \
  --mutations > "$TMP_DIR/offline.json"

# 2. Live 12-scenario deterministic replay matching independent-replay.json
"$PYTHON_BIN" campaign.py --check > "$TMP_DIR/check.json"

# 3. Live fresh-key + CSPRNG-salt campaign -> export dual-mode CLI inputs -> verify BOTH modes + 13 mutations
mkdir -p "$TMP_DIR/fresh"
"$PYTHON_BIN" campaign.py --fresh --out-dir "$TMP_DIR/fresh" > "$TMP_DIR/fresh_summary.json"
"$PYTHON_BIN" verify_phase42e_archive.py \
  --archive "$TMP_DIR/fresh/qualification.json" \
  --context "$TMP_DIR/fresh/fixture-context.json" \
  --mutations > "$TMP_DIR/fresh_audit.json"

# Exercise dual_verifier CLI explicitly in public-only & selective-opening modes
"$PYTHON_BIN" dual_verifier.py \
  --public-bundle "$TMP_DIR/fresh/public-graph.json" \
  --public-context "$TMP_DIR/fresh/public-context.json" > "$TMP_DIR/cli_public.json"

"$PYTHON_BIN" dual_verifier.py \
  --public-bundle "$TMP_DIR/fresh/public-graph.json" \
  --public-context "$TMP_DIR/fresh/public-context.json" \
  --opening "$TMP_DIR/fresh/selective-opening.json" > "$TMP_DIR/cli_selective.json"

"$PYTHON_BIN" - "$TMP_DIR/offline.json" "$TMP_DIR/check.json" "$TMP_DIR/fresh_summary.json" "$TMP_DIR/fresh_audit.json" "$TMP_DIR/cli_public.json" "$TMP_DIR/cli_selective.json" <<'PY'
import json, sys
off, chk, fr_sum, fr_aud, cli_pub, cli_sel = [json.load(open(p)) for p in sys.argv[1:]]
assert off['baseline']['verified'] is True and off['mutations_rejected'] == 13
assert fr_aud['baseline']['verified'] is True and fr_aud['mutations_rejected'] == 13
assert cli_pub['public_relationships_valid'] is True and cli_pub['private_workload_verified'] is False and cli_pub['independence_proven'] is False
assert cli_sel['opening_kind'] == 'selective' and cli_sel['private_workload_verified'] is False
for tag, d in (('check', chk), ('fresh', fr_sum)):
    s = d['summary']
    assert s['scenarios_passed'] == 12, (tag, s)
    assert s['opted_in_count'] == 8 and s['opted_out_count'] == 2, (tag, s)
    assert s['canary_leaks_detected'] == 0, (tag, s)
    assert s['all_independence_proven_false'] is True, (tag, s)
    assert s['mutations_rejected'] == 13, (tag, s)
print(json.dumps({'offline': off['baseline'], 'check': chk, 'fresh': fr_sum, 'cli_public': cli_pub}, indent=2, sort_keys=True))
PY
