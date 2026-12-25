#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

PYTHON_BIN="${PYTHON_BIN:-python3}"
TOPOLOGY="${PHASE42F_TOPOLOGY:-auto}"
: "${AILEE_MLDSA_BIN:?set AILEE_MLDSA_BIN to built ailee-phase40j-pq-lab}"
: "${AILEE_41D_WORKER:?set AILEE_41D_WORKER to built ailee_phase41d_worker}"
: "${AILEE_41D_AUTH:?set AILEE_41D_AUTH to built ailee_phase41d_auth}"
: "${AILEE_41D_WASMEDGE_LIB:?set AILEE_41D_WASMEDGE_LIB to WasmEdge 0.13.5 lib directory}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ailee-42f-repro.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Deterministic replay pilot campaign -> export pilot_bundle
mkdir -p "$TMP_DIR/bundle_fix" "$TMP_DIR/bundle_fresh"
"$PYTHON_BIN" pilot_campaign.py --topology "$TOPOLOGY" --bundle-dir "$TMP_DIR/bundle_fix" --check > "$TMP_DIR/fix_summary.json"
"$PYTHON_BIN" verify_phase42f_bundle.py --bundle-dir "$TMP_DIR/bundle_fix" --mutations > "$TMP_DIR/fix_audit.json"

# Prove the public bundle verifies in isolation with no private bundle copied or readable.
mkdir -p "$TMP_DIR/public_only/public_evidence_bundle"
cp "$TMP_DIR/bundle_fix/PILOT_MANIFEST.json" "$TMP_DIR/public_only/PILOT_MANIFEST.json"
cp "$TMP_DIR/bundle_fix/public_evidence_bundle/public_graph.json" "$TMP_DIR/public_only/public_evidence_bundle/public_graph.json"
cp "$TMP_DIR/bundle_fix/public_evidence_bundle/public_context.json" "$TMP_DIR/public_only/public_evidence_bundle/public_context.json"
test ! -e "$TMP_DIR/public_only/private_audit_bundle"
"$PYTHON_BIN" "$HERE/verify_phase42f_pilot.py" --public-only --bundle-dir "$TMP_DIR/public_only" > "$TMP_DIR/public_only_audit.json"

# 2. Fresh-key + CSPRNG-salt pilot campaign -> export pilot_bundle -> verify + 12 mutations
"$PYTHON_BIN" pilot_campaign.py --topology "$TOPOLOGY" --bundle-dir "$TMP_DIR/bundle_fresh" --fresh > "$TMP_DIR/fresh_summary.json"
"$PYTHON_BIN" verify_phase42f_bundle.py --bundle-dir "$TMP_DIR/bundle_fresh" --mutations > "$TMP_DIR/fresh_audit.json"

"$PYTHON_BIN" - "$TMP_DIR/fix_summary.json" "$TMP_DIR/fix_audit.json" "$TMP_DIR/public_only_audit.json" "$TMP_DIR/fresh_summary.json" "$TMP_DIR/fresh_audit.json" <<'PY'
import json, sys
fs, fa, po, frs, fra = [json.load(open(p)) for p in sys.argv[1:]]
assert fa['baseline']['verified'] is True and fa['mutations_rejected'] == 12
assert fra['baseline']['verified'] is True and fra['mutations_rejected'] == 12
assert po['mode'] == 'public-only'
assert po['public_relationships_valid'] is True
assert po['private_workload_verified'] is False
assert po['independence_proven'] is False
for tag, s in (('fix', fs), ('fresh', frs)):
    assert s['go_no_go']['go_for_phase43_external_adoption_kit'] is True, (tag, s)
    assert s['ceiling_actuals']['grants_admitted'] == 8, (tag, s)
print(json.dumps({'fix': fs, 'fresh': frs, 'public_only': po, 'mutations_rejected': fa['mutations_rejected']}, indent=2, sort_keys=True))
PY
