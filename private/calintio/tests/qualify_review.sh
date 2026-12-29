#!/bin/bash
# Run from candidate/. Requires an unused absolute output directory and a local 2.4.0 binary.
set -euo pipefail
umask 077
dest=${1:?Provide a new absolute directory}
old=${2:-$PWD/native/reference-2.4.0}
test "${dest:0:1}" = / && test ! -e "$dest" || exit 2
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=$PWD
unset AILEE_HOME AILEE_CORE_DIR AILEE_CORE_PORT AILEE_CORE_CLI PYTHONOPTIMIZE NODE_OPTIONS MOBILE
mkdir "$dest"
shasum -a 256 -c SHA256SUMS >"$dest/checksums.log"
python3 tests/test_free.py >"$dest/free-checks.log" 2>&1
python3 tests/test_review.py >"$dest/boundaries.log" 2>&1
python3 tests/crosscheck.py "$old" "$dest/native" >"$dest/native.log"
(cd intake/assets/explorer && shasum -a 256 -c SHA256SUMS) >"$dest/explorer-manifest.log"
EXPLORER_ONLY=1 node tests/public/browser.cjs intake unused unused "$dest/explorer" >"$dest/explorer.log" 2>&1
bash tests/regress.sh "$dest/paid" > "$dest/paid.log" 2>&1 &
paid_pid=$!
failed=0
python3 -u tests/free_browser.py "$dest/free" > "$dest/free.log" 2>&1 || failed=1
wait "$paid_pid" || failed=1
cat "$dest/paid.log" "$dest/free.log"
test "$failed" = 0
python3 tests/replay_free.py "$dest/free" >"$dest/free-replay.log"
python3 tests/ux.py "$dest" >"$dest/actions.json"
echo "PASS independent local review"
