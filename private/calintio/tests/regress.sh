#!/bin/bash
set -eu
umask 077
export PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
unset AILEE_HOME AILEE_CORE_DIR AILEE_CORE_PORT AILEE_CORE_CLI
export PYTHONPATH=$PWD NODE_PATH=${NODE_PATH:?} AILEE_VERIFY=${AILEE_VERIFY:-$PWD/bin/ailee-verify}
dest=$1
mkdir -p "$dest"
failed=0
run_suite(){
  name=$1
  shift
  echo "running $name"
  if "$@" >"$dest/$name.log" 2>&1;then echo "PASS $name"; else echo "FAIL $name"; tail -20 "$dest/$name.log";failed=1;fi
}
run_suite hardening python3 tests/test_three_screen_hardening.py
run_suite transport python3 tests/test_relay_security.py
run_suite decisions python3 tests/decisions.py
run_suite directory python3 tests/directory/tests/test_directory.py -v
run_suite directory-js bash -c "cd tests/directory && node --test tests/test_status.cjs"
run_suite tour node tests/tour.cjs "$dest/tour"
export EVENT_DIR="$dest" NODE_OPTIONS="--require=$PWD/tests/actions.cjs"
run_suite desktop python3 tests/test_browser_26.py "$dest/desktop"
run_suite mobile python3 tests/test_browser_26.py "$dest/mobile" --mobile
unset EVENT_DIR NODE_OPTIONS
run_suite offline python3 tests/browser.py "$dest/offline"
run_suite drivers python3 tests/qualify.py "$dest/drivers"
run_suite replay python3 tests/offline.py "$dest/drivers"
exit $failed
