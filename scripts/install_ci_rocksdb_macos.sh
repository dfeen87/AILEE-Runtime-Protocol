#!/usr/bin/env bash
# Disposable GitHub macOS runner only. Pin the C++17 consumer-compatible
# Homebrew bottle already used in the local V50 qualification. RocksDB 11
# changed DB::Open ownership and is not compatible with existing adapters.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_OS:-}" == macOS && "$(uname -m)" == arm64 ]] || {
  echo "This installer is limited to the disposable arm64 macOS CI runner" >&2
  exit 1
}
[[ "$(sw_vers -productVersion)" == 26.* ]] || { echo "Expected macOS Tahoe runner" >&2; exit 1; }
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=1
version=10.10.1
# Official Homebrew/core bottle rebuild 1, Formula/r/rocksdb.rb at:
# b58227ea275bc32f4e1576eef48175797596f12c
digest=d1614d2a4c5acb5bf39aebcb2792717cff23ef9d8dd761cbc4c03f42227a44f3
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
bottle="$tmp/rocksdb--${version}.arm64_tahoe.bottle.1.tar.gz"
# Public OCI read-only pull token; no repository credentials or secrets.
token="$(curl --proto '=https' --tlsv1.2 --fail --silent --show-error --max-time 30 \
  'https://ghcr.io/token?service=ghcr.io&scope=repository:homebrew/core/rocksdb:pull' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 2 \
  --max-time 120 --max-filesize 15000000 -H "Authorization: Bearer $token" \
  "https://ghcr.io/v2/homebrew/core/rocksdb/blobs/sha256:$digest" -o "$bottle"
unset token
printf '%s  %s\n' "$digest" "$bottle" | shasum -a 256 --check -
# Remove incompatible runner-provided kegs, never the user's local install.
if [[ "$(pkg-config --modversion rocksdb 2>/dev/null || true)" != "$version" ]]; then
  if brew list --versions rocksdb | grep -q .; then
    brew uninstall --ignore-dependencies --force rocksdb
  fi
  brew install --formula "$bottle"
fi
test "$(pkg-config --modversion rocksdb)" = "$version"
brew list --versions rocksdb
echo "V50_MACOS_ROCKSDB_PIN_PASS $version $digest"
