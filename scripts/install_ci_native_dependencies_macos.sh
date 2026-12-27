#!/usr/bin/env bash
# Disposable GitHub macOS runner only. Pin the two native dependency
# versions used in local V50 qualification. New RocksDB 11 and secp256k1
# 0.8 removed existing C++17 adapter APIs; do not mutate those adapters.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_OS:-}" == macOS && "$(uname -m)" == arm64 ]] || {
  echo "This installer is limited to the disposable arm64 macOS CI runner" >&2
  exit 1
}
[[ "$(sw_vers -productVersion)" == 26.* ]] || { echo "Expected macOS Tahoe runner" >&2; exit 1; }
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=1
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

install_pinned_bottle() {
  local formula="$1" version="$2" pkg="$3" suffix="$4" digest="$5"
  local bottle="$tmp/${formula}--${version}.arm64_tahoe.bottle${suffix}.tar.gz" token
  # Public OCI read-only pull token; no repository credentials or secrets.
  token="$(curl --proto '=https' --tlsv1.2 --fail --silent --show-error --max-time 30 \
    "https://ghcr.io/token?service=ghcr.io&scope=repository:homebrew/core/${formula}:pull" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 2 \
    --max-time 120 --max-filesize 15000000 -H "Authorization: Bearer $token" \
    "https://ghcr.io/v2/homebrew/core/${formula}/blobs/sha256:$digest" -o "$bottle"
  unset token
  printf '%s  %s\n' "$digest" "$bottle" | shasum -a 256 --check -
  # Remove incompatible runner-provided kegs, never the user's local install.
  if [[ "$(pkg-config --modversion "$pkg" 2>/dev/null || true)" != "$version" ]]; then
    if brew list --versions "$formula" | grep -q .; then
      brew uninstall --ignore-dependencies --force "$formula"
    fi
    brew install --formula "$bottle"
  fi
  test "$(pkg-config --modversion "$pkg")" = "$version"
  brew list --versions "$formula"
  echo "V50_MACOS_NATIVE_PIN_PASS $formula $version $digest"
}

# Official Homebrew/core Formula/r/rocksdb.rb, bottle rebuild 1 at
# b58227ea275bc32f4e1576eef48175797596f12c.
install_pinned_bottle rocksdb 10.10.1 rocksdb .1 \
  d1614d2a4c5acb5bf39aebcb2792717cff23ef9d8dd761cbc4c03f42227a44f3
# Official Homebrew/core Formula/s/secp256k1.rb at
# 35c45a5f695c108be8faa7dcc113750fa25dafa7.
install_pinned_bottle secp256k1 0.7.1 libsecp256k1 '' \
  da2fa73c7222a2b0ecd611814895c92fe175fd59b4a2e60fb9886993c549b842
