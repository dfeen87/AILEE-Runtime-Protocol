#!/usr/bin/env bash
# Pinned upstream Linux x86_64 release. No sudo, wallet, daemon or mainnet setup.
set -euo pipefail
version=30.2
archive="bitcoin-${version}-x86_64-linux-gnu.tar.gz"
expected=6aa7bb4feb699c4c6262dd23e4004191f6df7f373b5d5978b5bcdd4bb72f75d8
destination="${1:?Usage: install_regtest_bitcoin_core.sh EMPTY_DIRECTORY}"
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || { echo 'Unsupported runner platform' >&2; exit 1; }
mkdir -p "$destination"
destination="$(cd "$destination" && pwd)"
[[ -z "$(ls -A "$destination")" ]] || { echo 'Installation directory must be empty' >&2; exit 1; }
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
curl --proto '=https' --tlsv1.2 --fail --location --retry 3 --max-time 180 \
  "https://bitcoincore.org/bin/bitcoin-core-${version}/${archive}" -o "$tmp/$archive"
printf '%s  %s\n' "$expected" "$tmp/$archive" | sha256sum --check --strict -
tar -xzf "$tmp/$archive" -C "$destination" --strip-components=2 \
  "bitcoin-${version}/bin/bitcoind" "bitcoin-${version}/bin/bitcoin-cli"
"$destination/bitcoind" "-datadir=$tmp" --version
"$destination/bitcoin-cli" "-datadir=$tmp" --version
