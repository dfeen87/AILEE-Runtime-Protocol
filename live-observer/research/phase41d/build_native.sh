#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
VCP="$(cd "$1" && pwd)"
TARGET="$2"
EXPECTED=3a194bb34ab5f3aa2e2a36e6d30b1ff919594047
test "$(git -C "$VCP" rev-parse HEAD)" = "$EXPECTED"
git -C "$VCP" diff --quiet
git -C "$VCP" diff --cached --quiet
: "${WASMEDGE_INCLUDE_DIR:?set the verified WasmEdge include directory}"
: "${WASMEDGE_LIB_DIR:?set the verified WasmEdge library directory}"
mkdir -p "$VCP/crates/wasm-engine/examples" "$VCP/crates/trust-governance/examples"
cp "$HERE/vcp_worker_exec.rs" "$VCP/crates/wasm-engine/examples/ailee_phase41d_worker.rs"
cp "$HERE/vcp_native_auth.rs" "$VCP/crates/trust-governance/examples/ailee_phase41d_auth.rs"
(
 cd "$VCP"
 cargo build --locked -p wasm-engine --features wasm-runtime --example ailee_phase41d_worker --target-dir "$TARGET"
 cargo build --locked -p trust-governance --example ailee_phase41d_auth --target-dir "$TARGET"
 git diff --quiet
 git diff --cached --quiet
)
