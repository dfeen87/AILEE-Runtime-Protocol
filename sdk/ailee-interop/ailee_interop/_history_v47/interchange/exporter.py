"""Deterministic offline export of authorized v46 execution histories (Phase 47B)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ailee_interop.crypto import sha256_bytes

from ailee_interop._history_v47.execution_history import producer, profile as h
from ailee_interop._history_v47.runtime_execution import journal

from .contract import (
    MAX_BITCOIN_ANCHOR_BYTES,
    MAX_BUNDLE_BYTES,
    MAX_TRUST_BYTES,
    MAX_WITNESS_BYTES,
    InterchangeError,
    atomic_write_new,
    build_package,
    encode_strict_cbor,
    load_v46_trust_bytes,
    read_regular_file,
    require,
)


def export_package(
    *,
    trust_path: Path,
    trust_sha256: str,
    out_path: Path,
    state_path: Path | None = None,
    bundle_path: Path | None = None,
    witness_path: Path | None = None,
    witness_key_hex: str | None = None,
    bitcoin_anchor_path: Path | None = None,
) -> dict[str, Any]:
    """Export committed history bytes only; never secrets, paths, or pending holds."""
    require(
        (state_path is None) != (bundle_path is None),
        "ERR_INTERCHANGE_FIELDS",
        "supply exactly one of --state or --bundle",
    )
    require(not out_path.exists() and not out_path.is_symlink(), "ERR_INTERCHANGE_FILE", "output path already exists")

    trust_raw = read_regular_file(trust_path, MAX_TRUST_BYTES)
    scope, catalog_mode, history_profile, _, _ = load_v46_trust_bytes(trust_raw, trust_sha256)

    local_reservation_state = "not_inspected"
    if state_path is not None:
        try:
            with producer._transaction(state_path) as db:
                if catalog_mode:
                    _, history, pending = journal._load(db, scope.history_id, scope)
                else:
                    _, history, pending = producer._load(db, scope.history_id, scope)
        except InterchangeError:
            raise
        except FileNotFoundError as exc:
            raise InterchangeError("ERR_INTERCHANGE_STATE_MISSING", "local state file missing") from exc
        except Exception as exc:
            raise InterchangeError("ERR_INTERCHANGE_STATE_CORRUPT", "cannot read local state") from exc
        local_reservation_state = "unresolved_hold" if pending is not None else "no_pending_in_snapshot"
        require(len(history["events"]) > 0, "ERR_INTERCHANGE_EMPTY_HISTORY", "cannot export empty history")
        bundle_raw = encode_strict_cbor(
            history, max_bytes=MAX_BUNDLE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=16
        )
    else:
        assert bundle_path is not None
        bundle_raw = read_regular_file(bundle_path, MAX_BUNDLE_BYTES)

    witness_raw = read_regular_file(witness_path, MAX_WITNESS_BYTES) if witness_path is not None else None
    anchor_raw = (
        read_regular_file(bitcoin_anchor_path, MAX_BITCOIN_ANCHOR_BYTES) if bitcoin_anchor_path is not None else None
    )

    pkg_raw, manifest, m_digest = build_package(
        bundle_raw,
        trust_raw,
        trust_sha256,
        witness_raw=witness_raw,
        witness_key_hex=witness_key_hex,
        bitcoin_anchor_raw=anchor_raw,
    )
    atomic_write_new(out_path, pkg_raw)
    return {
        "format": manifest["format"],
        "history_profile": history_profile,
        "history_id": manifest["history_id"],
        "epoch": manifest["epoch"],
        "operator_key_id": manifest["operator_key_id"].hex(),
        "policy_digest": manifest["policy_digest"].hex(),
        "declared_trust_sha256": trust_sha256,
        "package_sha256": sha256_bytes(pkg_raw).hex(),
        "package_bytes": len(pkg_raw),
        "manifest_digest": m_digest.hex(),
        "bundle_sha256": manifest["bundle_sha256"].hex(),
        "checkpoint_digest": manifest["checkpoint_digest"].hex(),
        "event_count": manifest["event_count"],
        "head": manifest["head"].hex(),
        "witness_included": witness_raw is not None,
        "bitcoin_anchor_included": anchor_raw is not None,
        "local_reservation_state": local_reservation_state,
        "secrets_exported": False,
        "pending_exported": False,
    }
