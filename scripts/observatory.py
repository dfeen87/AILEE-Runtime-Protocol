#!/usr/bin/env python3
"""Phase 39H: offline, read-only evidence bundle for the fixed 500-tick WNN model.

A digest establishes internal consistency, not producer identity, live network
liveness, Bitcoin settlement, or authorization. This module never queries a
node, modifies runtime state, publishes files, or accepts authority commands.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from .verify_heartbeat_log import verify_heartbeat_log_text, GENESIS_ROOT
except ImportError:  # direct CLI invocation
    from verify_heartbeat_log import verify_heartbeat_log_text, GENESIS_ROOT

SCHEMA = "ailee-observatory-v1"
PROFILE = "SIMULATED_WNN_500_EMPTY_EPOCH_V1"
MAX_BYTES = 2_000_000
TICKS, EPOCHS = 500, 10


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=strict_object, parse_constant=reject_constant)


def read_bounded(path):
    with Path(path).open("rb") as f:
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Evidence exceeds bounded input size")
    return raw


def read_utc(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value):
        raise ValueError("Recorded time must be UTC ISO 8601 to whole seconds")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def epoch_root(epoch):
    """Independent serialization of the bounded, empty AmbientRuntime epoch."""
    l2_root = bytes([epoch & 255, (epoch >> 8) & 255]) + bytes(30)
    return "0x" + digest(struct.pack(">QQQ", epoch, epoch * 144, (epoch + 1) * 144)
                         + l2_root + bytes(128))


def build(log, source_commit, recorded_at, run_id=None):
    if not isinstance(log, str) or not log.isascii() or len(log) > MAX_BYTES:
        raise ValueError("Expected bounded ASCII heartbeat log")
    if not isinstance(source_commit, str) or not re.fullmatch(r"[0-9a-f]{40}", source_commit):
        raise ValueError("Source commit must be a full lowercase Git SHA")
    read_utc(recorded_at)
    if run_id is not None and (not isinstance(run_id, str) or not re.fullmatch(r"[0-9]{1,24}", run_id)):
        raise ValueError("Invalid declared workflow run ID")
    # Only the expressly scoped, non-secret protocol record fields may enter
    # the distributable artifact. Reject unknown fields and diagnostic lines.
    tick_fields = {"record_type", "tick_index", "phase", "phase_repr", "raw_theta",
                   "epoch_id", "completed_epochs", "previous_root", "state_root",
                   "epoch_exec_root", "transition_outcome", "local_anchor_commitment", "state_accepted"}
    summary_fields = {"record_type", "status", "build_heartbeat_enabled", "ticks_requested",
                      "ticks_executed", "initial_tick_index", "final_tick_index", "completed_epochs",
                      "final_epoch_id", "genesis_root", "final_state_root",
                      "final_local_anchor_commitment", "error_message"}
    records = []
    for line in log.splitlines():
        if not line.strip():
            continue
        rec = parse_json(line)
        if not isinstance(rec, dict):
            raise ValueError("Heartbeat record must be an object")
        if rec.get("record_type") == "heartbeat_tick":
            if set(rec) != tick_fields or any(type(rec[field]) not in (int, float) for field in ("phase", "raw_theta")):
                raise ValueError("Unrecognized or noncanonical tick fields")
        elif rec.get("record_type") == "heartbeat_summary":
            if set(rec) != summary_fields or rec["error_message"] != "":
                raise ValueError("Unrecognized or unsuccessful summary fields")
            if any(type(rec[field]) is not int for field in
                   ("ticks_requested", "ticks_executed", "initial_tick_index",
                    "final_tick_index", "completed_epochs", "final_epoch_id")):
                raise ValueError("Noncanonical summary numeric field")
        else:
            raise ValueError("Unexpected heartbeat record")
        records.append(rec)
    report = verify_heartbeat_log_text(log, expected_ticks=TICKS, min_epochs=EPOCHS)
    if report["epochs_completed_in_run"] != EPOCHS:
        raise ValueError("The fixed observatory profile requires exactly ten completed epochs")
    # Validate actual epoch execution roots, not merely the logged hash chain.
    ticks = [r for r in records if r.get("record_type") == "heartbeat_tick"]
    summaries = [r for r in records if r.get("record_type") == "heartbeat_summary"]
    if len(summaries) != 1 or summaries[0].get("initial_tick_index") != 0 or summaries[0].get("genesis_root") != GENESIS_ROOT:
        raise ValueError("Expected a fresh genesis run, not resumed state")
    run = "run:" + digest(log.encode("ascii"))
    nodes = [{"id": run, "kind": "RESEARCH_RUN", "provenance": "SIMULATED"},
             {"id": "genesis", "kind": "GENESIS", "root": GENESIS_ROOT}]
    edges = [{"source": "genesis", "target": run, "type": "PART_OF"}]
    checkpoints = []
    prev = "genesis"
    for tick in ticks:
        tick_id = f"tick:{tick['tick_index']}"
        nodes.append({"id": tick_id, "kind": "LOGICAL_TICK", "tick": tick["tick_index"],
                      "epoch": tick["epoch_id"], "root": tick["state_root"]})
        edges.append({"source": tick_id, "target": prev, "type": "DERIVED_FROM"})
        prev = tick_id
        if tick["transition_outcome"] == "EPOCH_ROLLOVER":
            epoch = tick["epoch_id"]
            if tick["epoch_exec_root"] != epoch_root(epoch):
                raise ValueError(f"Epoch {epoch} execution root mismatches independent empty-model oracle")
            epoch_id, cp_id = f"epoch:{epoch}", f"checkpoint:{epoch}"
            nodes.extend([
                {"id": epoch_id, "kind": "MODEL_EPOCH", "epoch": epoch, "root": tick["epoch_exec_root"]},
                {"id": cp_id, "kind": "LOCAL_COMMITMENT", "epoch": epoch,
                 "commitment": tick["local_anchor_commitment"], "on_chain_settled": False},
            ])
            edges.extend([{"source": epoch_id, "target": tick_id, "type": "EXECUTED_AT"},
                          {"source": cp_id, "target": tick_id, "type": "COMMITTED_LOCALLY"}])
            checkpoints.append({"epoch": epoch, "tick": tick["tick_index"],
                                "execution_root": tick["epoch_exec_root"],
                                "state_root": tick["state_root"],
                                "local_commitment": tick["local_anchor_commitment"]})
    payload = {
        "schema": SCHEMA, "profile": PROFILE,
        "source": {"commit": source_commit, "recorded_at_utc": recorded_at, "run_id": run_id,
                   "provenance": "PRODUCER_REPORTED_NOT_AUTHENTICATED"},
        "boundary": {"mode": "SIMULATED", "identity_verified": False,
                     "authorization": "NOT_EVALUATED", "policy_digest": None,
                     "external_observation": "UNAVAILABLE", "on_chain_settled": False,
                     "previous_snapshot_digest": None, "live_network": False},
        "evidence": {"heartbeat_log": log, "heartbeat_log_sha256": digest(log.encode("ascii")),
                     "report": report, "independent_epoch_roots_checked": len(checkpoints)},
        "graph": {"nodes": nodes, "edges": edges},
        "checkpoints": checkpoints,
    }
    return {"payload": payload, "integrity_sha256": digest(canonical(payload))}


def verify(bundle, max_age_seconds=None, now=None):
    if not isinstance(bundle, dict) or set(bundle) != {"payload", "integrity_sha256"}:
        raise ValueError("Invalid bundle structure")
    payload = bundle["payload"]
    if not isinstance(payload, dict) or digest(canonical(payload)) != bundle["integrity_sha256"]:
        raise ValueError("Bundle digest mismatch")
    source, evidence = payload["source"], payload["evidence"]
    if not isinstance(source, dict) or not isinstance(evidence, dict):
        raise ValueError("Invalid source or evidence shape")
    rebuilt = build(evidence["heartbeat_log"], source["commit"], source["recorded_at_utc"], source["run_id"])
    if canonical(rebuilt) != canonical(bundle):
        raise ValueError("Bundle graph, provenance boundary or summary does not match rederived evidence")
    age = None
    if max_age_seconds is not None:
        if not isinstance(max_age_seconds, int) or max_age_seconds < 0:
            raise ValueError("Invalid maximum age")
        current = now or datetime.now(timezone.utc)
        age = (current - read_utc(source["recorded_at_utc"])).total_seconds()
        if not 0 <= age <= max_age_seconds:
            raise ValueError("Producer-reported timestamp is stale or in the future")
    return {"verified_model_evidence": True, "producer_identity_verified": False,
            "reported_timestamp_age_seconds": age, "on_chain_settled": False,
            "ticks": TICKS, "epochs": EPOCHS, "nodes": len(payload["graph"]["nodes"]),
            "edges": len(payload["graph"]["edges"]), "integrity_sha256": bundle["integrity_sha256"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("build")
    create.add_argument("--log", required=True)
    create.add_argument("--out", required=True)
    create.add_argument("--source-commit", required=True)
    create.add_argument("--recorded-at", required=True)
    create.add_argument("--run-id")
    check = sub.add_parser("verify")
    check.add_argument("--bundle", required=True)
    check.add_argument("--max-age-seconds", type=int)
    args = parser.parse_args()
    try:
        if args.command == "build":
            bundle = build(read_bounded(args.log).decode("ascii"), args.source_commit, args.recorded_at, args.run_id)
            result = verify(bundle)
            raw = canonical(bundle) + b"\n"
            if len(raw) > MAX_BYTES:
                raise ValueError("Bundle exceeds bounded output size")
            Path(args.out).write_bytes(raw)
        else:
            result = verify(parse_json(read_bounded(args.bundle)), args.max_age_seconds)
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        return 0
    except (ValueError, KeyError, TypeError, OverflowError, OSError, RecursionError) as exc:
        print(f"Observatory verification failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
