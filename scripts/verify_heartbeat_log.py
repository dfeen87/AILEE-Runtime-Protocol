#!/usr/bin/env python3
"""
Independent verifier for AILEE bounded WNN heartbeat simulation logs.

Rejects empty, truncated, malformed, or fabricated heartbeat artifacts and verifies:
- Strict JSON canonical records without NaN/Infinity constants
- Contiguous tick indexing across the full requested tick range
- Explicit separation between executed ticks and completed epochs
- Deterministic SHA-256 chain continuity (previous_root -> state_root)
- Deterministic local anchor commitments (SHA-256(be64(epoch_id) || state_root))
- Matching completion summary record
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

TWO_PI = 6.283185307179586476925286766559
HEX_64_RE = re.compile(r"^0x[0-9a-f]{64}$")
ZERO_ROOT = "0x" + ("0" * 64)
GENESIS_ROOT = "0x" + hashlib.sha256(b"AILEE_HEARTBEAT_GENESIS_V39A").hexdigest()


class HeartbeatVerificationError(ValueError):
    """Raised when a heartbeat artifact fails integrity or execution verification."""


def _reject_non_finite_constant(token: str) -> Any:
    raise HeartbeatVerificationError(f"Non-standard JSON constant rejected: {token}")


def _parse_json_strict(line: str, line_no: int) -> Dict[str, Any]:
    try:
        obj = json.loads(
            line,
            parse_constant=_reject_non_finite_constant,
            parse_float=str,
        )
    except HeartbeatVerificationError:
        raise
    except Exception as exc:
        raise HeartbeatVerificationError(f"Line {line_no}: invalid JSON: {exc}") from exc

    if not isinstance(obj, dict):
        raise HeartbeatVerificationError(f"Line {line_no}: expected JSON object")
    return obj


def _compute_expected_state_root(
    previous_root: str,
    tick_index: int,
    phase_repr: str,
    epoch_id: int,
    transition_outcome: str,
    epoch_exec_root: str,
) -> str:
    preimage = (
        f"AILEE_HB_TICK_V1|{previous_root}|{tick_index}|{phase_repr}|"
        f"{epoch_id}|{transition_outcome}|{epoch_exec_root}"
    ).encode("utf-8")
    return "0x" + hashlib.sha256(preimage).hexdigest()


def _compute_expected_local_anchor(epoch_id: int, state_root: str) -> str:
    payload = epoch_id.to_bytes(8, byteorder="big") + state_root.encode("utf-8")
    return "0x" + hashlib.sha256(payload).hexdigest()


def verify_heartbeat_log_text(
    text: str,
    expected_ticks: int = 500,
    min_epochs: int = 1,
    initial_tick_index: int = 0,
    initial_epoch_id: int = 0,
    initial_completed_epochs: int = 0,
    initial_previous_root: Optional[str] = None,
) -> Dict[str, Any]:
    if not text or not text.strip():
        raise HeartbeatVerificationError("Heartbeat log is empty")
    if expected_ticks < 1:
        raise HeartbeatVerificationError("expected_ticks must be >= 1")

    expected_prev_root = initial_previous_root if initial_previous_root is not None else GENESIS_ROOT
    if not HEX_64_RE.match(expected_prev_root):
        raise HeartbeatVerificationError(f"Invalid initial_previous_root: {expected_prev_root}")

    tick_records: List[Dict[str, Any]] = []
    summary_record: Optional[Dict[str, Any]] = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if not line.startswith("{"):
            if line.startswith("[HeartbeatOrchestrator]"):
                continue
            raise HeartbeatVerificationError(
                f"Line {line_no}: unexpected non-canonical log line: {line[:80]}"
            )

        obj = _parse_json_strict(line, line_no)
        record_type = obj.get("record_type")

        if record_type == "heartbeat_tick":
            if summary_record is not None:
                raise HeartbeatVerificationError(
                    f"Line {line_no}: tick record appeared after heartbeat_summary"
                )
            tick_records.append(obj)
        elif record_type == "heartbeat_summary":
            if summary_record is not None:
                raise HeartbeatVerificationError(
                    f"Line {line_no}: duplicate heartbeat_summary record"
                )
            summary_record = obj
        else:
            raise HeartbeatVerificationError(
                f"Line {line_no}: unknown record_type={record_type!r}"
            )

    if not tick_records:
        raise HeartbeatVerificationError("No heartbeat_tick records found in artifact")
    if summary_record is None:
        raise HeartbeatVerificationError("Missing heartbeat_summary record (truncated log)")

    if len(tick_records) != expected_ticks:
        raise HeartbeatVerificationError(
            f"Tick count mismatch: expected {expected_ticks}, observed {len(tick_records)}"
        )

    required_tick_fields = {
        "tick_index",
        "phase",
        "phase_repr",
        "raw_theta",
        "epoch_id",
        "completed_epochs",
        "previous_root",
        "state_root",
        "epoch_exec_root",
        "transition_outcome",
        "local_anchor_commitment",
        "state_accepted",
    }

    current_prev_root = expected_prev_root
    current_epoch = initial_epoch_id
    current_completed_epochs = initial_completed_epochs
    last_rollover_anchor = "none"
    rollover_ticks: List[int] = []
    prev_raw_theta: Optional[float] = None
    prev_wrapped_phase: Optional[float] = None
    prev_cycle_index: Optional[int] = None

    for offset, rec in enumerate(tick_records, start=1):
        missing = required_tick_fields - set(rec.keys())
        if missing:
            raise HeartbeatVerificationError(
                f"Tick offset {offset} missing required fields: {sorted(missing)}"
            )

        if rec["state_accepted"] is not True:
            raise HeartbeatVerificationError(
                f"Tick {rec['tick_index']} was not accepted ({rec['transition_outcome']})"
            )

        expected_tick_idx = initial_tick_index + offset
        tick_index = rec["tick_index"]
        if not isinstance(tick_index, int) or isinstance(tick_index, bool) or tick_index != expected_tick_idx:
            raise HeartbeatVerificationError(
                f"Expected tick_index={expected_tick_idx}, got {tick_index!r}"
            )

        phase_repr = rec["phase_repr"]
        if not isinstance(phase_repr, str):
            raise HeartbeatVerificationError(f"Tick {tick_index}: phase_repr must be a string")
        try:
            phase_val = float(rec["phase"])
            phase_repr_val = float(phase_repr)
            raw_theta_val = float(rec["raw_theta"])
        except (TypeError, ValueError) as exc:
            raise HeartbeatVerificationError(f"Tick {tick_index}: invalid phase/raw_theta numeric value") from exc

        if not math.isfinite(phase_val) or phase_val < 0.0 or phase_val >= TWO_PI:
            raise HeartbeatVerificationError(
                f"Tick {tick_index}: phase {phase_val} outside [0, 2*pi)"
            )
        if not math.isfinite(raw_theta_val) or raw_theta_val < 0.0:
            raise HeartbeatVerificationError(
                f"Tick {tick_index}: invalid raw_theta {raw_theta_val}"
            )
        expected_wrapped = math.fmod(raw_theta_val, TWO_PI)
        if expected_wrapped >= TWO_PI:
            expected_wrapped = 0.0
        if abs(phase_val - expected_wrapped) > 1e-9 and abs(abs(phase_val - expected_wrapped) - TWO_PI) > 1e-9:
            raise HeartbeatVerificationError(
                f"Tick {tick_index}: phase ({phase_val}) does not match raw_theta mod 2*pi ({expected_wrapped})"
            )
        if phase_repr != f"{phase_repr_val:.12f}" or abs(phase_val - phase_repr_val) > 1e-12:
            raise HeartbeatVerificationError(
                f"Tick {tick_index}: phase ({rec['phase']}) mismatches phase_repr ({phase_repr})"
            )

        # Independent phase-to-epoch oracle verification:
        # Derive expected EPOCH_ROLLOVER vs PHASE_ADVANCE strictly from raw_theta & wrapped phase progression.
        cur_cycle = int(math.floor(raw_theta_val / TWO_PI))
        if prev_raw_theta is not None:
            delta_theta = raw_theta_val - prev_raw_theta
            if delta_theta <= 0.0 or delta_theta >= TWO_PI:
                raise HeartbeatVerificationError(
                    f"Tick {tick_index}: invalid single-step delta_theta={delta_theta} (must be in (0, 2*pi))"
                )
            assert prev_cycle_index is not None and prev_wrapped_phase is not None
            if cur_cycle < prev_cycle_index or cur_cycle - prev_cycle_index > 1:
                raise HeartbeatVerificationError(
                    f"Tick {tick_index}: invalid cycle transition {prev_cycle_index} -> {cur_cycle}"
                )
            independent_outcome = "EPOCH_ROLLOVER" if cur_cycle > prev_cycle_index else "PHASE_ADVANCE"
            if independent_outcome == "EPOCH_ROLLOVER" and phase_val >= prev_wrapped_phase:
                raise HeartbeatVerificationError(
                    f"Tick {tick_index}: cycle incremented without wrapped phase crossing 2*pi boundary"
                )
            if independent_outcome == "PHASE_ADVANCE" and phase_val < prev_wrapped_phase:
                raise HeartbeatVerificationError(
                    f"Tick {tick_index}: wrapped phase dropped across 2*pi without cycle increment"
                )
        else:
            independent_outcome = "EPOCH_ROLLOVER" if cur_cycle > current_epoch else "PHASE_ADVANCE"

        prev_root = rec["previous_root"]
        state_root = rec["state_root"]
        if prev_root != current_prev_root:
            raise HeartbeatVerificationError(
                f"Tick {tick_index}: broken previous_root chain: expected {current_prev_root}, got {prev_root}"
            )
        if not isinstance(state_root, str) or not HEX_64_RE.match(state_root) or state_root == ZERO_ROOT:
            raise HeartbeatVerificationError(f"Tick {tick_index}: invalid state_root {state_root!r}")

        outcome = rec["transition_outcome"]
        epoch_id = rec["epoch_id"]
        completed_epochs = rec["completed_epochs"]
        epoch_exec_root = rec["epoch_exec_root"]
        local_anchor = rec["local_anchor_commitment"]

        if not isinstance(epoch_id, int) or isinstance(epoch_id, bool):
            raise HeartbeatVerificationError(f"Tick {tick_index}: invalid epoch_id")
        if not isinstance(completed_epochs, int) or isinstance(completed_epochs, bool):
            raise HeartbeatVerificationError(f"Tick {tick_index}: invalid completed_epochs")

        if outcome != independent_outcome:
            raise HeartbeatVerificationError(
                f"Tick {tick_index}: independent oracle expected {independent_outcome} from phase/raw_theta, "
                f"but log claimed {outcome!r}"
            )
        if epoch_id != cur_cycle and initial_epoch_id == 0:
            raise HeartbeatVerificationError(
                f"Tick {tick_index}: phase-derived cycle index {cur_cycle} != claimed epoch_id {epoch_id}"
            )

        if outcome == "PHASE_ADVANCE":
            if epoch_id != current_epoch or completed_epochs != current_completed_epochs:
                raise HeartbeatVerificationError(
                    f"Tick {tick_index}: PHASE_ADVANCE mutated epoch counters"
                )
            if epoch_exec_root != "none" or local_anchor != "none":
                raise HeartbeatVerificationError(
                    f"Tick {tick_index}: PHASE_ADVANCE should have 'none' epoch_exec_root/local_anchor"
                )
        elif outcome == "EPOCH_ROLLOVER":
            current_epoch += 1
            current_completed_epochs += 1
            if epoch_id != current_epoch or completed_epochs != current_completed_epochs:
                raise HeartbeatVerificationError(
                    f"Tick {tick_index}: EPOCH_ROLLOVER expected epoch {current_epoch}, got {epoch_id}"
                )
            if not isinstance(epoch_exec_root, str) or not HEX_64_RE.match(epoch_exec_root) or epoch_exec_root == ZERO_ROOT:
                raise HeartbeatVerificationError(
                    f"Tick {tick_index}: invalid epoch_exec_root {epoch_exec_root!r}"
                )
            rollover_ticks.append(tick_index)
        else:
            raise HeartbeatVerificationError(
                f"Tick {tick_index}: unexpected transition_outcome={outcome!r}"
            )

        prev_raw_theta = raw_theta_val
        prev_wrapped_phase = phase_val
        prev_cycle_index = cur_cycle

        expected_state_root = _compute_expected_state_root(
            previous_root=prev_root,
            tick_index=tick_index,
            phase_repr=phase_repr,
            epoch_id=epoch_id,
            transition_outcome=outcome,
            epoch_exec_root=epoch_exec_root,
        )
        if state_root != expected_state_root:
            raise HeartbeatVerificationError(
                f"Tick {tick_index}: state_root mismatch (expected {expected_state_root}, got {state_root})"
            )

        if outcome == "EPOCH_ROLLOVER":
            expected_anchor = _compute_expected_local_anchor(epoch_id, state_root)
            if local_anchor != expected_anchor:
                raise HeartbeatVerificationError(
                    f"Tick {tick_index}: local_anchor_commitment mismatch "
                    f"(expected {expected_anchor}, got {local_anchor})"
                )
            last_rollover_anchor = local_anchor

        current_prev_root = state_root

    epochs_this_run = current_completed_epochs - initial_completed_epochs
    if epochs_this_run < min_epochs:
        raise HeartbeatVerificationError(
            f"Completed epochs ({epochs_this_run}) below minimum required ({min_epochs})"
        )
    if expected_ticks > 1 and epochs_this_run == expected_ticks:
        raise HeartbeatVerificationError(
            "Completed epochs equals executed ticks; phase cycle separation violated"
        )

    # Verify completion summary matches verified trace
    if summary_record.get("status") != "COMPLETED":
        raise HeartbeatVerificationError(f"Summary status is not COMPLETED: {summary_record.get('status')!r}")
    if summary_record.get("build_heartbeat_enabled") is not True:
        raise HeartbeatVerificationError("Summary indicates ENABLE_HEARTBEAT was not enabled")
    if summary_record.get("ticks_requested") != expected_ticks:
        raise HeartbeatVerificationError(
            f"Summary ticks_requested={summary_record.get('ticks_requested')!r} != {expected_ticks}"
        )
    if summary_record.get("ticks_executed") != expected_ticks:
        raise HeartbeatVerificationError(
            f"Summary ticks_executed={summary_record.get('ticks_executed')!r} != {expected_ticks}"
        )
    if summary_record.get("final_tick_index") != initial_tick_index + expected_ticks:
        raise HeartbeatVerificationError("Summary final_tick_index mismatch")
    if summary_record.get("completed_epochs") != current_completed_epochs:
        raise HeartbeatVerificationError("Summary completed_epochs mismatch")
    if summary_record.get("final_epoch_id") != current_epoch:
        raise HeartbeatVerificationError("Summary final_epoch_id mismatch")
    if summary_record.get("final_state_root") != current_prev_root:
        raise HeartbeatVerificationError("Summary final_state_root mismatch")
    if last_rollover_anchor != "none" and summary_record.get("final_local_anchor_commitment") != last_rollover_anchor:
        raise HeartbeatVerificationError("Summary final_local_anchor_commitment mismatch")

    return {
        "verified": True,
        "ticks_executed": len(tick_records),
        "epochs_completed_in_run": epochs_this_run,
        "final_epoch_id": current_epoch,
        "total_completed_epochs": current_completed_epochs,
        "rollover_ticks": rollover_ticks,
        "genesis_root": GENESIS_ROOT,
        "final_state_root": current_prev_root,
        "final_local_anchor_commitment": summary_record.get("final_local_anchor_commitment"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify AILEE bounded WNN heartbeat artifact")
    parser.add_argument("--log", required=True, help="Path to heartbeat_log.txt")
    parser.add_argument("--expected-ticks", type=int, default=500, help="Expected executed ticks")
    parser.add_argument("--min-epochs", type=int, default=1, help="Minimum completed epochs required")
    parser.add_argument("--out-report", default=None, help="Optional path to write verification report JSON")
    args = parser.parse_args()

    log_path = Path(args.log)
    if not log_path.exists():
        print(f"ERROR: Heartbeat log file does not exist: {log_path}", file=sys.stderr)
        return 1

    text = log_path.read_text(encoding="utf-8")
    try:
        report = verify_heartbeat_log_text(
            text,
            expected_ticks=args.expected_ticks,
            min_epochs=args.min_epochs,
        )
    except HeartbeatVerificationError as exc:
        print(f"ERROR: Heartbeat verification failed: {exc}", file=sys.stderr)
        return 1

    if args.out_report:
        Path(args.out_report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(
        f"Heartbeat log verified: ticks={report['ticks_executed']}, "
        f"epochs={report['epochs_completed_in_run']}, "
        f"final_state_root={report['final_state_root']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
