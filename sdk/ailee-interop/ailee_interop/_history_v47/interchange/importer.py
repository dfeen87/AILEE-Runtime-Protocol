"""Independently verified offline import using separately installed ailee-verify."""

from __future__ import annotations

import json
import os
import re
import select
import stat
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from ailee_interop._history_v47.execution_history import profile as h

from .contract import (
    ADD_REF,
    FORMAT_VERSION,
    MAX_CAS_RETRIES,
    MAX_PACKAGE_BYTES,
    MAX_VERIFIER_STDERR_BYTES,
    MAX_VERIFIER_STDOUT_BYTES,
    MUL_REF,
    PROFILE_SPECS,
    VERIFIER_TIMEOUT_S,
    InterchangeError,
    ParsedPackage,
    decision_digest,
    is_hex,
    is_strict_int,
    parse_package,
    read_regular_file,
    require,
)
from .store import PeerSnapshot, cas_advance_peer_state, read_peer_snapshot

_NORMATIVE_ERR_RE = re.compile(r"^(ERR_[A-Z0-9_]+)(?::|\s|$)")
_CATALOG_MODULE_MAP = {
    ADD_REF["sha256"].hex(): ADD_REF["export"],
    MUL_REF["sha256"].hex(): MUL_REF["export"],
}


def _resolve_verifier(verifier_bin: Path | None, package_path: Path) -> Path:
    if verifier_bin is None:
        raw_env = os.environ.get("AILEE_VERIFY_BIN", "")
        require(bool(raw_env), "ERR_INTERCHANGE_VERIFIER_BIN", "specify --verifier-bin or AILEE_VERIFY_BIN")
        verifier_bin = Path(raw_env)
    require(verifier_bin.is_absolute(), "ERR_INTERCHANGE_VERIFIER_BIN", "verifier binary path must be absolute")
    try:
        info = verifier_bin.lstat()
    except OSError as exc:
        raise InterchangeError("ERR_INTERCHANGE_VERIFIER_BIN", f"verifier binary unavailable: {exc}") from exc
    require(
        stat.S_ISREG(info.st_mode) and os.access(verifier_bin, os.X_OK) and not (info.st_mode & stat.S_IWOTH),
        "ERR_INTERCHANGE_VERIFIER_BIN",
        "verifier binary must be a non-world-writable executable regular file",
    )
    require(
        verifier_bin.resolve() != package_path.resolve(),
        "ERR_INTERCHANGE_VERIFIER_BIN",
        "verifier binary cannot be the package file",
    )
    return verifier_bin


def _write_temp(directory: Path, name: str, raw: bytes) -> Path:
    path = directory / name
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as stream:
        stream.write(raw)
        stream.flush()
    return path


def _read_bounded_pipe(
    stream: Any, limit: int, out: list[bytes], flags: dict[str, bool], abort: Any,
    stop: threading.Event,
) -> None:
    buf = bytearray()
    try:
        # Popen uses unbuffered pipes. Poll cancellation even if another
        # process inherited a write end and the verifier has already exited.
        while not stop.is_set():
            if not select.select([stream], [], [], 0.05)[0]:
                continue
            chunk = stream.read(min(8192, limit + 1 - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > limit:
                flags["overflow"] = True
                abort()
                break
    except (OSError, ValueError):
        flags["io_error"] = True
        abort()
    finally:
        out.append(bytes(buf))


def _reject_verifier_float(_: str) -> Any:
    raise InterchangeError("ERR_INTERCHANGE_VERIFIER_MISMATCH", "floats forbidden in verifier output")


def _reject_verifier_constant(_: str) -> Any:
    raise InterchangeError("ERR_INTERCHANGE_VERIFIER_MISMATCH", "non-finite constants forbidden in verifier output")


def _reject_verifier_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise InterchangeError("ERR_INTERCHANGE_VERIFIER_MISMATCH", f"duplicate verifier JSON key: {k}")
        out[k] = v
    return out


def _run_verifier_bounded(cmd: list[str], cwd: Path) -> tuple[int, bytes, bytes]:
    deadline = time.monotonic() + VERIFIER_TIMEOUT_S
    stop = threading.Event()
    readers: list[threading.Thread] = []
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_flags: dict[str, bool] = {}
    err_flags: dict[str, bool] = {}
    try:
        proc = subprocess.Popen(
            cmd,
            env={"PATH": ""},
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
    except OSError as exc:
        raise InterchangeError("ERR_INTERCHANGE_VERIFIER_BIN", f"verifier execution failed: {exc}") from exc

    def abort() -> None:
        stop.set()
        try:
            proc.kill()
        except ProcessLookupError:
            pass

    def remaining() -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired(cmd, VERIFIER_TIMEOUT_S)
        return left

    try:
        for stream, limit, chunks, flags in (
            (proc.stdout, MAX_VERIFIER_STDOUT_BYTES, out_chunks, out_flags),
            (proc.stderr, MAX_VERIFIER_STDERR_BYTES, err_chunks, err_flags),
        ):
            reader = threading.Thread(
                target=_read_bounded_pipe, args=(stream, limit, chunks, flags, abort, stop), daemon=True
            )
            readers.append(reader)
            reader.start()
        rc = proc.wait(timeout=remaining())
        for reader in readers:
            reader.join(timeout=remaining())
            if reader.is_alive():
                raise subprocess.TimeoutExpired(cmd, VERIFIER_TIMEOUT_S)
    except subprocess.TimeoutExpired as exc:
        raise InterchangeError("ERR_INTERCHANGE_VERIFIER_BIN", "verifier subprocess timed out") from exc
    except (RuntimeError, OSError) as exc:
        raise InterchangeError("ERR_INTERCHANGE_VERIFIER_BIN", "verifier pipe setup failed") from exc
    finally:
        # Includes construction/start failures and interrupts. Never join an
        # unstarted thread or wait for a child blocked on an undrained pipe.
        stop.set()
        try:
            if proc.poll() is None:
                abort()
                proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise InterchangeError("ERR_INTERCHANGE_VERIFIER_BIN", "verifier cleanup failed") from exc
        finally:
            for reader in readers:
                if reader.ident is not None:
                    reader.join(timeout=1)
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    pipe.close()

    stdout = out_chunks[0] if out_chunks else b""
    stderr = err_chunks[0] if err_chunks else b""
    require(not out_flags.get("overflow") and len(stdout) <= MAX_VERIFIER_STDOUT_BYTES, "ERR_INTERCHANGE_VERIFIER_MISMATCH", "verifier stdout too large")
    require(not err_flags.get("overflow") and len(stderr) <= MAX_VERIFIER_STDERR_BYTES, "ERR_INTERCHANGE_VERIFIER_MISMATCH", "verifier stderr too large")
    require(
        not out_flags.get("io_error") and not err_flags.get("io_error")
        and len(out_chunks) == len(err_chunks) == 1,
        "ERR_INTERCHANGE_VERIFIER_BIN", "verifier pipe read failed",
    )
    return rc, stdout, stderr


def _invoke_verifier(
    verifier: Path,
    pkg: ParsedPackage,
    snap: PeerSnapshot,
    *,
    event_index: int | None,
    event_digest: str | None,
) -> dict[str, Any]:
    pin = snap.pin
    with tempfile.TemporaryDirectory(prefix="ailee-import-") as tmp_name:
        tmp_dir = Path(tmp_name)
        os.chmod(tmp_dir, 0o700)
        # Trust always originates from recipient's sealed peer store, never the package.
        trust_file = _write_temp(tmp_dir, "trust.cbor", pin["trust_cbor"])
        bundle_file = _write_temp(tmp_dir, "bundle.cbor", pkg.bundle_raw)
        cmd = [
            str(verifier),
            "verify-operator-history",
            "--bundle",
            str(bundle_file),
            "--history-id",
            pin["history_id"],
            "--trust",
            str(trust_file),
            "--trust-sha256",
            pin["trust_sha256"],
        ]
        if snap.state["count"] > 0:
            prev_file = _write_temp(tmp_dir, "previous.checkpoint", snap.state["checkpoint_cbor"])
            cmd.extend(["--previous", str(prev_file), "--previous-digest", snap.state["checkpoint_digest"]])
        if event_index is not None:
            assert event_digest is not None
            cmd.extend(["--event-index", str(event_index), "--event-digest", event_digest])
        use_witness = pkg.witness_raw is not None and pin["witness_key_hex"] is not None
        if use_witness:
            assert pkg.witness_raw is not None
            wit_file = _write_temp(tmp_dir, "witness.sig", pkg.witness_raw)
            cmd.extend(["--witness", str(wit_file), "--witness-key", pin["witness_key_hex"]])
        use_bitcoin = pkg.bitcoin_anchor_raw is not None and pin["trusted_mainnet_tip"] is not None
        if use_bitcoin:
            assert pkg.bitcoin_anchor_raw is not None
            anc_file = _write_temp(tmp_dir, "anchor.json", pkg.bitcoin_anchor_raw)
            cmd.extend(
                [
                    "--bitcoin-bundle",
                    str(anc_file),
                    "--trusted-mainnet-tip",
                    pin["trusted_mainnet_tip"],
                    "--minimum-confirmations",
                    str(pin["minimum_confirmations"]),
                ]
            )
        rc, stdout, stderr = _run_verifier_bounded(cmd, tmp_dir)

    if rc != 0:
        require(not stdout, "ERR_INTERCHANGE_VERIFIER_MISMATCH", "verifier wrote stdout on failure")
        err_text = stderr.decode("utf-8", errors="replace").strip()
        match = _NORMATIVE_ERR_RE.match(err_text)
        code = match.group(1) if match else "ERR_INTERCHANGE_VERIFIER_MISMATCH"
        raise InterchangeError(code, err_text)
    try:
        report = json.loads(
            stdout.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_verifier_dups,
            parse_float=_reject_verifier_float,
            parse_constant=_reject_verifier_constant,
        )
    except InterchangeError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise InterchangeError("ERR_INTERCHANGE_VERIFIER_MISMATCH", "verifier output is not valid JSON") from exc
    require(type(report) is dict, "ERR_INTERCHANGE_VERIFIER_MISMATCH", "verifier output must be JSON object")
    _check_verifier_report(report, pkg, snap, use_witness=use_witness, use_bitcoin=use_bitcoin, event_index=event_index, event_digest=event_digest)
    return report


def _check_verifier_report(
    report: dict[str, Any],
    pkg: ParsedPackage,
    snap: PeerSnapshot,
    *,
    use_witness: bool,
    use_bitcoin: bool,
    event_index: int | None,
    event_digest: str | None,
) -> None:
    pin = snap.pin
    require("verified" not in report, "ERR_INTERCHANGE_VERIFIER_MISMATCH", "unexpected generic verified field")
    require(
        report.get("mode") == "offline_operator"
        and report.get("profile") == pin["history_profile"]
        and report.get("history_id") == pin["history_id"]
        and report.get("epoch") == pin["epoch"]
        and report.get("policy_digest") == pin["policy_digest"].hex()
        and report.get("trust_sha256") == pin["trust_sha256"]
        and report.get("root_kid") == pkg.manifest["operator_key_id"].hex()
        and report.get("issuer_kid") == pkg.manifest["issuer_key_id"].hex()
        and report.get("executor_kid") == pkg.manifest["executor_key_id"].hex()
        and report.get("count") == pkg.event_count
        and report.get("head") == pkg.head.hex()
        and report.get("checkpoint_digest") == pkg.checkpoint_digest.hex()
        and report.get("checkpoint_version") == "ailee-history-checkpoint/1"
        and report.get("prefix_linked") is True
        and report.get("locally_pinned_policy") is True
        and report.get("public_test_keys") is False
        and report.get("replay") == "matched"
        and report.get("replay_verified") is True
        and report.get("replay_engine") == pkg.replay_engine
        and report.get("execution_verified") is False
        and report.get("historical_execution_verified") is False
        and report.get("operational_authority") is False
        and report.get("independence_proven") is False
        and report.get("history_complete") is False
        and report.get("global_non_equivocation") is False
        and report.get("proof_verified") is False
        and report.get("omitted_suffix") == "unknown"
        and report.get("unresolved_reservations") == "unknown"
        and report.get("time_evidence") == "missing",
        "ERR_INTERCHANGE_VERIFIER_MISMATCH",
        "verifier report failed consistency assertions",
    )
    assertions = report.get("assertions")
    require(type(assertions) is list and len(assertions) == pkg.event_count, "ERR_INTERCHANGE_VERIFIER_MISMATCH", "bad assertions count")
    for idx, item in enumerate(assertions, 1):
        require(type(item) is dict, "ERR_INTERCHANGE_VERIFIER_MISMATCH", "assertion entry must be object")
        require(
            type(item.get("sequence")) is int
            and item["sequence"] == idx
            and is_hex(item.get("nonce"), 32)
            and is_hex(item.get("input_hex"), 16)
            and is_hex(item.get("reported_output_hex"), 8)
            and is_hex(item.get("replayed_output_hex"), 8)
            and item["reported_output_hex"] == item["replayed_output_hex"]
            and type(item.get("node_version")) is str
            and is_hex(item.get("event_digest"), 64),
            "ERR_INTERCHANGE_VERIFIER_MISMATCH",
            "assertion entry failed integrity assertions",
        )
    require(assertions[-1]["event_digest"] == pkg.head.hex(), "ERR_INTERCHANGE_VERIFIER_MISMATCH", "final assertion digest differs from head")
    if pkg.catalog_mode:
        require(report.get("operation") == "catalog" and report.get("artifact_sha256") is None, "ERR_INTERCHANGE_VERIFIER_MISMATCH", "catalog header mismatch")
        for item in assertions:
            mod_hex = item.get("module_sha256")
            op_name = item.get("operation")
            require(
                mod_hex in _CATALOG_MODULE_MAP and _CATALOG_MODULE_MAP[mod_hex] == op_name,
                "ERR_INTERCHANGE_ARTIFACT_MISMATCH",
                "assertion module outside fixed catalog",
            )
    else:
        require(
            report.get("operation") == "add" and report.get("artifact_sha256") == ADD_REF["sha256"].hex(),
            "ERR_INTERCHANGE_VERIFIER_MISMATCH",
            "single-add header mismatch",
        )
    if use_witness:
        require(
            report.get("witness_evidence") == "pinned_signature_matched"
            and report.get("witness_key") == pin["witness_key_hex"],
            "ERR_INTERCHANGE_WITNESS_INVALID",
            "verifier did not confirm pinned witness",
        )
    else:
        require(report.get("witness_evidence") == "missing", "ERR_INTERCHANGE_VERIFIER_MISMATCH", "unexpected witness status")
    if use_bitcoin:
        anchor_rep = report.get("bitcoin_anchor")
        require(
            report.get("bitcoin_evidence") == "conditional_on_pinned_tip"
            and type(anchor_rep) is dict
            and anchor_rep.get("commitment_hex") == pkg.checkpoint_digest.hex(),
            "ERR_INTERCHANGE_ANCHOR_INVALID",
            "verifier did not confirm pinned Bitcoin anchor",
        )
    else:
        require(report.get("bitcoin_evidence") == "missing", "ERR_INTERCHANGE_VERIFIER_MISMATCH", "unexpected bitcoin status")
    if event_index is not None:
        require(
            report.get("event_inclusion") == "matched"
            and type(report.get("included_event_index")) is int
            and report["included_event_index"] == event_index
            and report.get("included_event_digest") == event_digest,
            "ERR_HISTORY_INCLUSION",
            "verifier did not confirm event inclusion",
        )


def _check_pin_compatibility(pkg: ParsedPackage, snap: PeerSnapshot) -> None:
    pin = snap.pin
    require(pkg.history_id == pin["history_id"], "ERR_INTERCHANGE_HISTORY_MISMATCH", "history_id differs from pinned peer")
    require(
        pkg.declared_trust_sha256 == pin["trust_sha256"],
        "ERR_INTERCHANGE_TRUST_MISMATCH",
        "declared_trust_sha256 differs from pinned peer",
    )
    require(
        pkg.history_profile == pin["history_profile"] and pkg.trust_version == pin["trust_version"],
        "ERR_INTERCHANGE_PROFILE_MISMATCH",
        "profile differs from pinned peer",
    )
    require(pkg.epoch == pin["epoch"], "ERR_INTERCHANGE_EPOCH_MISMATCH", "epoch differs from pinned peer")
    require(pkg.policy_digest == pin["policy_digest"], "ERR_INTERCHANGE_POLICY_MISMATCH", "policy_digest differs from pinned peer")
    if pin["require_witness"]:
        require(pin["witness_key_hex"] is not None, "ERR_INTERCHANGE_WITNESS_PIN_MISSING", "missing pinned witness key")
        require(pkg.witness_raw is not None, "ERR_INTERCHANGE_WITNESS_REQUIRED", "local policy requires witness evidence")
    if pin["require_bitcoin"]:
        require(pin["trusted_mainnet_tip"] is not None, "ERR_INTERCHANGE_BITCOIN_TIP_MISSING", "missing pinned mainnet tip")
        require(pkg.bitcoin_anchor_raw is not None, "ERR_INTERCHANGE_BITCOIN_REQUIRED", "local policy requires Bitcoin anchor")


def _build_verdict(
    pkg: ParsedPackage,
    snap: PeerSnapshot,
    report: dict[str, Any],
    *,
    event_index: int | None,
) -> dict[str, Any]:
    pin = snap.pin
    retained = report["retained_relation"]
    require(retained in ("unpinned", "extension"), "ERR_INTERCHANGE_VERIFIER_MISMATCH", "unexpected retained relation")
    if pkg.witness_raw is None:
        witness_status = "missing"
    elif pin["witness_key_hex"] is not None:
        witness_status = "pinned_signature_matched"
    else:
        witness_status = "unpinned_evidence_not_trusted"
    if pkg.bitcoin_anchor_raw is None:
        bitcoin_status = "missing"
    elif pin["trusted_mainnet_tip"] is not None:
        bitcoin_status = "conditional_on_pinned_tip"
    else:
        bitcoin_status = "unpinned_tip_not_verified"
    _, _, _, expected_engine = PROFILE_SPECS[pin["history_profile"]]
    require(expected_engine == pkg.replay_engine, "ERR_INTERCHANGE_PROFILE_MISMATCH", "engine mismatch")
    assertions = []
    for entry in report["assertions"]:
        item = {
            "sequence": entry["sequence"],
            "nonce": entry["nonce"],
            "input_hex": entry["input_hex"],
            "reported_output_hex": entry["reported_output_hex"],
            "replayed_output_hex": entry["replayed_output_hex"],
            "node_version": entry["node_version"],
            "event_digest": entry["event_digest"],
        }
        if pkg.catalog_mode:
            item["module_sha256"] = entry["module_sha256"]
            item["operation"] = entry["operation"]
        assertions.append(item)

    verdict: dict[str, Any] = {
        "interchange_format": FORMAT_VERSION,
        "authentication": "matched_pinned_peer_signatures",
        "authorization_scope": "remote_peer_history_only",
        "local_execution_authorized": False,
        "trust_policy_modified": False,
        "operational_authority": False,
        "independence_proven": False,
        "replay": "matched",
        "replay_engine": pkg.replay_engine,
        "replay_verified": True,
        "execution_verified": False,
        "historical_execution_verified": False,
        "retained_relation": retained,
        "prior_count": snap.state["count"],
        "prior_head": snap.state["head"].hex(),
        "prior_checkpoint_digest": snap.state["checkpoint_digest"],
        "complete_through_retained_head": retained == "extension",
        "witness_verification": witness_status,
        "witness_key_pinned": pin["witness_key_hex"] if witness_status == "pinned_signature_matched" else None,
        "bitcoin_inclusion": bitcoin_status,
        "event_inclusion": "matched" if event_index is not None else "not_requested",
        "relying_party_policy": "accepted_under_local_policy",
        "local_policy_sha256": snap.local_policy_sha256.hex(),
        "require_witness": pin["require_witness"],
        "require_bitcoin": pin["require_bitcoin"],
        "history_complete": False,
        "omitted_suffix": "unknown",
        "unresolved_reservations": "unknown",
        "global_non_equivocation": False,
        "time_evidence": "missing",
        "peer_key_id": pkg.manifest["operator_key_id"].hex(),
        "peer_key_id_is_not_org_identity": True,
        "issuer_key_id": pkg.manifest["issuer_key_id"].hex(),
        "executor_key_id": pkg.manifest["executor_key_id"].hex(),
        "history_id": pin["history_id"],
        "history_profile": pin["history_profile"],
        "epoch": pin["epoch"],
        "policy_digest": pin["policy_digest"].hex(),
        "trust_sha256": pin["trust_sha256"],
        "package_sha256": pkg.package_sha256,
        "manifest_digest": pkg.manifest_digest.hex(),
        "bundle_sha256": pkg.manifest["bundle_sha256"].hex(),
        "checkpoint_digest": pkg.checkpoint_digest.hex(),
        "count": pkg.event_count,
        "head": pkg.head.hex(),
        "assertions": assertions,
    }
    if bitcoin_status == "conditional_on_pinned_tip":
        verdict["bitcoin_anchor"] = report["bitcoin_anchor"]
    return verdict


def import_package(
    *,
    directory: Path,
    package_path: Path,
    peer_trust_sha256: str,
    history_id: str,
    verifier_bin: Path | None = None,
    event_index: int | None = None,
    event_digest: str | None = None,
) -> dict[str, Any]:
    """Verify an offline interchange package against local pins and atomically retain its checkpoint."""
    require(is_hex(peer_trust_sha256, 64), "ERR_INTERCHANGE_TRUST_MISMATCH", "invalid peer_trust_sha256")
    require(is_hex(history_id, 32), "ERR_INTERCHANGE_HISTORY_MISMATCH", "invalid history_id")
    require(
        (event_index is None) == (event_digest is None),
        "ERR_INTERCHANGE_FIELDS",
        "supply both --event-index and --event-digest",
    )
    if event_index is not None:
        require(is_strict_int(event_index, 1, h.MAX_EVENTS), "ERR_HISTORY_INCLUSION", "event_index out of range")
        require(is_hex(event_digest, 64), "ERR_HISTORY_INCLUSION", "event_digest must be 64 lowercase hex")

    verifier = _resolve_verifier(verifier_bin, package_path)
    raw = read_regular_file(package_path, MAX_PACKAGE_BYTES)
    pkg = parse_package(raw)

    for attempt in range(MAX_CAS_RETRIES + 1):
        snap = read_peer_snapshot(directory, peer_trust_sha256, history_id)
        _check_pin_compatibility(pkg, snap)
        # Always authenticate and independently replay via ailee-verify before
        # accepting new state OR returning a duplicate recorded decision.
        report = _invoke_verifier(
            verifier,
            pkg,
            snap,
            event_index=event_index,
            event_digest=event_digest,
        )
        prior_count = snap.state["count"]
        prior_head = snap.state["head"]
        if prior_count == pkg.event_count and prior_head == pkg.head:
            require(report.get("retained_relation") == "equal", "ERR_INTERCHANGE_VERIFIER_MISMATCH", "expected equal relation")
            if (
                snap.state["package_sha256"] == pkg.package_sha256
                and snap.state["local_policy_sha256"] == snap.local_policy_sha256
            ):
                recorded = json.loads(snap.state["recorded_verdict_json"].decode("utf-8"))
                out: dict[str, Any] = {
                    "verdict": recorded,
                    "delivery": "duplicate",
                    "observed_retained_relation": "equal",
                    "state_updated": False,
                    "row_version": snap.row_version,
                    "package_sha256": pkg.package_sha256,
                    "decision_sha256": snap.state["decision_sha256"],
                }
                if event_index is not None:
                    out["event_inclusion_check"] = {
                        "status": "matched",
                        "event_index": event_index,
                        "event_digest": event_digest,
                    }
                return out
            raise InterchangeError(
                "ERR_INTERCHANGE_CONFLICT",
                "conflicting package bytes or changed local policy at retained head",
            )

        verdict = _build_verdict(pkg, snap, report, event_index=event_index)
        d_sha = decision_digest(verdict)
        committed, new_version = cas_advance_peer_state(
            directory,
            snap,
            count=pkg.event_count,
            head=pkg.head,
            package_sha256=pkg.package_sha256,
            checkpoint_cbor=pkg.checkpoint_raw,
            checkpoint_digest=pkg.checkpoint_digest.hex(),
            decision_sha256=d_sha,
            verdict=verdict,
        )
        if committed:
            return {
                "verdict": verdict,
                "delivery": "new",
                "observed_retained_relation": verdict["retained_relation"],
                "state_updated": True,
                "row_version": new_version,
                "package_sha256": pkg.package_sha256,
                "decision_sha256": d_sha,
            }
        if attempt >= MAX_CAS_RETRIES:
            raise InterchangeError(
                "ERR_INTERCHANGE_CONCURRENT_CONFLICT",
                "recipient peer state changed concurrently",
            )

    raise InterchangeError("ERR_INTERCHANGE_CONCURRENT_CONFLICT", "CAS retry budget exhausted")
