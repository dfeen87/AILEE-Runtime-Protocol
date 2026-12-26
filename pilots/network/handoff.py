"""Controlled immutable offline signing handoff (Phase 48B).

No remote-signing endpoint, network call, or private key transfer:
1. Producer runs `prepare_handoff` on a locally committed bundle, writing an
   immutable 0400 request directory (`bundle.cbor` + `handoff.json`).
2. W's witness runs `sign_handoff` on that directory, verifies immutability
   before/after, replays the bundle offline with pinned `ailee-verify 1.2.0`
   (`env -i PATH=''`), signs with W's persistent `witness.db`, and writes an
   immutable 0400 public response directory (`witness.sig`, `checkpoint.cbor`,
   `handoff-response.json`).
3. Producer runs `verify_handoff_response` against the original immutable
   request and its independently pinned witness public key prior to `export`
   and `transport-stage`.

External rollback protection, fencing, and recurring synchronization remain
explicitly blocked for Phases 48C/48D.
"""

from __future__ import annotations

import os
import stat
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

from ailee_interop.cbor import encode_cbor
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ailee_interop.crypto import sha256_bytes

from pilots.execution_history import operator, producer, profile as h, witness
from pilots.interchange import contract

from .components import (
    BLOCKED_STATUS,
    MAX_GENERATION,
    executable_snapshot,
    journal_transaction,
    serialized,
    OperatorError,
    _base_epistemics,
    _check_hex64_nonzero,
    atomic_write_new_mode,
    check_pinned_binary,
    check_private_dir,
    encode_canonical_json,
    load_component_config,
    parse_strict_json,
    read_checked_file,
    require,
    require_non_root,
    run_scrubbed,
    sync_directory,
    validate_component,
)

HANDOFF_REQUEST_VERSION = "ailee-signing-handoff-request/1"
HANDOFF_RESPONSE_VERSION = "ailee-signing-handoff-response/2"
_RESPONSE_DOMAIN = b"ailee-signing-handoff-response/2\x00"
MAX_HANDOFF_JSON_BYTES = 4096

_REQUEST_FIELDS = frozenset({
    "version", "peer_id", "generation", "history_id", "history_profile", "epoch",
    "trust_sha256", "policy_digest", "bundle_sha256", "bundle_bytes",
    "checkpoint_digest", "event_count", "head",
    "remote_signing", "local_execution_authorized",
})
_RESPONSE_FIELDS = frozenset({
    "version", "peer_id", "generation", "history_id", "history_profile", "epoch",
    "trust_sha256", "policy_digest", "witness_key",
    "request_sha256", "response_signature",
    "bundle_sha256", "checkpoint_digest", "checkpoint_sha256", "witness_sig_sha256",
    "event_count", "head",
    "replay_verified_before_sign", "witness_db_replay_performed",
    "external_rollback_protection", "fencing", "recurring_sync",
    "remote_signing", "local_execution_authorized", "operational_authority", "independence_proven",
})


def _stat_identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, stat.S_IMODE(info.st_mode), info.st_mtime_ns, info.st_ctime_ns)


def _verify_bundle_offline(
    *,
    verifier_bin: str,
    verifier_sha256: str,
    trust_raw: bytes,
    trust_sha256: str,
    history_id: str,
    bundle_raw: bytes,
    previous_checkpoint: bytes | None = None,
    previous_digest: str | None = None,
) -> tuple[dict[str, Any], bytes]:
    verifier = check_pinned_binary(verifier_bin, verifier_sha256, kind="verifier")
    require(
        (previous_checkpoint is None) == (previous_digest is None),
        "ERR_OP_CONFIG",
        "supply both previous checkpoint and previous digest together",
    )
    with tempfile.TemporaryDirectory(prefix="ailee-handoff-verify-") as tmp_name:
        tmp = Path(tmp_name)
        os.chmod(tmp, 0o700)
        trust_f = tmp / "trust.cbor"
        bundle_f = tmp / "bundle.cbor"
        cp_out = tmp / "checkpoint.cbor"
        atomic_write_new_mode(trust_f, trust_raw, 0o600)
        atomic_write_new_mode(bundle_f, bundle_raw, 0o600)
        cmd = [
            verifier["path"], "verify-operator-history",
            "--bundle", str(bundle_f),
            "--history-id", history_id,
            "--trust", str(trust_f),
            "--trust-sha256", trust_sha256,
            "--checkpoint-out", str(cp_out),
        ]
        if previous_checkpoint is not None:
            _check_hex64_nonzero(previous_digest, "previous_digest")
            prev_f = tmp / "previous.cbor"
            atomic_write_new_mode(prev_f, previous_checkpoint, 0o600)
            cmd.extend(["--previous", str(prev_f), "--previous-digest", previous_digest])  # type: ignore[list-item]
        with executable_snapshot(verifier_bin, verifier_sha256, kind="verifier") as (prefix, _):
            rc, stdout, stderr = run_scrubbed(prefix + cmd[1:], cwd=tmp, env={"PATH": ""}, timeout_s=15)
        for f, expected in ((bundle_f, bundle_raw), (trust_f, trust_raw), (tmp / "previous.cbor", previous_checkpoint)):
            if expected is not None:
                require(read_checked_file(f, len(expected), secret=True)[0] == expected, "ERR_OP_HANDOFF_MUTATED")
        if rc != 0:
            err_line = stderr.decode("utf-8", errors="replace").strip().splitlines()[:1]
            code = err_line[0].split(":", 1)[0].strip() if err_line else "ERR_VERIFIER_FAILED"
            raise OperatorError(code, "offline verifier rejected bundle")
        report = parse_strict_json(stdout, max_bytes=contract.MAX_VERIFIER_STDOUT_BYTES, code="ERR_OP_VERIFIER_MISMATCH")
        cp_raw, _ = read_checked_file(cp_out, contract.MAX_CHECKPOINT_BYTES, secret=True, code="ERR_OP_VERIFIER_MISMATCH")
    require(
        "verified" not in report
        and report.get("mode") == "offline_operator"
        and report.get("history_id") == history_id
        and report.get("trust_sha256") == trust_sha256
        and report.get("replay") == "matched"
        and report.get("replay_verified") is True
        and report.get("execution_verified") is False
        and report.get("operational_authority") is False
        and report.get("independence_proven") is False,
        "ERR_OP_VERIFIER_MISMATCH",
        "verifier report failed epistemic/binding assertions",
    )
    try:
        _, _, profile, _, policy = contract.load_v46_trust_bytes(trust_raw, trust_sha256)
        bundle = h.canonical(bundle_raw)
        count, head = len(bundle["events"]), bundle["head"]
        _, expected_cp, digest = contract.make_checkpoint(history_id, policy, count, head)
        require(cp_raw == expected_cp and report.get("checkpoint_digest") == digest.hex()
                and report.get("profile") == profile and report.get("policy_digest") == policy.hex()
                and report.get("assessment") == "matched_offline_operator_replay"
                and report.get("prefix_linked") is True and report.get("locally_pinned_policy") is True
                and report.get("historical_execution_verified") is False
                and contract.is_strict_int(report.get("epoch"), 1, 1)
                and contract.is_strict_int(report.get("count"), count, count)
                and report.get("head") == head.hex(), "ERR_OP_VERIFIER_MISMATCH")
    except (contract.InterchangeError, h.PilotError, KeyError, TypeError) as exc:
        raise OperatorError("ERR_OP_VERIFIER_MISMATCH") from exc
    return report, cp_raw


def _read_immutable_handoff_request(handoff_dir: Path) -> tuple[dict[str, Any], bytes, tuple, tuple, str]:
    check_private_dir(handoff_dir)
    req_raw, req_info = read_checked_file(
        handoff_dir / "handoff.json", MAX_HANDOFF_JSON_BYTES, allowed_modes=frozenset((0o400,)), code="ERR_OP_HANDOFF"
    )
    bundle_raw, bun_info = read_checked_file(
        handoff_dir / "bundle.cbor", contract.MAX_BUNDLE_BYTES, allowed_modes=frozenset((0o400,)), code="ERR_OP_HANDOFF"
    )
    req = parse_strict_json(req_raw, max_bytes=MAX_HANDOFF_JSON_BYTES, code="ERR_OP_HANDOFF")
    require(req.keys() == _REQUEST_FIELDS, "ERR_OP_HANDOFF", "invalid handoff request fields")
    require(contract.is_strict_int(req["event_count"], 1, h.MAX_EVENTS)
            and contract.is_strict_int(req["generation"], 1, MAX_GENERATION)
            and contract.is_strict_int(req["epoch"], 1, 1)
            and contract.is_hex(req["head"], 64) and contract.is_hex(req["checkpoint_digest"], 64),
            "ERR_OP_HANDOFF", "invalid request metadata")
    require(req["version"] == HANDOFF_REQUEST_VERSION, "ERR_OP_HANDOFF", "unsupported handoff request version")
    require(
        req["remote_signing"] is False and req["local_execution_authorized"] is False,
        "ERR_OP_HANDOFF",
        "invalid authority flags in handoff request",
    )
    require(
        type(req["bundle_bytes"]) is int
        and req["bundle_bytes"] == len(bundle_raw)
        and contract.is_hex(req["bundle_sha256"], 64)
        and sha256_bytes(bundle_raw).hex() == req["bundle_sha256"],
        "ERR_OP_HANDOFF_MUTATED",
        "bundle bytes do not match handoff.json digest",
    )
    return req, bundle_raw, _stat_identity(req_info), _stat_identity(bun_info), sha256_bytes(req_raw).hex()


def _recheck_immutable_handoff_request(
    handoff_dir: Path, req_id: tuple, bun_id: tuple, expected_bundle: bytes, expected_req_sha: str
) -> None:
    req_raw, req_info = read_checked_file(
        handoff_dir / "handoff.json", MAX_HANDOFF_JSON_BYTES, allowed_modes=frozenset((0o400,)), code="ERR_OP_HANDOFF_MUTATED"
    )
    bun_raw, bun_info = read_checked_file(
        handoff_dir / "bundle.cbor", contract.MAX_BUNDLE_BYTES, allowed_modes=frozenset((0o400,)), code="ERR_OP_HANDOFF_MUTATED"
    )
    require(
        _stat_identity(req_info) == req_id
        and _stat_identity(bun_info) == bun_id
        and bun_raw == expected_bundle
        and sha256_bytes(req_raw).hex() == expected_req_sha,
        "ERR_OP_HANDOFF_MUTATED",
        "immutable handoff request changed during verification or signing",
    )


@serialized
def prepare_handoff(
    producer_dir: Path,
    *,
    bundle_path: Path,
    out_dir: Path,
) -> dict[str, Any]:
    """Create an immutable 0700/0400 signing handoff request from a producer bundle."""
    require_non_root()
    validate_component(producer_dir, expected_role="producer", check_binaries=False)
    cfg, _ = load_component_config(producer_dir, expected_role="producer")
    require(cfg["enabled"] is True, "ERR_OP_DISABLED", "producer component is disabled by default; explicitly enable before handoff")
    require(not out_dir.exists() and not out_dir.is_symlink(), "ERR_OP_EXISTS", "handoff out_dir already exists")

    trust_raw, _ = read_checked_file(producer_dir / "roles/trust.cbor", contract.MAX_TRUST_BYTES, secret=True)
    bundle_raw, before_info = read_checked_file(
        bundle_path, contract.MAX_BUNDLE_BYTES, allowed_modes=frozenset((0o400, 0o600)), code="ERR_OP_HANDOFF"
    )
    before_id = _stat_identity(before_info)
    report, _ = _verify_bundle_offline(
        verifier_bin=cfg["verifier_bin"],
        verifier_sha256=cfg["verifier_sha256"],
        trust_raw=trust_raw,
        trust_sha256=cfg["trust_sha256"],
        history_id=cfg["history_id"],
        bundle_raw=bundle_raw,
    )
    after_raw, after_info = read_checked_file(
        bundle_path, contract.MAX_BUNDLE_BYTES, allowed_modes=frozenset((0o400, 0o600)), code="ERR_OP_HANDOFF_MUTATED"
    )
    require(_stat_identity(after_info) == before_id and after_raw == bundle_raw, "ERR_OP_HANDOFF_MUTATED", "source bundle changed during preflight")

    bundle_sha = sha256_bytes(bundle_raw).hex()
    req = {
        "version": HANDOFF_REQUEST_VERSION,
        "peer_id": cfg["node_id"],
        "generation": cfg["generation"],
        "history_id": cfg["history_id"],
        "history_profile": cfg["history_profile"],
        "epoch": cfg["epoch"],
        "trust_sha256": cfg["trust_sha256"],
        "policy_digest": cfg["policy_digest"],
        "bundle_sha256": bundle_sha,
        "bundle_bytes": len(bundle_raw),
        "checkpoint_digest": report["checkpoint_digest"],
        "event_count": report["count"],
        "head": report["head"],
        "remote_signing": False,
        "local_execution_authorized": False,
    }
    req_raw = encode_canonical_json(req)
    out_dir.mkdir(mode=0o700)
    atomic_write_new_mode(out_dir / "bundle.cbor", bundle_raw, 0o400)
    atomic_write_new_mode(out_dir / "handoff.json", req_raw, 0o400)
    sync_directory(out_dir)
    sync_directory(out_dir.parent)
    return {
        "prepared": True,
        "handoff_version": HANDOFF_REQUEST_VERSION,
        "peer_id": cfg["node_id"],
        "history_id": cfg["history_id"],
        "bundle_sha256": bundle_sha,
        "checkpoint_digest": report["checkpoint_digest"],
        "event_count": report["count"],
        "head": report["head"],
        "remote_signing": False,
        **_base_epistemics(),
    }


@serialized
def sign_handoff(
    witness_dir: Path,
    *,
    handoff_dir: Path,
    out_dir: Path,
    previous_checkpoint: Path | None = None,
    previous_digest: str | None = None,
    custodian: Any | None = None,
    custodian_pin: Any | None = None,
) -> dict[str, Any]:
    """Verify immutable bundle with pinned verifier, then sign with W's persistent witness.

    When `custodian` (`LocalCustodianClient` or `RemoteCustodianClient`) and
    `custodian_pin` (`CustodianPin`) are supplied, check custodian continuity
    BEFORE committing `witness.db`, and durably record the signed head in the
    custodian BEFORE releasing `witness.sig` or `handoff-response.json`.
    """
    require_non_root()
    require((custodian is None) == (custodian_pin is None), "ERR_OP_CONFIG",
            "supply both custodian and custodian_pin together")
    if custodian is not None:
        from .custodian import CustodianPin, ERR_ROLLBACK, LocalCustodianClient
        from .custodian_transport import RemoteCustodianClient
        is_local = type(custodian) is LocalCustodianClient
        is_remote = type(custodian) is RemoteCustodianClient
        require(
            (is_local or is_remote)
            and type(custodian_pin) is CustodianPin
            and custodian.pin == custodian_pin,
            "ERR_CUSTODY_SCOPE", "valid audited custodian client and matching CustodianPin required",
        )
        from .components import _check_disjoint_paths
        if is_local:
            _check_disjoint_paths([witness_dir, custodian.root, custodian.state_dir], "witness and custodian")
        else:
            _check_disjoint_paths([witness_dir, custodian.state_dir], "witness and custodian")
    validate_component(witness_dir, expected_role="witness")
    cfg, _ = load_component_config(witness_dir, expected_role="witness")
    require(cfg["enabled"] is True, "ERR_OP_DISABLED", "witness component is disabled by default; explicitly enable before signing")
    require(not out_dir.exists() and not out_dir.is_symlink(), "ERR_OP_EXISTS", "handoff response out_dir already exists")
    require(
        (previous_checkpoint is None) == (previous_digest is None),
        "ERR_OP_CONFIG",
        "supply both --previous-checkpoint and --previous-digest together",
    )

    req, bundle_raw, req_id, bun_id, req_sha = _read_immutable_handoff_request(handoff_dir)
    require(
        req["peer_id"] == cfg["peer_id"]
        and req["history_id"] == cfg["history_id"]
        and req["history_profile"] == cfg["history_profile"]
        and req["epoch"] == cfg["epoch"]
        and req["trust_sha256"] == cfg["trust_sha256"]
        and req["policy_digest"] == cfg["policy_digest"],
        "ERR_OP_PIN_MISMATCH",
        "handoff request scope disagrees with enrolled witness pins",
    )
    if custodian is not None:
        pid = cfg["peer_id"]
        require(
            pid in custodian_pin.peer_ids
            and custodian_pin.history_ids[pid] == cfg["history_id"]
            and custodian_pin.trust_sha256s[pid] == cfg["trust_sha256"]
            and custodian_pin.policy_digests[pid] == cfg["policy_digest"]
            and custodian_pin.witness_keys[pid] == cfg["witness_key"],
            "ERR_CUSTODY_SCOPE", "custodian pin disagrees with witness enrollment",
        )
        cust_head_pre = custodian.fresh_read(pid)

    prev_raw = None
    if previous_checkpoint is not None:
        prev_raw, prev_info = read_checked_file(
            previous_checkpoint, contract.MAX_CHECKPOINT_BYTES,
            allowed_modes=frozenset((0o400, 0o444, 0o600)), code="ERR_OP_HANDOFF",
        )
    trust_raw, _ = read_checked_file(witness_dir / "trust.cbor", contract.MAX_TRUST_BYTES, secret=True)
    scope, catalog, _, _, _ = contract.load_v46_trust_bytes(trust_raw, cfg["trust_sha256"])
    pub = bytes.fromhex(cfg["witness_key"])
    key = operator.load_key(witness_dir / "signer/witness.key", pub)
    # Hold BEGIN IMMEDIATE from admission through the original journal CAS.
    # A second local signer cannot validate against one prior and commit against another.
    try:
        with journal_transaction(witness_dir / "signer/witness.db") as db:
            saved = producer._snapshot(db)
            current = h.canonical(saved)["checkpoint"]
            count = current["count"]
            require(contract.is_strict_int(count, 0, h.MAX_EVENTS), "ERR_OP_STATE_CORRUPT")
            if custodian is not None:
                c_w = cust_head_pre["new_witness_head"]
                if count < c_w["count"]:
                    raise OperatorError(ERR_ROLLBACK, "witness journal behind custodian signed head")
                if count == c_w["count"] and current["head"].hex() != c_w["head"]:
                    raise OperatorError("ERR_CUSTODY_CONTINUITY", "witness journal conflicts with custodian signed head")
            if prev_raw is not None:
                require(count > 0 and prev_raw == encode_cbor(current)
                        and previous_digest == h.digest("checkpoint", current).hex(),
                        "ERR_OP_PRIOR_MISMATCH", "prior must equal the retained signed head")
            elif count > 0 and req["event_count"] > count:
                raise OperatorError("ERR_OP_PRIOR_REQUIRED", "current checkpoint and digest required")
            report, cp_raw = _verify_bundle_offline(
                verifier_bin=cfg["verifier_bin"], verifier_sha256=cfg["verifier_sha256"],
                trust_raw=trust_raw, trust_sha256=cfg["trust_sha256"],
                history_id=cfg["history_id"], bundle_raw=bundle_raw,
                previous_checkpoint=prev_raw, previous_digest=previous_digest,
            )
            require(report["checkpoint_digest"] == req["checkpoint_digest"]
                    and report["count"] == req["event_count"] and report["head"] == req["head"],
                    "ERR_OP_HANDOFF_MISMATCH")
            bundle = h.canonical(bundle_raw)
            witness.check_extension(saved, pub, scope, bundle["events"], catalog=catalog)
            if prev_raw is not None:
                raw, info = read_checked_file(previous_checkpoint, contract.MAX_CHECKPOINT_BYTES,
                                              allowed_modes=frozenset((0o400, 0o444, 0o600)))
                require(raw == prev_raw and _stat_identity(info) == _stat_identity(prev_info), "ERR_OP_PRIOR_MISMATCH")
            _recheck_immutable_handoff_request(handoff_dir, req_id, bun_id, bundle_raw, req_sha)
            sig_raw = witness.signed(key, h.canonical(cp_raw))
            if count == report["count"]:
                require(sig_raw == saved, "ERR_OP_HANDOFF_MISMATCH")
            else:
                producer._replace(db, saved, sig_raw)
    except (sqlite3.Error, h.PilotError) as exc:
        raise OperatorError(str(exc) if isinstance(exc, h.PilotError) else "ERR_OP_STATE_CORRUPT",
                            "witness transaction refused") from exc

    # Record signed head in the continuity custodian BEFORE releasing the
    # witness signature or handoff response. A custodian failure withholds output.
    if custodian is not None:
        pid = cfg["peer_id"]
        c_req_id = sha256_bytes(
            b"ailee-continuity-1/handoff-sign\x00"
            + encode_canonical_json({
                "run_id": custodian_pin.run_id,
                "peer_id": pid,
                "request_sha256": req_sha,
                "witness_sig_sha256": sha256_bytes(sig_raw).hex(),
            })
        ).hex()
        try:
            custodian.record_signed(
                {"peer_id": pid, "history_id": cfg["history_id"],
                 "policy_digest": cfg["policy_digest"], "witness_key": cfg["witness_key"]},
                sig_raw,
                bundle_raw=bundle_raw,
                request_id=c_req_id,
            )
        except OperatorError as exc:
            raise OperatorError(
                "ERR_OP_WITNESS_COMMITTED",
                f"signed head retained locally, custodian recording failed ({exc.code}); output withheld",
            ) from exc

    resp = {
        "version": HANDOFF_RESPONSE_VERSION,
        "peer_id": cfg["peer_id"],
        "generation": cfg["generation"],
        "history_id": cfg["history_id"],
        "history_profile": cfg["history_profile"],
        "epoch": cfg["epoch"],
        "trust_sha256": cfg["trust_sha256"],
        "policy_digest": cfg["policy_digest"],
        "witness_key": cfg["witness_key"],
        "bundle_sha256": req["bundle_sha256"],
        "checkpoint_digest": report["checkpoint_digest"],
        "checkpoint_sha256": sha256_bytes(cp_raw).hex(),
        "witness_sig_sha256": sha256_bytes(sig_raw).hex(),
        "event_count": report["count"],
        "head": report["head"],
        "replay_verified_before_sign": True,
        "witness_db_replay_performed": False,
        **BLOCKED_STATUS,
        "remote_signing": False,
        "local_execution_authorized": False,
        "operational_authority": False,
        "independence_proven": False,
    }
    # The v47 signature covers the checkpoint only. The separate offline
    # response binds both generations, exact request, bundle and replay claim.
    resp["request_sha256"] = req_sha
    resp["response_signature"] = key.sign(_RESPONSE_DOMAIN + encode_canonical_json(resp)).hex()
    try:
        _recheck_immutable_handoff_request(handoff_dir, req_id, bun_id, bundle_raw, req_sha)
        out_dir.mkdir(mode=0o700)
        atomic_write_new_mode(out_dir / "witness.sig", sig_raw, 0o400)
        atomic_write_new_mode(out_dir / "checkpoint.cbor", cp_raw, 0o400)
        atomic_write_new_mode(out_dir / "handoff-response.json", encode_canonical_json(resp), 0o400)
        sync_directory(out_dir)
        sync_directory(out_dir.parent)
        _recheck_immutable_handoff_request(handoff_dir, req_id, bun_id, bundle_raw, req_sha)
    except (OSError, OperatorError) as exc:
        raise OperatorError("ERR_OP_WITNESS_COMMITTED",
                            "signed head retained, publication uncertain, retry same request with fresh output") from exc
    return {
        "signed": True,
        "handoff_version": HANDOFF_RESPONSE_VERSION,
        "peer_id": cfg["peer_id"],
        "history_id": cfg["history_id"],
        "witness_key": cfg["witness_key"],
        "bundle_sha256": req["bundle_sha256"],
        "checkpoint_digest": report["checkpoint_digest"],
        "witness_sig_sha256": resp["witness_sig_sha256"],
        "event_count": report["count"],
        "head": report["head"],
        "replay_verified_before_sign": True,
        "witness_db_replay_performed": False,
        "remote_signing": False,
        **_base_epistemics(),
    }


def _response_snapshot(directory):
    check_private_dir(directory)
    parts = []
    for name, limit in (("handoff-response.json", MAX_HANDOFF_JSON_BYTES),
                        ("witness.sig", contract.MAX_WITNESS_BYTES),
                        ("checkpoint.cbor", contract.MAX_CHECKPOINT_BYTES)):
        data, info = read_checked_file(directory / name, limit, allowed_modes=frozenset((0o400,)), code="ERR_OP_HANDOFF")
        parts.append((data, _stat_identity(info)))
    return parts


@serialized
def verify_handoff_response(
    producer_dir: Path,
    *,
    handoff_dir: Path,
    response_dir: Path,
    expected_witness_key: str,
) -> dict[str, Any]:
    """Verify an immutable public witness response against the original request and pinned key."""
    require_non_root()
    _check_hex64_nonzero(expected_witness_key, "expected_witness_key")
    validate_component(producer_dir, expected_role="producer", check_binaries=False)
    cfg, _ = load_component_config(producer_dir, expected_role="producer")
    req, bundle_raw, req_id, bun_id, req_sha = _read_immutable_handoff_request(handoff_dir)
    require(
        req["peer_id"] == cfg["node_id"]
        and req["history_id"] == cfg["history_id"]
        and req["trust_sha256"] == cfg["trust_sha256"]
        and req["policy_digest"] == cfg["policy_digest"],
        "ERR_OP_PIN_MISMATCH",
        "handoff request disagrees with producer pins",
    )

    require(cfg["enabled"] is True, "ERR_OP_DISABLED")
    require(req["history_profile"] == cfg["history_profile"] and req["epoch"] == cfg["epoch"]
            and req["generation"] == cfg["generation"], "ERR_OP_PIN_MISMATCH")
    snapshot = _response_snapshot(response_dir)
    resp_raw, sig_raw, cp_raw = (part[0] for part in snapshot)
    resp = parse_strict_json(resp_raw, max_bytes=MAX_HANDOFF_JSON_BYTES, code="ERR_OP_HANDOFF")
    require(resp.keys() == _RESPONSE_FIELDS, "ERR_OP_HANDOFF", "invalid handoff response fields")
    require(contract.is_strict_int(resp["generation"], 1, MAX_GENERATION)
            and contract.is_strict_int(resp["event_count"], 1, h.MAX_EVENTS)
            and contract.is_strict_int(resp["epoch"], 1, 1), "ERR_OP_HANDOFF")
    require(resp["version"] == HANDOFF_RESPONSE_VERSION, "ERR_OP_HANDOFF", "unsupported handoff response version")
    require(
        resp["remote_signing"] is False
        and resp["local_execution_authorized"] is False
        and resp["operational_authority"] is False
        and resp["independence_proven"] is False
        and resp["replay_verified_before_sign"] is True
        and resp["witness_db_replay_performed"] is False
        and resp["external_rollback_protection"] == BLOCKED_STATUS["external_rollback_protection"]
        and resp["fencing"] == BLOCKED_STATUS["fencing"]
        and resp["recurring_sync"] == BLOCKED_STATUS["recurring_sync"],
        "ERR_OP_HANDOFF",
        "invalid response authority or blocked-phase flags",
    )
    require(resp["witness_key"] == expected_witness_key, "ERR_OP_PIN_MISMATCH", "response witness_key disagrees with independent pin")
    require(
        resp["peer_id"] == req["peer_id"]
        and resp["history_id"] == req["history_id"]
        and resp["history_profile"] == req["history_profile"]
        and resp["epoch"] == req["epoch"]
        and resp["trust_sha256"] == req["trust_sha256"]
        and resp["policy_digest"] == req["policy_digest"]
        and resp["bundle_sha256"] == req["bundle_sha256"]
        and resp["checkpoint_digest"] == req["checkpoint_digest"]
        and resp["event_count"] == req["event_count"]
        and resp["head"] == req["head"]
        and sha256_bytes(sig_raw).hex() == resp["witness_sig_sha256"]
        and sha256_bytes(cp_raw).hex() == resp["checkpoint_sha256"],
        "ERR_OP_HANDOFF_MISMATCH",
        "handoff response disagrees with request or artifact hashes",
    )

    # Validate signature cryptographically using trust.cbor and independently pinned witness key.
    trust_raw, _ = read_checked_file(producer_dir / "roles/trust.cbor", contract.MAX_TRUST_BYTES, secret=True)
    scope, _, _, _, policy_digest = contract.load_v46_trust_bytes(trust_raw, cfg["trust_sha256"])
    w_pub = bytes.fromhex(expected_witness_key)
    try:
        witness.check_key(scope, w_pub)
        signature = resp.pop("response_signature")
        require(contract.is_even_lower_hex(signature) and len(signature) == 128, "ERR_OP_SIGNATURE_INVALID")
        Ed25519PublicKey.from_public_bytes(w_pub).verify(bytes.fromhex(signature),
                                                        _RESPONSE_DOMAIN + encode_canonical_json(resp))
        require(resp["request_sha256"] == req_sha, "ERR_OP_HANDOFF_MISMATCH")
        cp_body, expected_cp_raw, expected_cp_digest = contract.make_checkpoint(
            scope.history_id, policy_digest, req["event_count"], bytes.fromhex(req["head"])
        )
        require(cp_raw == expected_cp_raw and expected_cp_digest.hex() == req["checkpoint_digest"], "ERR_OP_HANDOFF_MISMATCH", "checkpoint bytes mismatch")
        wit_doc = contract.parse_witness_envelope(sig_raw, cp_body)
        h.verify(w_pub, "witness", cp_body, wit_doc["signature"])
    except (contract.InterchangeError, h.PilotError, InvalidSignature) as exc:
        raise OperatorError("ERR_OP_SIGNATURE_INVALID", "witness signature verification failed") from exc

    report, replay_cp = _verify_bundle_offline(
        verifier_bin=cfg["verifier_bin"], verifier_sha256=cfg["verifier_sha256"],
        trust_raw=trust_raw, trust_sha256=cfg["trust_sha256"],
        history_id=cfg["history_id"], bundle_raw=bundle_raw,
    )
    require(replay_cp == cp_raw and report["checkpoint_digest"] == req["checkpoint_digest"]
            and report["head"] == req["head"] and report["count"] == req["event_count"],
            "ERR_OP_HANDOFF_MISMATCH")
    require(snapshot == _response_snapshot(response_dir), "ERR_OP_HANDOFF_MUTATED")
    _recheck_immutable_handoff_request(handoff_dir, req_id, bun_id, bundle_raw, req_sha)
    return {
        "response_valid": True,
        "peer_id": cfg["node_id"],
        "history_id": cfg["history_id"],
        "witness_key": expected_witness_key,
        "bundle_sha256": req["bundle_sha256"],
        "checkpoint_digest": req["checkpoint_digest"],
        "witness_sig_sha256": resp["witness_sig_sha256"],
        "event_count": req["event_count"],
        "head": req["head"],
        "network_calls": 0,
        **_base_epistemics(),
    }
