"""Phase 47B bidirectional A <-> B offline interchange & adversarial test suite."""

from __future__ import annotations

import concurrent.futures
import contextlib
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes

from pilots.execution_history import operator, producer, profile as h, witness as w_mod
from pilots.execution_history.tests.operator_support import DATA, cli as history_cli
from pilots.execution_history.tests.test_checkpoint_bitcoin import synthetic_anchor
from pilots.interchange import store
from pilots.interchange.contract import (
    MAX_PACKAGE_BYTES,
    InterchangeError,
    decode_strict_cbor,
    encode_strict_cbor,
    manifest_digest,
)
from pilots.interchange.exporter import export_package
from pilots.interchange.importer import import_package
from pilots.runtime_execution import auth_profile, catalog_operator, journal, profile as catalog

from pilots.interchange.tests.support import VERIFY, assert_no_generic_verified, run_interchange

HAS_API_DEPS = importlib.util.find_spec("fastapi") is not None and importlib.util.find_spec("uvicorn") is not None


class IndependentOperator:
    """One self-contained operator with separate keys, history DB, witness, and peer store."""

    def __init__(self, root: Path, name: str, history_id: str, *, catalog_mode: bool = True):
        self.name = name
        self.root = root / name
        self.root.mkdir(mode=0o700)
        self.history_id = history_id
        self.catalog_mode = catalog_mode
        self.roles = self.root / "roles"
        prov_mod = catalog_operator if catalog_mode else operator
        self.pin = prov_mod.provision(self.roles, history_id)["trust_sha256"]
        self.trust = self.roles / "trust.cbor"
        self.scope, self.pol_sig = prov_mod.load_trust(self.trust, self.pin)
        self.executor = producer.Executor(
            self.scope, operator.load_key(self.roles / "executor.key", self.scope.executor)
        )
        self.state = self.root / "local_state.db"
        if catalog_mode:
            journal.initialize(self.state, self.scope, self.executor, self.pol_sig)
        else:
            producer.initialize_store(self.state, history_id, self.executor, self.pol_sig)
        self.witness_dir = self.root / "witness"
        self.witness_key = history_cli(
            "witness", "init", "--directory", str(self.witness_dir), "--trust", str(self.trust), "--trust-sha256", self.pin
        )["witness_key"]
        self.peer_dir = self.root / "peer_store"
        run_interchange("init-recipient", "--directory", str(self.peer_dir))
        run_interchange(
            "register-local",
            "--directory",
            str(self.peer_dir),
            "--trust",
            str(self.trust),
            "--trust-sha256",
            self.pin,
        )
        self.runtime_profile = "catalog-v1" if catalog_mode else "single-add"
        self.keys = self.roles

    def execute_local(self, nonce_hex: str, data: bytes, module=catalog.ADD) -> bytes:
        if self.catalog_mode:
            grant = catalog_operator.issue(self.scope, self.roles / "issuer.key", nonce_hex, data, module.digest)
            return journal.dispatch(self.state, grant, self.executor)
        grant = operator.issue(self.scope, self.roles / "issuer.key", nonce_hex, data)
        return producer.dispatch(self.state, self.history_id, grant, self.executor)

    def witness_bundle(self, bundle_path: Path, out_name: str) -> Path:
        out = self.root / out_name
        history_cli(
            "witness",
            "sign",
            "--directory",
            str(self.witness_dir),
            "--trust",
            str(self.trust),
            "--trust-sha256",
            self.pin,
            "--witness-key",
            self.witness_key,
            "--bundle",
            str(bundle_path),
            "--out",
            str(out),
        )
        return out

    def pin_peer(self, peer: IndependentOperator, **kwargs) -> dict:
        args = [
            "pin-peer",
            "--directory",
            str(self.peer_dir),
            "--trust",
            str(peer.trust),
            "--trust-sha256",
            peer.pin,
            "--peer-label",
            peer.name,
        ]
        if kwargs.get("witness_key"):
            args.extend(["--witness-key", kwargs["witness_key"]])
        if kwargs.get("trusted_mainnet_tip"):
            args.extend(["--trusted-mainnet-tip", kwargs["trusted_mainnet_tip"]])
        if kwargs.get("minimum_confirmations") is not None:
            args.extend(["--minimum-confirmations", str(kwargs["minimum_confirmations"])])
        if kwargs.get("require_witness"):
            args.append("--require-witness")
        if kwargs.get("require_bitcoin"):
            args.append("--require-bitcoin")
        return run_interchange(*args, error=kwargs.get("error"))

    def export_from_state(self, out_name: str, *, witness_path: Path | None = None, bitcoin_anchor: Path | None = None) -> tuple[Path, dict]:
        out = self.root / out_name
        args = [
            "export",
            "--trust",
            str(self.trust),
            "--trust-sha256",
            self.pin,
            "--state",
            str(self.state),
            "--out",
            str(out),
        ]
        if witness_path is not None:
            args.extend(["--witness", str(witness_path), "--witness-key", self.witness_key])
        if bitcoin_anchor is not None:
            args.extend(["--bitcoin-anchor", str(bitcoin_anchor)])
        meta = run_interchange(*args)
        assert meta["secrets_exported"] is False and meta["pending_exported"] is False
        return out, meta

    def import_from(self, peer: IndependentOperator, package_path: Path, *, error: str | None = None, extra_args: list[str] | None = None) -> dict | None:
        args = [
            "import",
            "--directory",
            str(self.peer_dir),
            "--package",
            str(package_path),
            "--peer-trust-sha256",
            peer.pin,
            "--history-id",
            peer.history_id,
            "--verifier-bin",
            str(VERIFY),
        ]
        if extra_args:
            args.extend(extra_args)
        return run_interchange(*args, error=error)


def _assert_no_secrets_in_package(pkg_bytes: bytes, *ops: IndependentOperator) -> None:
    for op in ops:
        for key_name in ("root.key", "issuer.key", "executor.key"):
            raw_key = (op.roles / key_name).read_bytes()
            assert raw_key not in pkg_bytes
        wit_key = (op.witness_dir / "witness.key").read_bytes()
        assert wit_key not in pkg_bytes
        store_key = (op.peer_dir / "store.key").read_bytes()
        assert store_key not in pkg_bytes
        assert str(op.root).encode("utf-8") not in pkg_bytes


def test_bidirectional_catalog_and_single_add_with_restart_and_determinism(tmp_path: Path):
    op_a = IndependentOperator(tmp_path, "operator-a", "11" * 16, catalog_mode=True)
    op_b = IndependentOperator(tmp_path, "operator-b", "22" * 16, catalog_mode=True)

    # Disjoint local trust and role keys: pin each other out-of-band.
    op_a.pin_peer(op_b, witness_key=op_b.witness_key, require_witness=True)
    op_b.pin_peer(op_a, witness_key=op_a.witness_key, require_witness=True)

    # Snapshot local runtime state bytes right before importing peer histories.
    b_local_before = op_b.state.read_bytes()

    # Direction A -> B: A executes add then mul, witnesses, exports deterministically, B imports.
    a_bundle1 = op_a.root / "a1.cbor"
    a_bundle1.write_bytes(op_a.execute_local("aa" * 16, DATA, catalog.ADD))
    a_wit1 = op_a.witness_bundle(a_bundle1, "a1.sig")
    pkg_a1, meta_a1 = op_a.export_from_state("pkg_a1.cbor", witness_path=a_wit1)
    pkg_a1_dup, meta_a1_dup = op_a.export_from_state("pkg_a1_dup.cbor", witness_path=a_wit1)
    assert pkg_a1.read_bytes() == pkg_a1_dup.read_bytes()
    assert meta_a1["package_sha256"] == meta_a1_dup["package_sha256"]
    _assert_no_secrets_in_package(pkg_a1.read_bytes(), op_a, op_b)

    res_b1 = op_b.import_from(op_a, pkg_a1)
    assert res_b1["delivery"] == "new" and res_b1["state_updated"] is True
    assert res_b1["row_version"] == 1
    v_b1 = res_b1["verdict"]
    assert v_b1["authentication"] == "matched_pinned_peer_signatures"
    assert v_b1["authorization_scope"] == "remote_peer_history_only"
    assert v_b1["local_execution_authorized"] is False
    assert v_b1["trust_policy_modified"] is False
    assert v_b1["operational_authority"] is False
    assert v_b1["independence_proven"] is False
    assert v_b1["execution_verified"] is False
    assert v_b1["historical_execution_verified"] is False
    assert v_b1["history_complete"] is False
    assert v_b1["global_non_equivocation"] is False
    assert v_b1["omitted_suffix"] == "unknown"
    assert v_b1["unresolved_reservations"] == "unknown"
    assert v_b1["time_evidence"] == "missing"
    assert v_b1["retained_relation"] == "unpinned"
    assert v_b1["witness_verification"] == "pinned_signature_matched"
    assert v_b1["replay_verified"] is True and v_b1["replay_engine"] == "ailee-catalog-i32/1"
    assert v_b1["assertions"][0]["operation"] == "add"
    assert v_b1["assertions"][0]["replayed_output_hex"] == "2a000000"
    assert v_b1["peer_key_id_is_not_org_identity"] is True

    # Duplicate delivery after separate process invocation returns exact recorded verdict.
    res_b1_dup = op_b.import_from(op_a, pkg_a1)
    assert res_b1_dup["delivery"] == "duplicate"
    assert res_b1_dup["observed_retained_relation"] == "equal"
    assert res_b1_dup["state_updated"] is False
    assert res_b1_dup["row_version"] == 1
    assert res_b1_dup["verdict"] == v_b1
    assert res_b1_dup["decision_sha256"] == res_b1["decision_sha256"]

    # Extend A -> B with mul; check event inclusion on event 1.
    a_bundle2 = op_a.root / "a2.cbor"
    a_bundle2.write_bytes(op_a.execute_local("ab" * 16, DATA, catalog.MUL))
    a_wit2 = op_a.witness_bundle(a_bundle2, "a2.sig")
    pkg_a2, _ = op_a.export_from_state("pkg_a2.cbor", witness_path=a_wit2)
    ev1 = v_b1["assertions"][0]["event_digest"]
    res_b2 = op_b.import_from(op_a, pkg_a2, extra_args=["--event-index", "1", "--event-digest", ev1])
    assert res_b2["row_version"] == 2
    assert res_b2["verdict"]["retained_relation"] == "extension"
    assert res_b2["verdict"]["complete_through_retained_head"] is True
    assert res_b2["verdict"]["event_inclusion"] == "matched"
    assert [a["operation"] for a in res_b2["verdict"]["assertions"]] == ["add", "mul"]
    assert [a["replayed_output_hex"] for a in res_b2["verdict"]["assertions"]] == ["2a000000", "a9010000"]

    # Rollback and wrong inclusion fail closed; inspect reflects retained count 2.
    op_b.import_from(op_a, pkg_a1, error="ERR_HISTORY_ROLLBACK")
    op_b.import_from(op_a, pkg_a2, error="ERR_HISTORY_INCLUSION", extra_args=["--event-index", "1", "--event-digest", "0" * 64])
    insp = run_interchange(
        "inspect", "--directory", str(op_b.peer_dir), "--peer-trust-sha256", op_a.pin, "--history-id", op_a.history_id
    )
    assert insp["retained_count"] == 2 and insp["local_execution_authorized"] is False
    assert op_b.state.read_bytes() == b_local_before

    # Reverse direction B -> A: B executes its own mul then add, exports, A imports.
    b_bundle1 = op_b.root / "b1.cbor"
    b_bundle1.write_bytes(op_b.execute_local("ba" * 16, bytes.fromhex("0600000007000000"), catalog.MUL))
    b_wit1 = op_b.witness_bundle(b_bundle1, "b1.sig")
    pkg_b1, _ = op_b.export_from_state("pkg_b1.cbor", witness_path=b_wit1)
    _assert_no_secrets_in_package(pkg_b1.read_bytes(), op_a, op_b)

    res_a1 = op_a.import_from(op_b, pkg_b1)
    assert res_a1["verdict"]["assertions"][0]["operation"] == "mul"
    assert res_a1["verdict"]["assertions"][0]["replayed_output_hex"] == "2a000000"
    assert res_a1["verdict"]["witness_verification"] == "pinned_signature_matched"

    b_bundle2 = op_b.root / "b2.cbor"
    b_bundle2.write_bytes(op_b.execute_local("bb" * 16, bytes.fromhex("ffffffff01000000"), catalog.ADD))
    b_wit2 = op_b.witness_bundle(b_bundle2, "b2.sig")
    pkg_b2, _ = op_b.export_from_state("pkg_b2.cbor", witness_path=b_wit2)
    a_local_before_import = op_a.state.read_bytes()
    res_a2 = op_a.import_from(op_b, pkg_b2)
    assert res_a2["verdict"]["retained_relation"] == "extension"
    assert [a["replayed_output_hex"] for a in res_a2["verdict"]["assertions"]] == ["2a000000", "00000000"]
    op_a.import_from(op_b, pkg_b1, error="ERR_HISTORY_ROLLBACK")
    assert op_a.state.read_bytes() == a_local_before_import

    # Also test single-add A -> B with matching history_id (disjoint trusts & keys remain isolated).
    s_a = IndependentOperator(tmp_path, "single-a", "33" * 16, catalog_mode=False)
    s_b = IndependentOperator(tmp_path, "single-b", "33" * 16, catalog_mode=False)
    s_a.pin_peer(s_b)
    s_b.pin_peer(s_a)
    s_a.execute_local("11" * 16, DATA)
    s_b.execute_local("22" * 16, bytes.fromhex("0300000004000000"))
    sp_a, _ = s_a.export_from_state("sp_a.cbor")
    sp_b, _ = s_b.export_from_state("sp_b.cbor")
    sr_b = s_b.import_from(s_a, sp_a)
    sr_a = s_a.import_from(s_b, sp_b)
    assert sr_b["verdict"]["replay_engine"] == sr_a["verdict"]["replay_engine"] == "ailee-wasm-i32/1"
    assert sr_b["verdict"]["assertions"][0]["replayed_output_hex"] == "2a000000"
    assert sr_a["verdict"]["assertions"][0]["replayed_output_hex"] == "07000000"


def test_export_during_unresolved_hold_never_leaks_pending_grant(tmp_path: Path):
    op_a = IndependentOperator(tmp_path, "hold-a", "41" * 16, catalog_mode=True)
    op_b = IndependentOperator(tmp_path, "hold-b", "42" * 16, catalog_mode=True)
    op_b.pin_peer(op_a)
    op_a.execute_local("11" * 16, DATA, catalog.ADD)
    secret_input = bytes.fromhex("deedbeefcafebabe")
    pending_grant = catalog_operator.issue(op_a.scope, op_a.roles / "issuer.key", "99" * 16, secret_input, catalog.MUL.digest)
    # Trigger a post-reservation hold by hiding node from PATH.
    old_path = os.environ.get("PATH", "")
    os.environ["PATH"] = ""
    try:
        with pytest.raises(h.PilotError, match="ENGINE_UNAVAILABLE"):
            journal.dispatch(op_a.state, pending_grant, op_a.executor)
    finally:
        os.environ["PATH"] = old_path
    pkg, meta = op_a.export_from_state("held_export.cbor")
    assert meta["local_reservation_state"] == "unresolved_hold"
    assert meta["pending_exported"] is False
    raw = pkg.read_bytes()
    assert secret_input not in raw and pending_grant not in raw
    res = op_b.import_from(op_a, pkg)
    assert res["verdict"]["count"] == 1
    assert res["verdict"]["unresolved_reservations"] == "unknown"


def test_adversarial_authority_profile_epoch_witness_anchor_and_conflicts(tmp_path: Path):
    op_a = IndependentOperator(tmp_path, "adv-a", "51" * 16, catalog_mode=True)
    op_b = IndependentOperator(tmp_path, "adv-b", "52" * 16, catalog_mode=True)
    evil = IndependentOperator(tmp_path, "evil", "51" * 16, catalog_mode=True)
    single_a = IndependentOperator(tmp_path, "single-x", "51" * 16, catalog_mode=False)

    # Pin replacement, local key overlap, and invalid witness role keys refused.
    op_b.pin_peer(op_a, witness_key=op_a.witness_key, require_witness=True)
    op_b.pin_peer(op_a, error="ERR_INTERCHANGE_PIN_EXISTS")
    run_interchange(
        "pin-peer",
        "--directory",
        str(op_b.peer_dir),
        "--trust",
        str(op_b.trust),
        "--trust-sha256",
        op_b.pin,
        error="ERR_INTERCHANGE_LOCAL_KEY_OVERLAP",
    )
    bad_role_dir = tmp_path / "bad-role"
    run_interchange("init-recipient", "--directory", str(bad_role_dir))
    for role_pub in (op_a.scope.root, op_a.scope.issuer, op_a.scope.executor, h.ROOT, h.ISSUER, h.EXECUTOR):
        run_interchange(
            "pin-peer",
            "--directory",
            str(bad_role_dir),
            "--trust",
            str(op_a.trust),
            "--trust-sha256",
            op_a.pin,
            "--witness-key",
            role_pub.hex(),
            error="ERR_INTERCHANGE_ROLE_OVERLAP",
        )
    # require_witness without witness_key and require_bitcoin without tip refused.
    run_interchange(
        "pin-peer", "--directory", str(bad_role_dir), "--trust", str(op_a.trust), "--trust-sha256", op_a.pin, "--require-witness", error="ERR_INTERCHANGE_WITNESS_PIN_MISSING"
    )
    run_interchange(
        "pin-peer", "--directory", str(bad_role_dir), "--trust", str(op_a.trust), "--trust-sha256", op_a.pin, "--require-bitcoin", error="ERR_INTERCHANGE_BITCOIN_TIP_MISSING"
    )

    # Export A bundle with and without witness.
    a_b1 = op_a.root / "a1.cbor"
    a_b1.write_bytes(op_a.execute_local("11" * 16, DATA, catalog.ADD))
    a_w1 = op_a.witness_bundle(a_b1, "a1.sig")
    pkg_wit, _ = op_a.export_from_state("pkg_wit.cbor", witness_path=a_w1)
    pkg_nowit, _ = op_a.export_from_state("pkg_nowit.cbor")

    # Missing required witness refused.
    op_b.import_from(op_a, pkg_nowit, error="ERR_INTERCHANGE_WITNESS_REQUIRED")

    # Unknown peer & trust substitution refused.
    evil.execute_local("11" * 16, DATA, catalog.ADD)
    pkg_evil, _ = evil.export_from_state("pkg_evil.cbor")
    op_b.import_from(evil, pkg_evil, error="ERR_INTERCHANGE_UNKNOWN_PEER")
    op_b.import_from(op_a, pkg_evil, error="ERR_INTERCHANGE_TRUST_MISMATCH")

    # Cross-profile mismatch (single-add presented against catalog-v1 pin) refused.
    single_a.execute_local("11" * 16, DATA)
    pkg_single, _ = single_a.export_from_state("pkg_single.cbor")
    mut = decode_strict_cbor(pkg_single.read_bytes(), max_bytes=MAX_PACKAGE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=32)
    mut["manifest"]["declared_trust_sha256"] = bytes.fromhex(op_a.pin)
    mut["manifest_digest"] = manifest_digest(mut["manifest"])
    cross_pkg = tmp_path / "cross.cbor"
    cross_pkg.write_bytes(encode_strict_cbor(mut, max_bytes=MAX_PACKAGE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=32))
    op_b.import_from(op_a, cross_pkg, error="ERR_INTERCHANGE_PROFILE_MISMATCH")

    # Epoch mismatch refused.
    mut_ep = decode_strict_cbor(pkg_wit.read_bytes(), max_bytes=MAX_PACKAGE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=32)
    mut_ep["manifest"]["epoch"] = 2
    mut_ep["manifest_digest"] = manifest_digest(mut_ep["manifest"])
    ep_pkg = tmp_path / "bad_epoch.cbor"
    ep_pkg.write_bytes(encode_strict_cbor(mut_ep, max_bytes=MAX_PACKAGE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=32))
    op_b.import_from(op_a, ep_pkg, error="ERR_INTERCHANGE_EPOCH_MISMATCH")

    # Wrong witness signature refused under pinned witness key, and never trusted when unpinned.
    wrong_wit_dir = op_b.root / "wrong-wit"
    wrong_wit_key = history_cli(
        "witness", "init", "--directory", str(wrong_wit_dir), "--trust", str(op_a.trust), "--trust-sha256", op_a.pin
    )["witness_key"]
    wrong_sig = op_b.root / "wrong.sig"
    history_cli(
        "witness", "sign", "--directory", str(wrong_wit_dir), "--trust", str(op_a.trust), "--trust-sha256", op_a.pin,
        "--witness-key", wrong_wit_key, "--bundle", str(a_b1), "--out", str(wrong_sig)
    )
    run_interchange(
        "export", "--trust", str(op_a.trust), "--trust-sha256", op_a.pin,
        "--state", str(op_a.state), "--witness", str(wrong_sig),
        "--witness-key", op_a.witness_key, "--out", str(op_a.root / "bad_export.cbor"),
        error="ERR_INTERCHANGE_WITNESS_INVALID",
    )
    assert not (op_a.root / "bad_export.cbor").exists()
    # Package built by an untrusted relay carrying wrong witness signature is rejected by pinned recipient.
    pkg_wrong_wit = op_a.root / "pkg_wrong_wit.cbor"
    export_package(trust_path=op_a.trust, trust_sha256=op_a.pin, bundle_path=a_b1, witness_path=wrong_sig, out_path=pkg_wrong_wit)
    op_b.import_from(op_a, pkg_wrong_wit, error="ERR_SIGNATURE_INVALID")

    unpinned_rec = tmp_path / "unpinned-rec"
    run_interchange("init-recipient", "--directory", str(unpinned_rec))
    run_interchange("pin-peer", "--directory", str(unpinned_rec), "--trust", str(op_a.trust), "--trust-sha256", op_a.pin)
    res_unpinned = run_interchange(
        "import", "--directory", str(unpinned_rec), "--package", str(pkg_wrong_wit),
        "--peer-trust-sha256", op_a.pin, "--history-id", op_a.history_id, "--verifier-bin", str(VERIFY)
    )
    assert res_unpinned["verdict"]["witness_verification"] == "unpinned_evidence_not_trusted"
    # Stripped witness conflicting with accepted witnessed package at the same head -> ERR_INTERCHANGE_CONFLICT.
    run_interchange(
        "import", "--directory", str(unpinned_rec), "--package", str(pkg_nowit),
        "--peer-trust-sha256", op_a.pin, "--history-id", op_a.history_id, "--verifier-bin", str(VERIFY),
        error="ERR_INTERCHANGE_CONFLICT",
    )

    # Valid fork at event 1 & same-nonce different-module fork at event 2 rejected.
    op_b.import_from(op_a, pkg_wit)
    fork_db = op_a.root / "fork1.db"
    journal.initialize(fork_db, op_a.scope, op_a.executor, op_a.pol_sig)
    fork_grant = catalog_operator.issue(op_a.scope, op_a.roles / "issuer.key", "11" * 16, bytes(8), catalog.ADD.digest)
    fork1_raw = journal.dispatch(fork_db, fork_grant, op_a.executor)
    fork1_bundle = op_a.root / "fork1.cbor"
    fork1_bundle.write_bytes(fork1_raw)
    fork1_pkg_path = op_a.root / "fork1_pkg.cbor"
    fork1_wit = w_mod.signed(
        operator.load_key(op_a.witness_dir / "witness.key", bytes.fromhex(op_a.witness_key)),
        w_mod.checkpoint(op_a.scope, 1, h.canonical(fork1_raw)["head"], catalog=True),
    )
    fork1_wit_path = op_a.root / "fork1.sig"
    fork1_wit_path.write_bytes(fork1_wit)
    export_package(
        trust_path=op_a.trust, trust_sha256=op_a.pin, bundle_path=fork1_bundle, witness_path=fork1_wit_path, out_path=fork1_pkg_path
    )
    op_b.import_from(op_a, fork1_pkg_path, error="ERR_HISTORY_FORK")

    # Extend legitimately to event 2 (MUL), then try valid fork at event 2 (ADD same nonce).
    a_b2 = op_a.root / "a2.cbor"
    a_b2.write_bytes(op_a.execute_local("22" * 16, DATA, catalog.MUL))
    a_w2 = op_a.witness_bundle(a_b2, "a2.sig")
    pkg_a2, _ = op_a.export_from_state("pkg_a2.cbor", witness_path=a_w2)
    op_b.import_from(op_a, pkg_a2)

    # Stale witness (count=1 sig paired with count=2 bundle) is rejected at export and parse.
    run_interchange(
        "export", "--trust", str(op_a.trust), "--trust-sha256", op_a.pin,
        "--bundle", str(a_b2), "--witness", str(a_w1), "--out", str(op_a.root / "stale_wit_pkg.cbor"),
        error="ERR_INTERCHANGE_WITNESS_INVALID",
    )

    fork2_db = op_a.root / "fork2.db"
    journal.initialize(fork2_db, op_a.scope, op_a.executor, op_a.pol_sig)
    journal.dispatch(fork2_db, catalog_operator.issue(op_a.scope, op_a.roles / "issuer.key", "11" * 16, DATA, catalog.ADD.digest), op_a.executor)
    fork2_raw = journal.dispatch(fork2_db, catalog_operator.issue(op_a.scope, op_a.roles / "issuer.key", "22" * 16, DATA, catalog.ADD.digest), op_a.executor)
    fork2_bundle = op_a.root / "fork2.cbor"
    fork2_bundle.write_bytes(fork2_raw)
    fork2_wit_path = op_a.root / "fork2.sig"
    fork2_wit_path.write_bytes(
        w_mod.signed(
            operator.load_key(op_a.witness_dir / "witness.key", bytes.fromhex(op_a.witness_key)),
            w_mod.checkpoint(op_a.scope, 2, h.canonical(fork2_raw)["head"], catalog=True),
        )
    )
    fork2_pkg = op_a.root / "fork2_pkg.cbor"
    export_package(trust_path=op_a.trust, trust_sha256=op_a.pin, bundle_path=fork2_bundle, witness_path=fork2_wit_path, out_path=fork2_pkg)
    op_b.import_from(op_a, fork2_pkg, error="ERR_HISTORY_FORK")

    # Optional Bitcoin anchor: unpinned tip reports unpinned_tip_not_verified; pinned tip rejects synthetic PoW.
    cp_digest = h.digest("checkpoint", w_mod.checkpoint(op_a.scope, 1, h.canonical(a_b1.read_bytes())["head"], catalog=True)).hex()
    anchor_obj, tip = synthetic_anchor(cp_digest)
    anchor_path = op_a.root / "anchor.json"
    anchor_path.write_text(json.dumps(anchor_obj), encoding="utf-8")
    pkg_anc_path = op_a.root / "pkg_anc.cbor"
    export_package(trust_path=op_a.trust, trust_sha256=op_a.pin, bundle_path=a_b1, bitcoin_anchor_path=anchor_path, out_path=pkg_anc_path)

    rec_unpinned_btc = tmp_path / "rec-unpinned-btc"
    run_interchange("init-recipient", "--directory", str(rec_unpinned_btc))
    run_interchange("pin-peer", "--directory", str(rec_unpinned_btc), "--trust", str(op_a.trust), "--trust-sha256", op_a.pin)
    res_unpinned_btc = run_interchange(
        "import", "--directory", str(rec_unpinned_btc), "--package", str(pkg_anc_path),
        "--peer-trust-sha256", op_a.pin, "--history-id", op_a.history_id, "--verifier-bin", str(VERIFY)
    )
    assert res_unpinned_btc["verdict"]["bitcoin_inclusion"] == "unpinned_tip_not_verified"

    rec_pinned_btc = tmp_path / "rec-pinned-btc"
    run_interchange("init-recipient", "--directory", str(rec_pinned_btc))
    run_interchange(
        "pin-peer", "--directory", str(rec_pinned_btc), "--trust", str(op_a.trust), "--trust-sha256", op_a.pin,
        "--trusted-mainnet-tip", tip, "--require-bitcoin"
    )
    run_interchange(
        "import", "--directory", str(rec_pinned_btc), "--package", str(pkg_anc_path),
        "--peer-trust-sha256", op_a.pin, "--history-id", op_a.history_id, "--verifier-bin", str(VERIFY),
        error="ERR_BTC_TRUST",
    )
    run_interchange(
        "import", "--directory", str(rec_pinned_btc), "--package", str(pkg_nowit),
        "--peer-trust-sha256", op_a.pin, "--history-id", op_a.history_id, "--verifier-bin", str(VERIFY),
        error="ERR_INTERCHANGE_BITCOIN_REQUIRED",
    )


def test_corrupt_store_symlinks_permissions_and_verifier_path_guards(tmp_path: Path):
    op_a = IndependentOperator(tmp_path, "sec-a", "61" * 16, catalog_mode=True)
    op_b = IndependentOperator(tmp_path, "sec-b", "62" * 16, catalog_mode=True)
    op_b.pin_peer(op_a)
    op_a.execute_local("11" * 16, DATA, catalog.ADD)
    pkg, _ = op_a.export_from_state("pkg.cbor")

    # Verifier path guards: missing env, relative path, symlink, non-executable
    clean_env = {k: v for k, v in os.environ.items() if k != "AILEE_VERIFY_BIN"}
    run_interchange(
        "import", "--directory", str(op_b.peer_dir), "--package", str(pkg),
        "--peer-trust-sha256", op_a.pin, "--history-id", op_a.history_id,
        env=clean_env, error="ERR_INTERCHANGE_VERIFIER_BIN",
    )
    run_interchange(
        "import", "--directory", str(op_b.peer_dir), "--package", str(pkg),
        "--peer-trust-sha256", op_a.pin, "--history-id", op_a.history_id,
        "--verifier-bin", "relative/ailee-verify", error="ERR_INTERCHANGE_VERIFIER_BIN",
    )
    vlink = tmp_path / "verify-link"
    vlink.symlink_to(VERIFY)
    run_interchange(
        "import", "--directory", str(op_b.peer_dir), "--package", str(pkg),
        "--peer-trust-sha256", op_a.pin, "--history-id", op_a.history_id,
        "--verifier-bin", str(vlink), error="ERR_INTERCHANGE_VERIFIER_BIN",
    )
    pkg_link = tmp_path / "pkg-link.cbor"
    pkg_link.symlink_to(pkg)
    op_b.import_from(op_a, pkg_link, error="ERR_INTERCHANGE_FILE")

    # Tampering peer_state signature, row deletion, unsafe mode, and missing store fail closed.
    op_b.import_from(op_a, pkg)
    db = op_b.peer_dir / "peer_store.db"
    backup = db.read_bytes()
    with contextlib.closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("UPDATE peer_states SET signature=?", (bytes(64),))
    op_b.import_from(op_a, pkg, error="ERR_INTERCHANGE_STATE_CORRUPT")

    db.write_bytes(backup)
    with contextlib.closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("DELETE FROM peer_states")
    op_b.import_from(op_a, pkg, error="ERR_INTERCHANGE_STATE_CORRUPT")

    db.write_bytes(backup)
    db.chmod(0o644)
    op_b.import_from(op_a, pkg, error="ERR_INTERCHANGE_STATE_CORRUPT")
    db.chmod(0o600)

    store_key = op_b.peer_dir / "store.key"
    store_key.chmod(0o644)
    op_b.import_from(op_a, pkg, error="ERR_INTERCHANGE_STATE_CORRUPT")
    store_key.chmod(0o600)

    saved_db = tmp_path / "saved.db"
    db.rename(saved_db)
    op_b.import_from(op_a, pkg, error="ERR_INTERCHANGE_STATE_MISSING")
    assert not db.exists()
    saved_db.rename(db)
    assert op_b.import_from(op_a, pkg)["delivery"] == "duplicate"

    # Cross-peer row swap, extra un-enrolled row, tampered meta, and wrong store.key fail closed.
    op_c = IndependentOperator(tmp_path, "sec-c", "63" * 16, catalog_mode=True)
    op_b.pin_peer(op_c)
    op_c.execute_local("33" * 16, DATA, catalog.MUL)
    pkg_c, _ = op_c.export_from_state("pkg_c.cbor")
    op_b.import_from(op_c, pkg_c)
    backup2 = db.read_bytes()
    with contextlib.closing(sqlite3.connect(db)) as conn, conn:
        rows = conn.execute("SELECT pin_key, row_version, snapshot, signature FROM peer_states ORDER BY pin_key").fetchall()
        assert len(rows) == 2
        conn.execute(
            "UPDATE peer_states SET row_version=?, snapshot=?, signature=? WHERE pin_key=?",
            (rows[1][1], rows[1][2], rows[1][3], rows[0][0]),
        )
    op_b.import_from(op_a, pkg, error="ERR_INTERCHANGE_STATE_CORRUPT")

    db.write_bytes(backup2)
    with contextlib.closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("INSERT INTO peer_pins VALUES ('rogue:pin:key', ?, ?)", (b"\xa0", bytes(64)))
    op_b.import_from(op_a, pkg, error="ERR_INTERCHANGE_STATE_CORRUPT")

    db.write_bytes(backup2)
    with contextlib.closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("UPDATE store_meta SET signature=?", (bytes(64),))
    op_b.import_from(op_a, pkg, error="ERR_INTERCHANGE_STATE_CORRUPT")

    db.write_bytes(backup2)
    orig_store_key = store_key.read_bytes()
    store_key.write_bytes(bytes([0x42]) * 32)
    op_b.import_from(op_a, pkg, error="ERR_INTERCHANGE_STATE_CORRUPT")
    store_key.write_bytes(orig_store_key)
    store_key.chmod(0o600)

    # Empty state export, control-char peer_label, and cross-profile state export fail closed.
    empty_op = IndependentOperator(tmp_path, "empty-a", "64" * 16, catalog_mode=True)
    run_interchange(
        "export", "--trust", str(empty_op.trust), "--trust-sha256", empty_op.pin,
        "--state", str(empty_op.state), "--out", str(tmp_path / "empty.cbor"),
        error="ERR_INTERCHANGE_EMPTY_HISTORY",
    )
    assert not (tmp_path / "empty.cbor").exists()
    run_interchange(
        "pin-peer", "--directory", str(op_b.peer_dir), "--trust", str(empty_op.trust),
        "--trust-sha256", empty_op.pin, "--peer-label", "bad\nlabel",
        error="ERR_INTERCHANGE_FIELDS",
    )
    single_op = IndependentOperator(tmp_path, "mismatch-s", "64" * 16, catalog_mode=False)
    run_interchange(
        "export", "--trust", str(single_op.trust), "--trust-sha256", single_op.pin,
        "--state", str(empty_op.state), "--out", str(tmp_path / "wrong-state.cbor"),
        error="ERR_INTERCHANGE_STATE_CORRUPT",
    )


def test_concurrent_imports_duplicates_extensions_conflicts_and_multiprocess_fork_race(tmp_path: Path):
    op_a = IndependentOperator(tmp_path, "conc-a", "71" * 16, catalog_mode=True)
    op_b = IndependentOperator(tmp_path, "conc-b", "72" * 16, catalog_mode=True)
    op_b.pin_peer(op_a)

    raw1 = op_a.execute_local("11" * 16, DATA, catalog.ADD)
    pkg1, _ = op_a.export_from_state("pkg1.cbor")
    raw2 = op_a.execute_local("22" * 16, DATA, catalog.MUL)
    pkg2, _ = op_a.export_from_state("pkg2.cbor")

    # 1) Concurrent identical duplicate imports converge cleanly to row_version=1.
    def do_import(directory: Path, pkg_path: Path):
        return import_package(
            directory=directory, package_path=pkg_path, peer_trust_sha256=op_a.pin, history_id=op_a.history_id, verifier_bin=VERIFY
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = [f.result() for f in [pool.submit(do_import, op_b.peer_dir, pkg1) for _ in range(4)]]
    assert sum(1 for r in results if r["delivery"] == "new") == 1
    assert sum(1 for r in results if r["delivery"] == "duplicate") == 3
    assert len({r["decision_sha256"] for r in results}) == 1
    assert store.inspect_peer(op_b.peer_dir, op_a.pin, op_a.history_id)["row_version"] == 1

    # 2) Concurrent fork race using separate OS processes on a fresh store.
    fork_rec = tmp_path / "fork-rec"
    run_interchange("init-recipient", "--directory", str(fork_rec))
    run_interchange("pin-peer", "--directory", str(fork_rec), "--trust", str(op_a.trust), "--trust-sha256", op_a.pin)
    fork_db = op_a.root / "alt.db"
    journal.initialize(fork_db, op_a.scope, op_a.executor, op_a.pol_sig)
    alt_raw = journal.dispatch(fork_db, catalog_operator.issue(op_a.scope, op_a.roles / "issuer.key", "11" * 16, bytes(8), catalog.MUL.digest), op_a.executor)
    alt_bundle = op_a.root / "alt.cbor"
    alt_bundle.write_bytes(alt_raw)
    alt_pkg = op_a.root / "alt_pkg.cbor"
    export_package(trust_path=op_a.trust, trust_sha256=op_a.pin, bundle_path=alt_bundle, out_path=alt_pkg)

    cmd_base = [
        sys.executable, "-B", "-m", "pilots.interchange", "import",
        "--directory", str(fork_rec), "--peer-trust-sha256", op_a.pin,
        "--history-id", op_a.history_id, "--verifier-bin", str(VERIFY),
    ]
    p1 = subprocess.Popen([*cmd_base, "--package", str(pkg1)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p2 = subprocess.Popen([*cmd_base, "--package", str(alt_pkg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out1, err1 = p1.communicate(timeout=20)
    out2, err2 = p2.communicate(timeout=20)
    statuses = sorted([(p1.returncode, out1, err1), (p2.returncode, out2, err2)], key=lambda x: x[0])
    assert statuses[0][0] == 0 and statuses[1][0] == 1
    loser_err = json.loads(statuses[1][2].decode("utf-8"))["error"]
    assert loser_err in ("ERR_HISTORY_FORK", "ERR_INTERCHANGE_CONCURRENT_CONFLICT")
    assert store.inspect_peer(fork_rec, op_a.pin, op_a.history_id)["row_version"] == 1

    # 3) Concurrent prefix + extension race never regresses past count=2.
    ext_rec = tmp_path / "ext-rec"
    run_interchange("init-recipient", "--directory", str(ext_rec))
    run_interchange("pin-peer", "--directory", str(ext_rec), "--trust", str(op_a.trust), "--trust-sha256", op_a.pin)
    p_a = subprocess.Popen([*cmd_base[:6], str(ext_rec), *cmd_base[7:], "--package", str(pkg1)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p_b = subprocess.Popen([*cmd_base[:6], str(ext_rec), *cmd_base[7:], "--package", str(pkg2)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    _, err_a = p_a.communicate(timeout=20)
    _, err_b = p_b.communicate(timeout=20)
    assert p_b.returncode == 0, err_b
    if p_a.returncode != 0:
        assert json.loads(err_a.decode("utf-8"))["error"] in ("ERR_HISTORY_ROLLBACK", "ERR_INTERCHANGE_CONCURRENT_CONFLICT")
    assert store.inspect_peer(ext_rec, op_a.pin, op_a.history_id)["retained_count"] == 2
    # 4) Concurrent same-head conflict race (witnessed vs unwitnessed): exactly one wins.
    raw1_path = op_a.root / "raw1.cbor"
    raw1_path.write_bytes(raw1)
    wit1_path = op_a.witness_bundle(raw1_path, "raw1.sig")
    pkg1_wit = op_a.root / "pkg1_wit.cbor"
    export_package(trust_path=op_a.trust, trust_sha256=op_a.pin, bundle_path=raw1_path, witness_path=wit1_path, out_path=pkg1_wit)
    conf_rec = tmp_path / "conf-rec"
    run_interchange("init-recipient", "--directory", str(conf_rec))
    run_interchange("pin-peer", "--directory", str(conf_rec), "--trust", str(op_a.trust), "--trust-sha256", op_a.pin)
    c1 = subprocess.Popen([*cmd_base[:6], str(conf_rec), *cmd_base[7:], "--package", str(pkg1)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    c2 = subprocess.Popen([*cmd_base[:6], str(conf_rec), *cmd_base[7:], "--package", str(pkg1_wit)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    co1, ce1 = c1.communicate(timeout=20)
    co2, ce2 = c2.communicate(timeout=20)
    cstat = sorted([(c1.returncode, co1, ce1), (c2.returncode, co2, ce2)], key=lambda x: x[0])
    assert cstat[0][0] == 0 and cstat[1][0] == 1
    assert json.loads(cstat[1][2].decode("utf-8"))["error"] in ("ERR_INTERCHANGE_CONFLICT", "ERR_INTERCHANGE_CONCURRENT_CONFLICT")
    assert store.inspect_peer(conf_rec, op_a.pin, op_a.history_id)["row_version"] == 1

    assert h.canonical(raw1)["events"][0]["receipt"]["sequence"] == 1
    assert len(h.canonical(raw2)["events"]) == 2


def test_interrupted_persistence_before_and_after_commit(tmp_path: Path, monkeypatch):
    op_a = IndependentOperator(tmp_path, "crash-a", "81" * 16, catalog_mode=True)
    op_b = IndependentOperator(tmp_path, "crash-b", "82" * 16, catalog_mode=True)
    op_b.pin_peer(op_a)
    op_a.execute_local("11" * 16, DATA, catalog.ADD)
    pkg1, _ = op_a.export_from_state("pkg1.cbor")

    # Failure before commit leaves store at row_version=0; retry commits cleanly.
    real_replace = store._replace_state

    def crash_before_commit(*args, **kwargs):
        raise OSError("simulated crash before commit")

    monkeypatch.setattr(store, "_replace_state", crash_before_commit)
    with pytest.raises(OSError, match="simulated crash before commit"):
        import_package(
            directory=op_b.peer_dir, package_path=pkg1, peer_trust_sha256=op_a.pin, history_id=op_a.history_id, verifier_bin=VERIFY
        )
    monkeypatch.setattr(store, "_replace_state", real_replace)
    assert store.inspect_peer(op_b.peer_dir, op_a.pin, op_a.history_id)["row_version"] == 0

    # Failure right after commit persists state; retry returns exact recorded verdict as duplicate.
    from pilots.interchange import importer as imp_mod

    real_cas = imp_mod.cas_advance_peer_state

    def crash_after_commit(*args, **kwargs):
        committed, ver = real_cas(*args, **kwargs)
        assert committed is True
        raise RuntimeError("simulated crash after commit")

    monkeypatch.setattr(imp_mod, "cas_advance_peer_state", crash_after_commit)
    with pytest.raises(RuntimeError, match="simulated crash after commit"):
        import_package(
            directory=op_b.peer_dir, package_path=pkg1, peer_trust_sha256=op_a.pin, history_id=op_a.history_id, verifier_bin=VERIFY
        )
    monkeypatch.setattr(imp_mod, "cas_advance_peer_state", real_cas)
    assert store.inspect_peer(op_b.peer_dir, op_a.pin, op_a.history_id)["row_version"] == 1
    retry = import_package(
        directory=op_b.peer_dir, package_path=pkg1, peer_trust_sha256=op_a.pin, history_id=op_a.history_id, verifier_bin=VERIFY
    )
    assert retry["delivery"] == "duplicate" and retry["row_version"] == 1
    insp = store.inspect_peer(op_b.peer_dir, op_a.pin, op_a.history_id)
    assert retry["verdict"] == insp["recorded_verdict"]


@pytest.mark.skipif(not HAS_API_DEPS, reason="FastAPI/uvicorn not installed in this Python environment")
def test_bidirectional_live_arp_api_exchange_and_no_authority_escalation(tmp_path: Path):
    from pilots.runtime_execution.tests.test_api_e2e import post, server

    op_a = IndependentOperator(tmp_path, "arp-a", "91" * 16, catalog_mode=True)
    op_b = IndependentOperator(tmp_path, "arp-b", "92" * 16, catalog_mode=True)
    op_a.pin_peer(op_b, witness_key=op_b.witness_key, require_witness=True)
    op_b.pin_peer(op_a, witness_key=op_a.witness_key, require_witness=True)

    with contextlib.ExitStack() as stack:
        _, port_a = stack.enter_context(server(op_a, tmp_path, "a"))
        _, port_b = stack.enter_context(server(op_b, tmp_path, "b"))
        grant_a1 = catalog_operator.issue(op_a.scope, op_a.roles / "issuer.key", "aa" * 16, DATA, catalog.ADD.digest)
        grant_a2 = catalog_operator.issue(op_a.scope, op_a.roles / "issuer.key", "ab" * 16, DATA, catalog.MUL.digest)
        grant_b1 = catalog_operator.issue(op_b.scope, op_b.roles / "issuer.key", "ba" * 16, bytes.fromhex("0500000006000000"), catalog.MUL.digest)

        # Cross-operator execution refusal: A's grant cannot execute on B's server and vice versa.
        assert post(port_b, grant_a1)[0] == 403
        assert post(port_a, grant_b1)[0] == 403

        st, raw_a1 = post(port_a, grant_a1)
        assert st == 200
        st, raw_a2 = post(port_a, grant_a2)
        assert st == 200
        st, raw_b1 = post(port_b, grant_b1)
        assert st == 200

        a_bundle = op_a.root / "api_a2.cbor"
        a_bundle.write_bytes(raw_a2)
        a_wit = op_a.witness_bundle(a_bundle, "api_a2.sig")
        pkg_a, _ = op_a.export_from_state("api_pkg_a.cbor", witness_path=a_wit)
        res_b = op_b.import_from(op_a, pkg_a)
        assert_no_generic_verified(res_b)
        assert [a["operation"] for a in res_b["verdict"]["assertions"]] == ["add", "mul"]
        assert res_b["verdict"]["local_execution_authorized"] is False

        # Even after importing A's history, A's grant STILL cannot execute on B's ARP server.
        assert post(port_b, grant_a1)[0] == 403
        assert post(port_b, grant_a2)[0] == 403

        b_bundle = op_b.root / "api_b1.cbor"
        b_bundle.write_bytes(raw_b1)
        b_wit = op_b.witness_bundle(b_bundle, "api_b1.sig")
        pkg_b, _ = op_b.export_from_state("api_pkg_b.cbor", witness_path=b_wit)
        res_a = op_a.import_from(op_b, pkg_b)
        assert res_a["verdict"]["assertions"][0]["replayed_output_hex"] == "1e000000"
        assert res_a["verdict"]["witness_verification"] == "pinned_signature_matched"
        assert post(port_a, grant_b1)[0] == 403

        # Confirm local ARP A returned raw_a1 and remains isolated.
        assert raw_a1.startswith(b"\xa6")
