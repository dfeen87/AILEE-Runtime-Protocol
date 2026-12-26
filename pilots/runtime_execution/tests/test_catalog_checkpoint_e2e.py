"""Real catalog API histories with retained, persistent witness and anchor checks."""

import argparse
import contextlib
import json
import sqlite3
from pathlib import Path

import pytest
from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes

from pilots.execution_history import operator, producer, profile as h, witness
from pilots.execution_history.tests.operator_support import LocalOperator, cli
from pilots.execution_history.tests.test_checkpoint_bitcoin import synthetic_anchor
from pilots.runtime_execution import journal, profile as catalog
from pilots.runtime_execution.tests.test_api_e2e import DATA, post, server
from pilots.runtime_execution.tests.test_catalog_api_e2e import CatalogOperator, issue


class CatalogWitness:
    """Invoke the persistent witness CLI in separate subprocesses."""

    def __init__(self, op, directory: Path):
        self.directory = directory
        self.args = ["--directory", self.directory, "--trust", op.trust, "--trust-sha256", op.pin]
        self.public = cli("witness", "init", *self.args)["witness_key"]

    def sign(self, bundle: Path, out: str, error: str | None = None):
        path = self.directory / out
        result = cli(
            "witness", "sign", *self.args, "--witness-key", self.public, "--bundle", bundle, "--out", path, error=error
        )
        if error:
            assert not path.exists()
            return None
        assert result["replay_performed"] is False
        signed = h.canonical(path.read_bytes())
        assert result["checkpoint_digest"] == h.digest("checkpoint", signed["checkpoint"]).hex()
        return ["--witness", path, "--witness-key", self.public]


def test_mixed_api_history_checkpoint_witness_and_invalid_anchor(tmp_path):
    folder = tmp_path / "journal"
    folder.mkdir(mode=0o700)
    op = CatalogOperator(folder)
    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(server(op, tmp_path, str(i))) for i in range(2)]
        status, one = post(servers[0][1], issue(op, "11" * 16, catalog.ADD))
        assert status == 200
        first = folder / "one.cbor"
        first.write_bytes(one)
        report1, prior1 = op.retain(first)
        assert report1["replay_verified"] is True

        status, two = post(servers[1][1], issue(op, "22" * 16, catalog.MUL))
        assert status == 200
        second = folder / "two.cbor"
        second.write_bytes(two)
        report2, prior2 = op.retain(second, *prior1)
        assert report2["replay_verified"] is True
        assert report2["retained_relation"] == "extension"
        op.verify(first, *prior2, error="ERR_HISTORY_ROLLBACK")

    # A stale head after omission is not a valid history.
    truncated = h.canonical(two)
    truncated["events"].pop()
    truncated_path = folder / "truncated.cbor"
    truncated_path.write_bytes(h.encode_cbor(truncated))
    op.verify(truncated_path, error="ERR_HISTORY_INVALID")

    # Separate persistent witness processes sharing only the pinned catalog trust.
    # Key separation on one host does not establish independent administration.
    observer = CatalogWitness(op, folder / "witness")
    assert (observer.directory / "witness.key").stat().st_mode & 0o777 == 0o600
    cli("witness", "init", *observer.args, error="ALREADY_EXISTS")
    one_sig = observer.sign(first, "one.sig")
    verified_one = op.verify(first, *one_sig)
    assert verified_one["witness_evidence"] == "pinned_signature_matched"
    assert verified_one["witness_key"] == observer.public

    two_sig = observer.sign(second, "two.sig")
    retry_sig = observer.sign(second, "retry.sig")
    assert two_sig[1].read_bytes() == retry_sig[1].read_bytes()
    verified_two = op.verify(second, *prior1, *two_sig)
    assert verified_two["witness_evidence"] == "pinned_signature_matched"
    assert verified_two["retained_relation"] == "extension"
    assert verified_two["witness_key"] == observer.public

    other = CatalogWitness(op, folder / "other-witness")
    op.verify(second, *two_sig[:3], other.public, error="ERR_SIGNATURE_INVALID")
    for role_key in (
        op.scope.root,
        op.scope.issuer,
        op.scope.executor,
        h.ROOT,
        h.ISSUER,
        h.EXECUTOR,
    ):
        op.verify(second, *two_sig[:3], role_key.hex(), error="ERR_OPERATOR_TRUST")
    op.verify(second, *one_sig, error="ERR_CHECKPOINT_WITNESS")
    observer.sign(first, "rollback.sig", error="WITNESS_ROLLBACK")

    # Synthetic invalid anchor only; no network or live Bitcoin claim.
    anchor, tip = synthetic_anchor(report2["checkpoint_digest"])
    anchor["commitment_hex"] = "0" * 64
    anchor_path = folder / "invalid-anchor.json"
    anchor_path.write_text(json.dumps(anchor))
    op.verify(second, "--bitcoin-bundle", anchor_path, "--trusted-mainnet-tip", tip, error="ERR_CHECKPOINT_BITCOIN")

    # Separately initialized journals under the same trust produce valid forks.
    fork_state = folder / "fork.db"
    journal.initialize(fork_state, op.scope, op.executor, op.signature)
    op.state = fork_state
    with server(op, tmp_path, "fork") as (_, port):
        status, fork1 = post(port, issue(op, "11" * 16, catalog.ADD, bytes(8)))
        assert status == 200
        status, fork2 = post(port, issue(op, "22" * 16, catalog.MUL))
        assert status == 200
    fork1_path = folder / "fork1.cbor"
    fork2_path = folder / "fork2.cbor"
    fork1_path.write_bytes(fork1)
    fork2_path.write_bytes(fork2)
    assert op.verify(fork1_path)["replay_verified"] is True
    assert op.verify(fork2_path)["replay_verified"] is True
    op.verify(fork1_path, *prior1, error="ERR_HISTORY_FORK")
    op.verify(fork2_path, *two_sig, error="ERR_CHECKPOINT_WITNESS")
    observer.sign(fork1_path, "fork1-short.sig", error="WITNESS_ROLLBACK")
    observer.sign(fork2_path, "fork2.sig", error="WITNESS_FORK")
    fork_watcher = CatalogWitness(op, folder / "fork-watcher")
    fork_watcher.sign(first, "watch-one.sig")
    fork_watcher.sign(fork1_path, "fork1.sig", error="WITNESS_FORK")

    # A valid fork diverging only at event 2 (same nonce, different module) is also refused.
    later_state = folder / "fork-later.db"
    journal.initialize(later_state, op.scope, op.executor, op.signature)
    op.state = later_state
    with server(op, tmp_path, "fork-later") as (_, port):
        status, same_one = post(port, issue(op, "11" * 16, catalog.ADD))
        assert status == 200 and same_one == one
        status, split_two = post(port, issue(op, "22" * 16, catalog.ADD, DATA))
        assert status == 200
    split_path = folder / "fork-split.cbor"
    split_path.write_bytes(split_two)
    assert op.verify(split_path, *prior1)["retained_relation"] == "extension"
    op.verify(split_path, *prior2, error="ERR_HISTORY_FORK")
    op.verify(split_path, *two_sig, error="ERR_CHECKPOINT_WITNESS")
    observer.sign(split_path, "fork-split.sig", error="WITNESS_FORK")


def test_catalog_witness_scope_durability_corrupt_and_signed_false(tmp_path, monkeypatch):
    folder = tmp_path / "journal"
    folder.mkdir(mode=0o700)
    op = CatalogOperator(folder)
    with server(op, tmp_path, "api") as (_, port):
        status, one = post(port, issue(op, "11" * 16, catalog.ADD))
        assert status == 200
        status, two = post(port, issue(op, "22" * 16, catalog.MUL))
        assert status == 200
    first = folder / "one.cbor"
    second = folder / "two.cbor"
    first.write_bytes(one)
    second.write_bytes(two)

    observer = CatalogWitness(op, folder / "witness")
    observer.sign(first, "one.sig")

    # Even with identical keys and history_id, a legacy single-add trust cannot switch witness scope.
    legacy_root = operator.load_key(op.keys / "root.key", op.scope.root)
    legacy_body = h.policy(op.scope)
    legacy_pins = {
        "version": operator.TRUST_VERSION,
        "history_id": op.scope.history_id,
        "root": op.scope.root,
        "issuer": op.scope.issuer,
        "executor": op.scope.executor,
        "policy_digest": h.digest("policy", legacy_body),
        "policy_signature": legacy_root.sign(h.message("policy", legacy_body)),
    }
    legacy_trust = folder / "legacy-same-keys.cbor"
    legacy_raw = encode_cbor(legacy_pins)
    legacy_trust.write_bytes(legacy_raw)
    legacy_pin = sha256_bytes(legacy_raw).hex()
    legacy_dir = folder / "legacy-op"
    legacy_dir.mkdir(mode=0o700)
    legacy_op = LocalOperator(legacy_dir)
    legacy_bundle = legacy_op.append("legacy-one")
    cli(
        "witness",
        "sign",
        "--directory",
        observer.directory,
        "--trust",
        legacy_op.trust,
        "--trust-sha256",
        legacy_op.pin,
        "--witness-key",
        observer.public,
        "--bundle",
        legacy_bundle,
        "--out",
        folder / "cross-legacy.sig",
        error="WITNESS_SCOPE",
    )
    observer.sign(legacy_bundle, "cross-catalog-trust.sig", error="INVALID_FIELDS")
    # Matching legacy bundle signed with same keys still fails WITNESS_SCOPE against catalog witness DB.
    legacy_state = folder / "legacy-same.db"
    producer.initialize_store(legacy_state, op.scope.history_id, op.executor, legacy_pins["policy_signature"])
    same_legacy_bundle = folder / "same-legacy.cbor"
    same_legacy_bundle.write_bytes(
        producer.dispatch(
            legacy_state,
            op.scope.history_id,
            operator.issue(op.scope, op.keys / "issuer.key", "11" * 16, DATA),
            op.executor,
        )
    )
    cli(
        "witness",
        "sign",
        "--directory",
        observer.directory,
        "--trust",
        legacy_trust,
        "--trust-sha256",
        legacy_pin,
        "--witness-key",
        observer.public,
        "--bundle",
        same_legacy_bundle,
        "--out",
        folder / "cross-scope.sig",
        error="WITNESS_SCOPE",
    )
    # Catalog bundle under legacy witness trust is rejected.
    legacy_witness = CatalogWitness(legacy_op, folder / "legacy-witness")
    legacy_witness.sign(first, "wrong-profile.sig", error="INVALID_FIELDS")

    # Export failure after durable commit still preserves the new witness head.
    lost = folder / "lost.sig"
    args = argparse.Namespace(
        command="sign",
        trust=op.trust,
        trust_sha256=op.pin,
        directory=observer.directory,
        witness_key=observer.public,
        bundle=second,
        out=lost,
    )
    def fail_export(*_):
        raise OSError("simulated disk error")
    with monkeypatch.context() as patch:
        patch.setattr(operator, "write_new", fail_export)
        with pytest.raises(OSError, match="simulated disk error"):
            witness.execute(args)
    assert not lost.exists()
    observer.sign(first, "too-early.sig", error="WITNESS_ROLLBACK")
    retry_two = observer.sign(second, "two-retry.sig")
    assert op.verify(second, *retry_two)["witness_evidence"] == "pinned_signature_matched"

    # Corrupt or missing witness storage fails closed without reinitializing.
    db = observer.directory / "witness.db"
    with sqlite3.connect(db) as conn:
        raw = conn.execute("SELECT snapshot FROM journal").fetchone()[0]
        doc = h.canonical(raw)
        doc["signature"] = bytes(64)
        conn.execute("UPDATE journal SET snapshot=?", (encode_cbor(doc),))
    conn.close()
    observer.sign(second, "corrupt.sig", error="INVALID_SIGNATURE")
    db.rename(observer.directory / "detached.db")
    observer.sign(second, "missing.sig", error="MISSING_PATH")
    assert not db.exists()

    # Witnessing a correctly signed false catalog output still fails Rust replay.
    lie_dir = folder / "lie"
    lie_dir.mkdir(mode=0o700)
    lie_op = CatalogOperator(lie_dir)
    lie_observer = CatalogWitness(lie_op, lie_dir / "witness")
    with server(lie_op, tmp_path, "lie-mul", fault="lie") as (_, port):
        status, false_raw = post(port, issue(lie_op, "44" * 16, catalog.MUL))
        assert status == 200
    false_bundle = lie_dir / "false-mul.cbor"
    false_bundle.write_bytes(false_raw)
    false_sig = lie_observer.sign(false_bundle, "false.sig")
    future = lie_dir / "future.checkpoint"
    lie_op.verify(false_bundle, *false_sig, "--checkpoint-out", future, error="ERR_REPLAY_OUTPUT_MISMATCH")
    assert not future.exists()
