"""Witness state and public signatures are separate from the operator DB."""

import argparse
import sqlite3

import pytest
from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes

from pilots.execution_history import operator, profile, witness
from pilots.execution_history.tests.operator_support import LocalOperator, cli


class Witness:
    def __init__(self, local, name="witness"):
        self.directory = local.folder / name
        self.args = ["--directory", self.directory, "--trust", local.trust, "--trust-sha256", local.pin]
        self.public = cli("witness", "init", *self.args)["witness_key"]

    def sign(self, bundle, out, error=None):
        path = self.directory / out
        result = cli(
            "witness", "sign", *self.args, "--witness-key", self.public, "--bundle", bundle, "--out", path, error=error
        )
        if error:
            assert not path.exists()
            return
        assert result["replay_performed"] is False
        signed = profile.canonical(path.read_bytes())
        assert result["checkpoint_digest"] == profile.digest("checkpoint", signed["checkpoint"]).hex()
        return ["--witness", path, "--witness-key", self.public]


def test_witness_commits_across_restarts_but_cannot_establish_completeness(local):
    first = local.append("one")
    second = local.append("two", "2" * 32)
    _, prior = local.retain(first)
    observer = Witness(local)
    assert (observer.directory / "witness.key").stat().st_mode & 0o777 == 0o600
    cli("witness", "init", *observer.args, error="ALREADY_EXISTS")
    first_sig = observer.sign(first, "first.sig")
    second_sig = observer.sign(second, "second.sig")
    retry = observer.sign(second, "retry.sig")
    assert second_sig[1].read_bytes() == retry[1].read_bytes()
    observer.sign(first, "rollback.sig", "WITNESS_ROLLBACK")
    fork_state = local.new_store("fork.db")
    local.append("fork", data=bytes(8), state=fork_state)
    fork = local.append("fork-two", "2" * 32, state=fork_state)
    observer.sign(fork, "split.sig", "WITNESS_FORK")
    assert local.verify(fork)["witness_evidence"] == "missing"
    local.verify(fork, *second_sig, error="ERR_CHECKPOINT_WITNESS")
    local.verify(second, *first_sig, error="ERR_CHECKPOINT_WITNESS")
    # A previously valid old signature can be replayed absent a newer retained head.
    assert local.verify(first, *first_sig)["retained_relation"] == "unpinned"
    report, latest = local.retain(second, *prior, *second_sig)
    local.verify(first, *first_sig, *latest, error="ERR_HISTORY_ROLLBACK")
    body = profile.canonical(second_sig[1].read_bytes())["checkpoint"]
    assert encode_cbor(body) == latest[1].read_bytes()
    assert report["witness_key"] == observer.public
    assert report["witness_evidence"] == "pinned_signature_matched"
    assert report["retained_relation"] == "extension"
    assert report["bitcoin_evidence"] == report["time_evidence"] == "missing"
    assert not any(
        report[key]
        for key in (
            "independence_proven",
            "history_complete",
            "global_non_equivocation",
            "proof_verified",
            "historical_execution_verified",
            "operational_authority",
        )
    )


def test_witness_bad_pin_wrong_role_and_invalid_evidence(local):
    one = local.append("one")
    witness1 = Witness(local)
    args = witness1.sign(one, "first")
    other = Witness(local, "other")
    local.verify(one, *args[:3], other.public, error="ERR_SIGNATURE_INVALID")
    for key in (
        local.scope.root,
        local.scope.issuer,
        local.scope.executor,
        profile.ROOT,
        profile.ISSUER,
        profile.EXECUTOR,
    ):
        local.verify(one, *args[:3], key.hex(), error="ERR_OPERATOR_TRUST")
    for partial in (args[:2], args[2:]):
        local.verify(one, *partial, error="ERR_HISTORY_MISSING")
    doc = profile.canonical(args[1].read_bytes())
    body = doc["checkpoint"]
    sk = operator.load_key(witness1.directory / "witness.key", bytes.fromhex(witness1.public))
    doc["signature"] = sk.sign(profile.message("checkpoint", body))
    args[1].write_bytes(encode_cbor(doc))
    out = local.folder / "new"
    local.verify(one, *args, "--checkpoint-out", out, error="ERR_SIGNATURE_INVALID")
    assert not out.exists()
    for field, bad in (("history_id", "0" * 32), ("policy_digest", bytes(32)), ("count", True), ("head", bytes(32))):
        args[1].write_bytes(witness.signed(sk, {**body, field: bad}))
        local.verify(one, *args, error="ERR_CHECKPOINT_WITNESS")
    args[1].unlink()
    local.verify(one, *args, error="ERR_HISTORY_MISSING")


def test_witness_checks_full_assertions_and_explicitly_leaves_replay_to_verifier(local):
    one = local.append("one")
    observer = Witness(local)
    doc = profile.canonical(one.read_bytes())
    event = doc["events"][0]
    receipt = event["receipt"]
    receipt["output"] = b"lie!"
    receipt["output_sha256"] = sha256_bytes(receipt["output"])
    doc["head"] = profile.digest("event", event)
    one.write_bytes(encode_cbor(doc))
    observer.sign(one, "invalid", "INVALID_SIGNATURE")
    event["signature"] = local.executor.sign("receipt", receipt)
    doc["head"] = profile.digest("event", event)
    one.write_bytes(encode_cbor(doc))
    signature = observer.sign(one, "false")
    future = local.folder / "future"
    local.verify(one, *signature, "--checkpoint-out", future, error="ERR_REPLAY_OUTPUT_MISMATCH")
    assert not future.exists()


def test_witness_scope_and_missing_or_corrupt_storage(local):
    one = local.append("one")
    observer = Witness(local)
    other = local.folder / "other"
    other.mkdir()
    alternate = LocalOperator(other)
    signed = alternate.append("other-one")
    cli(
        "witness",
        "sign",
        "--directory",
        observer.directory,
        "--trust",
        alternate.trust,
        "--trust-sha256",
        alternate.pin,
        "--witness-key",
        observer.public,
        "--bundle",
        signed,
        "--out",
        other / "refused",
        error="WITNESS_SCOPE",
    )
    db = observer.directory / "witness.db"
    observer.sign(one, "signed")
    with sqlite3.connect(db) as connection:
        raw = connection.execute("SELECT snapshot FROM journal").fetchone()[0]
        doc = profile.canonical(raw)
        doc["signature"] = bytes(64)
        connection.execute("UPDATE journal SET snapshot=?", (encode_cbor(doc),))
    connection.close()
    observer.sign(one, "invalid", "INVALID_SIGNATURE")
    db.rename(observer.directory / "detached.db")
    observer.sign(one, "missing", "MISSING_PATH")
    assert not db.exists()


def test_witness_persists_before_export_failure(local, monkeypatch):
    one = local.append("one")
    two = local.append("two", "2" * 32)
    observer = Witness(local)
    args = argparse.Namespace(
        command="sign",
        trust=local.trust,
        trust_sha256=local.pin,
        directory=observer.directory,
        witness_key=observer.public,
        bundle=two,
        out=local.folder / "lost",
    )

    def fail_export(*_):
        raise OSError("simulated disk error")

    with monkeypatch.context() as patch:
        patch.setattr(operator, "write_new", fail_export)
        with pytest.raises(OSError, match="simulated disk error"):
            witness.execute(args)
    assert not args.out.exists()
    observer.sign(one, "too-early", "WITNESS_ROLLBACK")
    retry = observer.sign(two, "retry")
    assert local.verify(two, *retry)["witness_evidence"] == "pinned_signature_matched"
