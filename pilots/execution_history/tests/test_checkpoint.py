"""A publisher can present different individually authentic prefixes."""

import os

import pytest
from ailee_interop.cbor import encode_cbor

from pilots.execution_history import operator, profile
from pilots.execution_history.tests.operator_support import DATA, HISTORY, cli


def test_retained_prefix_and_exact_event_inclusion(local):
    one = local.append("one")
    two = local.append("two", "2" * 32, bytes.fromhex("ffffffff01000000"))
    report, prior = local.retain(one)
    assert report["retained_relation"] == "unpinned"
    assert not report["complete_through_retained_head"]
    assert report["event_inclusion"] == "not_requested"
    checkpoint = profile.canonical(prior[1].read_bytes())
    assert checkpoint == {
        "version": "ailee-history-checkpoint/1",
        "history_id": HISTORY,
        "policy_digest": profile.digest("policy", profile.policy(local.scope)),
        "count": 1,
        "head": bytes.fromhex(report["head"]),
    }
    assert report["checkpoint_digest"] == profile.digest("checkpoint", checkpoint).hex()
    assert local.verify(one, *prior)["retained_relation"] == "equal"
    event = profile.canonical(one.read_bytes())["events"][0]
    expected = profile.digest("event", event).hex()
    assert report["assertions"][0]["event_digest"] == expected == report["head"]
    extension, latest = local.retain(two, *prior, "--event-index", "1", "--event-digest", expected)
    assert extension["retained_relation"] == "extension"
    assert extension["complete_through_retained_head"] and extension["retained_count"] == 1
    assert extension["retained_head"] == report["head"]
    assert extension["event_inclusion"] == "matched"
    assert extension["included_event_index"] == 1
    assert extension["included_event_digest"] == expected
    assert extension["omitted_suffix"] == extension["unresolved_reservations"] == "unknown"
    assert not extension["global_non_equivocation"] and not extension["history_complete"]
    local.verify(one, *latest, error="ERR_HISTORY_ROLLBACK")
    for index in ("0", "2", "3"):
        local.verify(two, *prior, "--event-index", index, "--event-digest", expected, error="ERR_HISTORY_INCLUSION")
    local.verify(two, *prior, "--event-index", "1", "--event-digest", "0" * 64, error="ERR_HISTORY_INCLUSION")
    local.verify(two, *prior, "--checkpoint-out", prior[1], error="ERR_CHECKPOINT_WRITE")
    assert profile.canonical(prior[1].read_bytes()) == checkpoint


def test_validly_signed_forks_and_omissions_require_external_memory(local):
    one = local.append("one")
    two = local.append("two", "2" * 32)
    _, first = local.retain(one)
    _, second = local.retain(two)
    fork = local.new_store("fork.db")
    alternate = local.append("fork", data=bytes(8), state=fork)
    longer = local.append("longer", "2" * 32, state=fork)
    omitted = local.append("omitted", "2" * 32, state=local.new_store("omitted.db"))
    for path in (alternate, longer, omitted):
        assert local.verify(path)["replay_verified"]
        local.verify(path, *first, error="ERR_HISTORY_FORK")
    local.verify(longer, *second, error="ERR_HISTORY_FORK")
    local.verify(omitted, *second, error="ERR_HISTORY_ROLLBACK")
    # A divergence *after* the retained first event is invisible to that pin.
    later = local.new_store("after.db")
    local.append("same", state=later)
    split = local.append("split", "3" * 32, state=later)
    assert local.verify(split, *first)["retained_relation"] == "extension"
    local.verify(split, *second, error="ERR_HISTORY_FORK")


@pytest.mark.parametrize(
    "field,value",
    [
        ("version", "ailee-history-checkpoint/2"),
        ("history_id", "0" * 32),
        ("policy_digest", bytes(32)),
        ("count", True),
        ("count", 0),
        ("count", 17),
        ("head", bytes(31)),
        ("publisher_tip", "0" * 64),
    ],
)
def test_malformed_retained_state_even_when_hash_matches(local, field, value):
    one = local.append("one")
    _, prior = local.retain(one)
    checkpoint = profile.canonical(prior[1].read_bytes())
    checkpoint[field] = value
    prior[1].write_bytes(encode_cbor(checkpoint))
    prior[3] = profile.digest("checkpoint", checkpoint).hex()
    local.verify(one, *prior, error="ERR_")


def test_no_implicit_checkpoint_reset_or_partial_success(local):
    one = local.append("one")
    _, prior = local.retain(one)
    dest = local.folder / "should-not-exist"
    for args in (prior[:2], prior[2:], ["--event-index", "1"], ["--event-digest", "0" * 64]):
        local.verify(one, *args, "--checkpoint-out", dest, error="ERR_HISTORY_MISSING")
        assert not dest.exists()
    local.verify(one, *prior[:3], "0" * 64, "--checkpoint-out", dest, error="ERR_CHECKPOINT_INVALID")
    prior[1].write_bytes(bytes(513))
    local.verify(one, *prior, "--checkpoint-out", dest, error="ERR_HISTORY_READ")
    prior[1].unlink()
    local.verify(one, *prior, "--checkpoint-out", dest, error="ERR_HISTORY_MISSING")
    assert not dest.exists()


def test_restart_with_unresolved_reservation_is_invisible_offline(local):
    one = local.append("one")
    _, prior = local.retain(one)
    common = ["--trust", local.trust, "--trust-sha256", local.pin, "--state", local.state]
    assert cli("operator", "status", *common)["reservation"] == "no_pending_in_snapshot"
    grant = local.folder / "grant"
    grant.write_bytes(operator.issue(local.scope, local.keys / "issuer.key", "2" * 32, DATA))
    out = local.folder / "never"
    run = ["run", *common, "--executor-key", local.keys / "executor.key", "--grant", grant, "--out", out]
    cli("operator", *run, error="ENGINE_UNAVAILABLE", env={**os.environ, "PATH": ""})
    cli("operator", *run, error="UNRESOLVED_HOLD")
    status = cli("operator", "status", *common)
    assert status["reservation"] == "unresolved_hold" and status["scope"] == "local_snapshot_only"
    saved = local.verify(one, *prior)
    assert saved["count"] == status["count"] == 1 and saved["head"] == status["head"]
    assert saved["unresolved_reservations"] == "unknown" and not saved["history_complete"]
    assert not out.exists()


def test_operator_maximum_prefix_retains_exact_final_position(local):
    _, prior = local.retain(local.append("first", "0" * 32))
    for index in range(1, 16):
        path = local.append(f"prefix-{index+1}", f"{index:032x}")
    raw = path.read_bytes()
    assert len(raw) <= profile.MAX_BYTES
    head = profile.canonical(raw)["head"].hex()
    report, latest = local.retain(path, *prior, "--event-index", "16", "--event-digest", head)
    assert report["event_inclusion"] == "matched" and report["count"] == 16
    with pytest.raises(profile.PilotError, match="HISTORY_FULL"):
        local.append("overflow", "f" * 32)
    assert local.verify(path, *latest)["retained_relation"] == "equal"
