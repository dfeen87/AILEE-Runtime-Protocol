"""Real catalog API histories with retained, witness and anchor checks."""
import contextlib
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pilots.execution_history import profile as h, witness
from pilots.execution_history.tests.test_checkpoint_bitcoin import synthetic_anchor
from pilots.runtime_execution import journal, profile as catalog
from pilots.runtime_execution.tests.test_api_e2e import server, post
from pilots.runtime_execution.tests.test_catalog_api_e2e import CatalogOperator, issue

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

    # Fresh independent signing key; this tests validation, not witness state.
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw().hex()
    signed = folder / "witness.cbor"
    signed.write_bytes(witness.signed(key, h.canonical(prior2[1].read_bytes())))
    evidence = ["--witness", signed, "--witness-key", public]
    assert op.verify(second, *prior1, *evidence)["replay_verified"] is True
    wrong = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    op.verify(second, "--witness", signed, "--witness-key", wrong, error="ERR_SIGNATURE_INVALID")
    stale = folder / "stale-witness.cbor"
    stale.write_bytes(witness.signed(key, h.canonical(prior1[1].read_bytes())))
    op.verify(second, "--witness", stale, "--witness-key", public, error="ERR_CHECKPOINT_WITNESS")

    # Synthetic invalid anchor only; no network or live Bitcoin claim.
    anchor, tip = synthetic_anchor(report2["checkpoint_digest"])
    anchor["commitment_hex"] = "0" * 64
    anchor_path = folder / "invalid-anchor.json"
    anchor_path.write_text(json.dumps(anchor))
    op.verify(second, "--bitcoin-bundle", anchor_path, "--trusted-mainnet-tip", tip, error="ERR_CHECKPOINT_BITCOIN")

    # A separately initialized journal under the same trust makes a valid fork.
    fork_state = folder / "fork.db"
    journal.initialize(fork_state, op.scope, op.executor, op.signature)
    op.state = fork_state
    with server(op, tmp_path, "fork") as (_, port):
        status, fork = post(port, issue(op, "11" * 16, catalog.ADD, bytes(8)))
        assert status == 200
    fork_path = folder / "fork.cbor"
    fork_path.write_bytes(fork)
    assert op.verify(fork_path)["replay_verified"] is True
    op.verify(fork_path, *prior1, error="ERR_HISTORY_FORK")
