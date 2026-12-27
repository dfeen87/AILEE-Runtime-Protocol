"""Contract before implementation. Synthetic keys and disposable state only."""
import json
import subprocess
import sys
import time
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from pilots.mainnet import chain_view as cv
from pilots.mainnet.tests.test_anchor_set import step
from pilots.mainnet.tests.test_upstream import binaries
from pilots.network import components as op


def cli(*args):
    return subprocess.run([sys.executable, "-B", "-m", "pilots.operations.qualify_authority", *args],
                          capture_output=True, timeout=180)


def test_no_submit_by_default_or_live_switch():
    result = cli()
    assert result.returncode == 0
    assert json.loads(result.stdout) == {"broadcast_enabled": False, "live_qualified": False}
    for arg in ("--mainnet", "--isolated", "--rpcconnect=127.0.0.1"):
        assert cli(arg).returncode != 0


def test_isolated_operator_path():
    result = cli("--isolated-regtest")
    assert result.returncode == 0, result.stderr
    gate = json.loads(result.stdout)
    assert gate["network"] == "regtest" and gate["live_qualified"] is False
    assert len({gate["original"], gate["replacement"], gate["orphan"]}) == 3
    assert gate["qualified_counts"] == [0, 1, 1, 1]
    assert gate["core_refused"] and gate["recovered"] and gate["duplicate_refused"]
    assert gate["replacement_survived"] and gate["requalified"]


@pytest.fixture
def lab(tmp_path, binaries):
    from pilots.operations import authority as a, qualify_authority as q
    key = ec.generate_private_key(ec.SECP256R1())
    config = q.prepare(tmp_path, binaries, step(0)[0], key.public_key(),
                       a.Funding("ab"*32, 0, 100000, "76a914"+"11"*20+"88ac"))
    raw = ("0200000001"+"ab"*32+"000000006a"+"01"*106+"fdffffff02"
           +"00"*8+"226a20"+config.commitment+(99000).to_bytes(8, "little").hex()
           +"19"+config.funding.script+"00000000")

    class Node:
        sent = 0

        def check(self, tx, raw, funding):
            assert tx["fee"] == 1000 and raw and funding == config.funding

        def tip(self):
            return config.evidence.a_contexts[-1].tip

        def send(self, data):
            self.sent += 1
            return cv.display_hash(bytes.fromhex(data))

        def lookup(self, txid):
            return raw if self.sent else ""

    node = Node()
    now = int(time.time())
    body = a.terms(config, cv.display_hash(bytes.fromhex(raw)), 1200, "12"*32,
                   now, now+55, allow_replacement=True)
    return a, q, config, node, key, raw, body


@pytest.mark.parametrize("field,bad", [
    ("network", "mainnet"), ("genesis", "ab"*32), ("commitment", "ab"*32),
    ("scope", "ab"*32), ("selection", "ab"*32), ("snapshot", "ab"*32),
    ("wallet", "observer"), ("broadcaster", "publisher"), ("txid", "ab"*32),
    ("expires_at", 1), ("issued_at", True), ("nonce", "00"*32),
    ("ceiling", 999), ("ceiling", True), ("allow_replacement", 1),
    ("replaces", "cd"*32), ("caller_pin", "ab"*32), ("policy", "ab"*32),
    ("quote", "ab"*32), ("view", "ab"*32), ("ledger", "ab"*32),
])
def test_signed_bad_terms_still_refuse(lab, field, bad):
    a, q, config, node, key, raw, body = lab
    with pytest.raises(cv.ViewRefused):
        a.Handoff(config, node).submit(raw, q.permit(key, {**body, field: bad}))
    assert node.sent == 0


def test_no_request_key_or_repinned_permit(lab):
    a, q, config, node, key, raw, body = lab
    good = q.permit(key, body)
    other = ec.generate_private_key(ec.SECP256R1())
    for bad in (b"", good+b" ", q.permit(other, body), good.replace(b"1200", b"1201"),
                b'{"body":null,'+good[1:]):
        with pytest.raises(cv.ViewRefused):
            a.Handoff(config, node).submit(raw, bad)
    assert node.sent == 0


def test_resigned_tx_substitution_and_funds(lab):
    a, q, config, node, key, raw, body = lab
    for bad in (raw.replace("ab"*32, "cd"*32), raw.replace("11"*20, "22"*20),
                raw.replace(config.commitment, "aa"*32), raw+"00", raw.upper(),
                raw.replace("fdffffff", "ffffffff"), raw.replace("226a20", "226a21"),
                raw.replace("b882010000000000", "ffff010000000000")):
        with pytest.raises(cv.ViewRefused):
            a.Handoff(config, node).submit(bad, q.permit(key, dict(body, txid=cv.display_hash(bytes.fromhex(bad)))))
    assert node.sent == 0


def test_real_replay_stale_fee_wrong_tip_and_state(lab):
    a, q, config, node, key, raw, body = lab
    handoff = a.Handoff(config, node)
    ok = q.permit(key, body)
    original = node.tip
    node.tip = lambda: step(1)[0].tip
    with pytest.raises(cv.ViewRefused):
        handoff.submit(raw, ok)
    node.tip = original
    from pilots.mainnet import fee_policy
    quote = json.loads(config.quote)
    stale = fee_policy.quote_bytes(bytes.fromhex(quote["body_hex"]), quote["nonce"], 1)
    with pytest.raises(cv.ViewRefused):
        a.Handoff(replace(config, quote=stale), node).submit(raw, q.permit(key, dict(body, quote=cv.sha(stale))))
    (config.state/"heartbeat.ckpt").write_bytes(b"changed")
    with pytest.raises(cv.ViewRefused):
        handoff.submit(raw, ok)
    assert node.sent == 0


def test_replay_after_timeout_and_expired_result(lab, monkeypatch):
    a, q, config, node, key, raw, body = lab
    permit = q.permit(key, body)
    send = node.send

    def late(data):
        result = send(data)
        monkeypatch.setattr(a.time, "time", lambda: body["expires_at"]+1)
        return result

    node.send = late
    with pytest.raises(cv.ViewRefused):
        a.Handoff(config, node).submit(raw, permit)
    monkeypatch.undo()
    new = a.Handoff(config, node)
    assert new.reconcile() == "observed"
    with pytest.raises(cv.ViewRefused):
        new.submit(raw, permit)
    assert node.sent == 1


@pytest.mark.parametrize("fault", [TimeoutError, SystemExit])
def test_no_automatic_retry_even_if_handoff_unknown(lab, fault):
    a, q, config, node, key, raw, body = lab
    permit = q.permit(key, body)

    def fail(data):
        raise fault()

    node.send = fail
    with pytest.raises(fault):
        a.Handoff(config, node).submit(raw, permit)
    new = a.Handoff(config, node)
    assert new.reconcile() == "unknown"
    with pytest.raises(cv.ViewRefused):
        new.submit(raw, q.permit(key, dict(body, nonce="34"*32)))
    assert node.sent == 0


def test_no_stale_writer_or_duplicate(lab):
    a, q, config, node, key, raw, body = lab
    permit = q.permit(key, body)
    with op.directory_lock(config.state), pytest.raises(op.OperatorError):
        a.Handoff(config, node).submit(raw, permit)
    assert a.Handoff(config, node).submit(raw, permit) == body["txid"]
    with pytest.raises(cv.ViewRefused):
        a.Handoff(config, node).submit(raw, permit)
    assert node.sent == 1


def test_truncating_journal_cannot_rearm(lab):
    a, q, config, node, key, raw, body = lab
    permit = q.permit(key, body)
    assert a.Handoff(config, node).submit(raw, permit) == body["txid"]
    for path in config.ledger.iterdir():
        path.unlink()
    with pytest.raises(cv.ViewRefused):
        a.Handoff(config, node).submit(raw, permit)
    assert node.sent == 1


def test_changed_view_after_send_cannot_acknowledge(lab):
    a, q, config, node, key, raw, body = lab
    send = node.send

    def fork(data):
        result = send(data)
        node.tip = lambda: step(1)[0].tip
        return result

    node.send = fork
    with pytest.raises(cv.ViewRefused):
        a.Handoff(config, node).submit(raw, q.permit(key, body))
    assert not (config.ledger/"original.ack").exists()


def test_no_implicit_replacement(lab):
    a, q, config, node, key, raw, body = lab
    handoff = a.Handoff(config, node)
    original = handoff.submit(raw, q.permit(key, body))
    bumped = raw.replace("b882010000000000", "5482010000000000")
    new = dict(body, txid=cv.display_hash(bytes.fromhex(bumped)), replaces=original,
               allow_replacement=False, nonce="dd"*32)
    for bad in (dict(new, replaces=None), dict(new, nonce=body["nonce"]),
                dict(new, allow_replacement=True), dict(new, replaces="ef"*32)):
        with pytest.raises(cv.ViewRefused):
            handoff.submit(bumped, q.permit(key, bad))
    assert node.sent == 1


@pytest.mark.parametrize("key,value", [("max_fee_sats", 999), ("max_fee_msat_vb", 4000)])
def test_actual_caps_override_authorized_ceiling(lab, key, value):
    a, q, config, node, operator, raw, body = lab
    policy = cv.canonical({**json.loads(config.policy), key: value})
    changed = replace(config, policy=policy)
    with pytest.raises(cv.ViewRefused, match="ERR_FEE_CAP"):
        a.Handoff(changed, node).submit(raw, q.permit(operator, dict(body, policy=cv.sha(policy))))
    assert not node.sent


def test_real_signed_fork_cannot_authorize(lab):
    from pilots.mainnet import evidence_density as batch
    from pilots.mainnet.tests.qualify_peer_exchange import load, EXCHANGE
    a, q, config, node, key, raw, body = lab
    pins, trust = load()

    def side(name):
        return ((EXCHANGE/f"exchange-{name}.json").read_bytes(),
                [None if i is None else step(i)[0] for i in pins[name]["context_indices"]],
                pins[name]["head_body_digest"])

    ctx = batch.EvidenceContext(config.evidence.capsule, *side("a"), *side("b"), trust, pins["trust_sha256"])
    result = batch.build(ctx)
    changed = replace(config, evidence=ctx, manifest=cv.canonical(result["manifest"]),
                      commitment=result["commitment"])
    bad = raw.replace(config.commitment, changed.commitment)
    new = a.terms(changed, cv.display_hash(bytes.fromhex(bad)), 1200, body["nonce"],
                  body["issued_at"], body["expires_at"], allow_replacement=True)
    with pytest.raises(cv.ViewRefused, match="ERR_AMBIGUOUS_VIEW"):
        a.Handoff(changed, node).submit(bad, q.permit(key, new))
    assert not node.sent


def test_first_input_must_be_unspent_including_mempool():
    from pilots.bridge.tests import regtest
    from pilots.operations import authority as a, qualify_authority as q
    core = object.__new__(regtest._Core)
    core.args = ["-regtest"]
    flags = []

    def rpc(method, *args):
        assert method == "gettxout"
        flags.append(args[-1])
        return "null"

    core.call = rpc
    with pytest.raises(cv.ViewRefused):
        q._Port(core).check({"replaces": None}, "00", a.Funding("ab"*32, 0, 10, ""))
    assert flags == ["true"]
