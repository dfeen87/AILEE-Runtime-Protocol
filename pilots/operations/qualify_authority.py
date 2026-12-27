"""Explicit isolated Core 30.2 qualification. No endpoint or key arguments."""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from pilots.bridge.native import Binaries
from pilots.bridge.tests import regtest
from pilots.mainnet import administration as admin, anchor_set as anchors, chain_view as cv
from pilots.mainnet import evidence_density as batch, fee_policy as fees, observatory, peer_exchange as peers
from pilots.mainnet import upstream
from pilots.network import components as op
from . import authority as a

ROOT = Path(upstream.__file__).parent/"tests"/"fixtures"
INTENT = ROOT/"upstream-v50d"
SCOPE = "49"*32
POLICY = cv.canonical(dict(version="ailee-fee-policy/1", scope=SCOPE, min_interval_ticks=50,
    base_interval_ticks=200, max_interval_ticks=2000, reference_msat_vb=1000,
    risk_batch_checkpoints=100, max_unanchored_ticks=1500, max_unanchored_checkpoints=100,
    max_fee_msat_vb=25000, max_fee_sats=5000, estimated_vbytes=240, max_quote_age_seconds=60,
    max_ticks_without_checkpoint=100))


def public(key):
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint).hex()


def sign(key, domain, body):
    signature = key.sign(domain+cv.canonical(body), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(signature)
    return (r.to_bytes(32, "big")+min(s, admin.ORDER-s).to_bytes(32, "big")).hex()


def permit(key, body):
    return cv.canonical(dict(body=body, signature=sign(key, a.DOMAIN, body)))


def native(state, binaries, quote, nonce, now):
    state.mkdir(mode=0o700)
    with op.executable_snapshot(binaries.clock, binaries.clock_sha256, kind="verifier") as (cmd, _):
        def run(ticks, at, previous=None, *flags):
            args = [*cmd, "--mode", "SIMULATED", "--continuity-scope", SCOPE,
                    "--state-dir", str(state), "--fast-ticks", str(ticks), *flags]
            if previous:
                args.extend(["--continuity-state-pin", cv.sha(previous.snapshot_meta)])
            raw = subprocess.check_output(args, env={"PATH": ""}, timeout=15)
            return observatory.NativeSample(raw, cv.sha(raw), at, (state/"runtime_meta.json").read_bytes())

        # Synthetic sample cadence for the advisory. No external fee provider.
        before = run(100, now-1, None, "--simulate-external-outage")
        ready = run(500, now, before)
        advice = fees.recommend(before, ready, scope=SCOPE, now=now, policy_raw=POLICY,
                                policy_pin=cv.sha(POLICY), quote_raw=quote, quote_pin=cv.sha(quote), nonce=nonce)
        cv.require(advice["status"] == "recommend_cumulative_selection", "ERR_ADVICE")
        selected = run(0, now, ready, "--select-continuity-tip")
        cv.require(observatory.inspect_sample(selected, SCOPE)["selected"]["root"] ==
                   advice["candidate"]["root"], "ERR_SELECTION")
        return selected


def evidence(capsule, view):
    # Synthetic distinct peer credentials over the same isolated Core view.
    # No independent-host claim. Empty prior candidate set for this fresh run.
    keys = {side: ec.generate_private_key(ec.SECP256R1()) for side in "ab"}
    run = secrets.token_hex(32)
    digest = cv.sha(capsule.upstream_intent)
    commitment = capsule.upstream_commitment
    trust = cv.canonical(dict(version="ailee-mainnet-peer-exchange-trust/1", run_id=run,
        network="regtest", commitment=commitment, intent_sha256=digest, minimum_confirmations=3,
        qualification_only=True, **{side: dict(peer_id="peer-"+side, public_key=public(key.public_key()))
                                   for side, key in keys.items()}))
    record = anchors.make_record("regtest", commitment, 1, "0"*64, anchors.view_selection(view), [])

    def package(side):
        body = dict(version="ailee-mainnet-peer-observation-body/1", trust_sha256=cv.sha(trust),
                    run_id=run, network="regtest", commitment=commitment, intent_sha256=digest,
                    peer_id="peer-"+side, sequence=1, previous_body_digest="0"*64,
                    record_sha256=anchors.hash_domain(anchors.RECORD_DOMAIN, record))
        env = cv.canonical(dict(version="ailee-mainnet-peer-observation/1", body=body,
                                signature=sign(keys[side], peers.SIGN_DOMAIN, body)))
        return peers.pack_exchange([record], [env]), [view], peers.hash_body(body)

    return batch.EvidenceContext(capsule, *package("a"), *package("b"), trust, cv.sha(trust))


def prepare(root, binaries, view, operator, funding):
    state, ledger = root/"native", root/"ledger"
    ledger.mkdir(mode=0o700)
    fence = root/"operator-fence"
    fence.mkdir(mode=0o700)
    op.sync_directory(root)
    nonce, now = secrets.token_hex(32), int(time.time())
    quote = fees.quote_bytes(cv.canonical({k: 1 for k in fees.FIELDS}), nonce, now)
    selected = native(state, binaries, quote, nonce, now)
    raw = (INTENT/"pins.json").read_bytes()
    cv.require(cv.sha(raw) == "983f76b074759803245cfb3daed744285ca6b20e46076323b4346b4d243fec99", "ERR_PINS")
    pins = json.loads(raw)
    capsule = observatory.CapsuleContext(selected, SCOPE, (INTENT/"intent.json").read_bytes(),
        pins.pop("commitment"), upstream.read_bridge(ROOT/"bridge-pair-v49"),
        upstream.read_admin(INTENT), binaries, pins)
    ctx = evidence(capsule, view)
    result = batch.build(ctx)
    return a.Retained(state, ledger, fence, public(operator), "lab-miner", "lab-broadcaster", funding,
                      ctx, cv.canonical(result["manifest"]), result["commitment"], POLICY, quote, nonce)

def window(core):
    tip = regtest.select_tip(core)
    height = json.loads(tip)["height"]
    headers = [core.call("getblockheader", core.call("getblockhash", str(i)), "false")
               for i in range(height-11, height+1)]
    data = dict(version="ailee-mainnet-anchor-regtest-window/1", network="regtest",
                genesis=anchors.REGTEST_GENESIS, start_height=height-11, headers_hex=headers)
    return anchors.RegtestContext(tip, cv.sha(tip), cv.canonical(data))


def sats(amount):
    from decimal import Decimal
    value = amount*Decimal(100_000_000)
    cv.require(value == int(value), "ERR_AMOUNT")
    return int(value)


class _Port:
    """Narrow disposable-node adapter. No wallet or caller-selected RPC method."""

    def __init__(self, core):
        cv.require(type(core) is regtest._Core and core.args[0] == "-regtest", "ERR_LAB_ONLY")
        self._lab = core

    def tip(self):
        return regtest.select_tip(self._lab)

    def lookup(self, txid):
        cv.require(admin.digest_pin(txid), "ERR_TXID")
        try:
            return self._lab.call("getrawtransaction", txid, "false")
        except RuntimeError:
            return None

    def check(self, tx, raw, funding):
        from decimal import Decimal
        # Exclude mempool so a confirmed prevout remains independently
        # inspectable for the one explicitly authorized conflicting spend.
        include_pool = "false" if tx["replaces"] else "true"
        utxo = json.loads(self._lab.call("gettxout", funding.txid, str(funding.vout), include_pool),
                          parse_float=Decimal)
        cv.require(utxo and utxo["confirmations"] > 0 and utxo["scriptPubKey"]["hex"] == funding.script
                   and sats(utxo["value"]) == funding.sats, "ERR_PREVOUT")
        if tx["replaces"]:
            pool = json.loads(self._lab.call("getrawmempool"))
            cv.require(tx["replaces"] in pool, "ERR_PARENT")
        result, = json.loads(self._lab.call("testmempoolaccept", json.dumps([raw])), parse_float=Decimal)
        cv.require(result["allowed"] is True, "ERR_CORE_REFUSED")
        cv.require(result["txid"] == result["wtxid"] == tx["txid"] and result["vsize"] == tx["vsize"]
                   and sats(result["fees"]["base"]) == tx["fee"], "ERR_CORE_CONTEXT")

    def send(self, raw):
        return self._lab.call("sendrawtransaction", raw)


def _crash(c, core, raw, authorization):
    class Crash(_Port):
        def send(self, data):
            super().send(data)
            os._exit(72)  # Simulate abrupt owner death after Core accepted.

    a.Handoff(c, Crash(core)).submit(raw, authorization)


def _signed(core, c, fee):
    # Lab wallet only. No signer resides in the handoff service.
    f = c.funding
    inputs = [dict(txid=f.txid, vout=f.vout, sequence=0xfffffffd)]
    outputs = [{"data": c.commitment}, {core.address: f"{(f.sats-fee)//10**8}.{(f.sats-fee)%10**8:08}"}]
    raw = core.wallet("createrawtransaction", json.dumps(inputs), json.dumps(outputs), "0", "true")
    result = json.loads(core.wallet("signrawtransactionwithwallet", raw))
    cv.require(result["complete"] is True, "ERR_LAB_SIGNING")
    return result["hex"]


def _sequence(core, c, key):
    import copy
    import multiprocessing

    gate = a.Handoff(c, _Port(core))

    def approve(raw, prior=None):
        now = int(time.time())
        return permit(key, a.terms(c, cv.display_hash(bytes.fromhex(raw)), 3500, secrets.token_hex(32),
                                   now, now+55, allow_replacement=prior is None, replaces=prior))

    first = _signed(core, c, 1000)
    damaged = bytearray.fromhex(first)
    damaged[50] ^= 1
    try:
        gate.submit(damaged.hex(), approve(damaged.hex()))
    except cv.ViewRefused as exc:
        if str(exc) != "ERR_CORE_REFUSED":
            raise
    else:
        raise RuntimeError("Core accepted a damaged signature")
    authorization = approve(first)
    original = gate.submit(first, authorization)
    try:
        a.Handoff(c, _Port(core)).submit(first, authorization)
    except cv.ViewRefused as exc:
        if str(exc) != "ERR_REPLAY_OR_RBF":
            raise
    else:
        raise RuntimeError("permit reused")

    replacement_raw = _signed(core, c, 3000)
    replacement = cv.display_hash(bytes.fromhex(replacement_raw))
    rpc = copy.copy(core)
    rpc.process = None  # Never transport process handles or the operator key.
    worker = multiprocessing.get_context("spawn").Process(
        target=_crash, args=(c, rpc, replacement_raw, approve(replacement_raw, original)))
    worker.start()
    worker.join(45)
    if worker.is_alive():
        worker.kill()
        worker.join()
    cv.require(worker.exitcode == 72 and a.Handoff(c, _Port(core)).reconcile() == "observed",
               "ERR_RECOVERY")
    cv.require(json.loads(core.call("getrawmempool")) == [replacement], "ERR_RBF")
    return original, first, replacement, replacement_raw


def qualify():
    from decimal import Decimal
    binaries = Binaries(*(os.environ["BRIDGE_"+k] for k in ("CLOCK", "CLOCK_SHA256", "VERIFY", "VERIFY_SHA256")))
    records, contexts = [], []
    terminal = "0"*64
    with tempfile.TemporaryDirectory(prefix="ailee-isolated-") as tmp, regtest.isolated() as core:
        coins = json.loads(core.wallet("listunspent"), parse_float=Decimal)
        coin = next(v for v in coins if v["address"] == core.address and v["spendable"])
        funding = a.Funding(coin["txid"], coin["vout"], sats(coin["amount"]), coin["scriptPubKey"])
        key = ec.generate_private_key(ec.SECP256R1())
        c = prepare(Path(tmp), binaries, window(core), key.public_key(), funding)
        original, raw, replacement, bumped = _sequence(core, c, key)
        candidates = {original: raw, replacement: bumped}

        def observe(included):
            nonlocal terminal
            ctx = window(core)
            entries = []
            for txid, data in sorted(candidates.items()):
                proof = None
                if txid in included:
                    p = json.loads(regtest.export(core, c.commitment, txid, included[txid]))
                    cv.require(p["anchor_tx_hex"] == data, "ERR_CHANGED_TX")
                    proof = dict(anchor_height=p["anchor_height"], anchor_block_hash=included[txid],
                                 tx_index=p["tx_index"], tx_count=2, merkle_branch_hex=p["merkle_branch_hex"])
                entries.append(dict(txid=txid, txid_serialization_hex=data, inclusion=proof))
            record = anchors.make_record("regtest", c.commitment, len(records)+1, terminal,
                                         anchors.view_selection(ctx), entries)
            records.append(record)
            contexts.append(ctx)
            terminal = anchors.hash_domain(anchors.RECORD_DOMAIN, record)

        observe({})
        one, = core.mine(1)
        # Independent external test carrier to exercise selective orphaning.
        # This existing v50E lab helper never uses the gate's permit or input.
        other, two = core.anchor(c.commitment)
        candidates[other] = core.call("getrawtransaction", other, "false", two)
        core.mine(2)
        observe({replacement: one, other: two})
        core.call("invalidateblock", two)
        for _ in range(3):
            core.call("generateblock", core.address, "[]")
        observe({replacement: one})
        three, = core.mine(1)
        core.mine(2)
        observe({replacement: one, other: three})
    report = batch.replay_anchors(c.manifest, c.commitment, c.evidence, records, contexts,
                                  terminal, network="regtest", minimum=3)
    obs = report["observations"]
    counts = [x["qualified_commitment_count"] for x in obs]
    cv.require(counts == [0, 1, 1, 1] and set(obs[1]["qualified_txids"]) == {replacement, other}
               and obs[2]["qualified_txids"] == [replacement]
               and obs[2]["candidates"][other]["status"] == "orphaned"
               and three != two and set(obs[3]["qualified_txids"]) == {replacement, other}, "ERR_REORG")
    return dict(network="regtest", commitment=c.commitment, original=original, replacement=replacement,
                orphan=other, qualified_counts=counts, terminal=terminal, live_qualified=False,
                core_refused=True, recovered=True, duplicate_refused=True,
                replacement_survived=True, requalified=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--isolated-regtest", action="store_true")
    args = parser.parse_args()
    print(json.dumps(qualify() if args.isolated_regtest else dict(broadcast_enabled=False, live_qualified=False),
                     sort_keys=True))


if __name__ == "__main__":
    main()
