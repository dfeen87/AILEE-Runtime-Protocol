"""Private, ephemeral qualification ONLY. No RPC endpoints, keys or funds accepted."""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path

from nodes import pair

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import wallet_review
from premium import BIN, HERE, Case, call, encode, init, parse, sha, unpack


def dump(p, obj):
    p.write_bytes(encode(obj))


def step(role, action, **kw):
    c = Case(role)
    c.apply(action, c.s["revision"], True, **kw)
    print(role.name, action, "->", c.s["stage"], flush=True)
    return c.s


def refuse(checks, name, fn, *args, **kw):
    try:
        fn(*args, **kw)
    except ValueError as err:
        checks[name] = str(err)[:210]
        return
    raise AssertionError("Expected refusal: " + name)


def prepare(signer, obs, miner, folder, driver, amount, change=True, *, build_draft=True):
    customer = signer.rpc("getnewaddress", "", "bech32", wallet="customer")
    payee = signer.rpc("getnewaddress", "", "bech32", wallet="operator")
    changeaddr = signer.rpc("getrawchangeaddress", "bech32", wallet="customer")
    total = amount + (10000 if change else 306)
    txid = signer.rpc("sendtoaddress", customer, f"{Decimal(total) / 100000000:.8f}", wallet="faucet")
    signer.rpc("generatetoaddress", 2, miner)
    signer.export(obs)
    out = next(
        o["n"]
        for o in signer.rpc("getrawtransaction", txid, "true")["vout"]
        if o["scriptPubKey"].get("address") == customer
    )
    ev = HERE / "fixtures" / driver
    m = parse((HERE / "catalog.json").read_bytes())[driver]["manifest"]
    if driver == "reuse":
        # New workload over the retained Calintio HTML observation, outside canned catalog.
        ev = folder / "input"
        ev.mkdir()
        shutil.copyfile(HERE / "fixtures/reuse/snapshot", ev / "snapshot")
        job = call(BIN, ["compute-web", "--snapshot", "snapshot", "--chunk-bytes", "2048"], ev)
        dump(ev / "receipt", job)
        m["files"]["receipt"] = sha(encode(job))
        m["pins"]["chunk"] = "2048"
    b, o = folder / "buyer", folder / "operator"
    init(b, "buyer", customer, m, ev)
    init(o, "operator", payee)
    if build_draft:
        subprocess.run(
            [
                "node",
                HERE / "tests/draft.cjs",
                driver,
                Case(b).s["evidence_sha256"],
                str(amount + 500),
                folder / "draft.json",
            ],
            check=True,
            timeout=20,
        )
    return b, o, {"outpoint": f"{txid}:{out}", "change": changeaddr, "max_rate": 5, "max_fee": 500}, payee


def journey(signer, obs, miner, folder, dest, driver, amount):
    dest.mkdir()
    checks = {}
    b, o, policy, payee = prepare(signer, obs, miner, folder, driver, amount, driver != "history")
    draft = (folder / "draft.json").read_bytes()

    def transfer(role, name):
        return (role / name).read_bytes()

    c = Case(b)
    refuse(checks, "consent", c.apply, "pair", 0, False, peer=Case(o).s["key"])
    step(b, "pair", peer=Case(o).s["key"])
    step(o, "pair", peer=Case(b).s["key"])
    step(b, "draft", file=draft)
    step(b, "request")
    assert "evidence" not in "".join(unpack(b / "01-request.zip", ["request.json", "manifest.json", "meta.json"]))
    step(o, "inquiry", file=transfer(b, "01-request.zip"))
    refuse(checks, "ceiling", step, o, "quote", amount=amount + 501)
    step(o, "quote", amount=amount)
    step(b, "read_quote", file=transfer(o, "02-quote.zip"))
    pin = step(b, "propose")["pin"]
    refuse(checks, "wrong_pin", step, o, "proposal", file=transfer(b, "03-proposal.zip"), pin="0" * 64)
    step(o, "proposal", file=transfer(b, "03-proposal.zip"), pin=pin)
    step(o, "agree")
    step(b, "agreement", file=transfer(o, "04-agreement.zip"))
    refuse(checks, "approval_required", step, b, "authorize")
    step(b, "approve")
    step(b, "authorize")
    step(o, "authorization", file=transfer(b, "05-authorized.zip"))
    step(o, "deliver")
    refuse(checks, "duplicate_work", step, o, "deliver")
    # Lost delivery export is recovered without dispatch.
    delivery = Case(o).ex("export", "--pin", pin)
    assert delivery == Case(o).read("delivery.json")
    refuse(checks, "payment_before_replay", step, b, "accept")
    if driver == "web":
        p = b / "evidence/graph"
        data = p.read_bytes()
        p.chmod(0o600)
        p.write_bytes(data + b" ")
        refuse(checks, "changed_evidence", step, b, "verify", file=transfer(o, "06-delivery.zip"))
        p.write_bytes(data)
    step(b, "verify", file=transfer(o, "06-delivery.zip"))
    step(b, "review")
    step(o, "receive_review", file=transfer(b, "07-review.zip"))
    step(o, "invoice", rate=2)
    refuse(checks, "payee", step, b, "inspect", file=transfer(o, "08-invoice.zip"), payee=policy["change"])
    step(b, "inspect", file=transfer(o, "08-invoice.zip"), payee=payee)
    refuse(checks, "fee_limit", step, b, "estimate", **{**policy, "max_fee": 300})
    refuse(checks, "rate_limit", step, b, "estimate", **{**policy, "max_rate": 1})
    step(b, "estimate", **policy)
    s = step(b, "accept")
    refuse(checks, "duplicate_acceptance", step, b, "accept")
    step(b, "export")
    recovered = Case(b).recovered()
    assert recovered["plan"]["psbt"] == (b / "payment.psbt").read_text() and not recovered["observe_only"]

    def check(wallet, txid=s["txid"]):
        return wallet_review.inspect(
            b / "09-wallet.zip", txid, 500, 5, lambda *a: signer.rpc(*a, wallet=wallet), int(time.time())
        )

    refuse(checks, "different_wallet", check, "other")
    refuse(checks, "wrong_txid", check, "customer", "f" * 64)
    if s["change_sat"]:

        def wrong_change(*parts):
            # Use a separate real wallet for the change ownership check only.
            wallet = "other" if parts == ("getaddressinfo", policy["change"]) else "customer"
            return signer.rpc(*parts, wallet=wallet)

        refuse(
            checks,
            "foreign_change_before_signing",
            wallet_review.inspect,
            b / "09-wallet.zip",
            s["txid"],
            500,
            5,
            wrong_change,
            int(time.time()),
        )
    summary, psbt = check("customer")
    dump(dest / "wallet-check.json", summary)
    assert summary["signed"] is False and not obs.rpc("getrawmempool")
    # Only test code owns this disposable wallet RPC. No application signing API.
    signed = signer.rpc("walletprocesspsbt", psbt, "true", "ALL", "false", "true", wallet="customer")
    assert signed["complete"]
    final = signer.rpc("finalizepsbt", signed["psbt"])
    assert final["complete"]
    raw = final["hex"]
    assert s["commitment"] in raw
    changed = raw.replace(s["commitment"], "aa" * 32)
    refuse(checks, "different_commitment", step, b, "signed", file=changed.encode())
    recipient_script = signer.rpc("getaddressinfo", payee, wallet="operator")["scriptPubKey"]
    assert recipient_script in raw
    refuse(
        checks,
        "different_recipient",
        step,
        b,
        "signed",
        file=raw.replace(recipient_script, "0014" + "ab" * 20).encode(),
    )
    amount_hex = amount.to_bytes(8, "little").hex()
    refuse(
        checks,
        "different_amount",
        step,
        b,
        "signed",
        file=raw.replace(amount_hex, (amount + 1).to_bytes(8, "little").hex()).encode(),
    )
    if s["change_sat"]:
        scr = signer.rpc("getaddressinfo", policy["change"], wallet="customer")["scriptPubKey"]
        refuse(checks, "different_change", step, b, "signed", file=raw.replace(scr, "0014" + "cc" * 20).encode())
    step(b, "signed", file=raw.encode())
    assert not obs.rpc("getrawmempool")
    refuse(checks, "wrong_permit", step, b, "submit", txid="0" * 64)
    snapshot = transfer(b, "case.json")
    if driver == "reuse":
        # Deliver the real RPC to the disposable observer, but withhold its successful reply.
        shim = folder / "lose-ack"
        import shlex

        shim.write_text(
            "#!/bin/sh\ncase \" $* \" in\n*' sendrawtransaction '*) "
            + shlex.quote(obs.cli)
            + ' "$@" >/dev/null || exit 2; exit 1;;\n'
            + "esac\nexec "
            + shlex.quote(obs.cli)
            + ' "$@"\n'
        )
        shim.chmod(0o700)
        os.environ["AILEE_CORE_CLI"] = str(shim)
        try:
            refuse(checks, "lost_ack", step, b, "submit", txid=s["txid"])
        finally:
            os.environ["AILEE_CORE_CLI"] = obs.cli
        assert Case(b).recovered()["observe_only"] and not Case(b).recovered()["acknowledged"]
    else:
        step(b, "submit", txid=s["txid"])
    refuse(checks, "duplicate_submission", step, b, "submit", txid=s["txid"])
    refuse(
        checks,
        "native_duplicate",
        Case(b).sr,
        "submit",
        *Case(b).pair,
        "--signed",
        "signed.hex",
        "--txid",
        s["txid"],
        local=True,
        live=True,
    )
    # Simulate losing the UI write after native intent and acknowledgement.
    (b / "case.json").write_bytes(snapshot)
    step(b, "recover")
    assert Case(b).recovered()["plan"] is None
    assert obs.rpc("getrawmempool") == [s["txid"]]
    observations = []
    for index in range(3):
        if index:
            obs.rpc("generatetoaddress", 1, miner)
        state = step(b, "observe")
        observations.append(Case(b).read("observation.json"))
        assert state["settled_sat"] == 0 and state["depth"] == index
    assert state["stage"] == "proof"
    obs.export(signer)
    tip = signer.rpc("getbestblockhash")
    refuse(checks, "wrong_tip", step, b, "confirm", tip="0" * 64)
    settled = step(b, "confirm", tip=tip)
    other = step(o, "reconcile", file=transfer(b, "10-receipt.zip"), tip=tip)
    assert settled["settled_sat"] == other["settled_sat"] == amount
    assert signer.rpc("getreceivedbyaddress", payee, 2, wallet="operator") * 100000000 == amount
    assert Case(o).native("rewards", "balance", local=True)["confirmed_sat"] == 0
    for role in (b, o):
        for p in role.glob("*.zip"):
            destfile = dest / p.name
            if destfile.exists():
                assert p.read_bytes() == destfile.read_bytes()
            else:
                shutil.copyfile(p, destfile)
    for n in [
        "draft.json",
        "trust.json",
        "delivery.json",
        "manifest.json",
        "verified.json",
        "receipt.json",
        "plan.json",
    ]:
        shutil.copyfile(b / n, dest / n)
    shutil.copytree(b / "evidence", dest / "evidence")
    audit = {
        "driver": driver,
        "at": int(time.time()),
        "tip": tip,
        "pin": pin,
        "txid": s["txid"],
        "customer_test_sat": amount,
        "fee_sat": s["fee_sat"],
        "change_sat": s["change_sat"],
        "operator_wallet_received_test_sat": amount,
        "independent_administration": False,
        "checks": checks,
        "observations": observations,
        "history": settled["history"],
        "operator_history": other["history"],
    }
    if driver == "collective":
        obs.rpc("invalidateblock", settled["confirmed_block"])
        newtip = obs.rpc("getbestblockhash")
        refuse(
            checks,
            "orphaned_receipt",
            Case(b).sr,
            "verify",
            "receipt.json",
            "--trust",
            "trust.json",
            "--pin",
            pin,
            "--at",
            int(time.time()),
            "--tip",
            newtip,
            "--evidence",
            "evidence",
        )
        for role in (b, o):
            reverted = step(role, "recheck")
            assert reverted["stage"] == "reversed" and reverted["settled_sat"] == 0
        audit["reorganization"] = {"removed": settled["confirmed_block"], "tip": newtip, "settled_sat": 0}
        obs.rpc("generatetoaddress", 2, signer.rpc("getnewaddress", "", "bech32", wallet="faucet"))
        assert step(b, "observe")["stage"] == "proof"
        replacement = obs.rpc("getbestblockhash")
        assert replacement != tip
        step(b, "confirm", tip=replacement)
        step(o, "reconcile", file=transfer(b, "10-receipt.zip"), tip=replacement)
        shutil.copyfile(b / "receipt.json", dest / "replacement.json")
        audit["reorganization"]["reconfirmed_tip"] = replacement
    dump(dest / "audit.json", audit)


if __name__ == "__main__":
    os.umask(0o077)
    if not __debug__:
        raise SystemExit("Assertions required")
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    args.output.mkdir()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d).resolve()
        with pair(root) as nodes:
            for idx, driver in enumerate(("web", "history", "custody", "reuse", "collective")):
                folder = root / driver
                folder.mkdir()
                journey(*nodes, folder, args.output / driver, driver, 10000 + idx * 1000)
    print("PASS five customer-to-wallet journeys")
