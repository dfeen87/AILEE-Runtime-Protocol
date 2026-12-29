"""Customer-side read-only Bitcoin Core inspector. Never unlocks, signs or broadcasts."""

import argparse
import json
import os
import subprocess
import tempfile
from decimal import Decimal
from pathlib import Path

from premium import BIN, SR, call, check_args, digest, parse, require, sha, unpack


def sats(v):
    n = Decimal(v) * 100000000
    require(n == int(n), "Non-integral sats")
    return int(n)


def inspect(bundle, txid, cap, rate, rpc, at):
    files = unpack(bundle, ["invoice.json", "acceptance.json", "payment.psbt", "plan.json"])
    p = parse(files["plan.json"])
    a = p["terms"]
    require(
        p["txid"] == digest(txid) and a["max_fee_sat"] <= cap and a["max_rate_sat_vb"] <= rate,
        "Customer permit mismatch",
    )
    policy = {
        "pin": p["order_pin"],
        "quote_sat": a["amount_sat"],
        "payee": a["payee_address"],
        "outpoint": a["funding_outpoint"],
        "funding_sat": a["funding_sat"],
        "change": a["change_address"],
        "max_fee": cap,
        "max_rate": rate,
    }
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for n, raw in files.items():
            (root / n).write_bytes(raw)
        expected = call(
            BIN,
            [
                *SR,
                "check-plan",
                "--invoice",
                "invoice.json",
                "--acceptance",
                "acceptance.json",
                "--psbt",
                "payment.psbt",
                *check_args(policy),
                "--at",
                at,
            ],
            root,
        )
    require(all(expected[k] == p[k] for k in expected if k != "funding_observation"), "Native reconstruction differs")
    b64 = files["payment.psbt"].decode("ascii")
    require(sha(b64.encode()) == p["psbt_sha256"], "Different PSBT bytes")
    info = rpc("getblockchaininfo")
    require(info["chain"] == "regtest" and not info["initialblockdownload"], "Synced regtest wallet required")
    decoded = rpc("decodepsbt", b64)
    tx = decoded["tx"]
    require(
        decoded["psbt_version"] == 0
        and len(tx["vin"]) == 1
        and tx["txid"] == txid
        and decoded["inputs"][0]["sighash"] == "ALL",
        "Unexpected signing format",
    )
    inp = tx["vin"][0]
    require(f"{inp['txid']}:{inp['vout']}" == a["funding_outpoint"], "Wrong funding")
    utxo = rpc("gettxout", inp["txid"], inp["vout"], "true")
    wallet_input = rpc("getaddressinfo", p["funding_address"])
    require(
        utxo
        and wallet_input["ismine"]
        and not utxo["coinbase"]
        and utxo["confirmations"] >= 2
        and utxo["bestblock"] == info["bestblockhash"],
        "Wallet funding unavailable",
    )
    witness = decoded["inputs"][0]["witness_utxo"]
    require(
        witness["scriptPubKey"]["hex"] == utxo["scriptPubKey"]["hex"] == wallet_input["scriptPubKey"]
        and sats(witness["amount"]) == sats(utxo["value"]) == a["funding_sat"],
        "Funding value or script mismatch",
    )
    outputs = tx["vout"]
    require(len(outputs) == (3 if a["change_sat"] else 2), "Unexpected output count")
    payee = rpc("getaddressinfo", a["payee_address"])
    require(
        not payee["ismine"]
        and outputs[0]["scriptPubKey"]["hex"] == payee["scriptPubKey"]
        and sats(outputs[0]["value"]) == a["amount_sat"],
        "Wrong or self payee",
    )
    require(
        outputs[1]["scriptPubKey"]["hex"] == "6a20" + p["receipt_commitment"] and sats(outputs[1]["value"]) == 0,
        "Wrong OP_RETURN",
    )
    if a["change_sat"]:
        change = rpc("getaddressinfo", a["change_address"])
        require(
            change["ismine"]
            and change["ischange"]
            and change["scriptPubKey"] == outputs[2]["scriptPubKey"]["hex"]
            and sats(outputs[2]["value"]) == a["change_sat"],
            "Change must return to this wallet's internal branch",
        )
    require(
        sats(decoded["fee"]) == a["funding_sat"] - sum(sats(x["value"]) for x in outputs) == a["fee_sat"] <= cap
        and a["fee_sat"] <= rate * a["assumed_vbytes"],
        "Fee mismatch",
    )
    require(rpc("getbestblockhash") == info["bestblockhash"], "Recheck after tip change")
    return {
        "network": "regtest",
        "txid": txid,
        "order": p["order_pin"],
        "recipient": a["payee_address"],
        "amount_sat": a["amount_sat"],
        "commitment": p["receipt_commitment"],
        "fee_sat": a["fee_sat"],
        "change_sat": a["change_sat"],
        "change_address": a["change_address"] if a["change_sat"] else None,
        "input_sat": a["funding_sat"],
        "outpoint": a["funding_outpoint"],
        "psbt_sha256": p["psbt_sha256"],
        "sighash": "ALL",
        "signed": False,
        "broadcast": False,
    }, b64


if __name__ == "__main__":
    import time

    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("bundle", type=Path)
    for n in ("wallet", "txid", "datadir", "out"):
        ap.add_argument("--" + n, required=True)
    for n in ("port", "max-fee", "max-rate"):
        ap.add_argument("--" + n, required=True, type=int)
    args = ap.parse_args()

    def rpc(*parts):
        cmd = [
            "bitcoin-cli",
            "-regtest",
            "-rpcconnect=127.0.0.1",
            "-datadir=" + str(Path(args.datadir).resolve()),
            "-rpcport=" + str(args.port),
            "-rpcwallet=" + args.wallet,
            *map(str, parts),
        ]
        raw = subprocess.check_output(cmd, timeout=12).decode().strip()
        if parts[0] == "getbestblockhash":
            return raw
        return json.loads(raw, parse_float=Decimal) if raw else None

    summary, psbt = inspect(args.bundle, args.txid, args.max_fee, args.max_rate, rpc, int(time.time()))
    with open(args.out, "x") as f:
        f.write(psbt)
    print(json.dumps(summary, indent=2))
    print(
        "Compare all fields with your retained order and independent recipient. Signing is a separate wallet decision."
    )
