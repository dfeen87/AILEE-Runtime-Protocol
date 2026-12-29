"""Single-host browser qualification. Only --disposable-regtest starts the isolated tip fixture."""

import argparse
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from free_browser import external_review
from nodes import pair

from premium import HERE, encode, parse


def browser(root, dest, **extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith("AILEE_")}
    cfg = dict(root=str(root), dest=str(dest), **extra)
    subprocess.run(
        ["node", HERE / "tests/center_browser.cjs"], input=encode(cfg), check=True, timeout=200, env=env
    )
    report = parse((dest / "report.json").read_bytes())
    assert report["passed"]
    for row in report["drivers"]:
        d = row["driver"]
        args = [
            sys.executable,
            "-B",
            HERE / "free_protocol.py",
            dest / (d + ".json"),
            HERE / "fixtures" / d,
            "--request",
            row["request"],
        ]
        for key, value in report["pins"].items():
            args.extend(["--" + key, value])
        with tempfile.TemporaryDirectory() as td:
            result = parse(
                subprocess.check_output(args, env={"PATH": "", "HOME": td}, cwd=td, timeout=45)
            )
        assert result["report"] == row["report"] and result["locally_replayed"]
        assert not result["payment_verified"] and not result["earnings_verified"]
        print("Offline replay matched", d, row["report"])
    return report


def rehearse(dest):
    with tempfile.TemporaryDirectory() as directory, pair(Path(directory)) as (wallet, obs, miner):
        root = Path(directory) / "practice"
        assert (
            wallet.rpc("getblockchaininfo")["chain"]
            == obs.rpc("getblockchaininfo")["chain"]
            == "regtest"
        )
        address = wallet.rpc("getnewaddress", "", "bech32", wallet="operator")
        assert wallet.rpc("getaddressinfo", address, wallet="operator")["ismine"]
        payer = wallet.rpc("getnewaddress", "", "bech32", wallet="customer")
        wallet.rpc("sendtoaddress", payer, "0.00030000", wallet="faucet")
        wallet.rpc("generatetoaddress", 2, miner)
        report = browser(root, dest / "tip", address=address)
        assert not (root / ".control-session").exists()
        request = report["drivers"][0]["request"]
        tip = parse((root / "customer/state.json").read_bytes())["tip"]
        expected = dict(
            choice="prepared",
            destination=address,
            amount_sat=2500,
            network="regtest",
            request=request,
            operator=report["pins"]["operator"],
            payment_verified=False,
        )
        assert wallet.rpc("getreceivedbyaddress", address, 0, wallet="operator") == 0
        external_review(tip, expected, True)
        # Separate fixture only. The UI process has already exited.
        txid = wallet.rpc("sendtoaddress", address, "0.00002500", wallet="customer")
        wallet.rpc("generatetoaddress", 2, miner)
        wallet.export(obs)
        tx = obs.rpc("getrawtransaction", txid, "true")
        outputs = [o for o in tx["vout"] if o["scriptPubKey"].get("address") == address]
        assert len(outputs) == 1 and outputs[0]["value"] * 10**8 == 2500
        assert (
            tx["confirmations"] == 2
            and wallet.rpc("getreceivedbyaddress", address, 2, wallet="operator") * 10**8 == 2500
        )
        note = dict(
            request=request,
            network="regtest",
            destination=address,
            txid=txid,
            amount_sat=2500,
            output=outputs[0]["n"],
            depth=tx["confirmations"],
            tip=obs.rpc("getbestblockhash"),
            observed_at=int(time.time()),
        )
        fee = int(-wallet.rpc("gettransaction", txid, wallet="customer")["fee"] * 10**8)
        (dest / "observation.json").write_bytes(encode(note))
        (dest / "external.json").write_bytes(
            encode(
                dict(
                    before_sat=0,
                    fee_sat=fee,
                    after_test_sat=2500,
                    observer_transaction=tx["hex"],
                    payment_verified_by_app=False,
                )
            )
        )
        browser(root, dest / "observed", observation=note)
        print("PASS isolated regtest, two confirmations, unverified display, fee", fee)


if __name__ == "__main__":
    assert __debug__
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path)
    p.add_argument("--disposable-regtest", action="store_true")
    args = p.parse_args()
    dest = args.output.resolve()
    dest.mkdir()
    for label in ("desktop", "mobile"):
        with tempfile.TemporaryDirectory() as td:
            browser(Path(td) / "case", dest / label, mobile=label == "mobile")
    with tempfile.TemporaryDirectory() as td:
        browser(Path(td) / "case", dest / "exceptions", exceptions=True)
    if args.disposable_regtest:
        rehearse(dest)
