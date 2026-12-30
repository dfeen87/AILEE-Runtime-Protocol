"""Real loopback browsers with a wallet-free phase and a separate disposable regtest phase."""

from pathlib import Path
import tempfile, subprocess, sys, os
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from free import lab
from free_protocol import DRIVERS, replay, collect, validate, destination, number, exact
from premium import HERE, encode, parse, require
from nodes import pair


def run(root, out, mobile, addr=None):
    out.mkdir(parents=True)
    drivers = list(DRIVERS) if addr is None else ["web", "history"]
    cmds = []
    launch = subprocess.Popen

    def monitor(args, *a, **kw):
        prog = Path(args[0]).name
        if prog == "ailee-verify":
            assert args[1:4] == ["service", "exchange", "manifest"] or args[1] in [
                "verify-web-graph",
                "render-report",
                "verify-custody-chain",
                "verify-history-interchange",
                "verify-web-computation",
                "verify-collective-package",
            ], args[:4]
            cmds.append(args[1])
        elif prog != "node":
            raise AssertionError("Unexpected subprocess " + prog)
        return launch(args, *a, **kw)

    with patch("subprocess.Popen", monitor), lab(root) as servers:
        config = {k: s.url for k, s in servers.items()}
        config.update(dest=str(out), mobile=mobile, drivers=drivers, address=addr)
        subprocess.run(
            ["node", HERE / "tests/free_browser.cjs"], input=encode(config), check=True, timeout=180
        )
        c = servers["customer"].actor
        s = c.load()
        op = servers["operator"].actor.load()
        assert len(op["used"]) == len(op["attempts"]) == len(drivers)
        assert len(s["archive"]) == len(drivers) and "address" not in s
        assert set(cmds) >= {"service", "verify-web-graph"}
        assert not any("wallet" in p.name or p.name == "registration.json" for p in root.rglob("*"))
        catalog = parse((HERE / "catalog.json").read_bytes())
        evidence = []
        for dr in drivers:
            chain = parse((out / (dr + ".json")).read_bytes())
            pin = next(h for h, row in s["archive"].items() if row == chain)
            job = validate(chain, c.pins, 5)
            files, n = collect(HERE / "fixtures" / dr, job["manifest"])
            res = replay(chain, c.pins, files, pin)
            assert (
                n == catalog[dr]["input_bytes"] and res["report"] == catalog[dr]["native_report_commitment"]
            )
            assert res["driver"] == dr
            assert not res["payment_verified"] and not res["earnings_verified"] and res["fee_sat"] == 0
            evidence.append(res)
        (out / "audit.json").write_bytes(
            encode(
                dict(
                    pins=c.pins,
                    results=evidence,
                    observed_native_commands={k: cmds.count(k) for k in set(cmds)},
                    wallet_calls=0,
                    operator_attempts=len(op["attempts"]),
                    reserved_bytes=sum(op["used"].values()),
                )
            )
        )
        tip = s.get("tip")
        if addr:
            assert tip["destination"] == addr and tip["amount_sat"] == 2500 and not tip["payment_verified"]
            assert "tip" not in op and "amount_sat" not in str(op)
        else:
            assert tip is None
        return tip


def external_review(details, expected, approved):
    # Test harness only. No preview route or request can trigger this wallet decision.
    exact(details, "choice destination amount_sat network request operator payment_verified")
    require(
        details == expected
        and details["network"] == "regtest"
        and details["choice"] == "prepared"
        and details["payment_verified"] is False,
        "Reject changed wallet handoff",
    )
    destination(details["destination"])
    number(details["amount_sat"], 100000, 546)
    require(approved is True, "Wallet decision declined")


def main(dest):
    assert __debug__
    os.umask(0o077)
    dest.mkdir()
    for mobile in (False, True):
        with tempfile.TemporaryDirectory() as td:
            run(Path(td) / "case", dest / ("mobile" if mobile else "desktop"), mobile)
    with tempfile.TemporaryDirectory() as td, pair(Path(td)) as (wallet, obs, miner):
        assert wallet.rpc("getblockchaininfo")["chain"] == obs.rpc("getblockchaininfo")["chain"] == "regtest"
        addr = wallet.rpc("getnewaddress", "", "bech32", wallet="operator")
        assert wallet.rpc("getaddressinfo", addr, wallet="operator")["ismine"]
        # Fund ONLY the external, disposable test wallet, without disclosing it to Calintio.
        payer = wallet.rpc("getnewaddress", "", "bech32", wallet="customer")
        wallet.rpc("sendtoaddress", payer, "0.00030000", wallet="faucet")
        wallet.rpc("generatetoaddress", 2, miner)
        for mobile in (False, True):
            label = "tip-mobile" if mobile else "tip-desktop"
            tip = run(Path(td) / label, dest / label, mobile, addr)
            expected = dict(tip, destination=addr, amount_sat=2500, network="regtest")
            for data, decision in [
                (tip, False),
                ({**tip, "destination": payer}, True),
                ({**tip, "amount_sat": 2501}, True),
            ]:
                try:
                    external_review(data, expected, decision)
                except ValueError:
                    pass
                else:
                    raise AssertionError("Wallet should refuse")
            assert wallet.rpc("getreceivedbyaddress", addr, 0, wallet="operator") == 0
        external_review(tip, expected, True)
        # Explicit test-only wallet decision, one direct regtest payment. Never an app RPC.
        txid = wallet.rpc("sendtoaddress", addr, "0.00002500", wallet="customer")
        assert wallet.rpc("getreceivedbyaddress", addr, 2, wallet="operator") == 0
        wallet.rpc("generatetoaddress", 2, miner)
        wallet.export(obs)
        tx = obs.rpc("getrawtransaction", txid, "true")
        outputs = [o for o in tx["vout"] if o["scriptPubKey"].get("address") == addr]
        assert len(outputs) == 1 and outputs[0]["value"] * 10**8 == 2500
        assert (
            tx["confirmations"] == 2
            and wallet.rpc("getreceivedbyaddress", addr, 2, wallet="operator") * 10**8 == 2500
        )
        fee = int(-wallet.rpc("gettransaction", txid, wallet="customer")["fee"] * 10**8)
        assert fee > 0
        audit = dict(
            handoff=tip,
            external_wallet_decision="test harness only, after preview shutdown",
            destination=addr,
            txid=txid,
            network="regtest",
            amount_sat=2500,
            fee_sat=fee,
            observer_tip=obs.rpc("getbestblockhash"),
            depth=tx["confirmations"],
            output=outputs[0]["n"],
            raw_transaction=tx["hex"],
            operator_received_test_sat=2500,
            preview_payment_verified=False,
            before_external_approval_sat=0,
            decline_and_substitution_checks=3,
        )
        (dest / "external-regtest.json").write_bytes(encode(audit))
        print("PASS external regtest decision, refusals, recipient and independent observer depth 2")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
