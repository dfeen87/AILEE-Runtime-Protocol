"""Gate B. Core signs only from newly generated, temporary regtest wallets."""

import base64
from hashlib import sha256
import concurrent.futures
import copy
import json
import os
from pathlib import Path
import shutil
import tempfile
from economy import Lab, save, read, require


def race(fn):
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda _: fn(), range(2)))
    require(sorted(p.returncode for p in results) == [0, 1], [(p.returncode, p.stderr) for p in results])
    return json.loads(next(p.stdout for p in results if p.returncode == 0))


class Settlement(Lab):
    def witness(self, who, challenge):
        # BIP322 simple: construct the two virtual transactions independently in
        # the harness. Core signs only the disposable regtest key's zero prevout.
        script = bytes.fromhex(self.call("getaddressinfo", self.addr[who], wallet=who)["scriptPubKey"])
        tag = sha256(b"BIP0322-signed-message").digest()
        msg = sha256(tag + tag + challenge.encode()).digest()
        spend = (
            bytes(4)
            + b"\x01"
            + bytes(32)
            + b"\xff" * 4
            + b"\x22\x00\x20"
            + msg
            + bytes(4)
            + b"\x01"
            + bytes(8)
            + bytes([len(script)])
            + script
            + bytes(4)
        )
        prev = sha256(sha256(spend).digest()).digest()
        sign = bytes(4) + b"\x01" + prev + bytes(9) + b"\x01" + bytes(8) + b"\x01\x6a" + bytes(4)
        desc = [dict(txid=prev[::-1].hex(), vout=0, scriptPubKey=script.hex(), amount="0.00000000")]
        signed = self.call("signrawtransactionwithwallet", sign.hex(), json.dumps(desc), "ALL", wallet=who)
        require(signed["complete"], "wallet proof signing")
        stack = self.call("decoderawtransaction", signed["hex"])["vin"][0]["txinwitness"]
        witness = bytes([len(stack)]) + b"".join(bytes([len(v) // 2]) + bytes.fromhex(v) for v in stack)
        return "smp" + base64.b64encode(witness).decode()

    def sign(self, plan):
        processed = self.call("walletprocesspsbt", plan["psbt"], wallet="customer")
        require(processed["complete"], "not signed")
        raw = self.call("finalizepsbt", processed["psbt"])["hex"]
        require(self.call("decoderawtransaction", raw)["txid"] == plan["txid"], "txid")
        return raw

    def gate_b(self, output):
        r = self.root
        g = self.grant_path
        args = [g, *self.opts]

        def wallet(*a, **kw):
            return self.run("customer", "wallet", *a, **kw)

        def policy(fee):
            wallet("policy", "--max-fee-sat", fee, "--max-debit-sat", 100000, "--max-rate", 5, "--min-depth", 2)

        def submit(plan, signed_bytes, *extra, **kw):
            path = r / plan["txid"]
            if not path.exists():
                path.write_text(signed_bytes)
            return wallet("submit", *args, *extra, "--signed", path, "--txid", plan["txid"], **kw)

        def balance(who="alice"):
            return self.run(who, "rewards", "balance", offline=True)

        def claim(who, **kw):
            return self.run(who, "rewards", "claim", *args, **kw)

        status = wallet("status")
        require(status["network"] == "regtest" and not status["control_proven"], status)
        wallet("register", self.addr["customer"][:-1] + "!", fail="bad address")
        self.run("local", "service", "init", "local", "--network", "mainnet")
        self.run("local", "wallet", "register", self.addr["bob"], fail="wrong network")
        wallet("prove", "AA==", fail="invalid wallet proof")
        signature = self.witness("customer", status["challenge"])
        require(wallet("prove", signature)["control_proven"], "BIP322")
        self.run("bob", "wallet", "prove", signature, fail="foreign address proof")
        self.run(
            "local",
            "wallet",
            "submit",
            *args,
            "--txid",
            "0" * 64,
            "--signed",
            r / "missing",
            fail="mainnet dispatch disabled",
        )
        require(balance()["net_sat"] == 0, "premature income")
        claim("alice", fail="unanchored claim")
        policy(350)
        wallet("prepare", *args, fail="local fee ceiling")
        policy(1000)
        anchor = wallet("prepare", *args)
        require(anchor["fee_sat"] == 400, "anchor fee")
        signed = self.sign(anchor)
        wrong = r / "bad"
        corrupted = bytearray.fromhex(signed)
        corrupted[-6] ^= 1
        wrong.write_text(corrupted.hex())
        wallet("submit", *args, "--signed", wrong, "--txid", anchor["txid"], fail="wrong signature")
        (r / anchor["txid"]).write_text(signed)
        race(lambda: submit(anchor, signed, raw=True))
        self.checks.append("concurrent anchor payouts")
        submit(anchor, signed, fail="duplicate anchor")
        self.mine(1)
        claim("alice", fail="shallow claim")
        self.mine(1)
        self.run("alice", "rewards", "sync", *args)
        require(balance()["eligible_for_new_claim_sat"] == 38400, balance())
        claims = [race(lambda: claim("alice", raw=True)), claim("bob"), claim("carol")]
        self.checks.append("concurrent claims")
        claim("alice", fail="duplicate claim")
        require(balance()["pending_sat"] == 38400 and balance()["confirmed_sat"] == 0, "pending")
        bogus = copy.deepcopy(claims)
        bogus[0]["signature"] = "00" * 64
        wallet("prepare", *args, "--claims", save(r / "bogus", bogus), fail="unauthorized claim")
        extra = ["--claims", save(r / "claims", claims)]
        payout = wallet("prepare", *args, *extra)
        require(payout["fee_sat"] == 600 and payout["stage"] == "settlement", payout)
        raw = self.sign(payout)
        changed = bytearray.fromhex(raw)
        changed[59] ^= 1
        wrong.write_text(changed.hex())
        wallet("submit", *args, *extra, "--signed", wrong, "--txid", payout["txid"], fail="changed destination or fee")
        wallet("submit", *args, *extra, "--signed", wrong, "--txid", "0" * 64, fail="wrong permit")
        # A forwarding client kills the process after Core accepts but before the acknowledgement.
        shim = r / "interrupt"
        shim.write_text(
            "#!/bin/sh\n" + self.cli + ' "$@" || exit 1\ncase "$*" in *sendrawtransaction*) kill -9 $PPID;; esac\n'
        )
        shim.chmod(0o700)
        p = submit(payout, raw, *extra, env={"AILEE_CORE_CLI": str(shim)}, raw=True)
        require(p.returncode == -9 and payout["txid"] in self.call("getrawmempool"), (p.returncode, p.stderr))
        self.checks.append("process killed after broadcast")
        submit(payout, raw, *extra, fail="interrupted broadcast retry")

        def sync(who="alice"):
            return self.run(who, "rewards", "sync", *args)

        require(sync()["state"] == "pending", "mempool")
        blocks = self.mine()
        require(sync("customer")["state"] == "confirmed", "restart recovery")
        require(sync()["state"] == "confirmed" and balance()["confirmed_sat"] == 38400, "first confirmation")
        first = wallet("proof", *args, *extra)
        self.call("invalidateblock", blocks[0])
        require(sync()["state"] != "confirmed" and balance()["confirmed_sat"] == 0, "reorg")
        submit(payout, raw, *extra, fail="reorg retry")
        self.miner = self.call("getnewaddress", wallet="customer")
        self.mine(3)
        tip = self.call("getbestblockhash")

        def verify(proof, fail=None):
            return self.run(
                None, "verify-settlement", save(r / "proof", proof), *self.opts, "--tip", tip, offline=True, fail=fail
            )

        verify(first, "orphaned inclusion")
        proof = wallet("proof", *args, *extra)
        checked = verify(proof)
        for name in ["funding", "anchor", "settlement"]:
            bad = copy.deepcopy(proof)
            bad[name]["merkle"] = "00" * 100
            verify(bad, "damaged " + name + " proof")
        require(checked["confirmed"] and checked["payout_sat"] == 96000, checked)
        actual = {}
        for who, amount in [("alice", 38400), ("bob", 38400), ("carol", 19200), ("auditor", 2000)]:
            require(sync(who)["state"] == "confirmed", "recovery")
            actual[who] = round(self.call("getreceivedbyaddress", self.addr[who], 1, wallet=who) * 100000000)
            require(actual[who] == amount and balance(who)["confirmed_sat"] == amount, (actual, who, balance(who)))
        for doc, expected in [(anchor, 400), (payout, 600)]:
            tx = self.call("gettransaction", doc["txid"], wallet="customer")
            require(round(-tx["fee"] * 100000000) == expected and tx["confirmations"] >= 2, "fee or depth")
        hist = self.run("alice", "rewards", "history", offline=True)
        graph = self.run("alice", "service", "graph", offline=True)
        require(graph["earned_sat"] == 38400 and len(hist["events"]) >= 5, "reward history")
        save(r / "graph", graph["dual_clock"])
        self.run(None, "verify-dual-clock", "--bundle", r / "graph", offline=True)
        journal = self.run("alice", "service", "journal", offline=True)

        def verify_log(log, fail=None):
            return self.run(
                None,
                "service",
                "verify-journal",
                save(r / "events", log),
                "--head",
                graph["head"],
                "--key",
                self.reg["alice"]["identity"]["key"],
                offline=True,
                fail=fail,
            )

        require(verify_log(journal)["verified"], "journal verification")
        verify_log(journal[:-1], "retained head truncation")
        corrupt = copy.deepcopy(journal)
        corrupt[-1]["event"]["payload"]["net_sat"] = 1
        verify_log(corrupt, "tampered reward history")
        if output:
            output.mkdir()
            shutil.copytree(self.files, output / "inputs")
            save(output / "settlement.json", proof)
            save(output / "orphaned.json", first)
            save(output / "plans.json", dict(anchor=anchor, settlement=payout))
            save(
                output / "pins.json",
                dict(pin=self.pin, tip=tip, head=graph["head"], key=self.reg["alice"]["identity"]["key"]),
            )
            save(output / "history.json", hist)
            save(output / "journal.json", journal)
            save(output / "graph.json", graph)
        # Test an independently wallet-signed, higher-fee conflict. No funding substitution.
        active = self.call("getrawtransaction", payout["txid"], "true")["blockhash"]
        self.call("invalidateblock", active)
        conflict = self.call(
            "createrawtransaction",
            json.dumps([dict(txid=anchor["txid"], vout=0)]),
            json.dumps({self.addr["customer"]: "0.00097000"}),
        )
        alternative = self.call("signrawtransactionwithwallet", conflict, wallet="customer")["hex"]
        replacement = self.call("sendrawtransaction", alternative)
        require(
            replacement in self.call("getrawmempool") and payout["txid"] not in self.call("getrawmempool"),
            "replacement",
        )
        require(sync()["state"] == "quarantined" and balance()["net_sat"] == 0, "conflict must freeze")
        conflict_blocks = self.mine(2)
        submit(payout, raw, *extra, fail="replacement cannot release attempt")
        wallet("proof", *args, *extra, fail="conflicting payment has no valid proof")
        require(sync()["state"] == "quarantined", "confirmed conflict")
        self.call("invalidateblock", conflict_blocks[0])
        self.call("reconsiderblock", active)
        require(
            self.call("getbestblockhash") == tip and sync()["state"] == "confirmed", "original active-chain recovery"
        )
        if output:
            save(output / "post-conflict.json", self.run("alice", "rewards", "history", offline=True))
        # A self-payment to a separate fresh wallet must never create earnings.
        self.call("createwallet", "testonly")
        addr = self.call("getnewaddress", "", "bech32", wallet="testonly")
        self.run("testonly", "service", "init", "testonly", "--network", "regtest")

        def test(*a, **kw):
            return self.run("testonly", "wallet", *a, **kw)

        test("register", addr)
        request = test("test-request", "--amount-sat", 5000, "--rate", 2)
        require(request["estimated_fee_sat"] == 282 and request["reward_sat"] == 0, "preview")
        tx = self.call("sendtoaddress", addr, "0.00005000", wallet="customer")
        test("reconcile-test", tx, "--tip", self.call("getbestblockhash"), fail="unconfirmed test")
        self.mine(3)
        view = test("discover", "testonly")
        require(view["receipts"][0]["txid"] == tx and view["receipts"][0]["sat"] == 5000, "watch-only view")
        current = self.call("getbestblockhash")
        test("reconcile-test", tx, "--tip", "0" * 64, fail="wrong active test tip")
        block = self.call("getrawtransaction", tx, "true")["blockhash"]
        height = self.call("getblockheader", block)["height"]
        successor = [
            self.call("getblockheader", self.call("getblockhash", h), "false") for h in (height + 1, height + 2)
        ]
        imported = dict(
            raw=self.call("getrawtransaction", tx),
            merkle=self.call("gettxoutproof", json.dumps([tx]), block),
            successors=successor,
        )
        test(
            "reconcile-test",
            tx,
            "--tip",
            current,
            "--import",
            save(r / "import", dict(imported, successors=successor[:-1])),
            offline=True,
            fail="shallow imported test proof",
        )
        # Independent retained guest context for the same public destination.
        self.run("guest", "service", "init", "guest", "--network", "regtest")
        self.run("guest", "wallet", "register", addr)
        self.run("guest", "wallet", "test-request", "--amount-sat", 5000, "--rate", 2)
        guest = self.run(
            "guest",
            "wallet",
            "reconcile-test",
            tx,
            "--tip",
            current,
            "--import",
            save(r / "import", imported),
            offline=True,
        )
        require(guest["received_sat"] == 5000 and balance("guest")["confirmed_sat"] == 0, "import without income")
        if output:
            save(output / "external.json", imported)
            save(output / "test-only.json", dict(address=addr, amount=5000, txid=tx, tip=current))
        receipt = test("reconcile-test", tx, "--tip", current)
        require(
            receipt["received_sat"] == 5000 and receipt["reward_sat"] == 0 and balance("testonly")["net_sat"] == 0,
            "test is not income",
        )
        test("reconcile-test", tx, "--tip", current, fail="repeat self-funded test")
        require(
            test("verify-test", tx, "--tip", current, offline=True)["received_sat"] == 5000, "offline test verification"
        )
        print(
            json.dumps(
                dict(
                    gate="B",
                    self_funded_test=receipt,
                    conflict_txid=replacement,
                    checks=self.checks,
                    proof=checked,
                    received_sat=actual,
                    funding_fee_outside_budget_sat=self.funding_fee,
                    participant_cost_sat=99000 + self.funding_fee,
                )
            )
        )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, Settlement(Path(tmp)) as lab:
        lab.setup()
        lab.gate_a()
        lab.gate_b(Path(os.environ["EVIDENCE"]) if "EVIDENCE" in os.environ else None)
