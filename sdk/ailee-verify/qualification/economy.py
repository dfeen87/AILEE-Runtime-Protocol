"""Executable integration tests. All wallets, keys and RPC paths are disposable."""

import concurrent.futures
import base64
import copy
import hashlib
from decimal import Decimal
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.environ.get("VERIFY", ROOT / "target/debug/ailee-verify")).resolve()
FIX = ROOT / "tests/fixtures"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, obj):
    path.write_text(json.dumps(obj, sort_keys=True, separators=(",", ":")))
    return path


def read(path):
    return json.loads(path.read_bytes())


def require(ok, detail):
    if not ok:
        raise AssertionError(detail)


class Lab:
    def __init__(self, root):
        self.root = root.resolve()
        self.files = self.root / "inputs"
        self.files.mkdir()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = str(s.getsockname()[1])
        self.flags = ["-regtest", "-datadir=" + str(self.root), "-rpcport=" + self.port]
        self.cli = str(Path(shutil.which("bitcoin-cli")).resolve())
        self.env = dict(PATH="", AILEE_CORE_CLI=self.cli, AILEE_CORE_PORT=self.port, AILEE_CORE_DIR=str(self.root))
        self.checks = []

    def __enter__(self):
        self.proc = subprocess.Popen(
            [
                shutil.which("bitcoind"),
                *self.flags,
                "-server=1",
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                "-connect=0",
                "-listen=0",
                "-discover=0",
                "-dnsseed=0",
                "-txindex=1",
                "-printtoconsole=0",
                "-nosettings",
                "-fallbackfee=0.00002",
            ],
            env={"PATH": ""},
        )
        try:
            for _ in range(100):
                try:
                    if self.call("getblockchaininfo")["chain"] == "regtest":
                        return self
                except subprocess.CalledProcessError:
                    time.sleep(0.1)
            raise RuntimeError("isolated Core unavailable")
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *args):
        self.proc.terminate()
        self.proc.wait(timeout=30)

    def call(self, *args, wallet=None):
        cmd = [self.cli, *self.flags, "-rpcconnect=127.0.0.1", "-rpcclienttimeout=6"]
        if wallet:
            cmd.append("-rpcwallet=" + wallet)
        out = (
            subprocess.check_output([*cmd, *map(str, args)], env={"PATH": ""}, timeout=10, stderr=subprocess.PIPE)
            .decode()
            .strip()
        )
        try:
            return json.loads(out, parse_float=Decimal)
        except json.JSONDecodeError:
            return out

    def mine(self, n=2):
        return self.call("generatetoaddress", n, self.miner)

    def run(self, who, *args, fail=None, offline=False, raw=False, env=None):
        variables = {"PATH": ""} if offline else self.env.copy()
        if who:
            variables["AILEE_HOME"] = str(self.root / who)
        p = subprocess.run([BIN, *map(str, args)], env={**variables, **(env or {})}, capture_output=True, timeout=30)
        if raw:
            return p
        if fail:
            require(p.returncode == 1 and not p.stdout and b"ERR_" in p.stderr, (fail, p.returncode, p.stderr[:300]))
            self.checks.append(fail)
            return
        require(p.returncode == 0, (args[:2], p.stderr[:400]))
        return json.loads(p.stdout)

    def peer(self, who, slot, offer):
        """One loopback exchange with preselected role, slot and out-of-band pin.
        Each process receives a fresh copy. No path or command is chosen by a peer.
        Disposable public vectors only. The transport itself supplies no trust.
        """
        names = tuple(offer["terms"]["tasks"][slot]["files"])

        def frame(sock, obj):
            data = json.dumps(obj, separators=(",", ":")).encode()
            require(0 < len(data) <= 2000000, "frame size")
            sock.sendall(len(data).to_bytes(4, "big") + data)

        def receive(sock):
            with sock.makefile("rb") as stream:
                n = int.from_bytes(stream.read(4), "big")
                require(0 < n <= 2000000, "frame size")
                data = stream.read(n)
                require(len(data) == n, "truncation")
                return json.loads(data)

        def worker(server):
            with server.accept()[0] as peer, tempfile.TemporaryDirectory() as temp:
                peer.settimeout(20)
                doc = receive(peer)
                inputs = Path(temp).resolve()
                for name in names:
                    (inputs / name).write_bytes(base64.b64decode(doc["files"][name], validate=True))
                receipt = self.run(
                    who,
                    "service",
                    "work",
                    save(inputs / "request", doc["offer"]),
                    slot,
                    "--pin",
                    self.pin,
                    "--evidence",
                    inputs,
                )
                frame(peer, receipt)

        with socket.socket() as srv, concurrent.futures.ThreadPoolExecutor(1) as pool:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv.settimeout(20)
            worker_task = pool.submit(worker, srv)
            with socket.create_connection(srv.getsockname(), timeout=20) as sock:
                frame(
                    sock,
                    dict(
                        offer=offer, files={k: base64.b64encode((self.files / k).read_bytes()).decode() for k in names}
                    ),
                )
                worker_task.result(timeout=25)
                return receive(sock)

    def evidence(self):
        f = self.files
        tasks = []

        def task(driver, who, names, pins):
            tasks.append(
                dict(
                    driver=driver,
                    operator=self.reg[who]["identity"]["key"],
                    files={x: digest(f / x) for x in names},
                    pins=pins,
                )
            )

        hist = FIX / "interchange-v1"
        shutil.copy(hist / "catalog-two-witnessed.cbor", f / "history")
        shutil.copy(hist / "catalog-trust.cbor", f / "trust")
        task(
            "history",
            "alice",
            ["history", "trust"],
            dict(
                history_id="a1b2c3d4e5f60718293a4b5c6d7e8f90",
                trust_sha256=digest(f / "trust"),
                witness_key="64b3007f462bd72363961d75151428ddcab9ad04eced009cebd2396f2d59d198",
            ),
        )
        custody = FIX / "custody-v1"
        shutil.copy(custody / "chain.json", f / "chain")
        task("custody", "bob", ["chain"], {k: str(v) for k, v in read(custody / "fixture-pins.json").items()})
        web = FIX / "web-observation-v1"
        if os.getenv("CAPTURE_EXAMPLES") == "1":
            for host, peer, path in [("example.org", "alice", "snapshot"), ("example.com", "bob", "second")]:
                save(f / path, self.run(peer, "inspect-url", "https://" + host + "/", "--snapshot"))
        else:
            shutil.copy(web / "synthetic-snapshot.json", f / "snapshot")
            shutil.copy(FIX / "web-graph-v1/mirror-snapshot.json", f / "second")
        pins = []
        for name, snapshot in (("origin", "snapshot"), ("mirror", "second")):
            receipt = self.run("alice", "compute-web", "--snapshot", f / snapshot, "--chunk-bytes", 256)
            save(f / ("receipt" if name == "origin" else "mirror-receipt"), receipt)
            result = self.run(
                "alice",
                "export-web-package",
                "--snapshot",
                f / snapshot,
                "--receipt",
                f / ("receipt" if name == "origin" else "mirror-receipt"),
                "--chunk-bytes",
                256,
                "--output",
                f / name,
            )
            body = receipt["request"]["body_sha256"]
            pins.append(
                dict(
                    id=name,
                    policy=dict(
                        expected_sha256=body,
                        chunk_bytes=256,
                        workload="ailee-web-byte-profile/1",
                        expected_package_sha256=result["package_sha256"],
                    ),
                )
            )
        save(f / "policies", dict(version="ailee-web-graph-pins/1", nodes=pins))
        graph = self.run(
            "alice",
            "export-web-graph",
            "--pins",
            f / "policies",
            "--package",
            "origin=" + str(f / "origin"),
            "--package",
            "mirror=" + str(f / "mirror"),
            "--link",
            "origin:mirror",
            "--output",
            f / "graph",
        )
        task("web", "alice", ["graph", "policies", "origin", "mirror"], dict(graph=graph["graph_sha256"]))
        task("reuse", "bob", ["snapshot", "receipt"], dict(body=pins[0]["policy"]["expected_sha256"], chunk="256"))
        archive = ROOT / "tests/collective/4"
        for key, name in [("plan", "plan.json"), ("package", "package.bin"), ("inclusion", "proof.json")]:
            shutil.copy(archive / name, f / key)
        report = read(archive / "report.json")
        task(
            "collective",
            "carol",
            ["plan", "package", "inclusion"],
            dict(
                policy=report["policy_pin"],
                commitment=report["commitment"],
                review=report["review_pin"],
                tip=read(archive / "core.json")["tip"],
            ),
        )
        return tasks

    def setup(self):
        self.reg = {}
        self.addr = {}
        for who in ["customer", "auditor", "alice", "bob", "carol"]:
            self.call("createwallet", who)
            self.addr[who] = self.call("getnewaddress", "", "bech32", wallet=who)
            self.run(who, "service", "init", who, "--network", "regtest")
            reg = self.run(who, "service", "enroll", self.addr[who])
            self.reg[who] = reg
            if who != "customer":
                self.run("customer", "service", "admit", save(self.root / "registration", reg))
        self.miner = self.call("getnewaddress", "", "bech32", wallet="customer")
        self.mine(105)
        fund = self.call("sendtoaddress", self.addr["customer"], "0.00100000", wallet="customer")
        self.mine()
        tx = self.call("getrawtransaction", fund, "true")
        index = next(o["n"] for o in tx["vout"] if o["scriptPubKey"].get("address") == self.addr["customer"])
        self.terms = dict(
            customer=self.reg["customer"],
            auditor=self.reg["auditor"],
            operators=[self.reg[x] for x in ["alice", "bob", "carol"]],
            tasks=self.evidence(),
            funding=fund + ":" + str(index),
            funded_sat=100000,
            service_sat=97000,
            anchor_sat=400,
            review_sat=2000,
            settlement_sat=600,
            share_savings=True,
            depth=2,
            min_payout_sat=1000,
        )
        self.funding_fee = round(-self.call("gettransaction", fund, wallet="customer")["fee"] * 100000000)

    def gate_a(self):
        r, t = self.root, self.terms

        def offer(terms, fail=None):
            return self.run("customer", "service", "offer", save(r / "terms", terms), fail=fail)

        for field, val in [
            ("funded_sat", 100001),
            ("review_sat", 99999),
            ("service_sat", 2**64 - 1),
            ("depth", 0),
            ("auditor", t["customer"]),
            ("operators", t["operators"] * 2),
            ("tasks", t["tasks"] * 2),
            ("share_savings", 1),
        ]:
            offer({**t, field: val}, "invalid " + field)
        spoof = copy.deepcopy(t)
        spoof["operators"][0]["address"] = self.addr["bob"]
        offer(spoof, "recipient substitution")
        # Explicit customer approval fences even an otherwise valid key with an old address.
        new_addr = self.call("getnewaddress", "", "bech32", wallet="alice")
        self.run("alice", "service", "enroll", new_addr, fail="implicit rotation")
        rotated = self.run("alice", "service", "enroll", new_addr, "--rotate")
        self.run("customer", "service", "admit", save(r / "registration", rotated))
        self.run("customer", "service", "admit", save(r / "registration", self.reg["alice"]), fail="stale admission")
        offer(t, "retired generation")
        self.addr["alice"] = new_addr
        self.reg["alice"] = rotated
        t["operators"][0] = rotated
        old = copy.deepcopy(t)
        self.run("newcarol", "service", "init", "carol", "--network", "regtest")
        self.run("newcarol", "service", "enroll", self.addr["carol"])
        next_key = self.run("newcarol", "service", "enroll", self.addr["carol"], "--rotate")
        self.run("customer", "service", "admit", save(r / "registration", next_key))
        offer(old, "retired signing key")
        self.run(
            "customer", "service", "admit", save(r / "registration", self.reg["carol"]), fail="stale key readmission"
        )
        (r / "carol").rename(r / "retired")
        (r / "newcarol").rename(r / "carol")
        self.reg["carol"] = next_key
        t["operators"][2] = next_key
        t["tasks"][4]["operator"] = next_key["identity"]["key"]
        self.run("customer", "service", "quote", save(r / "terms", dict(t, min_payout_sat=50000)), fail="uneconomic")
        for consent in [False, True]:
            for delta in [0, 1, 4, 7, 1000000]:
                terms = dict(t, share_savings=consent, funded_sat=t["funded_sat"] + delta)
                q = self.run(None, "service", "quote", save(r / "terms", terms), offline=True)
                require(q["shared_sat"] == 1600 * consent and q["refund_sat"] == 2600 - 1600 * consent + delta, q)
        o = offer(t)
        self.pin = o["pin"]
        self.opts = ["--pin", self.pin, "--evidence", self.files]
        offer(t, "funding replay")

        def work(who, slot, doc=o, fail=None):
            return self.run(who, "service", "work", save(r / "offer", doc), slot, *self.opts, fail=fail)

        work("bob", 0, fail="unassigned identity")
        work("retired", 4, fail="retired operator attempts work")
        changed = copy.deepcopy(o)
        changed["terms"]["settlement_sat"] += 1
        work("alice", 0, changed, "changed budget")
        self.run(
            "alice", "service", "work", save(r / "offer", o), 0, *self.opts, fail="partition blocks work", offline=True
        )
        receipts = []
        for i, who in enumerate(["alice", "bob", "alice", "bob", "carol"]):
            task = t["tasks"][i]
            path = self.files / next(iter(task["files"]))
            data = path.read_bytes()
            path.write_bytes(data + b"!")
            work(who, i, fail="damaged " + task["driver"])
            path.write_bytes(data)
            receipts.append(self.peer(who, i, o))
        delivery = dict(offer=o, receipts=receipts)

        def review(doc, fail=None):
            return self.run("auditor", "service", "review", save(r / "delivery", doc), *self.opts, fail=fail)

        review(dict(offer=o, receipts=receipts[:-1]), "missing receipt")
        review(dict(offer=o, receipts=[receipts[1], *receipts[1:]]), "duplicate receipt")
        bad = copy.deepcopy(delivery)
        bad["receipts"][0]["signature"] = "00" * 64
        review(bad, "forged receipt")
        review_doc = review(delivery)
        path = save(r / "review", review_doc)
        self.grant = self.run("customer", "service", "accept", path, *self.opts)
        self.run("customer", "service", "accept", path, *self.opts, fail="duplicate acceptance")
        self.grant_path = save(r / "grant", self.grant)
        quote = self.run(None, "service", "verify", self.grant_path, *self.opts, offline=True)
        require(
            quote["unit_net_sat"] == 19200
            and quote["refund_sat"] == 1000
            and quote["savings_sat"] == 1600
            and quote["conserved"]
            and not quote["earned"],
            quote,
        )
        self.run(
            None,
            "service",
            "verify",
            self.grant_path,
            "--pin",
            "a" * 64,
            "--evidence",
            self.files,
            offline=True,
            fail="wrong customer request pin",
        )
        self.run("customer", "service", "tick", offline=True)
        graph = self.run("customer", "service", "graph", offline=True)
        require(graph["clock"]["journal_entries_checked"] > 0 and graph["earned_sat"] == 0, graph)
        print(
            json.dumps(
                dict(
                    gate="A",
                    loopback_deliveries=len(receipts),
                    checks=self.checks,
                    quote=quote,
                    graph_head=graph["head"],
                )
            )
        )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, Lab(Path(tmp)) as lab:
        lab.setup()
        lab.gate_a()
