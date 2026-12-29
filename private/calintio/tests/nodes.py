"""Two disposable, peerless regtest nodes. No default wallet or datadir."""

import json
import os
import shutil
import socket
import subprocess
import time
from contextlib import contextmanager
from decimal import Decimal


class Node:
    def __init__(self, root, wallet):
        self.root = root.resolve()
        self.root.mkdir(mode=0o700)
        self.cli = shutil.which("bitcoin-cli")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = str(sock.getsockname()[1])
        self.opts = ["-regtest", "-datadir=" + str(self.root), "-rpcport=" + self.port]
        self.proc = subprocess.Popen(
            [
                shutil.which("bitcoind"),
                *self.opts,
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                "-server=1",
                "-connect=0",
                "-listen=0",
                "-discover=0",
                "-dnsseed=0",
                "-txindex=1",
                "-nosettings",
                "-fallbackfee=0.00002",
                "-printtoconsole=0",
                "-disablewallet=" + str(int(not wallet)),
            ],
            env={},
            stdout=subprocess.DEVNULL,
        )

    def ready(self):
        for _ in range(100):
            try:
                if self.rpc("getblockchaininfo")["chain"] == "regtest":
                    return
            except subprocess.CalledProcessError:
                time.sleep(0.1)
        raise RuntimeError("Regtest startup failed")

    def rpc(self, *args, wallet=None):
        cmd = [self.cli, *self.opts, "-rpcconnect=127.0.0.1", "-rpcclienttimeout=8"]
        if wallet:
            cmd.append("-rpcwallet=" + wallet)
        r = subprocess.run([*cmd, *map(str, args)], capture_output=True, env={}, timeout=12)
        if r.returncode and args[0] != "getblockchaininfo":
            print(r.stderr.decode()[:200], flush=True)
        r.check_returncode()
        raw = r.stdout.decode().strip()
        if not raw:
            return None
        if args[0] in (
            "getblockhash",
            "getbestblockhash",
            "getnewaddress",
            "getrawchangeaddress",
            "sendtoaddress",
            "getblock",
            "sendrawtransaction",
        ):
            return raw
        return json.loads(raw, parse_float=Decimal)

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=25)

    def export(self, other):
        for h in range(other.rpc("getblockcount") + 1, self.rpc("getblockcount") + 1):
            block = self.rpc("getblock", self.rpc("getblockhash", h), 0)
            result = other.rpc("submitblock", block)
            if result is not None:
                raise RuntimeError("Block transfer refused")
        if self.rpc("getbestblockhash") != other.rpc("getbestblockhash"):
            raise RuntimeError("Tip mismatch")


@contextmanager
def pair(root):
    signer = Node(root / "signer", True)
    try:
        obs = Node(root / "observer", False)
        try:
            signer.ready()
            obs.ready()
            for n in ("faucet", "customer", "operator", "other"):
                signer.rpc("createwallet", n)
            miner = signer.rpc("getnewaddress", "", "bech32", wallet="faucet")
            signer.rpc("generatetoaddress", 105, miner)
            signer.export(obs)
            os.environ.update(AILEE_CORE_DIR=str(obs.root), AILEE_CORE_CLI=obs.cli, AILEE_CORE_PORT=obs.port)
            yield signer, obs, miner
        finally:
            obs.close()
    finally:
        signer.close()
