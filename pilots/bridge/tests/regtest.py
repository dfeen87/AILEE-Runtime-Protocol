"""Disposable Core 30.2 lab only. No configurable wallet, datadir or destination."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager

from pilots.network import components as op
from pilots.bridge import inclusion as inc
from pilots.bridge.native import Binaries, compact, sha
from pilots.bridge.contract import require


def reader():
    binaries = Binaries(*(os.environ["BRIDGE_" + k] for k in
                          ("CLOCK", "CLOCK_SHA256", "VERIFY", "VERIFY_SHA256")))
    return inc.Reader(Path(os.environ["BRIDGE_SAMPLE"]), os.environ["BRIDGE_APPROVAL"], binaries, 3)


def reader_args(r):
    return ["--bridge", str(r.bridge), "--approval-sha256", r.approval_sha256,
            "--clock", r.binaries.clock, "--clock-sha256", r.binaries.clock_sha256,
            "--verifier", r.binaries.verifier, "--verifier-sha256", r.binaries.verifier_sha256,
            "--minimum-confirmations", str(r.minimum)]


def _port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _install(name, pin, root):
    executable = Path(shutil.which(name)).resolve(strict=True)
    data = inc.read(executable, 256 * 1024 * 1024)
    require(sha(data) == os.environ[pin], "Core binary pin")
    path = root / name
    op.atomic_write_new_mode(path, data, 0o500)
    flags = ["-regtest", "-datadir=" + str(root), "--version"]
    version = subprocess.check_output([str(path), *flags], env={"PATH": ""}, timeout=10)
    require(b"version v30.2.0" in version.splitlines()[0], "Core version")
    return str(path)


class _Core:
    """Mirror tests/test_regtest_dual_clock.py with private binaries and bounded calls."""

    def __init__(self, root):
        self.root = root
        self.daemon = _install("bitcoind", "CORE_DAEMON_SHA256", root)
        self.cli = _install("bitcoin-cli", "CORE_CLI_SHA256", root)
        self.port = _port()
        self.args = ["-regtest", "-datadir=" + str(root), "-rpcport=" + str(self.port)]
        self.cookie = root / "regtest" / ".cookie"
        self.process = None
        self.remaining = 256

    def call(self, *args):
        self.remaining -= 1
        require(self.remaining >= 0, "RPC budget")
        cmd = [self.cli, *self.args, "-rpcconnect=127.0.0.1", "-rpcclienttimeout=5", *args]
        rc, out, _ = op.run_scrubbed(cmd, cwd=self.root, env={"PATH": ""}, timeout_s=10)
        if rc:
            raise RuntimeError("isolated regtest RPC unavailable")
        return out.decode().strip()

    def start(self):
        require(self.process is None, "already started")
        self.process = subprocess.Popen(
            [self.daemon, *self.args, "-nosettings", "-server=1", "-rpcbind=127.0.0.1",
             "-rpcallowip=127.0.0.1", "-listen=0", "-connect=0", "-dnsseed=0",
             "-discover=0", "-printtoconsole=0", "-fallbackfee=0.0001"],
            cwd=self.root, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, env={"PATH": ""})
        deadline = time.monotonic() + 20
        while self.process.poll() is None and time.monotonic() < deadline:
            if self.cookie.is_file():
                try:
                    info = json.loads(self.call("getblockchaininfo"))
                    require(info["chain"] == "regtest" and self.call("getblockhash", "0") == inc.GENESIS,
                            "isolated regtest required")
                    return
                except RuntimeError:
                    pass
            time.sleep(0.2)
        raise RuntimeError("isolated regtest start failed")

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.process = None

    def wallet(self, *args):
        return self.call("-rpcwallet=miner", *args)

    def mine(self, count):
        require(1 <= count <= 101, "mine bound")
        return json.loads(self.call("generatetoaddress", str(count), self.address))

    def anchor(self, data):
        # P2PKH miner and change keep the entire transaction inside its txid.
        raw = self.wallet("createrawtransaction", "[]", json.dumps({"data": data}))
        funded = json.loads(self.wallet("fundrawtransaction", raw, '{"change_type":"legacy"}'))
        signed = json.loads(self.wallet("signrawtransactionwithwallet", funded["hex"]))
        require(signed["complete"] is True, "synthetic transaction")
        txid = self.call("sendrawtransaction", signed["hex"])
        block, = self.mine(1)
        return txid, block


@contextmanager
def isolated():
    with tempfile.TemporaryDirectory(prefix="bridge-regtest-") as name:
        core = _Core(Path(name).resolve())
        try:
            core.start()
            core.call("createwallet", "miner")
            core.address = core.wallet("getnewaddress", "", "legacy")
            core.mine(101)
            yield core
        finally:
            core.stop()


def select_tip(core):
    """Verifier's independent node read. No exporter or proof inputs."""
    info = json.loads(core.call("getblockchaininfo"))
    require(info["chain"] == "regtest" and info["blocks"] == info["headers"]
            and info["initialblockdownload"] is False, "node not ready")
    raw = compact(dict(version=inc.TIP, network="regtest", genesis=core.call("getblockhash", "0"),
                       height=info["blocks"], hash=info["bestblockhash"]))
    inc.trusted_tip(raw, sha(raw))
    return raw


def export(core, commitment, txid, block_hash):
    """Untrusted export. Read the active segment separately from the verifier."""
    block = json.loads(core.call("getblock", block_hash, "1"))
    require(block["hash"] == block_hash and len(block["tx"]) == 2 and block["tx"][1] == txid,
            "expected coinbase and one anchor")
    tip_height = int(core.call("getblockcount"))
    start = block["height"]
    require(1 <= tip_height - start + 1 <= inc.MAX_DEPTH, "export depth")
    headers = [core.call("getblockheader", core.call("getblockhash", str(n)), "false")
               for n in range(start, tip_height + 1)]
    tx = core.call("getrawtransaction", txid, "false", block_hash)
    # Exactly two leaves, anchor at index one. The only sibling is the
    # coinbase txid converted from RPC display order to internal byte order.
    branch = [bytes.fromhex(block["tx"][0])[::-1].hex()]
    return compact(dict(version=inc.ATTACHMENT, network="regtest", commitment_hex=commitment,
                        anchor_tx_hex=tx, txid=txid, tx_index=1, merkle_branch_hex=branch,
                        anchor_height=start, anchor_block_hash=block_hash, headers_hex=headers))
