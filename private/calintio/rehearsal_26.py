"""Reproducible two-device local regtest preview for AILEE Verify 2.6.

Starts a fully isolated, loopback-only stack with zero manual ZIP uploads and zero terminal
commands required after launch (except optional external signer interaction in its own window):
  - Blind, authenticated, bounded, WAL-mode SQLite relay (relay.py)
  - Four isolated P2P-connected disposable regtest bitcoind nodes:
      * customer-wallet  (faucet + customer wallets, isolated from Calintio & relay)
      * operator-wallet  (operator payee wallet only, disjoint from customer)
      * customer-obs     (wallet-disabled txindex observer for Customer Calintio)
      * operator-obs     (wallet-disabled txindex observer for Operator Calintio)
  - Operator Calintio server (separate workspace, own identity, own observer env)
  - Customer Calintio server (separate workspace, own identity, own observer env, service selector)
  - Separate-origin External Signer companion (wallet review, explicit signing, disposable lab miner)

Use --persist <dir> to keep state across restarts and test durable recovery.
No mainnet access, no real wallet credentials, no public execution endpoint.
"""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from research_menu import STREAMLINED_MENU, streamlined_stop
from contextlib import ExitStack
from pathlib import Path

from external_signer import make_signer_server
from premium import BIN, HERE, Case, init, parse, require
from preview import make_server
from relay import make_relay_server

sys.path.insert(0, str(HERE / "tests"))
from nodes import Node


class P2PNode(Node):
    def __init__(self, root: Path, wallet: bool, peer_ports: list[int] | None = None):
        self.root = root.resolve()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.cli = shutil.which("bitcoin-cli")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = str(sock.getsockname()[1])
        with socket.socket() as psock:
            psock.bind(("127.0.0.1", 0))
            self.p2p_port = int(psock.getsockname()[1])
        self.opts = ["-regtest", "-datadir=" + str(self.root), "-rpcport=" + self.port]
        extra = [f"-port={self.p2p_port}"]
        for pp in peer_ports or []:
            extra.append(f"-addnode=127.0.0.1:{pp}")
        self.proc = subprocess.Popen(
            [
                shutil.which("bitcoind"),
                *self.opts,
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                "-server=1",
                "-listen=1",
                "-bind=127.0.0.1",
                "-discover=0",
                "-dnsseed=0",
                "-txindex=1",
                "-nosettings",
                "-fallbackfee=0.00002",
                "-printtoconsole=0",
                "-disablewallet=" + str(int(not wallet)),
                *extra,
            ],
            env={},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def wait_synced(nodes: list[P2PNode], timeout_s: float = 20.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            tips = [n.rpc("getbestblockhash") for n in nodes]
            if len(set(tips)) == 1:
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError("Regtest nodes did not converge to the same tip")


def sync_all_blocks(src: P2PNode, others: list[P2PNode]) -> None:
    # Fast deterministic fallback alongside P2P so tests never flake on gossip timers.
    for other in others:
        try:
            src.export(other)
        except Exception:
            pass


def start_stack(root: Path, stack: ExitStack, *, relay_port: int = 0, existing: bool = False):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    nodes_dir = root / "nodes"
    nodes_dir.mkdir(mode=0o700, exist_ok=True)

    # Start 4 isolated regtest nodes connected via loopback P2P.
    cu_wallet = P2PNode(nodes_dir / "customer-wallet", True)
    stack.callback(cu_wallet.close)
    cu_wallet.ready()

    op_wallet = P2PNode(nodes_dir / "operator-wallet", True, [cu_wallet.p2p_port])
    stack.callback(op_wallet.close)
    op_wallet.ready()

    cu_obs = P2PNode(nodes_dir / "customer-obs", False, [cu_wallet.p2p_port, op_wallet.p2p_port])
    stack.callback(cu_obs.close)
    cu_obs.ready()

    op_obs = P2PNode(nodes_dir / "operator-obs", False, [cu_obs.p2p_port, op_wallet.p2p_port])
    stack.callback(op_obs.close)
    op_obs.ready()

    all_nodes = [cu_wallet, op_wallet, cu_obs, op_obs]
    for n in (op_wallet, cu_obs, op_obs):
        try:
            n.rpc("addnode", f"127.0.0.1:{cu_wallet.p2p_port}", "onetry")
        except Exception:
            pass

    if not existing:
        cu_wallet.rpc("createwallet", "faucet")
        cu_wallet.rpc("createwallet", "customer")
        op_wallet.rpc("createwallet", "operator")
        miner = cu_wallet.rpc("getnewaddress", "", "bech32", wallet="faucet")
        cu_wallet.rpc("generatetoaddress", 105, miner)
        customer_addr = cu_wallet.rpc("getnewaddress", "", "bech32", wallet="customer")
        operator_addr = op_wallet.rpc("getnewaddress", "", "bech32", wallet="operator")
        txid = cu_wallet.rpc("sendtoaddress", customer_addr, "0.00020000", wallet="faucet")
        cu_wallet.rpc("generatetoaddress", 2, miner)
        sync_all_blocks(cu_wallet, [op_wallet, cu_obs, op_obs])
        wait_synced(all_nodes)
        (root / "miner.txt").write_text(miner + "\n", encoding="ascii")
        b_dir = root / "buyer"
        o_dir = root / "operator"
        catalog = parse((HERE / "catalog.json").read_bytes())
        init(
            b_dir,
            "buyer",
            customer_addr,
            catalog["web"]["manifest"],
            HERE / "fixtures/web",
            service_selectable=True,
        )
        init(o_dir, "operator", operator_addr)
    else:
        for w in ("faucet", "customer"):
            try:
                cu_wallet.rpc("loadwallet", w)
            except Exception:
                pass
        try:
            op_wallet.rpc("loadwallet", "operator")
        except Exception:
            pass
        miner = (root / "miner.txt").read_text(encoding="ascii").strip()
        b_dir = root / "buyer"
        o_dir = root / "operator"
        sync_all_blocks(cu_wallet, [op_wallet, cu_obs, op_obs])
        wait_synced(all_nodes)

    relay_srv = make_relay_server(root / "relay.sqlite3", "127.0.0.1", relay_port)
    threading.Thread(target=relay_srv.serve_forever, daemon=True).start()
    stack.callback(relay_srv.server_close)
    stack.callback(relay_srv.shutdown)

    handoff_dir = root / "wallet-handoff"
    handoff_dir.mkdir(mode=0o700, exist_ok=True)

    def _sync_chain():
        sync_all_blocks(cu_obs, [cu_wallet, op_wallet, op_obs])
        sync_all_blocks(cu_wallet, [op_wallet, cu_obs, op_obs])

    def _wait_mempool():
        # Wait briefly for any mempool propagation to cu_obs before mining on cu_obs (matches 2.5 browser.py).
        deadline = time.time() + 1.0
        while time.time() < deadline:
            try:
                if cu_obs.rpc("getrawmempool"):
                    return
            except Exception:
                pass
            time.sleep(0.1)

    signer_srv = make_signer_server(
        handoff_dir=handoff_dir,
        cli=cu_wallet.cli,
        wallet_datadir=cu_wallet.root,
        wallet_port=cu_wallet.port,
        wallet_name="customer",
        lab_miner_datadir=cu_obs.root,
        lab_miner_port=cu_obs.port,
        lab_miner_wallet=None,
        lab_miner_addr=miner,
        pre_mine_fn=_wait_mempool,
        sync_fn=_sync_chain,
    )
    threading.Thread(target=signer_srv.serve_forever, daemon=True).start()
    stack.callback(signer_srv.server_close)
    stack.callback(signer_srv.shutdown)

    cu_obs_env = {"AILEE_CORE_CLI": cu_obs.cli, "AILEE_CORE_DIR": str(cu_obs.root), "AILEE_CORE_PORT": cu_obs.port}
    op_obs_env = {"AILEE_CORE_CLI": op_obs.cli, "AILEE_CORE_DIR": str(op_obs.root), "AILEE_CORE_PORT": op_obs.port}

    buyer_srv = stack.enter_context(
        make_server(
            b_dir,
            relay_url=relay_srv.url,
            observer_env=cu_obs_env,
            wallet_handoff=handoff_dir,
            signer_url=signer_srv.url,
        )
    )
    threading.Thread(target=buyer_srv.serve_forever, daemon=True).start()
    stack.callback(buyer_srv.lock.close)
    stack.callback(buyer_srv.shutdown)

    op_srv = stack.enter_context(
        make_server(
            o_dir,
            relay_url=relay_srv.url,
            observer_env=op_obs_env,
        )
    )
    threading.Thread(target=op_srv.serve_forever, daemon=True).start()
    stack.callback(op_srv.lock.close)
    stack.callback(op_srv.shutdown)

    return {
        "root": root,
        "relay": relay_srv,
        "buyer": buyer_srv,
        "operator": op_srv,
        "signer": signer_srv,
        "cu_wallet": cu_wallet,
        "op_wallet": op_wallet,
        "cu_obs": cu_obs,
        "op_obs": op_obs,
        "miner": miner,
        "sync_chain": _sync_chain,
    }


def main():
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--persist", type=Path, help="Keep workspaces, relay DB, and nodes across restarts")
    ap.add_argument("--no-open", action="store_true")
    args = ap.parse_args()
    for exe in ("bitcoin-cli", "bitcoind"):
        require(shutil.which(exe), f"{exe} required on PATH")
    require(BIN.is_file(), "Build/place the 2.5.0 binary at bin/ailee-verify first")

    with ExitStack() as stack:
        if args.persist:
            root = args.persist.resolve()
            existing = (root / "buyer/case.json").exists()
        else:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="ailee-26-regtest-"))).resolve()
            existing = False
        env = start_stack(root, stack, existing=existing)
        print("AILEE VERIFY 2.6 • STREAMLINED PRIVATE REGTEST PREVIEW", flush=True)
        print("Workspace:", root, "(persistent)" if args.persist else "(disposable — deleted on quit)", flush=True)
        print("Blind relay health:", env["relay"].url + "/health", flush=True)
        print("Operator UI:", env["operator"].url, flush=True)
        print("Customer UI:", env["buyer"].url, flush=True)
        print("External Signer (separate origin):", env["signer"].url, flush=True)
        print("Buyer service key:", Case(env["buyer"].root).s["key"], flush=True)
        print("Operator service key:", Case(env["operator"].root).s["key"], flush=True)
        print("All 9 inter-host artifacts flow via E2E-encrypted blind relay.", flush=True)
        print("Zero manual ZIP uploads and zero terminal commands needed after setup.", flush=True)
        print("Keep these links private. Press Enter or type quit to stop.", flush=True)
        if not args.no_open:
            webbrowser.open(env["operator"].url)
            webbrowser.open(env["buyer"].url)
            webbrowser.open(env["signer"].url)
        try:
            while True:
                line = input(STREAMLINED_MENU)
                if streamlined_stop(line):
                    break
        except (KeyboardInterrupt, EOFError):
            pass


if __name__ == "__main__":
    main()
