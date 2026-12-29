"""Provision disposable rehearsal nodes and isolated cases. Signing stays in a separate Core terminal."""

import argparse
import os
import shlex
from research_menu import OFFLINE_MENU, offline_choice
import shutil
import sys
import tempfile
import threading
import webbrowser
from contextlib import ExitStack
from pathlib import Path

from premium import BIN, HERE, Case, init, parse, require
from preview import make_server

sys.path.insert(0, str(HERE / "tests"))
from nodes import pair


def main():
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--no-open", action="store_true")
    args = ap.parse_args()
    for exe in ("bitcoin-cli", "bitcoind", "jq", "shasum"):
        require(shutil.which(exe), f"{exe} required on PATH")
    require(BIN.is_file(), "Build the candidate first")
    with tempfile.TemporaryDirectory(prefix="private-regtest-") as d, ExitStack() as stack:
        root = Path(d).resolve()
        signer, node, miner = stack.enter_context(pair(root))
        addr = signer.rpc("getnewaddress", "", "bech32", wallet="customer")
        payee = signer.rpc("getnewaddress", "", "bech32", wallet="operator")
        change = signer.rpc("getrawchangeaddress", "bech32", wallet="customer")
        txid = signer.rpc("sendtoaddress", addr, "0.00020000", wallet="faucet")
        signer.rpc("generatetoaddress", 2, miner)
        signer.export(node)
        vout = next(
            o["n"]
            for o in signer.rpc("getrawtransaction", txid, "true")["vout"]
            if o["scriptPubKey"].get("address") == addr
        )
        b, w = root / "buyer", root / "operator"
        init(b, "buyer", addr, parse((HERE / "catalog.json").read_bytes())["web"]["manifest"], HERE / "fixtures/web")
        init(w, "operator", payee)
        links = {}
        for r in (b, w):
            srv = stack.enter_context(make_server(r))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            stack.callback(srv.lock.close)
            stack.callback(srv.shutdown)
            if r == b:
                buyer_server = srv
            links[r.name] = srv.url

        print("PRIVATE REGTEST • Keep this terminal open. Closing deletes the disposable cases.")
        print("Use only these two private tabs. Keep their links local.")
        for name, url in links.items():
            print(name, url, flush=True)
            if not args.no_open:
                webbrowser.open(url)
        print("Buyer public key", Case(b).s["key"])
        print("Operator public key", Case(w).s["key"])
        print("Unsigned Web request • ceiling 10500 • one hour • manifest digest", Case(b).s["evidence_sha256"])
        print("Use Open private request builder in the customer case. Save unsigned-request.json.")
        print("Quote 10000 • invoice rate 2 • maximum fee 500 • maximum rate 5 • two blocks")
        print("Operator address", payee)
        print("Customer outpoint", f"{txid}:{vout}")
        print("Customer change", change)
        print("Use the ZIPs in steps 01–08. After wallet export enter wallet below.")
        while True:
            try:
                cmd = offline_choice(input(OFFLINE_MENU))
            except (KeyboardInterrupt, EOFError):
                break
            if cmd == "quit":
                break
            if cmd == "wallet":
                s = Case(buyer_server.root).s
                if s["stage"] != "wallet":
                    print("Complete unsigned export first. No signing or submission here.")
                    continue
                q = shlex.quote
                psbt = q(str(root / "reviewed.psbt"))
                signed = q(str(root / "signed.hex"))
                print("In a separate customer terminal run this READ-ONLY inspection once.")
                print(
                    shlex.join(
                        [
                            sys.executable,
                            "-B",
                            str(HERE / "wallet_review.py"),
                            str(buyer_server.root / "09-wallet.zip"),
                            "--wallet",
                            "customer",
                            "--datadir",
                            str(signer.root),
                            "--port",
                            signer.port,
                            "--txid",
                            s["txid"],
                            "--max-fee",
                            "500",
                            "--max-rate",
                            "5",
                            "--out",
                            str(root / "reviewed.psbt"),
                        ]
                    )
                )
                print(
                    "Compare recipient, amount, commitment, outpoint, change, fee and PSBT digest with the preview. Stop here to decline."
                )
                print(
                    "Only if you explicitly approve, run this separate wallet command once. It signs this regtest transaction without broadcasting."
                )
                cli = shlex.join([signer.cli, *signer.opts, "-rpcconnect=127.0.0.1", "-rpcwallet=customer"])
                print(
                    f"""(set -euC; umask 077; p=$(cat {psbt}); test "$(printf %s "$p" | shasum -a 256 | cut -d' ' -f1)" = {s["psbt_sha256"]}; {cli} walletprocesspsbt "$p" true ALL false true | jq -er 'select(.complete == true) | .hex // error("incomplete")' > {signed})"""
                )
                print(
                    "Select the finalized file in the customer tab. Use Cmd-Shift-G in the Mac file picker.",
                    root / "signed.hex",
                )
            elif cmd == "mine":
                if not node.rpc("getrawmempool"):
                    print("No pending transaction here. Check status without retrying.")
                    continue
                node.rpc("generatetoaddress", 2, miner)
                node.export(signer)
                print("Refresh buyer evidence. Both nodes share the following tip.")
                print(signer.rpc("getbestblockhash"))
                print("Operator wallet test BTC", signer.rpc("getreceivedbyaddress", payee, 2, wallet="operator"))
            elif cmd == "tip":
                print("Wallet node", signer.rpc("getbestblockhash"))
                print("Observer", node.rpc("getbestblockhash"))
            else:
                print(
                    "Choose 1 (wallet), 2 (mine), 3 (tip), or 0 (quit). No automatic signing or broadcast."
                )


if __name__ == "__main__":
    main()
