"""Drive two isolated browser contexts across the actual loopback preview."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nodes import pair
from premium import HERE, Case
from preview import make_server
from qualify import prepare
from wallet_review import inspect


def run(dest):
    os.umask(0o077)
    dest.mkdir()
    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        folder = Path(temp).resolve()
        signer, obs, miner = stack.enter_context(pair(folder))
        buyer, worker, policy, payee = prepare(signer, obs, miner, folder, "web", 10000, build_draft=False)
        info = dict(dest=str(dest), folder=str(folder), **policy, payee=payee)
        for r in (buyer, worker):
            srv = stack.enter_context(make_server(r))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            stack.callback(srv.shutdown)
            stack.callback(srv.lock.close)
            info[r.name] = srv.url
            info[r.name + "key"] = Case(r).s["key"]
        p = subprocess.Popen(
            ["node", HERE / "tests/customer.cjs"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        try:

            def reply(d):
                print(json.dumps(d), file=p.stdin, flush=True)

            reply(info)
            for line in p.stdout:
                msg = json.loads(line)
                if msg["action"] == "sign":
                    summary, b64 = inspect(
                        folder / "09-wallet.zip",
                        msg["txid"],
                        500,
                        5,
                        lambda *args: signer.rpc(*args, wallet="customer"),
                        int(time.time()),
                    )
                    assert (
                        summary["recipient"] == payee
                        and summary["change_address"] == policy["change"]
                        and summary["amount_sat"] == 10000
                    )
                    reviewed = folder / "reviewed.psbt"
                    subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            HERE / "wallet_review.py",
                            folder / "09-wallet.zip",
                            "--wallet",
                            "customer",
                            "--datadir",
                            signer.root,
                            "--port",
                            signer.port,
                            "--txid",
                            msg["txid"],
                            "--max-fee",
                            "500",
                            "--max-rate",
                            "5",
                            "--out",
                            reviewed,
                        ],
                        check=True,
                        stdout=subprocess.DEVNULL,
                    )
                    assert reviewed.read_text() == b64
                    r = signer.rpc("walletprocesspsbt", b64, "true", "ALL", "false", "true", wallet="customer")
                    assert r["complete"] and r["hex"] == signer.rpc("finalizepsbt", r["psbt"])["hex"]
                    (folder / "signed.hex").write_text(r["hex"] + "\n")
                    reply({})
                elif msg["action"] == "mine":
                    obs.rpc("generatetoaddress", 2, miner)
                    obs.export(signer)
                    reply({"tip": signer.rpc("getbestblockhash")})
                else:
                    raise RuntimeError("Unexpected test action")
            assert p.wait(timeout=10) == 0
            assert Case(buyer).s["stage"] == Case(worker).s["stage"] == "confirmed"
            print(
                "PASS separate browser contexts, all ZIP handoffs, wallet inspection and signature, two confirmations and operator replay"
            )
        finally:
            if p.poll() is None:
                p.kill()


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve())
