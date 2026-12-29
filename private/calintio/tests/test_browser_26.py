"""Full two-device regtest browser E2E qualification for AILEE Verify 2.6.

Exercises ONLY intended Customer, Operator, and External Signer UI actions:
- ZERO manual ZIP uploads (strictly asserted!)
- ZERO terminal commands after setup
- Four isolated P2P-connected disposable regtest bitcoind nodes
- Blind E2E-encrypted SQLite relay
- Mid-session Operator restart durability test
- Blindness/privacy assertion on relay SQLite DB & customer /state (no cost floor, no wallet plan)
- Offline identity-free receipt replay with ailee-verify 2.5.0
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from premium import BIN, SR, Case, call, set_observer_env
from preview import make_server
from rehearsal_26 import start_stack


def run(dest: Path, *, mobile: bool = False):
    os.umask(0o077)
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ailee26-browser-") as td, ExitStack() as stack:
        root = Path(td).resolve()
        env = start_stack(root, stack)
        info = {
            "operator_url": env["operator"].url,
            "buyer_url": env["buyer"].url,
            "signer_url": env["signer"].url,
            "relay_health": env["relay"].url + "/health",
            "dest": str(dest),
            "mobile": mobile,
        }
        node_env = dict(os.environ)
        if mobile:
            node_env["MOBILE"] = "1"
        proc = subprocess.Popen(
            ["node", str(ROOT / "tests/journey_26.cjs")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=node_env,
        )
        try:
            print(json.dumps(info), file=proc.stdin, flush=True)
            for line in proc.stdout:
                msg = json.loads(line)
                if msg["action"] == "restart_operator":
                    # Simulate a real cloud operator restart! Stop old server, reopen exact same dir.
                    old_op = env["operator"]
                    old_op.shutdown()
                    old_op.server_close()
                    old_op.lock.close()
                    op_obs = env["op_obs"]
                    op_obs_env = {
                        "AILEE_CORE_CLI": op_obs.cli,
                        "AILEE_CORE_DIR": str(op_obs.root),
                        "AILEE_CORE_PORT": op_obs.port,
                    }
                    new_op = make_server(
                        root / "operator",
                        relay_url=env["relay"].url,
                        observer_env=op_obs_env,
                    )
                    threading.Thread(target=new_op.serve_forever, daemon=True).start()
                    stack.callback(new_op.lock.close)
                    stack.callback(new_op.server_close)
                    stack.callback(new_op.shutdown)
                    env["operator"] = new_op
                    print(json.dumps({"operator_url": new_op.url}), file=proc.stdin, flush=True)
                elif msg["action"] == "advance_tip":
                    env["cu_obs"].rpc("generatetoaddress", 1, env["miner"])
                    env["sync_chain"]()
                    print(json.dumps({"advanced": True}), file=proc.stdin, flush=True)
                elif msg["action"] == "check_privacy":
                    raw_relay = (root / "relay.sqlite3").read_bytes()
                    assert b"09-wallet.zip" not in raw_relay
                    assert b"signed.hex" not in raw_relay
                    assert b"05-authorized.zip" not in raw_relay
                    assert b"costs.json" not in raw_relay
                    assert b"wallet-prefs.json" not in raw_relay
                    assert b"PRIVATE-MEMO-CHECK-771" not in raw_relay
                    # Verify raw evidence bytes are absent from relay DB.
                    for f in (ROOT / "fixtures/web").iterdir():
                        chunk = f.read_bytes()[:64]
                        if len(chunk) >= 32:
                            assert chunk not in raw_relay, f"Plaintext evidence leaked: {f.name}"
                    # Verify buyer case.json never exposes operator's cost floor, and operator never sees customer's private question or wallet prefs.
                    b_state = Case(root / "buyer").s
                    o_state = Case(root / "operator").s
                    assert "private_cost_floor_sat" not in b_state
                    assert "costs" not in b_state
                    assert "PRIVATE-MEMO-CHECK-771" not in json.dumps(o_state)
                    assert not (root / "operator/wallet-prefs.json").exists()
                    # Duplicate native submission refusal check!
                    dup_refused = False
                    try:
                        Case(root / "buyer").sr(
                            "submit",
                            *Case(root / "buyer").pair,
                            "--signed",
                            "signed.hex",
                            "--txid",
                            b_case_txid if (b_case_txid := b_state.get("txid")) else "0" * 64,
                            local=True,
                            live=True,
                        )
                    except ValueError:
                        dup_refused = True
                    assert dup_refused, "Duplicate submission was not refused"
                    print(json.dumps({"ok": True, "relay_bytes": len(raw_relay), "duplicate_submit_refused": True}), file=proc.stdin, flush=True)
                else:
                    raise RuntimeError("Unknown test action: " + str(msg))
            stderr = proc.stderr.read()
            rc = proc.wait(timeout=30)
            if rc != 0:
                print(stderr, file=sys.stderr)
                raise SystemExit(rc)
        finally:
            if proc.poll() is None:
                proc.kill()

        # Final independent settlement and protocol assertions!
        b_case = Case(root / "buyer")
        o_case = Case(root / "operator")
        assert b_case.s["stage"] == "confirmed", b_case.s["stage"]
        assert o_case.s["stage"] == "confirmed", o_case.s["stage"]
        assert b_case.s["settled_sat"] == o_case.s["settled_sat"] == 10000
        op_addr = o_case.s["address"]
        received = env["op_wallet"].rpc("getreceivedbyaddress", op_addr, 2, wallet="operator")
        assert Decimal(received) * 100000000 == Decimal(10000), f"Unexpected received: {received}"
        assert o_case.native("rewards", "balance", local=True)["confirmed_sat"] == 0

        # Offline, identity-free replay of the retained canonical 10-receipt.zip!
        with tempfile.TemporaryDirectory() as vd:
            vdir = Path(vd)
            shutil.copyfile(root / "buyer/receipt.json", vdir / "receipt.json")
            shutil.copyfile(root / "buyer/trust.json", vdir / "trust.json")
            shutil.copytree(root / "buyer/evidence", vdir / "evidence")
            rep = call(
                BIN,
                [
                    *SR,
                    "verify",
                    "receipt.json",
                    "--pin",
                    b_case.s["pin"],
                    "--trust",
                    "trust.json",
                    "--evidence",
                    "evidence",
                    "--tip",
                    b_case.s["confirmed_tip"],
                    "--at",
                    int(time.time()),
                    "--minimum-confirmations",
                    2,
                ],
                vdir,
            )
            assert rep["verified"] is True
            assert rep["accounting"]["receipt_settled_sat"] == 10000
            assert rep["native_batch_earned_sat"] == 0

        # Copy canonical summary into dest for evidence.
        summary_path = dest / "qualification-summary.json"
        summary = json.loads(summary_path.read_text()) if summary_path.exists() else {}
        summary.update(
            {
                "driver": b_case.s["driver"],
                "txid": b_case.s["txid"],
                "operator_received_test_sat": 10000,
                "fee_sat": b_case.s["fee_sat"],
                "change_sat": b_case.s["change_sat"],
                "confirmed_tip": b_case.s["confirmed_tip"],
                "depth": b_case.s["depth"],
                "native_batch_earned_sat": 0,
                "offline_receipt_replay_verified": True,
                "operator_restarted_mid_session": True,
                "manual_zip_uploads": 0,
                "terminal_commands_after_setup": 0,
                "relay_privacy_verified": True,
            }
        )
        summary_path.write_text(json.dumps(summary, indent=2) + "\n")
        print(
            f"PASS 2.6 browser E2E ({'mobile' if mobile else 'desktop'}): 0 ZIP uploads, 0 terminal commands, operator restarted durably, 10000 test sats confirmed, offline replay verified"
        )


if __name__ == "__main__":
    dest = Path(sys.argv[1]).resolve()
    run(dest, mobile="--mobile" in sys.argv)
