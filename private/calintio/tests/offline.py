"""Identity-free replay of the five archived orders and the replacement branch."""

import sys, tempfile, json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from premium import BIN, DRIVERS, EX, SR, call, parse, require, unpack


def replay(folder, binary):
    audit = parse((folder / "audit.json").read_bytes())
    result = parse((folder / "verified.json").read_bytes())
    with tempfile.TemporaryDirectory() as d:

        def run(*args):
            return call(binary, args, Path(d))

        policy = [
            "--pin",
            audit["pin"],
            "--trust",
            folder / "trust.json",
            "--evidence",
            folder / "evidence",
            "--at",
            audit["at"],
        ]
        verified = run(*EX, "verify", folder / "delivery.json", *policy)
        require(
            verified["recipient_replay_verified"] and verified["report"] == result["delivery_report"],
            "Delivery mismatch",
        )
        raw = unpack(folder / "10-receipt.zip", ["receipt.json"], large=True)["receipt.json"]
        require(raw == (folder / "receipt.json").read_bytes(), "ZIP differs from archived receipt")

        def receipt(name, tip):
            return run(*SR, "verify", folder / name, *policy, "--tip", tip, "--minimum-confirmations", 2)

        r = receipt("receipt.json", audit["tip"])
        require(
            r == result
            and r["txid"] == audit["txid"]
            and r["accounting"]["receipt_settled_sat"] == audit["customer_test_sat"]
            and r["verified"]
            and r["native_batch_earned_sat"] == 0,
            "Archived result mismatch",
        )
        if "reorganization" in audit:
            x = audit["reorganization"]
            try:
                receipt("receipt.json", x["tip"])
            except ValueError:
                pass
            else:
                raise ValueError("Detached proof accepted")
            latest = receipt("replacement.json", x["reconfirmed_tip"])
            require(latest["verified"] and latest["txid"] == r["txid"], "Replacement transaction mismatch")
        print(
            json.dumps(
                {
                    "driver": r["driver"],
                    "verified_at_archived_tip": True,
                    "txid": r["txid"],
                    "depth": r["payment_depth"],
                    "replacement_replayed": "reorganization" in audit,
                }
            )
        )


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve()
    for driver in DRIVERS:
        replay(root / driver, Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else BIN)
