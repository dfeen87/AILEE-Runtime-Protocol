"""Offline regression check. Bundled pins are test expectations only."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def read(f):
    return json.loads(f.read_bytes())


def check(condition):
    if not condition:
        raise RuntimeError("inconsistent archive")


def replay(binary, base):
    pins = read(base / "pins.json")
    check(
        read(base / "settlement.json")["grant"]["review"]["delivery"]["offer"]["terms"]["customer"]["identity"][
            "network"
        ]
        == "regtest"
    )
    with tempfile.TemporaryDirectory() as tmp:
        sandbox = Path(tmp).resolve()

        def native(*args, reject=False):
            p = subprocess.run(
                [binary, *map(str, args)],
                capture_output=True,
                env={"PATH": "", "AILEE_HOME": str(sandbox / "receiver")},
                timeout=60,
            )
            if reject:
                check(p.returncode == 1 and b"ERR_" in p.stderr and not p.stdout)
                return
            if p.returncode:
                raise RuntimeError(p.stderr[:200])
            return json.loads(p.stdout)

        args = ["--pin", pins["pin"], "--tip", pins["tip"], "--evidence", base / "inputs"]
        report = native("verify-settlement", base / "settlement.json", *args)
        native("verify-settlement", base / "orphaned.json", *args, reject=True)
        check(report["confirmed"] and report["depth"] >= 2 and report["payout_sat"] == 96000)
        log = native("service", "verify-journal", base / "journal.json", "--key", pins["key"], "--head", pins["head"])
        data = read(base / "journal.json")
        graph = read(base / "graph.json")
        check(log["events"] == len(data) == len(graph["edges"]))
        clock = sandbox / "clock"
        clock.write_text(json.dumps(graph["dual_clock"]))
        ticks = native("verify-dual-clock", "--bundle", clock)
        links = []
        for entry, edge in zip(data, graph["edges"]):
            payload = json.dumps(["ailee-service/2", "link", entry], sort_keys=True, separators=(",", ":")) + "\n"
            node = hashlib.sha256(payload.encode()).hexdigest()
            e = entry["event"]
            check(
                edge
                == dict(
                    node=node,
                    parent=e["prev"],
                    tick=e["seq"],
                    kind=e["kind"],
                    request=e["scope"],
                    checkpoint=e["payload"].get("root"),
                    state=e["payload"].get("state"),
                    txid=e["payload"].get("txid"),
                    net_sat=e["payload"].get("net_sat"),
                    report=e["payload"].get("report"),
                )
            )
            if e["tip"]:
                links.append((e["seq"], node, e["tip"]["bestblockhash"]))
        check(
            links
            == [
                (row["observed_at_fast_tick"], row["detail"], row["block"]["block_hash"])
                for row in graph["dual_clock"]["journal_entries"]
            ]
        )
        check(graph["head"] == pins["head"] and log["verified"] and ticks["verified"])
        ext = read(base / "test-only.json")
        native("service", "init", "observer", "--network", "regtest")
        native("wallet", "register", ext["address"])
        native("wallet", "test-request", "--amount-sat", ext["amount"], "--rate", 2)
        receipt = native(
            "wallet", "reconcile-test", ext["txid"], "--tip", ext["tip"], "--import", base / "external.json"
        )
        check(receipt["received_sat"] == 5000 and native("rewards", "balance")["net_sat"] == 0)
        return dict(settlement=report, journal=log, clock=ticks, test_receipt=receipt, orphan_refused=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("binary", type=Path)
    p.add_argument("archive", type=Path)
    a = p.parse_args()
    print(json.dumps(replay(a.binary.resolve(), a.archive.resolve()), indent=2))
