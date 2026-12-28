"""Wallet-free, loopback-only extension and displacement of a reference block."""
import json
from pathlib import Path
import tempfile
from pilots.mainnet import chain_view as cv, observatory as obs
from pilots.operations.node_trials import lab as node
from pilots.mainnet.tests import test_anchor_set as archived
from pilots.mainnet import upstream
from pilots.bridge.tests.regtest import reader
from .lab import tick


def replay():
    records, contexts, pin = archived.make_sequence([0,1,2,None,3,4])
    cv.require(pin == "5d4363ec481260a2b2a5b32847de2e655e2d7c2e7fd4fbb825ce0d1a8318568f", "archive head")
    bridge = upstream.read_bridge(archived.FIXTURE)
    result = archived.evaluate(bridge, reader().binaries, records, contexts, pin)
    expected = [0,0,1,0,1,1]
    events = result["observations"]
    cv.require([x["qualified_commitment_count"] for x in events] == expected
               and events[3]["status"] == "unavailable" and not events[3]["orphaned_anchors"]
               and events[4]["qualified_txids"] == [archived.REPLACEMENT]
               and events[4]["candidates"][archived.SECOND]["status"] == "orphaned"
               and len(events[5]["qualified_txids"]) == 2, "frozen journal")
    return result


def trial():
    scope = cv.sha(b"research/rollback")
    events = []
    with tempfile.TemporaryDirectory() as home, node() as (core, tip):
        path = Path(home)/"native"
        sample = None
        reference = tip["hash"]
        for action in ("initial", "advance", "invalidate", "new branch", "restart"):
            if action == "advance":
                core.call("generatetodescriptor", "3", "raw(51)")
            elif action == "invalidate":
                core.call("invalidateblock", reference)
            elif action == "new branch":
                core.call("generatetodescriptor", "5", "raw(52)")
            info = json.loads(core.call("getblockchaininfo"))
            ref = json.loads(core.call("getblockheader", reference))
            sample = tick(path, scope, 100, sample, core=core)
            x = obs.inspect_sample(sample, scope)
            doc = json.loads(sample.raw)
            row = dict(action=action, height=info["blocks"], hash=info["bestblockhash"],
                       work=info["chainwork"], reference_confirmations=ref["confirmations"],
                       native_height=x["external_height"], native_hash=x["external_tip_hash"],
                       native_work=doc["external_chainwork"], connected=x["external_connected"],
                       quarantined=x["quarantined"], selected=x["selected"], tick=x["tick"],
                       root=x["root"], count=x["count"], snapshot=x["snapshot_pin"],
                       state_bytes=sum(p.stat().st_size for p in path.iterdir() if p.is_file()),
                       local_only=all(not cp["on_chain_settled"] and not cp["anchor_inclusion_verified"]
                                      for cp in doc["checkpoints"]))
            events.append(row)
            print(json.dumps(row), flush=True)
    cv.require([r["height"] for r in events] == [48,51,47,52,52]
               and [r["reference_confirmations"] for r in events] == [1,4,-1,-1,-1]
               and all(r["connected"] and not r["quarantined"] and r["local_only"]
                       and r["hash"] == r["native_hash"] and r["height"] == r["native_height"]
                       and int(r["work"],16) == int(r["native_work"],16)
                       and r["selected"] and r["selected"] == events[0]["selected"]
                       and r["tick"] == i*100 for i,r in enumerate(events,1)), "native rollback")
    return events


if __name__ == "__main__":
    trial()
    print(json.dumps(dict(separate_archived_regtest_replay=replay())))
