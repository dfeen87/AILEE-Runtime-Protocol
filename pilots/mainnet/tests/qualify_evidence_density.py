"""V50J: actual Core regtest compact evidence anchor and measured vBytes.

Only the disposable isolated regtest wallet creates a transaction. The
complete proof is replayed after the wallet and Core are destroyed.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from pilots.bridge.native import Binaries
from pilots.bridge.tests import regtest
from pilots.mainnet import chain_view as cv,anchor_set as s,observatory as o,upstream as u,evidence_density as d
from pilots.mainnet.tests.qualify_peer_exchange import load,EXCHANGE,INTENT,ROOT,COMMITMENT
from pilots.mainnet.tests.test_anchor_set import step

SCOPE="49"*32

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--paired-members", action="store_true",
                        help="verify both exact member paths in one request-local replay")
    args_cli = parser.parse_args(argv)
    binary=Binaries(*(os.environ[k] for k in ("BRIDGE_CLOCK","BRIDGE_CLOCK_SHA256","BRIDGE_VERIFY","BRIDGE_VERIFY_SHA256")))
    native=os.environ["V50_CONTINUITY_CLOCK"]
    assert cv.sha(Path(native).read_bytes())==binary.clock_sha256 and Path(native).resolve()==Path(binary.clock).resolve()
    original_pins=(INTENT/"pins.json").read_bytes()
    assert cv.sha(original_pins)=="983f76b074759803245cfb3daed744285ca6b20e46076323b4346b4d243fec99"
    pins=json.loads(original_pins);assert pins.pop("commitment")==COMMITMENT
    peer_pins,trust=load()
    with tempfile.TemporaryDirectory(prefix="v50j-native-") as tmp:
        state=Path(tmp)/"state"
        args=[native,"--mode","SIMULATED","--continuity-scope",SCOPE,"--state-dir",str(state),"--select-continuity-tip"]
        off=subprocess.run(args+["--fast-ticks","600","--simulate-external-outage"],env={"PATH":""},capture_output=True,timeout=20,check=True)
        assert not off.stderr
        raw=subprocess.run(args+["--fast-ticks","100","--continuity-state-pin",json.loads(off.stdout)["continuity_snapshot_pin"]],
                           env={"PATH":""},capture_output=True,timeout=20,check=True)
        assert not raw.stderr
        selected=o.NativeSample(raw.stdout,cv.sha(raw.stdout),110,(state/"runtime_meta.json").read_bytes())
        capsule=o.CapsuleContext(selected,SCOPE,(INTENT/"intent.json").read_bytes(),COMMITMENT,
                                 u.read_bridge(ROOT/"bridge-pair-v49"),u.read_admin(INTENT),binary,pins)
        def ctx(side):return [None if i is None else step(i)[0] for i in peer_pins[side]["context_indices"]]
        context=d.EvidenceContext(capsule,(EXCHANGE/"exchange-a.json").read_bytes(),ctx("a"),peer_pins["a"]["head_body_digest"],
                    (EXCHANGE/"exchange-b.json").read_bytes(),ctx("b"),peer_pins["b"]["head_body_digest"],trust,peer_pins["trust_sha256"])
        result=d.build(context);m=result["manifest"];digest=result["commitment"];manifest=cv.canonical(m)
        assert m["distinct_replayed_histories"]==2 and m["selected_native_checkpoint_count"]==14
        records=[];contexts=[];previous="0"*64
        def capture(core,txid,tx_raw,block_hash):
            nonlocal previous
            tip_raw=regtest.select_tip(core);tip=json.loads(tip_raw);start=tip["height"]-11
            headers=[core.call("getblockheader",core.call("getblockhash",str(n)),"false") for n in range(start,tip["height"]+1)]
            w=cv.canonical({"version":"ailee-mainnet-anchor-regtest-window/1","network":"regtest",
                            "genesis":tip["genesis"],"start_height":start,"headers_hex":headers})
            ctx=s.RegtestContext(tip_raw,cv.sha(tip_raw),w)
            proof=None
            if block_hash:
                p=json.loads(regtest.export(core,digest,txid,block_hash))
                assert p["anchor_tx_hex"]==tx_raw
                proof={"anchor_height":p["anchor_height"],"anchor_block_hash":block_hash,"tx_index":p["tx_index"],
                       "tx_count":2,"merkle_branch_hex":p["merkle_branch_hex"]}
            raw=s.make_record("regtest",digest,len(records)+1,previous,s.view_selection(ctx),
                               [{"txid":txid,"txid_serialization_hex":tx_raw,"inclusion":proof}])
            records.append(raw);contexts.append(ctx);previous=s.hash_domain(s.RECORD_DOMAIN,raw)
        with regtest.isolated() as core:
            txid,block=core.anchor(digest)
            tx_raw=core.call("getrawtransaction",txid,"false",block)
            decoded=json.loads(core.call("decoderawtransaction",tx_raw))
            assert decoded["txid"]==txid and decoded["hash"]==txid
            size=decoded["vsize"]
            # The qualification uses a legacy P2PKH wallet and change, so
            # full serialized bytes equal virtual bytes. No witness estimate.
            assert size==len(bytes.fromhex(tx_raw))==decoded["size"] and decoded["weight"]==4*size
            core.mine(2);capture(core,txid,tx_raw,block)
            core.call("invalidateblock",block)
            for _ in range(3):core.call("generateblock",core.address,"[]")
            capture(core,txid,tx_raw,None)
            if txid not in json.loads(core.call("getrawmempool")):
                assert core.call("sendrawtransaction",tx_raw)==txid
            replacement,=core.mine(1);assert replacement!=block
            core.mine(2);capture(core,txid,tx_raw,replacement)
        report=d.replay_anchors(manifest,digest,context,records,contexts,previous,network="regtest",minimum=3)
        assert [x["qualified_commitment_count"] for x in report["observations"]]==[1,0,1]
        assert report["observations"][1]["orphaned_anchors"][0]["txid"]==txid
        extra = {}
        if args_cli.paired_members:
            proofs = tuple(cv.canonical(d.member_proof(result, i)) for i in range(2))
            members = d.verify_pair(manifest, digest, proofs, context)
            cv.require(members == tuple(result["members"]), "ERR_BATCH_MEMBERS")
            extra["paired_members"] = True
        else:
            for i in range(2):
                member=d.verify_member(manifest,digest,cv.canonical(d.member_proof(result,i)),context)
                assert member==result["members"][i]
        print("V50J_COMPACT_EVIDENCE_DENSITY_GATE_PASS",json.dumps({"commitment":digest,"network":"regtest",
              "actual_legacy_transaction_vbytes":size,"commitment_payload_bytes":32,"transaction_count":1,
              "distinct_replayed_histories":m["distinct_replayed_histories"],
              "independently_replayed_execution_records":m["independently_replayed_execution_records"],
              "selected_native_checkpoint_count":m["selected_native_checkpoint_count"],
              "local_only_checkpoint_count":m["local_only_checkpoint_count"],
              "peer_reconciliation_status":m["reconciliation_status"],"peer_reconciliation_required":m["reconciliation_required"],
              "qualified_counts":[1,0,1],"mainnet_anchored":False,"independent_administration_proven":False, **extra},
              sort_keys=True),flush=True)

if __name__=="__main__":main()
