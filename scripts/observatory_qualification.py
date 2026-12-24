#!/usr/bin/env python3
"""H.5 independent bounded audit plus measured adversarial package campaign.

The independent oracle checks internal content, not producer identity, physical
oscillator correctness, signatures, actual Bitcoin settlement, or deployment.
The target under mutation is the H.4 verifier, not this oracle itself.
"""
from __future__ import annotations
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import xml.etree.ElementTree as ET

try:
    from . import observatory_publication as target
except ImportError:
    import observatory_publication as target

REGTEST_NAMES = {
    "test_dual_clock_cli_mode_guards_and_replay",
    "test_regtest_observation_unavailable_and_controlled_reorg",
}
FILES = {"manifest.json","observatory.json","governed-graph.json","index.html","observatory.css","observatory.js","snapshot.html"}

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def wire(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def read(path,limit=2_000_000):
    p=Path(path);require(p.is_file() and not p.is_symlink(),"Expected regular input file")
    with p.open("rb") as f: raw=f.read(limit+1)
    require(len(raw)<=limit,"Input exceeds qualification size limit")
    return raw

def unique(pairs):
    out={}
    for k,v in pairs:
        require(k not in out,"Duplicate key")
        out[k]=v
    return out

def bad_constant(token):
    raise ValueError("Nonfinite JSON constant")

def decode(raw):
    return json.loads(raw,object_pairs_hook=unique,parse_constant=bad_constant)

def envelope(raw):
    obj=decode(raw)
    require(set(obj)=={"payload","integrity_sha256"} and raw==wire(obj)+b"\n","Noncanonical envelope")
    require(obj["integrity_sha256"]==sha(wire(obj["payload"])),"Independent payload digest mismatch")
    return obj

def epoch_root(n):
    # Empty model: three u64 big endian values; 16-bit little endian epoch
    # state tag padded to 32 bytes; four zero 32-byte roots.
    prefix=b"".join(v.to_bytes(8,"big") for v in (n,n*144,(n+1)*144))
    state=n.to_bytes(2,"little")+bytes(30)
    return "0x"+sha(prefix+state+bytes(4*32))

def tick_root(prior,r):
    return "0x"+sha("|".join(["AILEE_HB_TICK_V1",prior,str(r["tick_index"]),r["phase_repr"],
                              str(r["epoch_id"]),r["transition_outcome"],r["epoch_exec_root"]]).encode())

def independent(directory):
    """No imports/calls into H.1/H.2/H.4 reconstruction for the reference checks."""
    directory=Path(directory)
    require({p.name for p in directory.iterdir()}==FILES,"Independent file inventory mismatch")
    raw={name:read(directory/name) for name in FILES}
    manifest=envelope(raw["manifest.json"])
    p=manifest["payload"]
    require(set(p["files"])==FILES-{"manifest.json"},"Independent manifest inventory mismatch")
    for name in FILES-{"manifest.json"}:
        require(p["files"][name]=={"bytes":len(raw[name]),"sha256":sha(raw[name])},"Independent file digest mismatch")
    h=envelope(raw["observatory.json"]);g=envelope(raw["governed-graph.json"])
    require(wire(g["payload"]["inputs"]["heartbeat"])+b"\n"==raw["observatory.json"],"Independent embedded heartbeat mismatch")
    hb=h["payload"];q=g["payload"];src=p["source"];s=p["summary"]
    for source in (hb["source"],q["fixture_source"]):
        require(source["commit"]==src["checkout_sha"] and source["run_id"]==src["run_id"],"Independent declared coordinates mismatch")
    require(s["heartbeat_digest"]==h["integrity_sha256"] and s["graph_digest"]==g["integrity_sha256"],"Independent evidence digest mismatch")
    recorded=datetime.strptime(hb["source"]["recorded_at_utc"],"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    packaged=datetime.strptime(s["packaged_at_utc"],"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    require(s["recorded_at_utc"]==hb["source"]["recorded_at_utc"] and 0 <= (packaged-recorded).total_seconds() <= 3600
            and s["reported_packaging_delay_seconds"]==int((packaged-recorded).total_seconds()),"Independent reported time mismatch")
    sid=p["snapshot_id"];sid_bytes=sid.encode("ascii")
    require(raw["snapshot.html"].count(sid_bytes)==1,"Unexpected snapshot identifier occurrence")
    template=raw["snapshot.html"].replace(sid_bytes,b"SNAPSHOT_ID")
    address=sha(wire({"schema":p["schema"],"source":src,"summary":s,"boundary":p["boundary"],
                      "viewer_sha256":{name:sha(raw[name]) for name in ("index.html","observatory.css","observatory.js")},
                      "landing_template_sha256":sha(template)}))
    expected_id=s["recorded_at_utc"].replace("-","").replace(":","")+"-run-"+src["run_id"]+"-attempt-"+src["run_attempt"]+"-"+address
    require(sid==expected_id,"Independent snapshot address mismatch")
    log=hb["evidence"]["heartbeat_log"];require(sha(log.encode("ascii"))==hb["evidence"]["heartbeat_log_sha256"],"Raw heartbeat digest mismatch")
    rows=[decode(line) for line in log.splitlines()]
    require(len(rows)==501 and rows[-1]["record_type"]=="heartbeat_summary","Unexpected heartbeat record count")
    previous="0x"+sha(b"AILEE_HEARTBEAT_GENESIS_V39A")
    root_checks=rollovers=anchor_checks=0;anchors=[]
    for i,r in enumerate(rows[:-1],1):
        require(r["record_type"]=="heartbeat_tick" and r["tick_index"]==i and r["previous_root"]==previous and r["state_accepted"] is True,"Heartbeat order/ancestry mismatch")
        computed=tick_root(previous,r);require(computed==r["state_root"],"Independent tick root mismatch")
        root_checks+=1;previous=computed
        if r["transition_outcome"]=="EPOCH_ROLLOVER":
            rollovers+=1
            require(r["epoch_id"]==rollovers and r["epoch_exec_root"]==epoch_root(rollovers),"Independent empty-epoch root mismatch")
            anchor="0x"+sha(rollovers.to_bytes(8,"big")+computed.encode("ascii"))
            require(r["local_anchor_commitment"]==anchor,"Independent local commitment mismatch")
            anchor_checks+=1;anchors.append((rollovers,i,anchor))
        else:
            require(r["transition_outcome"]=="PHASE_ADVANCE" and r["epoch_id"]==rollovers and r["epoch_exec_root"]==r["local_anchor_commitment"]=="none","Unexpected tick transition")
    require(root_checks==500 and rollovers==anchor_checks==10 and rows[-1]["final_state_root"]==previous,"Independent completed profile mismatch")
    require([(c["epoch"],c["tick"],c["local_commitment"]) for c in hb["checkpoints"]]==anchors,"Independent checkpoint correspondence mismatch")
    nodes=q["graph"]["nodes"];edges=q["graph"]["edges"]
    ids={x["id"] for x in nodes};require(len(nodes)==len(ids)==541 and len(edges)==544,"Unexpected graph size or duplicate ID")
    relations={(e["source"],e["target"],e["type"]) for e in edges}
    require(len(relations)==len(edges) and all(a in ids and b in ids for a,b,_ in relations),"Duplicate or dangling relation")
    domains=Counter("governance" if k.startswith("gov:") else "observation" if k.startswith("obs:") else "heartbeat" for k in ids)
    require(domains=={"heartbeat":522,"governance":15,"observation":4},"Unexpected graph domain counts")
    classes=Counter(x["evidence_class"] for x in nodes);edge_classes=Counter(x["evidence_class"] for x in edges)
    require(classes=={"INDEPENDENT_MODEL_RECONSTRUCTION":522,"RECORDED_CLAIM_NOT_INDEPENDENT_AUTHORIZATION":7,
                      "HASH_CHAIN_CONSISTENT_NOT_AUTHENTICATED":6,"MODEL_CONTEXT_HASH_MATCH_NO_SIGNATURE_EVIDENCE":4,
                      "SIMULATED_OBSERVATION_NOT_BITCOIN_SETTLEMENT":2},"Unexpected vertex evidence classes")
    require(edge_classes=={"INDEPENDENT_MODEL_RECONSTRUCTION":521,"RECORDED_CLAIM_NOT_INDEPENDENT_AUTHORIZATION":15,
                           "HASH_CHAIN_CONSISTENT_NOT_AUTHENTICATED":6,"SIMULATED_OBSERVATION_NOT_BITCOIN_SETTLEMENT":1,
                           "CROSS_RUN_CONTENT_MATCH_NOT_SHARED_IDENTITY":1},"Unexpected edge evidence classes")
    for e,i,anchor in anchors:
        require((f"epoch:{e}",f"tick:{i}","EXECUTED_AT") in relations and (f"checkpoint:{e}",f"tick:{i}","COMMITTED_LOCALLY") in relations,
                "Independent checkpoint relation mismatch")
    wal=q["inputs"]["synthetic_accepted_wal"].splitlines();prior="";wal_checks=0
    events=("AUTHORIZED_TRANSITION","EPOCH_RENEW","KEY_ENROLL","AUTHORITY_REVOKE")
    require(len(wal)==len(events),"Unexpected WAL count")
    for i,(line,event) in enumerate(zip(wal,events),1):
        r=decode(line);prefix=',"payload":';require(line.count(prefix)==1,"Ambiguous native WAL payload field")
        offset=line.index(prefix)+len(prefix)
        payload,end=json.JSONDecoder().raw_decode(line,offset)
        require(payload==r["payload"] and line[end]==",","Invalid native payload boundary")
        computed="0x"+sha(f"WAL_V1|{i}|{event}|{prior}|{r['event_digest']}|{line[offset:end]}".encode("ascii"))
        require(r["seq"]==i and r["event_type"]==event and r["prev_digest"]==prior and r["record_digest"]==computed,"Independent WAL record mismatch")
        prior=computed;wal_checks+=1
    obs=q["inputs"]["synthetic_observation"];prev_block="0"*64
    prev=sha(b"AILEE_DUAL_CLOCK_JOURNAL_GENESIS_V39B");observation_checks=0
    require(len(obs["journal_tail"])==2,"Unexpected observation count")
    for i,o in enumerate(obs["journal_tail"]):
        block=sha(f"AILEE_SIM_BLOCK|{i}|{prev_block}|{i}".encode())
        fields=[prev,o["journal_seq"],o["source"],o["source_seq"],o["observed_at_fast_tick"],i,block,prev_block,
                o["chainwork"],o["confirmations"],o["chain_name"],1,o["validation_status"],o["freshness"],o["detail"]]
        current=sha(("AILEE_OBS_V1|"+"|".join(map(str,fields))).encode())
        require(o["journal_seq"]==i+1 and o["block_hash"]==block and o["prev_block_hash"]==prev_block and o["prev_entry_hash"]==prev and o["entry_hash"]==current,"Independent synthetic observation mismatch")
        prev,prev_block=current,block;observation_checks+=1
    require(obs["last_journal_entry_hash"]==prev and obs["external_tip_hash"]==prev_block,"Independent observation tip mismatch")
    require(("obs:checkpoint:1","checkpoint:1","SAME_MODEL_COMMITMENT_BYTES") in relations and obs["checkpoints"][0]["local_anchor_commitment"]==anchors[0][2],"Independent cross-run content mismatch")
    require(not any(e["type"]=="AUTHORIZED_BY" for e in edges),"Unsupported authorization relationship")
    require(all(p["boundary"][k] is False for k in ("producer_authenticated","live_network","authority_independently_verified","on_chain_settled")) and p["boundary"]["previous_snapshot_digest"] is None,"Unsupported publication boundary")
    require(all(q["boundary"][k] is False for k in ("authority_independently_verified","identity_verified","on_chain_settled","governed_recovery_executed","cross_run_identity_established")),"Unsupported graph boundary")
    return {"content_file_digests":len(p["files"]),"canonical_envelopes":3,"snapshot_addresses":1,"tick_roots":root_checks,
            "empty_epoch_roots":rollovers,"local_commitments":anchor_checks,"wal_record_digests":wal_checks,
            "synthetic_block_and_journal_pairs":observation_checks,"graph_vertices":len(nodes),"graph_edges":len(edges),
            "vertex_classes":dict(classes),"edge_classes":dict(edge_classes),"domains":dict(domains),
            "final_tick_root":previous,"snapshot_digest":manifest["integrity_sha256"],"snapshot_id":p["snapshot_id"]}

def regtest_report(raw):
    require(len(raw)<=128_000 and b"<!" not in raw,"Unsupported XML declaration/entity")
    root=ET.fromstring(raw)
    suites=[root] if root.tag=="testsuite" else list(root.findall("./testsuite")) if root.tag=="testsuites" else []
    require(len(suites)==1,"Expected one regtest test suite")
    suite=suites[0];cases=list(suite.findall("testcase"))
    names=[c.attrib.get("name") for c in cases]
    require(len(cases)==2 and set(names)==REGTEST_NAMES and all(c.attrib.get("classname")=="tests.test_regtest_dual_clock" for c in cases),"Unexpected regtest test identity")
    counts={kind:sum(len(c.findall(tag)) for c in cases) for kind,tag in (("errors","error"),("failures","failure"),("skipped","skipped"))}
    require(int(suite.attrib["tests"])==len(cases) and all(int(suite.attrib[k])==v for k,v in counts.items()),"Regtest JUnit count mismatch")
    require(not any(counts.values()),"Required regtest gate did not fully pass")
    return {"tests":len(cases),**counts,"test_names":sorted(names),"report_sha256":sha(raw)}

def context(report_raw,commit,run,attempt,version):
    result=regtest_report(report_raw)
    require(version=="Bitcoin Core daemon version v30.2.0 bitcoind","Unexpected Bitcoin Core version")
    return {"schema":"ailee-regtest-context-v1","checkout_sha":commit,"run_id":run,"run_attempt":attempt,
            "bitcoin_core_version":version,"report_sha256":result["report_sha256"],
            "provenance":"DECLARED_WORKFLOW_CONTEXT_NOT_AUTHENTICATED"}

def write_bundle(p,obj):
    obj["integrity_sha256"]=sha(wire(obj["payload"]));p.write_bytes(wire(obj)+b"\n")

def update_manifest(d,mutator=None):
    p=d/"manifest.json";m=decode(p.read_bytes())
    if mutator:mutator(m["payload"])
    for name in list(m["payload"]["files"]):
        path=d/name
        if path.is_file() and not path.is_symlink():
            raw=path.read_bytes();m["payload"]["files"][name]={"sha256":sha(raw),"bytes":len(raw)}
    write_bundle(p,m)

def change_graph(d,mutator):
    p=d/"governed-graph.json";g=decode(p.read_bytes());mutator(g["payload"]);write_bundle(p,g);update_manifest(d)

def forged_heartbeat(d):
    # Alter epoch 1 execution root and recompute EVERY subsequent tick root/
    # checkpoint anchor, summary, graph projection and outer digests. The
    # independent empty-model oracle should reject despite consistent hashes.
    p=d/"observatory.json";h=decode(p.read_bytes());hb=h["payload"]
    rows=[decode(line) for line in hb["evidence"]["heartbeat_log"].splitlines()]
    prior="0x"+sha(b"AILEE_HEARTBEAT_GENESIS_V39A");last_anchor=None
    for r in rows[:-1]:
        r["previous_root"]=prior
        if r["transition_outcome"]=="EPOCH_ROLLOVER" and r["epoch_id"]==1:r["epoch_exec_root"]="0x"+"f"*64
        r["state_root"]=tick_root(prior,r);prior=r["state_root"]
        if r["transition_outcome"]=="EPOCH_ROLLOVER":
            last_anchor="0x"+sha(r["epoch_id"].to_bytes(8,"big")+prior.encode());r["local_anchor_commitment"]=last_anchor
    rows[-1]["final_state_root"]=prior;rows[-1]["final_local_anchor_commitment"]=last_anchor
    # Native phase number serialization need not be byte-identical for the
    # mutated witness; values and all digest preimages remain preserved.
    text="\n".join(wire(r).decode() for r in rows)+"\n"
    hb["evidence"]["heartbeat_log"]=text;hb["evidence"]["heartbeat_log_sha256"]=sha(text.encode())
    hb["evidence"]["report"]["final_state_root"]=prior
    for n in hb["graph"]["nodes"]:
        if n["kind"]=="LOGICAL_TICK":n["root"]=rows[n["tick"]-1]["state_root"]
        elif n["kind"]=="RESEARCH_RUN":
            old=n["id"];n["id"]="run:"+sha(text.encode())
            for e in hb["graph"]["edges"]:
                if e["target"]==old:e["target"]=n["id"]
        elif n["kind"]=="MODEL_EPOCH":
            n["root"]=next(r["epoch_exec_root"] for r in rows[:-1] if r["transition_outcome"]=="EPOCH_ROLLOVER" and r["epoch_id"]==n["epoch"])
        elif n["kind"]=="LOCAL_COMMITMENT":
            n["commitment"]=next(r["local_anchor_commitment"] for r in rows[:-1] if r["transition_outcome"]=="EPOCH_ROLLOVER" and r["epoch_id"]==n["epoch"])
    for c in hb["checkpoints"]:
        r=rows[c["tick"]-1];c.update(execution_root=r["epoch_exec_root"],state_root=r["state_root"],local_commitment=r["local_anchor_commitment"])
    write_bundle(p,h)
    def graph_mut(q):
        q["inputs"]["heartbeat"]=h
        q["graph"]["nodes"]=[dict(n,evidence_class="INDEPENDENT_MODEL_RECONSTRUCTION") for n in hb["graph"]["nodes"]]+q["graph"]["nodes"][522:]
        q["graph"]["edges"]=[dict(e,evidence_class="INDEPENDENT_MODEL_RECONSTRUCTION") for e in hb["graph"]["edges"]]+q["graph"]["edges"][521:]
    change_graph(d,graph_mut)
    # Deliberately update manifest's declared payload digest pointers as well.
    update_manifest(d,lambda m:m["summary"].update(heartbeat_digest=h["integrity_sha256"],graph_digest=decode((d/"governed-graph.json").read_bytes())["integrity_sha256"]))

def campaign(directory,source):
    directory=Path(directory);results=[]
    def run(name,layer,expected,mutate):
        with tempfile.TemporaryDirectory(prefix="h5-case-") as tmp:
            d=Path(tmp)/"package";shutil.copytree(directory,d)
            mutate(d)
            try:target.verify_package(d,source);observed="ACCEPT";reason=None
            except (ValueError,KeyError,TypeError,AttributeError,IndexError,OverflowError,OSError,RecursionError) as exc:
                observed="REJECT";reason=str(exc)[:180]
            results.append({"case":name,"mutation_layer":layer,"expected":expected,"observed":observed,"reason":reason})
    run("unmodified_package","CONTROL","ACCEPT",lambda d:None)
    run("byte_exact_manifest_rewrite","CONTROL","ACCEPT",lambda d:update_manifest(d))
    for name,key in [("false_live","live_network"),("false_producer_identity","producer_authenticated"),("false_authority","authority_independently_verified"),("false_settlement","on_chain_settled")]:
        run(name,"REHASHED_MANIFEST","REJECT",lambda d,k=key:update_manifest(d,lambda m:m["boundary"].update({k:True})))
    run("invented_predecessor","REHASHED_MANIFEST","REJECT",lambda d:update_manifest(d,lambda m:m["boundary"].update(previous_snapshot_digest="a"*64)))
    run("wrong_run","REHASHED_MANIFEST","REJECT",lambda d:update_manifest(d,lambda m:m["source"].update(run_id=source["run_id"]+"1")))
    run("wrong_attempt","REHASHED_MANIFEST","REJECT",lambda d:update_manifest(d,lambda m:m["source"].update(run_attempt=source["run_attempt"]+"1")))
    run("wrong_timestamp","REHASHED_MANIFEST","REJECT",lambda d:update_manifest(d,lambda m:m["summary"].update(packaged_at_utc="2000-01-01T00:00:00Z")))
    run("wrong_file_digest","REHASHED_MANIFEST","REJECT",lambda d:write_bundle(d/"manifest.json",{"payload":dict(decode((d/"manifest.json").read_bytes())["payload"],files={})}))
    run("altered_viewer","REHASHED_FILE_MANIFEST","REJECT",lambda d:((d/"observatory.js").write_bytes((d/"observatory.js").read_bytes()+b"\n// mutation"),update_manifest(d)))
    run("altered_landing","REHASHED_FILE_MANIFEST","REJECT",lambda d:((d/"snapshot.html").write_bytes((d/"snapshot.html").read_bytes()+b"\n<p>mutation</p>"),update_manifest(d)))
    run("extra_file","INVENTORY","REJECT",lambda d:(d/"unexpected.txt").write_text("synthetic"))
    run("missing_file","INVENTORY","REJECT",lambda d:(d/"index.html").unlink())
    run("symbolic_link","INVENTORY","REJECT",lambda d:((d/"index.html").unlink(),(d/"index.html").symlink_to(d/"snapshot.html")))
    run("truncated_graph","REHASHED_FILE_MANIFEST","REJECT",lambda d:((d/"governed-graph.json").write_bytes((d/"governed-graph.json").read_bytes()[:-25]),update_manifest(d)))
    run("duplicate_json_key","REHASHED_FILE_MANIFEST","REJECT",lambda d:((d/"governed-graph.json").write_bytes(b'{"payload":null,'+(d/"governed-graph.json").read_bytes()[1:]),update_manifest(d)))
    run("forged_graph_authority","REHASHED_GRAPH_MANIFEST","REJECT",lambda d:change_graph(d,lambda q:q["boundary"].update(authority_independently_verified=True)))
    run("forged_graph_settlement","REHASHED_GRAPH_MANIFEST","REJECT",lambda d:change_graph(d,lambda q:q["boundary"].update(on_chain_settled=True)))
    run("forged_cross_run_identity","REHASHED_GRAPH_MANIFEST","REJECT",lambda d:change_graph(d,lambda q:q["boundary"].update(cross_run_identity_established=True)))
    run("invented_authorization_edge","REHASHED_GRAPH_MANIFEST","REJECT",lambda d:change_graph(d,lambda q:q["graph"]["edges"][-1].update(type="AUTHORIZED_BY")))
    run("missing_observation","REHASHED_GRAPH_MANIFEST","REJECT",lambda d:change_graph(d,lambda q:q["inputs"]["synthetic_observation"]["journal_tail"].pop()))
    run("truncated_wal","REHASHED_GRAPH_MANIFEST","REJECT",lambda d:change_graph(d,lambda q:q["inputs"].update(synthetic_accepted_wal="\n".join(q["inputs"]["synthetic_accepted_wal"].splitlines()[:-1]))))
    run("rehashed_empty_epoch_root","REHASHED_HEARTBEAT_GRAPH_MANIFEST","REJECT",forged_heartbeat)
    return {"cases":results,"total":len(results),"positive_controls":sum(r["expected"]=="ACCEPT" for r in results),
            "positive_controls_accepted":sum(r["expected"]==r["observed"]=="ACCEPT" for r in results),
            "negative_cases":sum(r["expected"]=="REJECT" for r in results),
            "negative_cases_rejected":sum(r["expected"]==r["observed"]=="REJECT" for r in results),
            "discrepancies":sum(r["expected"]!=r["observed"] for r in results)}

def qualify(directory,report_path,context_path=None,require_context=False):
    manifest=target.verify_package(directory)
    source=manifest["payload"]["source"]
    independent_report=independent(directory)
    raw=read(report_path,128_000);reg=regtest_report(raw)
    reg["declared_same_workflow_context_checked"]=False
    if context_path:
        c=decode(read(context_path,128_000))
        expected=context(raw,source["checkout_sha"],source["run_id"],source["run_attempt"],"Bitcoin Core daemon version v30.2.0 bitcoind")
        require(c==expected,"Regtest context does not match evidence package/report")
        reg["declared_same_workflow_context_checked"]=True
    require(not require_context or reg["declared_same_workflow_context_checked"],"Required same-workflow regtest context missing")
    mutations=campaign(directory,source)
    require(mutations["discrepancies"]==0,"Qualification campaign discrepancy")
    require(next(r for r in mutations["cases"] if r["case"]=="rehashed_empty_epoch_root")["reason"].find("execution root mismatches")>=0,"Mutated epoch did not reach independent empty-model oracle")
    return {"schema":"ailee-observatory-qualification-v1","source":source,"independent_reference":independent_report,
            "mutation_campaign":mutations,"regtest":reg,
            "scope":"FINITE_RESEARCH_EVIDENCE_ONLY_NOT_AUTHENTICATED_NOT_DEPLOYMENT_CERTIFICATION"}

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="cmd",required=True)
    q=sub.add_parser("qualify")
    for arg in ("directory","regtest-report","out"):q.add_argument("--"+arg,required=True)
    q.add_argument("--regtest-context");q.add_argument("--require-context",action="store_true")
    r=sub.add_parser("regtest-context")
    for arg in ("report","source-commit","run-id","run-attempt","version","out"):r.add_argument("--"+arg,required=True)
    a=p.parse_args()
    try:
        if a.cmd=="qualify":res=qualify(a.directory,a.regtest_report,a.regtest_context,a.require_context)
        else:
            target.coordinates(a.source_commit,a.run_id,a.run_attempt)
            res=context(read(a.report,128_000),a.source_commit,a.run_id,a.run_attempt,a.version)
        Path(a.out).write_bytes(wire(res)+b"\n")
        print(json.dumps(res if a.cmd=="regtest-context" else {"independent_reference":res["independent_reference"],
              "mutation_summary":{k:v for k,v in res["mutation_campaign"].items() if k!="cases"},"regtest":res["regtest"]},sort_keys=True))
        return 0
    except (ValueError,KeyError,TypeError,AttributeError,IndexError,OverflowError,OSError,RecursionError,ET.ParseError) as exc:
        print(f"Qualification rejected: {exc}",file=sys.stderr);return 1

if __name__=="__main__":sys.exit(main())
