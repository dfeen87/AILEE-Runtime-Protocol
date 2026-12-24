#!/usr/bin/env python3
"""39H.2: reconstruct three isolated synthetic evidence domains without granting authority."""
from __future__ import annotations
import argparse
import json
import re
import sys
from pathlib import Path
try:
    from .observatory import canonical, digest, parse_json, read_bounded, verify as verify_heartbeat
except ImportError:
    from observatory import canonical, digest, parse_json, read_bounded, verify as verify_heartbeat

SCHEMA = "ailee-governed-execution-graph-v1"
PROFILE = "SYNTHETIC_BOOTSTRAP_RENEW_ENROLL_REVOKE_DUAL_CLOCK_V1"
HEX = re.compile(r"[0-9a-f]{64}")
ROOT = re.compile(r"0x[0-9a-f]{64}")
EVENTS = ["AUTHORIZED_TRANSITION", "EPOCH_RENEW", "KEY_ENROLL", "AUTHORITY_REVOKE"]
NONCES = ["probe-op-1", "probe-ren-1", "probe-enr-1", "probe-rev-1"]
NET = "ailee-v39-sim"
WAL_LIMIT = 100_000
MAX_GRAPH_BYTES = 2_000_000


def need(condition, message):
    if not condition:
        raise ValueError(message)


def root_hash(value):
    return isinstance(value, str) and ROOT.fullmatch(value) is not None


def hex_hash(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def uint(value):
    return type(value) is int and 0 <= value < 2**64


def fields(obj, names, label):
    need(isinstance(obj, dict) and set(obj) == set(names.split()), f"{label}: unexpected fields")


def raw_payload(line):
    """Extract the exact native serialized payload, not a Python float re-encoding.

    The native JsonCpp WAL writer hashes its compact payload bytes; parsing and
    dumping floating point values in Python need not reproduce those bytes.
    Walk top-level JSON token boundaries, after duplicate-key validation.
    """
    decoder = json.JSONDecoder()
    pos = 1
    values = []
    need(line.startswith("{") and line.endswith("}"), "WAL row must be compact JSON object")
    while pos < len(line)-1:
        while line[pos].isspace():
            pos += 1
        key, pos = decoder.raw_decode(line, pos)
        while line[pos].isspace():
            pos += 1
        need(line[pos] == ":", "Invalid WAL field delimiter")
        pos += 1
        while line[pos].isspace():
            pos += 1
        start = pos
        _, pos = decoder.raw_decode(line, pos)
        if key == "payload":
            values.append(line[start:pos])
        while line[pos].isspace():
            pos += 1
        if line[pos] == "}":
            break
        need(line[pos] == ",", "Invalid WAL field separator")
        pos += 1
    need(len(values) == 1, "Missing or ambiguous WAL payload")
    return values[0]


def expected_envelope_digest(index, payload, policy):
    """Independent reconstruction of the four fixed probe contexts, not signatures."""
    op = ("ANCHOR_STATE", "RENEW_AUTHORIZATION_EPOCH", "ENROLL_TRUSTED_KEY", "REVOKE_AUTHORITY")[index]
    if index < 2:
        context = ("probe-tx-1", "governed-epoch-renewal")[index]
        duration, target = ((0, 1), (500, 2))[index]
        bound = "0x"+digest(f"AILEE_TRANSITION_V1|{op}|{context}|0x{'b'*64}|{duration}|{target}".encode())
    elif index == 2:
        k=payload["key"]
        pub=k["public_key_hex"].removeprefix("0x").lower()
        bound="0x"+digest(f"AILEE_KEY_ENROLL_V1|k-op-2|eve-op2|OPERATOR|ED25519|{pub}|{NET}|1|0|".encode())
    else:
        bound="0x"+digest(b"AILEE_REVOKE_V1|0|k-val|probe-revoke")
    epoch=1 if index<2 else 2
    return "0x"+digest(f"AILEE_AUTH_ENVELOPE_V1|operator:alice|{op}|{bound}|v39.0.0|{policy}|{NET}|{epoch}|5000|{NONCES[index]}".encode())


def expected_ledger_id(entry):
    """Recreate native ALCOA content ID in the bounded probe's numeric domain."""
    numbers={"posture_score","temporal_coherence_index","signal_energy","coherence_score"}
    keys=("parent_entry_id operator_id system_id operator_signature human_readable_summary regime_label "
          "compartment_label timestamp_utc epoch_id epoch_hash source_system posture_regime_id posture_score "
          "zk_recursion_root temporal_coherence_index signal_energy coherence_score policy_version policy_digest "
          "envelope_digest runtime_network_id transition_context qualified_authorization distinct_verified_signers").split()
    values=[]
    for key in keys:
        val=entry[key]
        if key in numbers:
            need(type(val) in (int,float), "Invalid ledger numeric field")
            values.append(format(val,".17g"))
        elif key == "qualified_authorization": values.append("1" if val else "0")
        else: values.append(str(val))
    return "alcoa-0x"+digest("|".join(values).encode())[:32]


def wal_records(wal, probe):
    need(isinstance(wal, str) and wal.isascii() and len(wal) <= WAL_LIMIT, "WAL outside synthetic fixture limits")
    fields(probe, "ok active_epoch_id state_root entries", "probe summary")
    need(probe["ok"] is True and type(probe["active_epoch_id"]) is int and probe["active_epoch_id"] == 2
         and type(probe["entries"]) is int and probe["entries"] == 2 and root_hash(probe["state_root"]), "Unexpected probe summary")
    lines = wal.splitlines()
    need(len(lines) == 4 and all(lines), "Expected complete four-record bootstrap fixture (not crash-tail recovery)")
    prev, parent_entry, current_epoch = "", "0x"+"0"*64, 1
    event_digests, nonces = set(), set()
    entries = []
    policy = None
    for idx, line in enumerate(lines):
        row = parse_json(line)
        fields(row, "seq event_type prev_digest event_digest record_digest payload", "WAL")
        event, p = row["event_type"], row["payload"]
        need(type(row["seq"]) is int and row["seq"] == idx+1 and event == EVENTS[idx],
             "Unexpected event sequence or type")
        need(row["prev_digest"] == prev and root_hash(row["event_digest"]) and root_hash(row["record_digest"]),
             "Broken WAL ancestry or digest format")
        need(row["event_digest"] not in event_digests, "Duplicate WAL event digest")
        expected = "0x"+digest(("WAL_V1|" + str(idx+1) + "|" + event + "|" + prev + "|" +
                               row["event_digest"] + "|" + raw_payload(line)).encode("ascii"))
        need(row["record_digest"] == expected, "Invalid native WAL record hash")
        event_digests.add(row["event_digest"])
        names = {"AUTHORIZED_TRANSITION": "entry tick replay_key",
                 "EPOCH_RENEW": "old_epoch_id new_epoch_id epoch_hash policy_version policy_digest activated_tick expires_tick entry replay_key",
                 "KEY_ENROLL": "key tick replay_key",
                 "AUTHORITY_REVOKE": "epoch_id key_id reason tick replay_key"}[event]
        fields(p, names, event)
        replay = p["replay_key"]
        fields(replay, "network epoch principal nonce", "replay")
        need(replay["network"] == NET and replay["principal"] == "operator:alice"
             and type(replay["epoch"]) is int and replay["epoch"] == current_epoch
             and replay["nonce"] == NONCES[idx], "Wrong synthetic principal, nonce, network or epoch")
        key = tuple(replay[k] for k in ("network","epoch","principal","nonce"))
        need(key not in nonces, "Duplicate replay key")
        nonces.add(key)
        if "tick" in p:
            need(uint(p["tick"]) and p["tick"] == 1, "Unexpected synthetic probe clock")
        if "entry" in p:
            e = p["entry"]
            fields(e, "entry_id parent_entry_id operator_id system_id operator_signature human_readable_summary regime_label compartment_label timestamp_utc epoch_id epoch_hash source_system posture_regime_id posture_score zk_recursion_root temporal_coherence_index signal_energy coherence_score policy_version policy_digest envelope_digest runtime_network_id transition_context qualified_authorization distinct_verified_signers", "ledger")
            need(isinstance(e["entry_id"], str) and re.fullmatch(r"alcoa-0x[0-9a-f]{32}", e["entry_id"])
                 and e["parent_entry_id"] == parent_entry, "Ledger parent missing or mismatched")
            need(type(e["epoch_id"]) is int and e["epoch_id"] == current_epoch
                 and e["runtime_network_id"] == NET and e["operator_id"] == replay["principal"]
                 and e["envelope_digest"] == row["event_digest"] and e["operator_signature"] == row["event_digest"]
                 and e["qualified_authorization"] is True and type(e["distinct_verified_signers"]) is int
                 and e["distinct_verified_signers"] == 3 and root_hash(e["policy_digest"])
                 and root_hash(e["epoch_hash"]) and e["policy_version"] == "v39.0.0", "Inconsistent recorded ledger context")
            need(e["system_id"] == "ailee-v39-epoch-runtime" and e["source_system"] == "AILEE-Runtime-Protocol"
                 and e["compartment_label"] == "epoch-governance" and e["regime_label"] == e["posture_regime_id"] == "chop"
                 and e["human_readable_summary"] == ("Epoch 1 ANCHOR_STATE" if idx==0 else "Renew epoch 1 -> 2")
                 and e["transition_context"] == ("probe-tx-1" if idx==0 else "governed-epoch-renewal")
                 and e["zk_recursion_root"] == "0x"+"0"*64 and uint(e["timestamp_utc"])
                 and e["timestamp_utc"] > 0 and e["posture_score"] == 0.0 and e["signal_energy"] == 25.0
                 and e["temporal_coherence_index"] == e["coherence_score"] == 0.95, "Unexpected synthetic ledger fields")
            need(e["entry_id"] == expected_ledger_id(e), "Independent ledger content ID mismatch")
            if policy is None: policy = e["policy_digest"]
            need(policy == e["policy_digest"], "Policy digest changed inside fixed profile")
            need(e["epoch_hash"] == "0x"+digest(b"AILEE_EPOCH_1"), "Genesis epoch root mismatch")
            parent_entry = e["entry_id"]
        if event == "EPOCH_RENEW":
            need(type(p["old_epoch_id"]) is int and p["old_epoch_id"] == current_epoch and type(p["new_epoch_id"]) is int
                 and p["new_epoch_id"] == current_epoch+1 and root_hash(p["epoch_hash"])
                 and p["policy_digest"] == p["entry"]["policy_digest"] and p["policy_version"] == "v39.0.0"
                 and type(p["activated_tick"]) is int and p["activated_tick"] == 1
                 and type(p["expires_tick"]) is int and p["expires_tick"] == 501, "Inconsistent renewal ancestry")
            need(p["epoch_hash"] == "0x"+digest(f"AILEE_EPOCH_2|{parent_entry}".encode()), "Renewed epoch root mismatch")
            current_epoch = 2
        elif event == "KEY_ENROLL":
            k = p["key"]
            fields(k, "key_id signer_id role algorithm public_key_hex allowed_network_id valid_from_epoch valid_until_epoch revoked allowed_operations", "public key")
            need(k["key_id"] == "k-op-2" and k["signer_id"] == "eve-op2" and k["allowed_network_id"] == NET
                 and type(k["role"]) is int and k["role"] == 0 and type(k["algorithm"]) is int and k["algorithm"] == 1
                 and k["revoked"] is False and k["allowed_operations"] == [] and uint(k["valid_from_epoch"])
                 and k["valid_from_epoch"] == 1 and uint(k["valid_until_epoch"]) and k["valid_until_epoch"] == 0
                 and isinstance(k["public_key_hex"], str) and re.fullmatch(r"[0-9a-fA-F]{64}", k["public_key_hex"].removeprefix("0x")), "Unexpected synthetic public key")
        elif event == "AUTHORITY_REVOKE":
            need(type(p["epoch_id"]) is int and p["epoch_id"] == 0 and p["key_id"] == "k-val"
                 and p["reason"] == "probe-revoke", "Unexpected revocation target")
        need(row["event_digest"] == expected_envelope_digest(idx,p,policy), "Independent fixed-profile envelope digest mismatch")
        prev = row["record_digest"]
        entries.append(row)
    return entries


def observation_records(dual, heartbeat):
    fields(dual,"checkpoint_count checkpoints completed_epochs external_chainwork external_connected external_height external_tip_hash fast_tick_index journal_size journal_tail last_journal_entry_hash last_local_anchor_commitment local_epoch_id local_state_root mode quarantined rollback_count rollbacks rpc_reconcile_error","dual-clock summary")
    need(dual["rollbacks"] == [] and dual["rpc_reconcile_error"] == "", "Unexpected observation error or reorganization")
    need(isinstance(dual, dict) and dual.get("mode") == "SIMULATED" and dual.get("external_connected") is True
         and dual.get("quarantined") is False and dual.get("fast_tick_index") == 60 and dual.get("completed_epochs") == 1
         and dual.get("local_epoch_id") == 1 and dual.get("external_height") == 1 and dual.get("rollback_count") == 0,
         "Expected the fresh simulated 60-tick, two-block fixture")
    ticks = [parse_json(l) for l in heartbeat["payload"]["evidence"]["heartbeat_log"].splitlines() if l]
    need(dual.get("local_state_root") == ticks[59]["state_root"], "Independent run model root mismatch")
    journal = dual.get("journal_tail")
    need(isinstance(journal, list) and len(journal) == dual.get("journal_size") == 2, "Missing full observation ancestry")
    prev = digest(b"AILEE_DUAL_CLOCK_JOURNAL_GENESIS_V39B")
    prior_block, prior_work = "0"*64, -1
    for idx, o in enumerate(journal):
        fields(o, "journal_seq source source_seq observed_at_fast_tick height block_hash prev_block_hash chainwork confirmations chain_name connected validation_status freshness detail prev_entry_hash entry_hash", "observation")
        need(all(uint(o[f]) for f in ("journal_seq","source_seq","observed_at_fast_tick","height","confirmations"))
             and o["journal_seq"] == idx+1 and o["height"] == idx and o["prev_entry_hash"] == prev
             and o["chain_name"] == "simulated" and o["connected"] is True and o["validation_status"] == "VALIDATED"
             and o["freshness"] == "FRESH" and hex_hash(o["block_hash"]) and hex_hash(o["prev_block_hash"])
             and hex_hash(o["chainwork"]) and o["prev_block_hash"] == prior_block
             and int(o["chainwork"],16) > prior_work and o["observed_at_fast_tick"] == 60
             and o["source"] == "RPC_RECONCILE" and o["source_seq"]==1 and o["confirmations"]==2-idx
             and o["detail"]=="Reconciled authoritative Bitcoin block observation"
             and o["block_hash"]==digest(f"AILEE_SIM_BLOCK|{idx}|{prior_block}|{idx}".encode())
             and int(o["chainwork"],16)==2+2*idx,
             "Observation ancestry or modeled context mismatch")
        seq = [prev,o["journal_seq"],o["source"],o["source_seq"],o["observed_at_fast_tick"],o["height"],
               o["block_hash"],o["prev_block_hash"],o["chainwork"],o["confirmations"],o["chain_name"],1,
               o["validation_status"],o["freshness"],o["detail"]]
        need(o["entry_hash"] == digest(("AILEE_OBS_V1|"+"|".join(map(str,seq))).encode()), "Observation record hash mismatch")
        prev, prior_block, prior_work = o["entry_hash"], o["block_hash"], int(o["chainwork"],16)
    need(dual.get("last_journal_entry_hash")==prev and dual.get("external_tip_hash")==prior_block and int(dual.get("external_chainwork","0"),16)==prior_work,
         "Missing final journal/tip correspondence")
    checkpoints = dual.get("checkpoints")
    need(isinstance(checkpoints,list) and len(checkpoints)==dual.get("checkpoint_count")==2, "Missing checkpoint evidence")
    observed, provisional = checkpoints
    for cp in checkpoints:
        fields(cp,"anchor_inclusion_verified checkpoint_id fast_tick_index local_anchor_commitment local_epoch_id local_state_root observed_block_hash observed_chainwork observed_confirmations observed_height observed_prev_hash on_chain_settled quarantine_reason required_confirmations settlement_block_hash settlement_txid state","checkpoint")
        need(cp["quarantine_reason"]=="" and cp["required_confirmations"]==2,"Unexpected checkpoint context")
        need(cp.get("on_chain_settled") is False and cp.get("anchor_inclusion_verified") is False
             and cp.get("settlement_txid") == "" and cp.get("settlement_block_hash") == "", "Unsupported settlement assertion")
    expected = heartbeat["payload"]["checkpoints"][0]
    need(observed.get("state") == "EXTERNALLY_OBSERVED" and observed.get("fast_tick_index")==expected["tick"]
         and observed.get("local_epoch_id")==expected["epoch"] and observed.get("local_state_root")==expected["state_root"]
         and observed.get("local_anchor_commitment")==expected["local_commitment"]
         and observed.get("observed_block_hash")==prior_block and observed.get("observed_height")==1
         and observed["checkpoint_id"]=="ckpt-1-e0" and provisional["checkpoint_id"]=="ckpt-2-e1"
         and observed["observed_prev_hash"]==journal[0]["block_hash"]
         and observed["observed_chainwork"]==journal[1]["chainwork"] and observed["observed_confirmations"]==1
         and dual["last_local_anchor_commitment"]==expected["local_commitment"]
         and provisional.get("state")=="PROVISIONAL" and provisional["local_anchor_commitment"]=="none"
         and provisional["local_state_root"]=="" and provisional["observed_block_hash"]==""
         and provisional["observed_prev_hash"]=="" and provisional["observed_chainwork"]==""
         and provisional["observed_confirmations"]==0 and provisional["observed_height"]==0
         and provisional["fast_tick_index"]==expected["tick"] and provisional["local_epoch_id"]==1,
         "Missing reported block reference or same-model checkpoint correspondence")
    return journal, observed


def build(heartbeat, wal, probe, dual, fixture_source_commit, fixture_run_id=None):
    need(isinstance(fixture_source_commit,str) and re.fullmatch(r"[0-9a-f]{40}",fixture_source_commit), "Fixture source commit missing")
    need(fixture_run_id is None or (isinstance(fixture_run_id,str) and re.fullmatch(r"[0-9]{1,24}",fixture_run_id)), "Invalid fixture run ID")
    verify_heartbeat(heartbeat)
    rows = wal_records(wal, probe)
    obs, cp = observation_records(dual, heartbeat)
    # Preserve 39H.1 evidence and separate run domains. No cross-run identity assertion.
    nodes = [dict(x, evidence_class="INDEPENDENT_MODEL_RECONSTRUCTION") for x in heartbeat["payload"]["graph"]["nodes"]]
    edges = [dict(x, evidence_class="INDEPENDENT_MODEL_RECONSTRUCTION") for x in heartbeat["payload"]["graph"]["edges"]]
    def node(id,kind,cls,**data): nodes.append(dict(id=id,kind=kind,evidence_class=cls,**data))
    def edge(src,dst,kind,cls): edges.append(dict(source=src,target=dst,type=kind,evidence_class=cls))
    chk="HASH_CHAIN_CONSISTENT_NOT_AUTHENTICATED"
    rep="RECORDED_CLAIM_NOT_INDEPENDENT_AUTHORIZATION"
    sim="SIMULATED_OBSERVATION_NOT_BITCOIN_SETTLEMENT"
    node("gov:run","SYNTHETIC_GOVERNANCE_PROBE",rep)
    node("gov:epoch:1","GOVERNANCE_EPOCH",rep,epoch=1)
    edge("gov:epoch:1","gov:run","PART_OF",rep)
    prior="gov:run"
    for row in rows:
        p,event=row["payload"],row["event_type"]
        eid=f"gov:wal:{row['seq']}"
        env=f"gov:envelope:{row['event_digest']}"
        node(eid,"WAL_RECORD",chk,record_digest=row["record_digest"],event=event)
        node(env,"RECONSTRUCTED_ENVELOPE_DIGEST","MODEL_CONTEXT_HASH_MATCH_NO_SIGNATURE_EVIDENCE",digest=row["event_digest"])
        edge(eid,prior,"FOLLOWS_RECORD",chk)
        edge(eid,env,"RECORDS_ENVELOPE",rep)
        edge(eid,f"gov:epoch:{p['replay_key']['epoch']}","RECORDED_IN_EPOCH",rep)
        prior=eid
        if "entry" in p:
            dec=f"gov:decision:{row['seq']}"
            node(dec,"RECORDED_ACCEPTANCE",rep,ledger_entry_id=p["entry"]["entry_id"],reported_signer_count=p["entry"]["distinct_verified_signers"])
            edge(dec,eid,"RECORDED_BY",rep)
        if event=="EPOCH_RENEW":
            node("gov:epoch:2","GOVERNANCE_EPOCH",rep,epoch=2)
            edge("gov:epoch:2","gov:epoch:1","SUPERSEDES",rep)
            edge("gov:epoch:2",eid,"RECORDED_BY",rep)
        elif event=="KEY_ENROLL":
            node("gov:key:k-op-2","REPORTED_KEY",rep)
            edge(eid,"gov:key:k-op-2","RECORDED_ENROLLMENT",rep)
        elif event=="AUTHORITY_REVOKE":
            node("gov:key:k-val","REPORTED_KEY",rep)
            edge(eid,"gov:key:k-val","RECORDED_REVOCATION",rep)
    node("obs:run","SYNTHETIC_OBSERVER_RUN",sim)
    prior="obs:run"
    for o in obs:
        oid=f"obs:record:{o['journal_seq']}"
        node(oid,"OBSERVATION_RECORD",chk,entry_hash=o["entry_hash"],height=o["height"],block_hash=o["block_hash"])
        edge(oid,prior,"FOLLOWS_RECORD",chk)
        prior=oid
    node("obs:checkpoint:1","OBSERVED_LOCAL_COMMITMENT",sim,commitment=cp["local_anchor_commitment"])
    edge("obs:checkpoint:1",prior,"REPORTED_OBSERVED_IN",sim)
    edge("obs:checkpoint:1","checkpoint:1","SAME_MODEL_COMMITMENT_BYTES","CROSS_RUN_CONTENT_MATCH_NOT_SHARED_IDENTITY")
    ids=[n["id"] for n in nodes]
    need(len(ids)==len(set(ids)), "Duplicate graph vertex")
    need(all(e["source"] in ids and e["target"] in ids for e in edges),"Dangling graph relationship")
    payload={"schema":SCHEMA,"profile":PROFILE,"fixture_source":{"commit":fixture_source_commit,"run_id":fixture_run_id,"provenance":"PRODUCER_REPORTED_NOT_AUTHENTICATED"},"boundary":{"authority_independently_verified":False,
        "identity_verified":False,"on_chain_settled":False,"governed_recovery_executed":False,
        "external_observation":"SIMULATED","cross_run_identity_established":False},
        "inputs":{"heartbeat":heartbeat,"synthetic_accepted_wal":wal,"probe_summary":probe,"synthetic_observation":dual},
        "graph":{"nodes":nodes,"edges":edges}}
    return {"payload":payload,"integrity_sha256":digest(canonical(payload))}


def verify(bundle):
    fields(bundle,"payload integrity_sha256","bundle")
    payload=bundle["payload"]
    need(digest(canonical(payload))==bundle["integrity_sha256"],"Graph digest mismatch")
    inputs=payload["inputs"]
    rebuilt=build(inputs["heartbeat"],inputs["synthetic_accepted_wal"],inputs["probe_summary"],inputs["synthetic_observation"],payload["fixture_source"]["commit"],payload["fixture_source"]["run_id"])
    need(canonical(rebuilt)==canonical(bundle),"Graph relationships or claims differ from independent reconstruction")
    return {"verified_graph_consistency":True,"authority_independently_verified":False,
            "on_chain_settled":False,"vertices":len(payload["graph"]["nodes"]),"edges":len(payload["graph"]["edges"]),
            "wal_records":4,"independent_envelope_digests":4,"observation_records":2,"integrity_sha256":bundle["integrity_sha256"]}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest="command",required=True)
    create=commands.add_parser("build")
    for option in ["heartbeat","wal","probe","dual","out","source-commit"]: create.add_argument("--"+option,required=True)
    create.add_argument("--run-id")
    check=commands.add_parser("verify");check.add_argument("--bundle",required=True)
    args=parser.parse_args()
    try:
        if args.command=="build":
            bundle=build(parse_json(read_bounded(args.heartbeat)),read_bounded(args.wal).decode("ascii"),
                         parse_json(read_bounded(args.probe)),parse_json(read_bounded(args.dual)),args.source_commit,args.run_id)
            result=verify(bundle)
            output=canonical(bundle)+b"\n"
            need(len(output)<=MAX_GRAPH_BYTES,"Graph bundle exceeds limit")
            Path(args.out).write_bytes(output)
        else: result=verify(parse_json(read_bounded(args.bundle)))
        print(json.dumps(result,sort_keys=True))
        return 0
    except (ValueError,KeyError,TypeError,AttributeError,IndexError,OverflowError,OSError,RecursionError) as exc:
        print(f"Governed graph rejected: {exc}",file=sys.stderr)
        return 1

if __name__=="__main__": sys.exit(main())
