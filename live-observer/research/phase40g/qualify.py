"""Run actual local admission and mutation experiments, from the frozen 40F evidence."""
import argparse
import copy
import hashlib
import tempfile
from unittest.mock import patch
from pathlib import Path
from bridge import *

PIN = "977af9f3b149f003a7f9e81aa6e8bca461238a445bf5b63a503afc820691349f"
# Public deterministic test key only. Never a credential.
KEY = hashlib.sha256(b"AILEE_40G_PUBLIC_FIXTURE_KEY_NOT_A_CREDENTIAL").digest()
def nonce(n): return f"{n:064x}"
def frozen():
    raw = (HERE.parent / "phase40f" / "qualification.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == PIN, "40F source pin mismatch")
    return decode(raw)["genuine_report_replay"]["export"]
def prefixes():
    src = frozen()
    snapshots = []
    with tempfile.TemporaryDirectory() as d:
        j = Journal(Path(d) / "source.sqlite")
        try:
            for e in src["entries"]:
                r = j.append(e["payload"]["event"])
                exact(r["entry"], e, "source entry mismatch")
                if e["payload"]["receipt"]:
                    snapshots.append(j.export())
            full = j.export()
            exact(full, src, "40F source mismatch")
        finally: j.close()
    require(len(snapshots) == 2 and full["state"]["hold"], "unexpected source receipt or hold count")
    return snapshots, full
def reh(p):
    p["proposal_sha256"] = sha({k:v for k,v in p.items() if k!="proposal_sha256"})
    return p
def campaign():
    manifest_raw=(HERE/"upstream-source.json").read_bytes()
    require(hashlib.sha256(manifest_raw).hexdigest()=="832f59100388c7068ac891ee6b8dcbcf709b26aad97a2b33d59ccf84b2462095","upstream manifest pin mismatch")
    (a,b),held = prefixes()
    ax,bx=a["journal_root"],b["journal_root"]
    at,bt=a["state"]["evaluation_ms"],b["state"]["evaluation_ms"]
    pa,pb=proposal(a,ax,7,at),proposal(b,bx,7,bt)
    ga,gb=grant(pa,KEY,nonce(1)),grant(pb,KEY,nonce(2))
    results=[]; cases=[]
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"admission.sqlite"
        ledger=AdmissionLedger(path,KEY)
        def reject(name, action):
            before=ledger.count()
            try: action()
            except (ValueError,KeyError,TypeError): observed="REJECTED"
            else: raise AssertionError(name+" was accepted")
            require(ledger.count()==before,name+" mutated admissions")
            cases.append({"case":name,"observed":observed,"admission_count_unchanged":True})
        def change(name, mutate):
            q=copy.deepcopy(pa);mutate(q);reh(q)
            # Deliberately authenticate the modified proposal with the fixture key:
            # source/policy binding must reject it even with a matching local MAC.
            reject(name,lambda:ledger.admit(q,grant(q,KEY,nonce(3)),a,ax,7,at))
        def coherent_height(q):
            q["candidate"]["inputs"]["reported_height"]=0
            q["candidate"]["input_sha3_256"]=vcp_json_digest(q["candidate"]["inputs"])
        change("rehash_wrong_block_height",coherent_height)
        change("rehash_wrong_input_digest",lambda q:q["candidate"].update(input_sha3_256="0"*64))
        change("rehash_wrong_receipt",lambda q:q["candidate"]["inputs"].update(receipt_sha256="0"*64))
        change("rehash_legacy_downgrade",lambda q:q["candidate"].update(security_profile="legacy_classical"))
        change("rehash_proof_disabled",lambda q:q["candidate"]["requirements"].update(require_proof=False))
        change("rehash_unbounded_runtime",lambda q:q["candidate"]["requirements"].update(max_execution_time_sec=3600))
        change("rehash_connect_only",lambda q:q["candidate"].update(task_type="connect_only"))
        change("rehash_arbitrary_workload",lambda q:q["candidate"].update(workload_binding="arbitrary_command"))
        change("rehash_false_remote_authority",lambda q:q["boundary"].update(vcp_authorized=True))
        change("rehash_false_settlement",lambda q:q["boundary"].update(bitcoin_settlement=True))
        change("rehash_wrong_upstream",lambda q:q.update(upstream_commit="0"*40))
        change("rehash_wrong_source_root",lambda q:q.update(source_journal_root=bx))
        change("rehash_extended_expiry",lambda q:q.update(expires_at_ms=at+120000))
        change("rehash_wrong_epoch",lambda q:q.update(local_epoch=8))
        reject("missing_grant",lambda:ledger.admit(pa,None,a,ax,7,at))
        bad=copy.deepcopy(ga);bad["mac_sha256"]="0"*64
        reject("invalid_grant_mac",lambda:ledger.admit(pa,bad,a,ax,7,at))
        reject("wrong_operator_key",lambda:ledger.admit(pa,grant(pa,b"x"*32,nonce(3)),a,ax,7,at))
        reject("cross_proposal_grant",lambda:ledger.admit(pa,gb,a,ax,7,at))
        reject("expired_at_exact_boundary",lambda:ledger.admit(pa,ga,a,ax,7,at+60000))
        reject("premature_evaluation",lambda:ledger.admit(pa,ga,a,ax,7,at-1))
        reject("local_epoch_rotated",lambda:ledger.admit(pa,ga,a,ax,8,at))
        reject("stale_source_anchor",lambda:ledger.admit(pa,ga,a,bx,7,at))
        reject("advanced_source_snapshot",lambda:ledger.admit(pa,ga,b,bx,7,bt))
        reject("later_source_hold",lambda:ledger.admit(pb,gb,held,held["journal_root"],7,held["state"]["evaluation_ms"]))
        forged=copy.deepcopy(a);forged["state"]["hold"]=True
        reject("source_state_mutation",lambda:ledger.admit(pa,ga,forged,ax,7,at))
        forged=copy.deepcopy(a);forged["entries"][-1]["payload"]["boundary"]["settlement"]=True
        reject("source_semantic_mutation",lambda:ledger.admit(pa,ga,forged,ax,7,at))
        results.append(ledger.admit(pa,ga,a,ax,7,at))
        reject("duplicate_receipt_same_epoch",lambda:ledger.admit(pa,ga,a,ax,7,at))
        ledger.close();ledger=AdmissionLedger(path,KEY)
        rotated=proposal(a,ax,8,at)
        reject("duplicate_receipt_after_restart_and_epoch_rotation",
               lambda:ledger.admit(rotated,grant(rotated,KEY,nonce(4)),a,ax,8,at))
        reject("nonce_reuse_across_receipts",lambda:ledger.admit(pb,grant(pb,KEY,nonce(1)),b,bx,7,bt))
        # Mutation of durable stored bytes must prevent further admission.
        old=ledger.db.execute("SELECT result FROM admissions").fetchone()[0]
        ledger.db.execute("UPDATE admissions SET result=?",(b'{}\n',))
        reject("tampered_persisted_result",lambda:ledger.admit(pb,gb,b,bx,7,bt))
        ledger.db.execute("UPDATE admissions SET result=?",(old,))
        results.append(ledger.admit(pb,gb,b,bx,7,bt))
        require(ledger.count()==2,"wrong final ledger count")
        ledger.close()
    return {"schema":"ailee-40g-qualification-v1","scope":SCOPE,"policy":POLICY,
            "policy_sha256":PH,"boundary":BOUNDARY,"upstream":decode((HERE/"upstream-source.json").read_bytes()),
            "source_40f_sha256":PIN,"source_mode":"HISTORICAL_VIRTUAL_CLOCK_NOT_LIVE",
            "full_source_root":held["journal_root"],"full_source_hold":held["state"]["hold"],
            "proposals":[pa,pb],"local_results":results,"mutation_checks":cases,
            "controls_accepted":len(results),"negative_cases_rejected":len(cases),
            "network_socket_attempts":None,"actual_vcp_tasks":0}
def run():
    attempts=[]
    def prohibited(*args,**kwargs):
        attempts.append("SOCKET_ATTEMPT")
        raise AssertionError("network use is prohibited in 40G qualification")
    with patch("socket.socket", side_effect=prohibited):
        data=campaign()
    require(not attempts,"network socket attempted")
    data["network_socket_attempts"]=len(attempts)
    return data
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");args=p.parse_args()
    raw=canonical(run())
    out=HERE/"qualification.json"
    if args.check: require(out.read_bytes()==raw,"qualification replay mismatch")
    else: out.write_bytes(raw)
    data=decode(raw);print("accepted",data["controls_accepted"],"rejected",data["negative_cases_rejected"])
