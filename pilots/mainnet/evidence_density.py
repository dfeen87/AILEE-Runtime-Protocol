"""V50J exact two-history compact evidence qualification.

The batch is a domain-separated digest of two distinct signed history leaves,
native cumulative continuity, and replayed signed peer reconciliation. The
two-history profile is intentionally narrow: no fake operator counts, no
production authorization, and no mainnet transaction.
"""
from dataclasses import dataclass
from hashlib import sha256
import json

from . import chain_view as cv, administration as ad, observatory as o, peer_exchange as pe, anchor_set as anchors

DOMAIN=b"ailee-compact-evidence-batch-1/manifest\0"
LEAF=b"ailee-compact-evidence-batch-1/leaf\0"
NODE=b"ailee-compact-evidence-batch-1/node\0"
MAX_MANIFEST=16_384
MAX_MEMBER_PROOF=16_384

@dataclass(frozen=True)
class EvidenceContext:
    capsule: o.CapsuleContext
    a_package: bytes
    a_contexts: list
    a_head: str
    b_package: bytes
    b_contexts: list
    b_head: str
    trust: bytes
    trust_pin: str

def need(ok,code):cv.require(ok,code)

def commit(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX_MANIFEST,"ERR_BATCH_MANIFEST")
    return sha256(DOMAIN+raw).hexdigest()

def leaf(member):return sha256(LEAF+cv.canonical(member)).digest()
def branch(left,right):return sha256(NODE+left+right).hexdigest()

def build(context):
    need(type(context) is EvidenceContext and type(context.capsule) is o.CapsuleContext,"ERR_BATCH_CONTEXT")
    c=context.capsule
    request = o._intent_request(c)
    cap = o._build_capsule(c, request)
    # build_capsule has replayed the exact independently pinned prior intent,
    # so these fields are from reconstructed bytes, not a publisher verdict.
    intent=request.verified["intent"]
    reconciliation=pe._reconcile(context.a_package,context.a_contexts,context.a_head,
                   context.b_package,context.b_contexts,context.b_head,context.trust,context.trust_pin,request)
    need(reconciliation["qualification_only"] is True and reconciliation["settlement_verified"] is False
         and reconciliation["a"]["journal"]["network"]==reconciliation["b"]["journal"]["network"]=="regtest",
         "ERR_BATCH_RECONCILIATION")
    # No counting two copies of the same history, signed package, approval,
    # witness key or accepted custody record as two independent histories.
    a,b=intent["a"],intent["b"]
    for field in ("history_id","execution_head","stage_sha256","package_sha256",
                  "approval_sha256","witness_key","witness_envelope_sha256","receipt_head_digest"):
        need(a[field]!=b[field],"ERR_BATCH_DUPLICATE_HISTORY")
    members=[]
    for item in sorted((a,b),key=lambda x:x["history_id"]):
        need(cv.strict_int(item["execution_count"],1,1_000_000),"ERR_BATCH_EXECUTION_COUNT")
        members.append({"version":"ailee-compact-evidence-member/1","history":item,
                        "upstream_commitment":c.upstream_commitment,"capsule_commitment":cap["commitment"]})
    l,r=map(leaf,members)
    need(l!=r,"ERR_BATCH_DUPLICATE_HISTORY")
    m={"version":"ailee-compact-evidence-batch/1","profile":"synthetic_two_history_qualification",
       "network":"mainnet","genesis":cv.GENESIS,"member_root":branch(l,r),
       "distinct_replayed_histories":len(members),
       "independently_replayed_execution_records":sum(m["history"]["execution_count"] for m in members),
       "upstream_commitment":c.upstream_commitment,"upstream_intent_sha256":cv.sha(c.upstream_intent),
       "capsule_commitment":cap["commitment"],"selected_native_root":cap["capsule"]["selected_root"],
       "selected_native_checkpoint_count":cap["capsule"]["selected_checkpoint_count"],
       "local_only_checkpoint_count":cap["capsule"]["local_only_checkpoint_count"],
       "replayed_signed_epoch_count":cap["capsule"]["independently_replayed_epoch_count"],
       "reconciliation_network":"regtest","peer_trust_sha256":context.trust_pin,
       "peer_a_head":context.a_head,"peer_b_head":context.b_head,
       "peer_a_package_sha256":cv.sha(context.a_package),"peer_b_package_sha256":cv.sha(context.b_package),
       "reconciliation_report_sha256":cv.sha(cv.canonical(reconciliation)),
       "reconciliation_status":reconciliation["status"],"reconciliation_required":reconciliation["local_reconciliation_required"]}
    digest=commit(cv.canonical(m))
    return {"version":"ailee-compact-evidence-result/1","manifest":m,"members":members,
            "commitment":digest,"op_return_script_hex":"6a20"+digest,"qualification_only":True,
            "settlement_verified":False,"mainnet_anchored":False,"broadcast_authorized":False,
            "execution_authorized":False,"transaction_created":False,"historical_execution_verified":False,
            "real_independent_administration_verified":False,"global_non_equivocation_proven":False}

def verify(raw,commitment,context):
    need(ad.digest_pin(commitment) and commit(raw)==commitment,"ERR_BATCH_PIN")
    result=build(context)
    need(cv.canonical(result["manifest"])==raw and result["commitment"]==commitment,"ERR_BATCH_REPLAY")
    return result

def member_proof(result,index):
    need(cv.strict_int(index,0,1) and len(result["members"])==2,"ERR_BATCH_MEMBER_INDEX")
    return {"version":"ailee-compact-evidence-member-proof/1","commitment":result["commitment"],
            "index":index,"member":result["members"][index],"sibling":leaf(result["members"][1-index]).hex()}

def _member_index(raw,commitment,proof):
    need(type(proof) is bytes and 0<len(proof)<=MAX_MEMBER_PROOF,"ERR_BATCH_MEMBER_SIZE")
    # A bad membership path needs no native work. A matching one still
    # requires exact independent replay of both histories and peer journals.
    need(ad.digest_pin(commitment) and commit(raw)==commitment, "ERR_BATCH_PIN")
    p=cv.closed(proof,MAX_MEMBER_PROOF,{"version","commitment","index","member","sibling"})
    idx=p["index"]
    need(p["version"]=="ailee-compact-evidence-member-proof/1" and p["commitment"]==commitment
         and cv.strict_int(idx,0,1) and type(p["member"]) is dict and cv.lower_hex(p["sibling"],64),
         "ERR_BATCH_MEMBER")
    try:
        claimed=json.loads(raw)
        own=leaf(p["member"]);sibling=bytes.fromhex(p["sibling"])
        root=branch(own,sibling) if idx==0 else branch(sibling,own)
        need(type(claimed) is dict and claimed.get("member_root")==root,"ERR_BATCH_MEMBER_ROOT")
    except (ValueError,TypeError,RecursionError):
        raise cv.ViewRefused("ERR_BATCH_MEMBER") from None
    return idx


def verify_member(raw,commitment,proof,context):
    idx = _member_index(raw,commitment,proof)
    result=verify(raw,commitment,context)
    need(cv.canonical(member_proof(result,idx))==proof,"ERR_BATCH_MEMBER_REPLAY")
    return result["members"][idx]


def verify_pair(raw, commitment, proofs, context):
    """Opt-in exact two-member request, in canonical index order.

    Validate both paths before launching any native work. Replay the entire
    pinned batch once for this invocation. Neither a partial result nor a
    trusted verdict is accepted from (or cached for) another request.
    """
    need(type(proofs) is tuple and len(proofs) == 2, "ERR_BATCH_PAIR")
    for index, proof in enumerate(proofs):
        need(_member_index(raw, commitment, proof) == index, "ERR_BATCH_PAIR_ORDER")
    result = verify(raw, commitment, context)
    for index, proof in enumerate(proofs):
        need(cv.canonical(member_proof(result, index)) == proof, "ERR_BATCH_MEMBER_REPLAY")
    return tuple(result["members"])


def replay_anchors(raw,commitment,context,records,contexts,terminal_pin,*,network,minimum):
    return anchors._replay_verified(records,contexts,terminal_pin,network,minimum,commitment,
        context.capsule.binaries,lambda:verify(raw,commitment,context))
