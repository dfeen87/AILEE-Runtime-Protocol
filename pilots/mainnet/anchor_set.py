"""V50E commitment-centric candidate inclusion and read-only observation replay.

A commitment is not a txid. Multiple candidate txid serializations may carry
the same commitment; neither candidate presence nor lack of inclusion proves
mempool status or RBF ancestry. Only independent current-view proof inclusion
qualifies a candidate. This module creates no transactions or signatures.
"""
from dataclasses import dataclass
from hashlib import sha256

from pilots.bridge.native import Binaries
from . import administration as ad, chain_view as cv, upstream as u

RECORD_DOMAIN=b"ailee-mainnet-anchor-observation-1/record\0"
VIEW_DOMAIN=b"ailee-mainnet-anchor-observation-1/view\0"
REGTEST_GENESIS="0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
MAX_CANDIDATES=8
MAX_RECORDS=16
MAX_TX_BYTES=16_384
MAX_RECORD_BYTES=300_000
MAX_MONEY=21_000_000*100_000_000
RECORD_FIELDS={"version","network","commitment","generation","previous","view_sha256","candidates"}
CANDIDATE_FIELDS={"txid","txid_serialization_hex","inclusion"}
INCLUSION_FIELDS={"anchor_height","anchor_block_hash","tx_index","tx_count","merkle_branch_hex"}


@dataclass(frozen=True)
class RegtestContext:
    tip: bytes
    tip_sha256: str
    window: bytes


@dataclass(frozen=True)
class MainnetContext:
    admin: u.AdminMaterial
    pins: dict


@dataclass
class _View:
    network: str
    tip_height: int
    tip_hash: str
    start_height: int
    headers: dict
    digest: str

    @property
    def hashes(self):
        return {h:cv.display_hash(raw) for h,raw in self.headers.items()}


def need(ok,code):
    cv.require(ok,code)


def hash_domain(domain,raw):
    return sha256(domain+raw).hexdigest()


def dsha(raw):
    return sha256(sha256(raw).digest()).digest()


def _regtest(context):
    need(type(context.tip) is bytes and 0<len(context.tip)<=512,"ERR_ANCHOR_CONTEXT")
    need(ad.digest_pin(context.tip_sha256) and cv.sha(context.tip)==context.tip_sha256,"ERR_ANCHOR_TIP_PIN")
    tip=cv.closed(context.tip,512,{"version","network","genesis","height","hash"})
    need(tip["version"]=="ailee-bridge-regtest-tip/1" and tip["network"]=="regtest"
         and tip["genesis"]==REGTEST_GENESIS and cv.strict_int(tip["height"],1,cv.MAX_HEIGHT)
         and ad.digest_pin(tip["hash"]),"ERR_ANCHOR_TIP")
    window=cv.closed(context.window,cv.MAX_WINDOW_BYTES,cv.WINDOW_FIELDS)
    need(window["version"]=="ailee-mainnet-anchor-regtest-window/1" and window["network"]=="regtest"
         and window["genesis"]==REGTEST_GENESIS,"ERR_ANCHOR_NETWORK")
    headers=window["headers_hex"]; start=window["start_height"]
    need(type(headers) is list and 12<=len(headers)<=256 and cv.strict_int(start,0,cv.MAX_HEIGHT)
         and start+len(headers)-1==tip["height"],"ERR_ANCHOR_WINDOW")
    raw_by_height={}; previous=None;times=[]
    for i,h in enumerate(headers):
        need(cv.lower_hex(h,160) and h[144:152]=="ffff7f20","ERR_ANCHOR_REGTEST_HEADER")
        raw=bytes.fromhex(h); actual=cv.display_hash(raw)
        need(int(actual,16)<=0x7fffff<<(8*(0x20-3)),"ERR_ANCHOR_POW")
        now=int.from_bytes(raw[68:72],"little")
        if i==0 and start==0:
            need(actual==REGTEST_GENESIS and raw[4:36]==bytes(32),"ERR_ANCHOR_GENESIS")
        if i:
            need(raw[4:36][::-1].hex()==previous,"ERR_ANCHOR_LINKAGE")
            if i>=11 or start==0:
                t=sorted(times[-11:]);need(now>t[len(t)//2],"ERR_ANCHOR_MTP")
        times.append(now);previous=actual;raw_by_height[start+i]=raw
    need(previous==tip["hash"],"ERR_ANCHOR_TIP")
    desc={"network":"regtest","tip_sha256":context.tip_sha256,"window_sha256":cv.sha(context.window)}
    return _View("regtest",tip["height"],tip["hash"],start,raw_by_height,hash_domain(VIEW_DOMAIN,cv.canonical(desc)))


def _mainnet(context):
    mat=context.admin
    need(type(mat) is u.AdminMaterial and type(context.pins) is dict and context.pins.keys()=={
        "enrollment_sha256","a_sha256","b_sha256","request_nonce","now","max_age","minimum_tip_height","minimum_generation"},
        "ERR_ANCHOR_CONTEXT")
    report=ad.verify_admin_view(mat.enrollment,mat.window,mat.a_observation,mat.b_observation,
                                mat.a_proof,mat.b_proof,**context.pins)
    v=report["view"]
    doc=cv.closed(mat.window,cv.MAX_WINDOW_BYTES,cv.WINDOW_FIELDS)
    headers={doc["start_height"]+i:bytes.fromhex(h) for i,h in enumerate(doc["headers_hex"])}
    desc={"network":"mainnet","window_sha256":v["window_sha256"],"enrollment_sha256":report["enrollment_sha256"],
          "a_proof_sha256":report["a"]["proof_sha256"],"b_proof_sha256":report["b"]["proof_sha256"],
          "a_observation_sha256":v["sources"][0]["observation_sha256"],
          "b_observation_sha256":v["sources"][1]["observation_sha256"]}
    return _View("mainnet",v["tip_height"],v["tip_hash"],v["start_height"],headers,
                 hash_domain(VIEW_DOMAIN,cv.canonical(desc)))


def _snapshot(context):
    if context is None:
        return None
    if type(context) is RegtestContext:
        return _regtest(context)
    if type(context) is MainnetContext:
        return _mainnet(context)
    raise cv.ViewRefused("ERR_ANCHOR_CONTEXT")


def view_selection(context):
    v=_snapshot(context)
    return None if v is None else v.digest


def make_record(network,commitment,generation,previous,view_sha256,candidates):
    """Canonical selection bytes; callers must independently retain its hash."""
    need(network in ("mainnet","regtest") and ad.digest_pin(commitment)
         and cv.strict_int(generation,1,MAX_RECORDS) and cv.lower_hex(previous,64)
         and (view_sha256 is None or ad.digest_pin(view_sha256))
         and type(candidates) is list and len(candidates)<=MAX_CANDIDATES,
         "ERR_ANCHOR_RECORD")
    need(view_sha256 is not None or not candidates,"ERR_ANCHOR_UNAVAILABLE")
    raw=cv.canonical({"version":"ailee-mainnet-anchor-observation/1","network":network,"commitment":commitment,
        "generation":generation,"previous":previous,"view_sha256":view_sha256,"candidates":candidates})
    need(len(raw)<=MAX_RECORD_BYTES,"ERR_ANCHOR_RECORD_SIZE")
    return raw


def _transaction(encoded,commitment,txid):
    # Accept the canonical *txid serialization*, i.e. legacy or stripped
    # SegWit bytes. Witness bytes are deliberately excluded from the claim.
    need(type(encoded) is str and 130<=len(encoded)<=MAX_TX_BYTES*2 and len(encoded)%2==0
         and cv.lower_hex(encoded,len(encoded)) and ad.digest_pin(txid),"ERR_ANCHOR_TX")
    data=bytes.fromhex(encoded)
    need(cv.display_hash(data)==txid,"ERR_ANCHOR_TXID")
    offset=0
    def take(n):
        nonlocal offset
        need(0<=n<=len(data)-offset,"ERR_ANCHOR_TX_TRUNCATED")
        result=data[offset:offset+n];offset+=n
        return result
    def var():
        tag=take(1)[0]
        if tag<253:return tag
        n={253:2,254:4,255:8}[tag]
        v=int.from_bytes(take(n),"little")
        need(v>={253:253,254:65536,255:4294967296}[tag],"ERR_ANCHOR_COMPACT_SIZE")
        return v
    take(4)
    inputs=var();need(1<=inputs<=4096,"ERR_ANCHOR_TX_INPUTS")
    outpoints=set()
    for _ in range(inputs):
        outpoint=take(36)
        need(outpoint[:32]!=bytes(32) and outpoint not in outpoints,"ERR_ANCHOR_COINBASE_OR_DUPLICATE")
        outpoints.add(outpoint);take(var());take(4)
    outputs=var();need(1<=outputs<=4096,"ERR_ANCHOR_TX_OUTPUTS")
    script=bytes.fromhex("6a20"+commitment);matches=0;total=0
    for _ in range(outputs):
        value=int.from_bytes(take(8),"little");total+=value
        need(value<=MAX_MONEY and total<=MAX_MONEY,"ERR_ANCHOR_VALUE")
        spk=take(var())
        if spk==script:
            need(value==0,"ERR_ANCHOR_DATA_VALUE")
            matches+=1
    take(4)
    need(offset==len(data) and matches==1,"ERR_ANCHOR_COMMITMENT")
    return data


def _proof(candidate,view,binaries,commitment,minimum):
    proof=candidate["inclusion"]
    need(type(proof) is dict and proof.keys()==INCLUSION_FIELDS,"ERR_ANCHOR_PROOF_SCHEMA")
    height=proof["anchor_height"];block=proof["anchor_block_hash"]
    need(cv.strict_int(height,view.start_height,view.tip_height) and ad.digest_pin(block)
         and view.hashes.get(height)==block,"ERR_ANCHOR_ACTIVE_BLOCK")
    count=proof["tx_count"];index=proof["tx_index"];branch=proof["merkle_branch_hex"]
    need(cv.strict_int(count,2,100_000) and cv.strict_int(index,1,count-1)
         and type(branch) is list and len(branch)<=32 and all(cv.lower_hex(x,64) for x in branch),
         "ERR_ANCHOR_MERKLE_SCHEMA")
    # Strict odd-width padding and exact branch length. The claimed leaf
    # count is not independently committed by the header.
    current=bytes.fromhex(candidate["txid"])[::-1];i=index;width=count;step=0
    while width>1:
        need(step<len(branch),"ERR_ANCHOR_MERKLE_LENGTH")
        sib=bytes.fromhex(branch[step]);step+=1
        padded=i%2==0 and i+1>=width
        need((sib==current) if padded else (sib!=current),"ERR_ANCHOR_MERKLE_PADDING")
        current=dsha(current+sib) if i%2==0 else dsha(sib+current)
        i//=2;width=(width+1)//2
    need(step==len(branch) and current==view.headers[height][36:68],"ERR_ANCHOR_MERKLE_ROOT")
    depth=view.tip_height-height+1
    doc={"commitment_hex":commitment,"anchor_tx_hex":candidate["txid_serialization_hex"],
         "merkle_branch_hex":branch,"tx_index":index,"anchor_header_index":0,
         "headers_hex":[view.headers[h].hex() for h in range(height,view.tip_height+1)],
         "required_confirmations":1,"start_height":height,"enforce_retarget":True}
    args=["verify-bitcoin-anchor","--bundle","proof","--minimum-confirmations","1"]
    if view.network=="mainnet":
        args+=["--trusted-mainnet-tip",view.tip_hash]
    try:
        report=binaries._verify(args,{"proof":cv.canonical(doc)})
    except (ValueError,OSError,KeyError,TypeError,RecursionError) as exc:
        raise cv.ViewRefused("ERR_ANCHOR_NATIVE_REFUSAL") from exc
    need(report.get("verified") is True and report.get("mainnet_anchored") is (view.network=="mainnet")
         and report.get("commitment_kind")=="OP_RETURN_PUSH32" and report.get("txid")==candidate["txid"]
         and report.get("anchor_block_hash")==block and report.get("commitment_hex")==commitment
         and report.get("confirmations")==depth,"ERR_ANCHOR_NATIVE_RESULT")
    return {"status":"confirmation_qualified" if depth>=minimum else "included",
            "anchor_height":height,"anchor_block_hash":block,"confirmations":depth,
            "inclusion_verified":True}


def replay(records,contexts,terminal_pin,network,minimum,raw_intent,commitment,bridge,admin,binaries,**pins):
    return _replay_verified(records,contexts,terminal_pin,network,minimum,commitment,binaries,
                            lambda: u.verify_intent(raw_intent,commitment,bridge,admin,binaries,**pins))


def _replay_verified(records,contexts,terminal_pin,network,minimum,commitment,binaries,verify_material):
    # Internal composition point for separately implemented exact material
    # re-verifiers; no public path accepts a publisher's cached verdict.
    need(type(records) is list and type(contexts) is list and 1<=len(records)<=MAX_RECORDS
         and len(records)==len(contexts) and network in ("regtest","mainnet")
         and cv.strict_int(minimum,3,16) and ad.digest_pin(terminal_pin),"ERR_ANCHOR_JOURNAL")
    previous="0"*64;parsed=[];hashes=[]
    for i,raw in enumerate(records,1):
        r=cv.closed(raw,MAX_RECORD_BYTES,RECORD_FIELDS)
        need(r["version"]=="ailee-mainnet-anchor-observation/1" and r["network"]==network
             and r["commitment"]==commitment and cv.strict_int(r["generation"],i,i)
             and r["previous"]==previous and type(r["candidates"]) is list and len(r["candidates"])<=MAX_CANDIDATES,
             "ERR_ANCHOR_CURSOR")
        previous=hash_domain(RECORD_DOMAIN,raw);hashes.append(previous);parsed.append(r)
    need(previous==terminal_pin,"ERR_ANCHOR_TERMINAL_PIN")
    # Resolve the bounded receiver-selected contexts once before launching
    # native processes. Consume those same verified views during replay.
    views=[]
    for rec,context in zip(parsed,contexts,strict=True):
        view=_snapshot(context)
        need(rec["view_sha256"]==(None if view is None else view.digest),"ERR_ANCHOR_VIEW_PIN")
        if view is None:
            need(not rec["candidates"],"ERR_ANCHOR_UNAVAILABLE")
        else:
            need(view.network==network,"ERR_ANCHOR_NETWORK")
        views.append(view)
    intent=verify_material()
    need(intent["commitment"]==commitment and intent["qualification_only"] is True
         and intent["settlement_verified"] is False,"ERR_ANCHOR_INTENT")
    known={};last_anchor={};orphaned_txids=set();prior_active=None;out=[]
    for rec,view in zip(parsed,views,strict=True):
        if view is None:
            out.append({"generation":rec["generation"],"status":"unavailable","qualified_commitment_count":0,
                        "qualified_txids":[],"orphaned_anchors":[],"candidates":{
                            tx:{"status":"unavailable","inclusion_verified":False} for tx in sorted(known)}})
            continue
        active=view.hashes
        if prior_active is not None:
            overlap=set(active)&set(prior_active)
            same={h for h in overlap if active[h]==prior_active[h]}
            need(bool(same) and all(h in same for h in overlap if h<=max(same)),"ERR_ANCHOR_COMMON_ANCESTOR")
        prior_active=active
        orphans=[]
        for tx,(height,block) in list(last_anchor.items()):
            if height in active and active[height]!=block:
                orphans.append({"txid":tx,"block_hash":block,"height":height})
                orphaned_txids.add(tx);del last_anchor[tx]
        candidate_ids=[];projections={};qualified=[]
        for candidate in rec["candidates"]:
            need(type(candidate) is dict and candidate.keys()==CANDIDATE_FIELDS,"ERR_ANCHOR_CANDIDATE_SCHEMA")
            txid=candidate["txid"]
            need(ad.digest_pin(txid) and (not candidate_ids or txid>candidate_ids[-1]),"ERR_ANCHOR_CANDIDATE_ORDER")
            candidate_ids.append(txid)
            raw=_transaction(candidate["txid_serialization_hex"],commitment,txid)
            need(txid not in known or known[txid]==raw,"ERR_ANCHOR_TX_REPLACED")
            if candidate["inclusion"] is None:
                p={"status":"orphaned" if txid in orphaned_txids else "candidate_unconfirmed_or_unknown",
                   "inclusion_verified":False}
            else:
                p=_proof(candidate,view,binaries,commitment,minimum)
                anchor=(p["anchor_height"],p["anchor_block_hash"])
                need(txid not in last_anchor or last_anchor[txid]==anchor,"ERR_ANCHOR_UNRECONCILED_REPLACEMENT")
                last_anchor[txid]=anchor;orphaned_txids.discard(txid)
                if p["confirmations"]>=minimum: qualified.append(txid)
            known[txid]=raw;projections[txid]=p
        need(len(known)<=MAX_CANDIDATES and set(candidate_ids)==set(known),"ERR_ANCHOR_CANDIDATE_INVENTORY")
        out.append({"generation":rec["generation"],"status":"confirmation_qualified" if qualified else "no_qualified_inclusion",
                    "tip_height":view.tip_height,"tip_hash":view.tip_hash,
                    "qualified_commitment_count":int(bool(qualified)),"qualified_txids":qualified,
                    "orphaned_anchors":sorted(orphans,key=lambda x:x["txid"]),"candidates":projections})
    return {"version":"ailee-mainnet-anchor-set-result/1","network":network,"commitment":commitment,
            "minimum_confirmations":minimum,"terminal_pin":terminal_pin,"record_sha256s":hashes,"observations":out,
            "qualification_only":True,"mainnet_anchored":False,"settlement_verified":False,
            "broadcast_authorized":False,"signing_authorized":False,"execution_authorized":False,
            "bitcoin_finality_verified":False,"mempool_status_verified":False,"rbf_ancestry_verified":False,
            "real_independent_administration_verified":False}
