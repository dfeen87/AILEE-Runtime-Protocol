"""V50H qualification Observatory: independently replayed native continuity,
explicit anchor evidence and honest telemetry. No network or settlement writes.
"""
from dataclasses import dataclass
from hashlib import sha256
import json

from . import chain_view as cv,administration as ad,anchor_set as anchors,upstream as u

MAX_SAMPLE=16*1024*1024
MAX_CHECKPOINTS=16_384
CAPSULE_DOMAIN=b"ailee-runtime-continuity-capsule-1/manifest\0"


@dataclass(frozen=True)
class NativeSample:
    raw: bytes
    sha256: str
    sampled_at: int
    snapshot_meta: bytes | None = None


@dataclass(frozen=True)
class CapsuleContext:
    selected: NativeSample
    scope: str
    upstream_intent: bytes
    upstream_commitment: str
    bridge: u.BridgeMaterial
    admin: u.AdminMaterial
    binaries: object
    pins: dict


@dataclass(frozen=True)
class AnchorContext:
    capsule: bytes
    commitment: str
    construction: CapsuleContext
    records: list
    contexts: list
    terminal_pin: str
    network: str
    minimum: int


def need(ok,code):
    cv.require(ok,code)


def h(*parts):
    return sha256(b"\0".join(str(p).encode("ascii") for p in parts)).hexdigest()


def native_digest(value):
    need(type(value) is str,"ERR_RUNTIME_DIGEST")
    raw=value.removeprefix("0x")
    need(ad.digest_pin(raw),"ERR_RUNTIME_DIGEST")
    return raw


def native_json(sample):
    need(type(sample) is NativeSample and type(sample.raw) is bytes and 0<len(sample.raw)<=MAX_SAMPLE
         and ad.digest_pin(sample.sha256) and cv.sha(sample.raw)==sample.sha256
         and cv.strict_int(sample.sampled_at,0,(1<<63)-1),"ERR_RUNTIME_SAMPLE_PIN")
    return strict_runtime_json(sample.raw)


def strict_runtime_json(raw):
    def pairs(items):
        out={}
        for k,v in items:
            need(k not in out,"ERR_RUNTIME_JSON_DUPLICATE")
            out[k]=v
        return out
    try:
        def reject_constant(_):
            raise cv.ViewRefused("ERR_RUNTIME_JSON")
        data=json.loads(raw,object_pairs_hook=pairs,parse_constant=reject_constant)
    except (ValueError,UnicodeError,RecursionError):
        raise cv.ViewRefused("ERR_RUNTIME_JSON") from None
    need(type(data) is dict,"ERR_RUNTIME_SCHEMA")
    return data


def inspect_sample(sample,scope):
    d=native_json(sample)
    try:
        c=d["continuity"]; cps=d["checkpoints"];mode=d["mode"]
        need(ad.digest_pin(scope) and type(c) is dict and c["scope"]==scope
             and c["version"]=="AILEE_RUNTIME_CONTINUITY_V1" and mode in ("SIMULATED","REGTEST_OBSERVATION","MAINNET_READ_ONLY"),
             "ERR_RUNTIME_SCOPE")
        need(all(c[k] is False for k in ("broadcast_authorized","execution_authorized","independent_administration_proven",
            "per_checkpoint_anchor_scan_enabled","settlement_verified","transaction_created")),"ERR_RUNTIME_AUTHORITY")
        need(type(d["external_connected"]) is bool and type(d["quarantined"]) is bool and
             cv.strict_int(d["fast_tick_index"],0,(1<<63)-1),"ERR_RUNTIME_STATE")
        count=c["checkpoint_count"]; tick=d["fast_tick_index"]
        need(cv.strict_int(count,0,MAX_CHECKPOINTS) and type(cps) is list and len(cps)==count+1
             and cv.strict_int(d["completed_epochs"],count,count)
             and cv.strict_int(d["checkpoint_count"],count+1,count+1),"ERR_RUNTIME_CHECKPOINT_COUNT")
        root=h("ailee-runtime-continuity-1/genesis",scope,mode)
        roots=[root]; leaves=[]; prior_tick=0; prior_epoch=0
        for i,cp in enumerate(cps[:-1],1):
            need(type(cp) is dict and cp["state"]=="LOCALLY_COMMITTED" and cp["on_chain_settled"] is False
                 and cp["anchor_inclusion_verified"] is False and cp["observed_block_hash"]==""
                 and cp["settlement_txid"]=="" and cv.strict_int(cp["fast_tick_index"],prior_tick+1,tick)
                 and cv.strict_int(cp["local_epoch_id"],prior_epoch+1,(1<<63)-1)
                 and cp["checkpoint_id"]==f"ckpt-{i}-e{prior_epoch}","ERR_RUNTIME_CHECKPOINT")
            prior_tick,prior_epoch=cp["fast_tick_index"],cp["local_epoch_id"]
            state=native_digest(cp["local_state_root"]);anchor=native_digest(cp["local_anchor_commitment"])
            leaf=h("ailee-runtime-continuity-1/checkpoint",scope,i,prior_tick,prior_epoch,cp["checkpoint_id"],state,anchor)
            leaves.append(leaf);root=h("ailee-runtime-continuity-1/link",root,leaf);roots.append(root)
        active=cps[-1]
        need(type(active) is dict and active["state"]=="PROVISIONAL" and active["on_chain_settled"] is False
             and active["anchor_inclusion_verified"] is False and active["checkpoint_id"]==f"ckpt-{count+1}-e{prior_epoch}"
             and cv.strict_int(active["fast_tick_index"],prior_tick,prior_tick)
             and cv.strict_int(active["local_epoch_id"],prior_epoch,prior_epoch)
             and c["root"]==root and cv.strict_int(c["last_tick"],prior_tick,prior_tick)
             and cv.strict_int(c["last_epoch"],prior_epoch,prior_epoch),"ERR_RUNTIME_ROOT")
        chosen=c["selected"]; persisted=c["selection_persisted"]
        need(type(persisted) is bool and c["selection_status"] in
             ("unselected","selected","retained_selection","hold_unavailable","hold_no_checkpoint"),
             "ERR_RUNTIME_SELECTION")
        need((chosen is not None) == (c["selection_status"] in ("selected", "retained_selection")),
             "ERR_RUNTIME_SELECTION")
        if chosen is not None:
            need(type(chosen) is dict and chosen.keys()=={"root","checkpoint_count","external_tip_height",
                 "external_tip_hash","selection_id"} and cv.strict_int(chosen["checkpoint_count"],1,count)
                 and chosen["root"]==roots[chosen["checkpoint_count"]]
                 and cv.strict_int(chosen["external_tip_height"],0,cv.MAX_HEIGHT)
                 and ad.digest_pin(chosen["external_tip_hash"]),"ERR_RUNTIME_SELECTION")
            need(chosen["selection_id"]==h("ailee-runtime-continuity-1/selection",scope,chosen["root"],
                    chosen["checkpoint_count"],chosen["external_tip_height"],chosen["external_tip_hash"]),
                 "ERR_RUNTIME_SELECTION_ID")
            if persisted:
                need(ad.digest_pin(d.get("continuity_snapshot_pin")),"ERR_RUNTIME_SNAPSHOT_PIN")
            selected_count=chosen["checkpoint_count"]
        else:
            need(not persisted,"ERR_RUNTIME_SELECTION")
            selected_count=0
        metadata_verified=False
        if sample.snapshot_meta is not None:
            raw=sample.snapshot_meta
            need(type(raw) is bytes and 0<len(raw)<=65536 and ad.digest_pin(d.get("continuity_snapshot_pin"))
                 and cv.sha(raw)==d["continuity_snapshot_pin"],"ERR_RUNTIME_SNAPSHOT_PIN")
            meta=strict_runtime_json(raw)
            need(type(meta) is dict and meta.get("format")=="AILEE_DUAL_CLOCK_META_V1"
                 and meta.get("mode")==mode and cv.canonical(meta.get("continuity"))==cv.canonical({k:c[k] for k in
                    ("scope","root","checkpoint_count","last_tick","last_epoch","selected")}),
                 "ERR_RUNTIME_SNAPSHOT_META")
            inv=meta.get("continuity_inventory")
            need(type(inv) is dict and inv.keys()=={"heartbeat.ckpt","journal.json","checkpoints.json"}
                 and all(ad.digest_pin(v) for v in inv.values()),"ERR_RUNTIME_SNAPSHOT_META")
            metadata_verified=True
        need(cv.strict_int(c["pending_after_selection"],count-selected_count,count-selected_count),
             "ERR_RUNTIME_PENDING")
        if d["external_tip_hash"]:
            need(ad.digest_pin(d["external_tip_hash"]) and cv.strict_int(d["external_height"],0,cv.MAX_HEIGHT),
                 "ERR_RUNTIME_EXTERNAL")
        else:
            need(not d["external_connected"] and d["external_height"]==0,"ERR_RUNTIME_EXTERNAL")
        return {"mode":mode,"scope":scope,"tick":tick,"count":count,"root":root,"leaves":leaves,"checkpoints":cps[:-1],
                "selected":chosen,"selection_persisted":persisted,"snapshot_metadata_verified":metadata_verified,"selection_status":c["selection_status"],
                "snapshot_pin":d.get("continuity_snapshot_pin"),"external_connected":d["external_connected"],
                "external_height":d["external_height"],"external_tip_hash":d["external_tip_hash"],
                "quarantined":d["quarantined"]}
    except (KeyError,TypeError,IndexError,AttributeError):
        raise cv.ViewRefused("ERR_RUNTIME_SCHEMA") from None


def extension(older,newer):
    need(older["mode"]==newer["mode"] and older["scope"]==newer["scope"]
         and newer["tick"]>=older["tick"] and newer["count"]>=older["count"]
         and newer["leaves"][:older["count"]]==older["leaves"]
         and (older["selected"] is None or older["selected"]==newer["selected"])
         and (not older["selection_persisted"] or newer["selection_persisted"]),
         "ERR_RUNTIME_PREFIX")


def build_capsule(context):
    need(type(context) is CapsuleContext,"ERR_CAPSULE_CONTEXT")
    return _build_capsule(context, _intent_request(context))


def _intent_request(context):
    return u._IntentReplay(context.upstream_intent, context.upstream_commitment, context.bridge,
                           context.admin, context.binaries, context.pins)


def _build_capsule(context, request):
    native=inspect_sample(context.selected,context.scope)
    chosen=native["selected"]
    need(native["mode"]=="SIMULATED" and chosen is not None and native["selection_persisted"] and native["snapshot_metadata_verified"]
         and not native["quarantined"],"ERR_CAPSULE_SELECTION")
    prior=request.verified
    hb=prior["intent"]["heartbeat"]
    cps=native["checkpoints"][:chosen["checkpoint_count"]]
    # Exact signed bridge evidence covers ONLY its fixed epoch, not the
    # later unsigned native checkpoints coalesced within the local prefix.
    matches=[cp for cp in cps if cp["checkpoint_id"]==hb["checkpoint_id"] and
             cp["fast_tick_index"]==hb["tick"] and cp["local_epoch_id"]==hb["epoch"] and
             native_digest(cp["local_state_root"])==hb["state_root"] and
             native_digest(cp["local_anchor_commitment"])==hb["local_anchor"]]
    need(hb["mode"]=="SIMULATED" and len(matches)==1,"ERR_CAPSULE_HISTORY_BINDING")
    final=cps[-1]
    capsule={"version":"ailee-runtime-continuity-capsule/1","profile":"synthetic_runtime_batch_qualification",
        "network":"mainnet","genesis":cv.GENESIS,"native_scope":context.scope,
        "selection_id":chosen["selection_id"],"selected_root":chosen["root"],
        "selected_checkpoint_count":chosen["checkpoint_count"],"selected_checkpoint_tick":final["fast_tick_index"],
        "selected_checkpoint_epoch":final["local_epoch_id"],"selected_external_tip_height":chosen["external_tip_height"],
        "selected_external_tip_hash":chosen["external_tip_hash"],"native_sample_sha256":context.selected.sha256,
        "native_snapshot_pin":native["snapshot_pin"],"upstream_commitment":context.upstream_commitment,
        "upstream_intent_sha256":prior["intent_sha256"],"pair_digest":prior["intent"]["pair_digest"],
        "independently_replayed_epoch_count":1,"local_only_checkpoint_count":chosen["checkpoint_count"]-1,
        "matched_epoch":hb["epoch"],"matched_tick":hb["tick"]}
    commitment=sha256(CAPSULE_DOMAIN+cv.canonical(capsule)).hexdigest()
    return {"version":"ailee-runtime-continuity-capsule-result/1","capsule":capsule,"commitment":commitment,
            "op_return_script_hex":"6a20"+commitment,"qualification_only":True,
            "historical_execution_verified":False,"settlement_verified":False,"mainnet_anchored":False,
            "broadcast_authorized":False,"transaction_created":False,"execution_authorized":False,
            "real_independent_administration_verified":False}


def verify_capsule(raw,commitment,context):
    need(type(raw) is bytes and 0<len(raw)<=16_384 and ad.digest_pin(commitment) and
         sha256(CAPSULE_DOMAIN+raw).hexdigest()==commitment,"ERR_CAPSULE_PIN")
    result=build_capsule(context)
    need(cv.canonical(result["capsule"])==raw and result["commitment"]==commitment,"ERR_CAPSULE_REPLAY")
    return result


def replay_capsule_anchors(anchor):
    need(type(anchor) is AnchorContext,"ERR_OBSERVATORY_ANCHORS")
    return anchors._replay_verified(anchor.records,anchor.contexts,anchor.terminal_pin,anchor.network,
        anchor.minimum,anchor.commitment,anchor.construction.binaries,
        lambda:verify_capsule(anchor.capsule,anchor.commitment,anchor.construction))


def project(previous,current,*,scope,now,stall_seconds,max_age,max_ticks_without_checkpoint,
            selection_origin=None,anchor=None):
    need(cv.strict_int(now,0,(1<<63)-1) and cv.strict_int(stall_seconds,1,3600)
         and cv.strict_int(max_age,1,3600) and cv.strict_int(max_ticks_without_checkpoint,1,1_000_000),
         "ERR_OBSERVATORY_POLICY")
    present=inspect_sample(current,scope)
    need(current.sampled_at<=now,"ERR_OBSERVATORY_SAMPLE_TIME")
    old=None
    if previous is not None:
        old=inspect_sample(previous,scope)
        need(previous.sampled_at<current.sampled_at,"ERR_OBSERVATORY_SAMPLE_TIME")
        extension(old,present)
    if now-current.sampled_at>max_age:
        heartbeat=continuity="sample_stale"
    elif old is None:
        heartbeat=continuity="unknown"
    else:
        delta=present["tick"]-old["tick"]
        elapsed=current.sampled_at-previous.sampled_at
        heartbeat="progressing" if delta else ("stalled" if elapsed>=stall_seconds else "awaiting_progress")
        # A short sampling interval must not reset the checkpoint deadline.
        last_tick = present["checkpoints"][-1]["fast_tick_index"] if present["count"] else 0
        overdue = present["tick"] - last_tick >= max_ticks_without_checkpoint
        continuity=("stalled" if heartbeat=="stalled" or overdue else
                    "progressing" if present["count"]>old["count"] else "between_checkpoints")
    chosen=present["selected"]
    pending=None
    if chosen is not None:
        origin=current
        for candidate in (previous,selection_origin):
            if candidate is None:
                continue
            v=inspect_sample(candidate,scope)
            need(candidate.sampled_at<=current.sampled_at,"ERR_OBSERVATORY_SAMPLE_TIME")
            extension(v,present)
            if candidate is selection_origin and old is not None:
                if candidate.sampled_at <= previous.sampled_at:
                    extension(v,old)
                if candidate.sampled_at >= previous.sampled_at:
                    extension(old,v)
            if v["selected"]==chosen and candidate.sampled_at<origin.sampled_at:
                origin=candidate
        checkpoint=present["checkpoints"][chosen["checkpoint_count"]-1]
        pending={"selection_id":chosen["selection_id"],"root":chosen["root"],
                 "checkpoint_count":chosen["checkpoint_count"],"checkpoints_after_selection":present["count"]-chosen["checkpoint_count"],
                 "age_ticks_since_checkpoint":present["tick"]-checkpoint["fast_tick_index"],
                 "observed_age_seconds_lower_bound":current.sampled_at-origin.sampled_at,
                 "persisted":present["selection_persisted"] and present["snapshot_metadata_verified"],
                 "reported_persisted":present["selection_persisted"]}
    l1="connectivity_unavailable" if not present["external_connected"] else (
        "awaiting_verified_inclusion" if chosen else "no_selection")
    reconciliation="not_observed"
    active_anchor=None;historical_anchor=None;verified_mainnet_height=None
    if anchor is not None:
        need(chosen is not None and type(anchor) is AnchorContext,"ERR_OBSERVATORY_ANCHORS")
        capsule=verify_capsule(anchor.capsule,anchor.commitment,anchor.construction)["capsule"]
        need(capsule["native_scope"]==scope and capsule["selection_id"]==chosen["selection_id"]
             and capsule["selected_root"]==chosen["root"] and capsule["selected_checkpoint_count"]==chosen["checkpoint_count"],
             "ERR_OBSERVATORY_ANCHOR_SCOPE")
        # Reconstruct the actual native prefix selected for this exact
        # upstream capsule and ensure the current runtime extends it.
        origin_native=inspect_sample(anchor.construction.selected,scope)
        extension(origin_native,present)
        report=replay_capsule_anchors(anchor)
        latest=report["observations"][-1]
        def best(observation,qualified_only):
            hits=[]
            for tx,v in observation["candidates"].items():
                if v.get("inclusion_verified") and (not qualified_only or tx in observation["qualified_txids"]):
                    hits.append({"network":report["network"],"txid":tx,"height":v["anchor_height"],
                        "block_hash":v["anchor_block_hash"],"confirmations":v["confirmations"],"generation":observation["generation"]})
            return max(hits,key=lambda x:(x["height"],x["txid"])) if hits else None
        active_anchor=best(latest,True)
        for observation in reversed(report["observations"]):
            historical_anchor=best(observation,True)
            if historical_anchor:break
        if report["network"]=="mainnet" and historical_anchor:
            verified_mainnet_height=historical_anchor["height"]
        if latest["status"]=="unavailable":
            reconciliation="view_unavailable"
        elif latest["orphaned_anchors"]:
            reconciliation="reorg_surviving_anchor" if active_anchor else "reorg_reconciling"
        elif active_anchor:
            reconciliation="requalified" if any(v["orphaned_anchors"] for v in report["observations"][:-1]) else "confirmation_qualified"
        elif best(latest,False):
            reconciliation="awaiting_confirmations"
        else:
            reconciliation="awaiting_inclusion"
        l1=("connectivity_unavailable" if not present["external_connected"] else
            "qualified_inclusion_under_pins" if active_anchor else "awaiting_verified_inclusion")
    return {"version":"ailee-network-observatory-continuity/1","qualification_only":True,
        "sample_sha256":current.sha256,"sampled_at":current.sampled_at,"heartbeat_status":heartbeat,
        "continuity_status":continuity,"l1_status":l1,"reorg_reconciliation_state":reconciliation,
        "local_tip":{"scope":scope,"mode":present["mode"],"tick":present["tick"],"count":present["count"],"root":present["root"]},
        "pending":pending,
        "observed_external_tip":{"network":{"SIMULATED":"simulated","REGTEST_OBSERVATION":"regtest","MAINNET_READ_ONLY":"mainnet"}[present["mode"]],
            "height":present["external_height"] if present["external_tip_hash"] else None,
            "hash":present["external_tip_hash"] or None,"connected":present["external_connected"]},
        "last_verified_mainnet_anchor_height":verified_mainnet_height,"current_verified_anchor":active_anchor,
        "last_historical_verified_anchor":historical_anchor,"settlement_verified":False,"execution_authorized":False,
        "broadcast_authorized":False,"bitcoin_finality_verified":False,"real_independent_administration_verified":False,
        "live_heartbeat_proven":False,"wall_clock_age_exact":False}
