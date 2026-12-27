"""V50D: independently reconstruct an upstream qualification commitment.

Replays the two exact released v49 stages with pinned native binaries, then
replays the 50C administration/chain-view gate. Builds only a canonical
commitment and its standard OP_RETURN PUSH32 script bytes. No transaction,
wallet, Bitcoin signature, broadcast, settlement or execution authority.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
import sys
from types import MappingProxyType
from typing import Mapping

from pilots.bridge import contract as bc, evidence, single_add
from pilots.bridge.native import Binaries, parse
from pilots.interchange import contract as wire
from pilots.network import custodian

from . import administration as ad, chain_view as cv

PAIR_DOMAIN=b"ailee-bridge-pair-1/manifest\0"
INTENT_DOMAIN=b"ailee-mainnet-upstream-intent-1/manifest\0"
MAX_INTENT=16_384


@dataclass(frozen=True)
class BridgeMaterial:
    pair_manifest: bytes
    a_stage: bytes
    b_stage: bytes
    enrollment: bytes
    trust_a: bytes
    trust_b: bytes
    a_approval: bytes
    b_approval: bytes


@dataclass(frozen=True)
class AdminMaterial:
    enrollment: bytes
    window: bytes
    a_observation: bytes
    b_observation: bytes
    a_proof: bytes
    b_proof: bytes


def digest(domain, raw):
    return sha256(domain+raw).hexdigest()


def need(ok, code):
    cv.require(ok,code)


def bridge_pair(bridge,binaries,pair_digest,a_approval_sha256,b_approval_sha256):
    need(type(bridge) is BridgeMaterial and type(binaries) is Binaries,"ERR_UPSTREAM_INPUT")
    for raw,cap in ((bridge.pair_manifest,bc.MAX_MANIFEST),(bridge.a_stage,bc.MAX_STAGE),
                    (bridge.b_stage,bc.MAX_STAGE),(bridge.enrollment,custodian.MAX_ENROLLMENT_BYTES),
                    (bridge.trust_a,wire.MAX_TRUST_BYTES),(bridge.trust_b,wire.MAX_TRUST_BYTES),
                    (bridge.a_approval,bc.MAX_MANIFEST),(bridge.b_approval,bc.MAX_MANIFEST)):
        need(type(raw) is bytes and 0<len(raw)<=cap,"ERR_UPSTREAM_SIZE")
    need(all(ad.digest_pin(p) for p in (pair_digest,a_approval_sha256,b_approval_sha256))
         and a_approval_sha256!=b_approval_sha256,"ERR_UPSTREAM_PIN")
    need(type(bridge.pair_manifest) is bytes and 0<len(bridge.pair_manifest)<=bc.MAX_MANIFEST
         and digest(PAIR_DOMAIN,bridge.pair_manifest)==pair_digest,"ERR_UPSTREAM_PAIR_PIN")
    need(type(bridge.a_approval) is bytes and type(bridge.b_approval) is bytes
         and cv.sha(bridge.a_approval)==a_approval_sha256 and cv.sha(bridge.b_approval)==b_approval_sha256,
         "ERR_UPSTREAM_APPROVAL_PIN")
    try:
        pair=wire.decode_strict_cbor(bridge.pair_manifest,max_bytes=bc.MAX_MANIFEST,
                                     max_array_items=0,max_map_entries=16)
        need(bc.encode(pair)==bridge.pair_manifest,"ERR_UPSTREAM_PAIR_SCHEMA")
        bc.fields(pair,"version","epoch","tick","a","b")
        bc.exact(pair,version="ailee-bridge-pair/1",epoch=1,tick=50)
        derived={"version":"ailee-bridge-pair/1","epoch":1,"tick":50}
        members={}
        heartbeat=None
        for pid,raw,approval_raw,approval_pin in (
            ("a",bridge.a_stage,bridge.a_approval,a_approval_sha256),
            ("b",bridge.b_stage,bridge.b_approval,b_approval_sha256)):
            need(type(raw) is bytes and 0<len(raw)<=bc.MAX_STAGE,"ERR_UPSTREAM_STAGE_SIZE")
            # Early independent stage commitment, before evaluating any native
            # evidence. The complete pair manifest was pinned above.
            need(type(pair[pid]) is dict and pair[pid].get("stage_sha256")==cv.sha(raw),
                 "ERR_UPSTREAM_STAGE_PIN")
            pins=evidence.Pins(bridge.enrollment,bridge.trust_a,bridge.trust_b,approval_raw,approval_pin)
            approval=parse(approval_raw,bc.MAX_MANIFEST)
            need(approval["enrollment_sha256"]==cv.sha(bridge.enrollment),"ERR_UPSTREAM_ENROLLMENT")
            stage=wire.decode_strict_cbor(raw,max_bytes=bc.MAX_STAGE,max_array_items=0,max_map_entries=6)
            bc.fields(stage,"version","manifest","commitment","clock","package","chain")
            if pid=="a":
                # Existing released implementation replays exact signed
                # Wasm, witness, custody chain, accepted head and heartbeat.
                report=evidence.verify(raw,pins,binaries)
                bc.exact(report,commitment=stage["commitment"],heartbeat="local_simulated",
                         replay="matched",witness="pinned_signature_matched",custody="pinned_chain_and_acceptance")
                manifest=report["manifest"]
            else:
                # The single-add profile reconstructs exact canonical bytes
                # from the independently selected peer/trust/approval pins.
                source=evidence.Sources(stage["clock"],stage["package"],stage["chain"])
                need(single_add.build(source,pins,binaries)==raw,"ERR_UPSTREAM_STAGE_REPLAY")
                manifest=wire.decode_strict_cbor(stage["manifest"],max_bytes=bc.MAX_MANIFEST,
                                                 max_array_items=0,max_map_entries=16)
            scope,execution,accepted=manifest["scope"],manifest["execution"],manifest["accepted"]
            current=manifest["heartbeat"]
            need(current["mode"]=="SIMULATED" and current["epoch"]==1 and current["tick"]==50,
                 "ERR_UPSTREAM_HEARTBEAT")
            if heartbeat is None:
                heartbeat=current
            need(heartbeat==current,"ERR_UPSTREAM_HEARTBEAT")
            need(scope["peer_id"]==pid and accepted["record_digest"]==approval["head_digest"],
                 "ERR_UPSTREAM_SCOPE")
            derived[pid]={"peer_id":pid,"commitment":stage["commitment"],"stage_sha256":cv.sha(raw),
                "approval_sha256":approval_pin,"challenge":approval["challenge"],
                "enrollment_sha256":approval["enrollment_sha256"],"history_id":scope["history_id"],
                "trust_sha256":scope["trust_sha256"],"policy_digest":scope["policy_digest"],
                "witness_key":scope["witness_key"],"accepted_digest":accepted["record_digest"]}
            members[pid]={"peer_id":pid,"bridge_commitment":stage["commitment"],"stage_sha256":cv.sha(raw),
                "approval_sha256":approval_pin,"bridge_enrollment_sha256":approval["enrollment_sha256"],
                "history_id":scope["history_id"],"scope_challenge":approval["challenge"],
                "trust_sha256":scope["trust_sha256"],"policy_digest":scope["policy_digest"],
                "witness_key":scope["witness_key"],"execution_count":execution["count"],
                "execution_head":execution["head"],"checkpoint_digest":execution["checkpoint_digest"],
                "package_sha256":execution["package_sha256"],"witness_envelope_sha256":execution["envelope_sha256"],
                "receipt_head_seq":accepted["seq"],"receipt_head_digest":accepted["record_digest"],
                "decision_sha256":accepted["decision_sha256"],"local_policy_sha256":accepted["local_policy_sha256"]}
        need(derived["a"]["enrollment_sha256"]==derived["b"]["enrollment_sha256"]
             and all(derived["a"][key]!=derived["b"][key] for key in derived["a"] if key!="enrollment_sha256"),
             "ERR_UPSTREAM_PAIR_SEPARATION")
        # Reconstruct from the SAME stage/pin bytes just replayed, rather
        # than trusting a report or rereading mutable store paths.
        need(bc.encode(derived)==bridge.pair_manifest,"ERR_UPSTREAM_PAIR_REPLAY")
        return members,heartbeat
    except cv.ViewRefused:
        raise
    except (ValueError,OSError,TypeError,KeyError,IndexError,RecursionError) as exc:
        raise cv.ViewRefused("ERR_UPSTREAM_BRIDGE_REPLAY") from exc


def build_intent(bridge,admin,binaries,*,pair_digest,a_approval_sha256,b_approval_sha256,
                 enrollment_sha256,a_sha256,b_sha256,request_nonce,now,max_age,
                 minimum_tip_height,minimum_generation):
    need(type(admin) is AdminMaterial,"ERR_UPSTREAM_INPUT")
    # Reject unqualified administration/context before costly bridge replay.
    report=ad.verify_admin_view(admin.enrollment,admin.window,admin.a_observation,admin.b_observation,
        admin.a_proof,admin.b_proof,enrollment_sha256=enrollment_sha256,a_sha256=a_sha256,b_sha256=b_sha256,
        request_nonce=request_nonce,now=now,max_age=max_age,minimum_tip_height=minimum_tip_height,
        minimum_generation=minimum_generation)
    members,heartbeat=bridge_pair(bridge,binaries,pair_digest,a_approval_sha256,b_approval_sha256)
    view=report["view"]
    # The input chain-view is a *prior* external checkpoint context, not
    # inclusion of this commitment. Role identities are in separate namespaces:
    # Bitcoin observer administration need not be the execution-history origin.
    prior={"network":"mainnet","tip_hash":view["tip_hash"],"tip_height":view["tip_height"],
        "window_sha256":view["window_sha256"],"enrollment_sha256":enrollment_sha256,
        "generation":report["generation"],"request_nonce":request_nonce,
        "a_source":report["a"]["source_id"],"b_source":report["b"]["source_id"],
        "a_observation_sha256":a_sha256,"b_observation_sha256":b_sha256,
        "a_proof_sha256":report["a"]["proof_sha256"],"b_proof_sha256":report["b"]["proof_sha256"]}
    intent={"version":"ailee-mainnet-upstream-intent/1","network":"mainnet","genesis":cv.GENESIS,
        "profile":"synthetic_v49_pair_qualification","pair_digest":pair_digest,
        "pair_manifest_sha256":cv.sha(bridge.pair_manifest),"heartbeat":heartbeat,
        "a":members["a"],"b":members["b"],"view":prior}
    raw=cv.canonical(intent)
    need(len(raw)<=MAX_INTENT,"ERR_UPSTREAM_SIZE")
    commitment=digest(INTENT_DOMAIN,raw)
    return {"version":"ailee-mainnet-upstream-result/1","status":"qualification_commitment_constructed",
        "intent":intent,"intent_sha256":cv.sha(raw),"commitment":commitment,"op_return_script_hex":"6a20"+commitment,
        "qualification_only":True,"history_replay_matched":True,"pinned_custody_replayed":True,
        "local_simulated_heartbeat_replayed":True,"admin_proof_verified":True,
        "mainnet_anchored":False,"settlement_verified":False,"transaction_created":False,
        "broadcast_authorized":False,"signing_authorized":False,"execution_authorized":False,
        "real_independent_administration_verified":False,"historical_execution_verified":False,
        "execution_order_verified":False,"bitcoin_finality_verified":False}


def verify_intent(raw,commitment,bridge,admin,binaries,**pins):
    # A cached report is not authority: bind to an independent exact digest and
    # reconstruct from fully replayed original material. The caller chooses
    # the time policy; historical replay is not evidence of current freshness.
    need(type(raw) is bytes and 0<len(raw)<=MAX_INTENT and ad.digest_pin(commitment)
        and digest(INTENT_DOMAIN,raw)==commitment,"ERR_UPSTREAM_INTENT_PIN")
    out=build_intent(bridge,admin,binaries,**pins)
    need(cv.canonical(out["intent"])==raw and out["commitment"]==commitment,
         "ERR_UPSTREAM_INTENT_REPLAY")
    return out


@dataclass(frozen=True)
class _IntentReplay:
    """One verification request, bound to the exact immutable source bytes.

    No caller supplies a result. A new public call always reopens and
    authenticates both executables through the owning bridge verifier.
    """
    raw: bytes
    commitment: str
    bridge: BridgeMaterial
    admin: AdminMaterial
    binaries: Binaries
    pins: Mapping[str, int | str]
    _result: dict | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self):
        # Snapshot the operator's scalar policy before any native work.
        object.__setattr__(self, "pins", MappingProxyType(dict(self.pins)))

    @property
    def verified(self):
        # The request stays on one synchronous call stack. No shared lock
        # or global cache can delay another receiver or retain its evidence.
        if self._result is None:
            result = verify_intent(self.raw, self.commitment, self.bridge, self.admin,
                                   self.binaries, **self.pins)
            object.__setattr__(self, "_result", result)
        return self._result


def read_bridge(root):
    return BridgeMaterial(cv.read_bounded(root/"pair.cbor",bc.MAX_MANIFEST),
        cv.read_bounded(root/"stage-a.cbor",bc.MAX_STAGE),cv.read_bounded(root/"stage-b.cbor",bc.MAX_STAGE),
        cv.read_bounded(root/"enrollment.json",custodian.MAX_ENROLLMENT_BYTES),cv.read_bounded(root/"a.cbor",wire.MAX_TRUST_BYTES),
        cv.read_bounded(root/"b.cbor",wire.MAX_TRUST_BYTES),cv.read_bounded(root/"approval-a.json",bc.MAX_MANIFEST),
        cv.read_bounded(root/"approval-b.json",bc.MAX_MANIFEST))


def read_admin(root):
    return AdminMaterial(cv.read_bounded(root/"enrollment.json",ad.MAX_ENROLLMENT),
        cv.read_bounded(root/"window.json",cv.MAX_WINDOW_BYTES),cv.read_bounded(root/"a.json",cv.MAX_OBSERVATION_BYTES),
        cv.read_bounded(root/"b.json",cv.MAX_OBSERVATION_BYTES),cv.read_bounded(root/"a-proof.json",ad.MAX_PROOF),
        cv.read_bounded(root/"b-proof.json",ad.MAX_PROOF))


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("action",choices=("build","verify"))
    for name in ("bridge-dir","admin-dir"):
        p.add_argument("--"+name,type=Path,required=True)
    for name in ("clock","clock-sha256","verifier","verifier-sha256","pair-digest",
                 "a-approval-sha256","b-approval-sha256","enrollment-sha256","a-sha256","b-sha256","request-nonce"):
        p.add_argument("--"+name,required=True)
    for name in ("now","max-age","minimum-tip-height","minimum-generation"):
        p.add_argument("--"+name,type=int,required=True)
    p.add_argument("--intent",type=Path)
    p.add_argument("--commitment")
    a=p.parse_args(argv)
    try:
        need((a.action=="verify" and a.intent is not None and a.commitment is not None)
             or (a.action=="build" and a.intent is None and a.commitment is None),"ERR_UPSTREAM_ACTION")
        bridge,admin=read_bridge(a.bridge_dir),read_admin(a.admin_dir)
        binaries=Binaries(a.clock,a.clock_sha256,a.verifier,a.verifier_sha256)
        pins={k:getattr(a,k) for k in ("pair_digest","a_approval_sha256","b_approval_sha256","enrollment_sha256",
            "a_sha256","b_sha256","request_nonce","now","max_age","minimum_tip_height","minimum_generation")}
        if a.action=="verify":
            result=verify_intent(cv.read_bounded(a.intent,MAX_INTENT),a.commitment,bridge,admin,binaries,**pins)
        else:
            result=build_intent(bridge,admin,binaries,**pins)
        print(cv.canonical(result).decode("ascii"))
    except cv.ViewRefused as exc:
        print(cv.canonical({"error":str(exc),"transaction_created":False,"broadcast_authorized":False,
                            "settlement_verified":False,"execution_authorized":False}).decode("ascii"),file=sys.stderr)
        return 1
    return 0


if __name__=="__main__":
    sys.exit(main())
