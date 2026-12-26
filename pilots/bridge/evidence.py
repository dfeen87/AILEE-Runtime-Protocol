"""Reconstruct one immutable bridge from source bytes and independent pins."""
from dataclasses import dataclass

from pilots.interchange import contract as wire
from pilots.network import components as op, custodian
from . import contract as b
from .boundary import Boundary
from .contract import require
from .native import compact, parse, sha


@dataclass(frozen=True)
class Pins:
    enrollment: bytes
    trust_a: bytes
    trust_b: bytes
    approval: bytes
    approval_sha256: str

    def open(self, binaries):
        doc = parse(self.approval, b.MAX_MANIFEST)
        b.fields(doc, "version", "challenge", "enrollment_sha256", "selection", "head_seq", "head_digest")
        b.digest_fields(doc, "challenge", "enrollment_sha256", "selection", "head_digest")
        require(sha(compact(doc)) == self.approval_sha256, "approval pin")
        enrollment = parse(self.enrollment, custodian.MAX_ENROLLMENT_BYTES)
        b.exact(doc, version="ailee-bridge-approval/1", head_seq=len(b.TRANSITIONS),
                enrollment_sha256=sha(compact(enrollment)))
        return Boundary(self.enrollment, self.trust_a, self.trust_b, doc["challenge"], binaries), doc


@dataclass(frozen=True)
class Sources:
    clock: bytes
    package: bytes
    chain: bytes


def _acceptance(reader, approval, receipts, execution, target):
    """Check both terminal heads and the one allowed path, beyond chain validity."""
    scope = reader.scope
    chain = compact(receipts)
    require(len(chain) <= b.MAX_CHAIN and all(len(compact(r)) <= custodian.MAX_RECEIPT_BYTES
                                               for r in receipts), "receipt size")
    report = reader.binaries.custody(scope, approval, chain)
    signed = dict(count=execution["count"], head=execution["head"],
                  checkpoint_digest=execution["checkpoint_digest"], envelope_sha256=execution["envelope_sha256"])
    accepted = custodian._accepted_from_row(target)
    require(compact(receipts[0]) == compact(reader.anchor), "enrollment receipt")
    b.exact(report, receipt_format=custodian.RECEIPT_VERSION, custody_chain_verified=True,
            retained_anchor_matched=True, retained_seq=1, retained_record_digest=scope["retained_digest"],
            expected_head_matched=True, head_seq=approval["head_seq"], head_record_digest=approval["head_digest"],
            receipts_verified=len(receipts), extension_steps=len(receipts) - 1,
            custodian_id=scope["custodian_id"], run_id=scope["run_id"], peer_id="a",
            enrollment_digest=scope["enrollment_digest"], history_id=scope["history_id"],
            latest_head_proven=False, live_freshness_verified=False, transition_semantics_verified=False,
            independence_proven=False, execution_verified=False, local_execution_authorized=False,
            operational_authority=False, retained_state_modified=False, bitcoin_finality_verified=False)
    require(compact(report["witness_head"]) == compact(signed)
            and compact(report["accepted_head"]) == compact(accepted), "custody heads")
    first = reader.anchor["record"]
    intent = custodian.intent_digest(dict(digest=target["package"], target=target))
    for seq, (receipt, step) in enumerate(zip(receipts, b.TRANSITIONS, strict=True), 1):
        record = receipt["record"]
        if step == "witness_signed":
            b.exact(record, new_state_sha256=record["prior_state_sha256"])
        bound = step in ("intent", "commit_complete")
        b.exact(record, seq=seq, transition=step, history_id=scope["history_id"],
                trust_sha256=scope["trust_sha256"], policy_digest=scope["policy_digest"],
                peer_generation=first["peer_generation"], config_generation=first["config_generation"],
                config_sha256=first["config_sha256"], reason_sha256=None,
                round=int(seq >= 4), attempts_consumed=min(2, max(0, seq - 4)),
                package_sha256=target["package"] if bound else None,
                decision_sha256=target["decision"] if bound else None,
                pending_intent_digest=intent if step == "intent" else None,
                new_witness_head=first["new_witness_head"] if seq == 1 else signed,
                new_accepted_head=accepted if step == "commit_complete" else first["new_accepted_head"])
    return dict(seq=report["head_seq"], record_digest=report["head_record_digest"],
                decision_sha256=target["decision"], local_policy_sha256=target["policy"]), chain


def _derive(reader, approval, sources):
    observed = parse(sources.clock, b.MAX_CLOCK)
    receipts = parse(sources.chain, b.MAX_CHAIN, array=True)
    report, heartbeat = reader.binaries.rollover()
    require(compact(observed) == report, "heartbeat replay")
    execution, target = reader.accepted_target(sources.package, heartbeat, approval["selection"])
    accepted, chain = _acceptance(reader, approval, receipts, execution, target)
    raw = b.manifest_bytes(dict(version=b.VERSION, scope=reader.scope, heartbeat=heartbeat,
                                execution=execution, accepted=accepted))
    envelope = dict(version="ailee-bridge-stage/1", manifest=raw, commitment=b.commitment(raw),
                    clock=report, package=sources.package, chain=chain)
    return wire.encode_strict_cbor(envelope, max_bytes=b.MAX_STAGE, max_array_items=0, max_map_entries=6)


def build(sources, pins, binaries):
    """Build only from authenticated sources, without touching the store."""
    reader, approval = pins.open(binaries)
    return _derive(reader, approval, sources)


def verify(raw, pins, binaries):
    """No stored verdict is trusted, including the stage's digest."""
    doc = wire.decode_strict_cbor(raw, max_bytes=b.MAX_STAGE, max_array_items=0, max_map_entries=6)
    b.fields(doc, "version", "manifest", "commitment", "clock", "package", "chain")
    b.exact(doc, version="ailee-bridge-stage/1", commitment=b.commitment(doc["manifest"]))
    sources = Sources(doc["clock"], doc["package"], doc["chain"])
    require(build(sources, pins, binaries) == raw, "stage disagreement")
    manifest = b.parse_manifest(doc["manifest"])
    return dict(commitment=doc["commitment"], manifest=manifest, heartbeat="local_simulated",
                replay="matched", witness="pinned_signature_matched", custody="pinned_chain_and_acceptance",
                settlement="absent", local_execution_authorized=False, operational_authority=False,
                signing_authorized=False, historical_execution_verified=False, live_freshness_verified=False,
                independence_proven=False, global_non_equivocation=False, bitcoin_finality_verified=False)


def _path(directory, reader):
    return directory / (reader.scope["run_id"] + "-a-e1.cbor")


def _read(path):
    return op.read_checked_file(path, b.MAX_STAGE, allowed_modes=frozenset({0o400}))[0]


def stage(directory, sources, pins, binaries):
    reader, approval = pins.open(binaries)
    raw = _derive(reader, approval, sources)
    path = _path(directory, reader)
    with op.directory_lock(directory):
        if not path.exists():
            op.atomic_write_new_mode(path, raw, mode=0o400)
        require(_read(path) == raw, "conflicting publication")
        # A retry can encounter the file after link but before directory sync.
        op.sync_directory(directory)
    return path


def verify_staged(directory, pins, binaries):
    reader, _ = pins.open(binaries)
    op.check_private_dir(directory)
    return verify(_read(_path(directory, reader)), pins, binaries)
