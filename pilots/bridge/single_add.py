"""Peer b only. A distinct two-grant closure over the v48 single-add trust profile."""
from dataclasses import replace
from hashlib import sha256

from pilots.execution_history import profile
from pilots.interchange import contract as wire, importer
from pilots.network import components as op, custodian
from . import contract as b, evidence, inclusion as inc
from .boundary import Boundary, _genesis
from .contract import require
from .native import compact, parse, sha

VERSION = "ailee-bridge-single-add/1"
APPROVAL = "ailee-bridge-single-add-approval/1"
CALLS = (("add", "1100000019000000"), ("add", "0200000003000000"))


def _hash(label, body):
    return sha256(b"ailee-bridge-single-add-1/" + label + b"\0" + b.encode(body)).hexdigest()


class SingleAdd(Boundary):
    def __init__(self, enrollment, trust_a, trust_b, challenge, binaries):
        # This checks both genesis records, role separation and both trust policies.
        super().__init__(enrollment, trust_a, trust_b, challenge, binaries)
        pin = custodian.CustodianPin.from_dict(parse(enrollment, custodian.MAX_ENROLLMENT_BYTES))
        self.anchor = pin.initial_receipts["b"]
        self.scope = dict(self.scope, peer_id="b", history_id=pin.history_ids["b"],
                          trust_sha256=pin.trust_sha256s["b"], policy_digest=pin.policy_digests["b"],
                          witness_key=pin.witness_keys["b"], retained_digest=self.anchor["record_digest"])
        self.trust = trust_b
        genesis = _genesis(self.scope, trust_b)
        self.genesis = replace(genesis, pin=dict(genesis.pin, history_profile=wire.SINGLE_PROFILE,
                                                 trust_version=wire.SINGLE_TRUST_VERSION))
        b.exact(self.anchor["record"]["new_accepted_head"], policy=genesis.local_policy_sha256.hex())
        self.open_digest = _hash(b"open", dict(version=VERSION, scope=self.scope, target=b.TARGET, count=2))

    def _replay(self, pkg):
        require(not pkg.catalog_mode and pkg.history_profile == wire.SINGLE_PROFILE, "single add")
        report = self.binaries.history(self.scope, self.trust, pkg)
        importer._check_verifier_report(report, pkg, self.genesis, use_witness=pkg.witness_raw is not None,
                                        use_bitcoin=False, event_index=None, event_digest=None)
        b.exact(report, operation="add", count=pkg.event_count, epoch=1, package_sha256=pkg.package_sha256,
                manifest_digest=pkg.manifest_digest.hex(), interchange_format=wire.FORMAT_VERSION,
                assessment="matched_offline_operator_replay", network="synthetic-offline",
                retained_relation="unpinned", authorization_scope="remote_peer_history_only",
                trust_policy_modified=False, local_execution_authorized=False)
        events = profile.canonical(pkg.bundle_raw)["events"]
        for i, (event, assertion) in enumerate(zip(events, report["assertions"], strict=True)):
            req, rec = event["grant"]["request"], event["receipt"]
            b.exact(assertion, nonce=req["nonce"], sequence=i + 1, input_hex=CALLS[i][1],
                    reported_output_hex=rec["output"].hex(), node_version=rec["node_version"],
                    event_digest=profile.digest("event", event).hex())
            require(req["input"].hex() == CALLS[i][1], "signed workload")
        require(report["assertions"][0]["nonce"] == self.open_digest[:32], "B opening nonce")
        return report

    def _close(self, heartbeat, head):
        return _hash(b"close", dict(opening=self.open_digest, heartbeat=heartbeat, first_head=head))

    def rollover(self, first_bundle):
        first, _ = self._before_witness(first_bundle, 1)
        clock, heartbeat = self.binaries.rollover()
        return clock, self._close(heartbeat, first.head.hex())

    def _selection(self, pkg, report, heartbeat):
        first, last = report["assertions"]
        close = self._close(heartbeat, first["event_digest"])
        require(last["nonce"] == close[:32], "B closing nonce")
        return _hash(b"selection", dict(closing=close, checkpoint_digest=pkg.checkpoint_digest.hex()))

    def select(self, final_bundle, retained_close):
        pkg, report = self._before_witness(final_bundle, 2)
        _, heartbeat = self.binaries.rollover()
        require(self._close(heartbeat, report["assertions"][0]["event_digest"]) == retained_close,
                "changed B prefix")
        return self._selection(pkg, report, heartbeat)


def _accept(reader, approval, chain, execution, target):
    receipts = parse(chain, b.MAX_CHAIN, array=True)
    require(all(len(compact(r)) <= custodian.MAX_RECEIPT_BYTES for r in receipts), "receipt size")
    require(compact(receipts[0]) == compact(reader.anchor), "B enrollment")
    scope = reader.scope
    report = reader.binaries._verify([
        "verify-custody-chain", "--receipts", "chain", "--custodian-key", scope["custodian_key"],
        "--custodian-id", scope["custodian_id"], "--run-id", scope["run_id"], "--peer-id", "b",
        "--enrollment-digest", scope["enrollment_digest"], "--retained-seq", "1",
        "--retained-digest", scope["retained_digest"], "--expected-head-seq", "8",
        "--expected-head-digest", approval["head_digest"]], {"chain": compact(receipts)})
    b.exact(report, receipt_format=custodian.RECEIPT_VERSION, custody_chain_verified=True, peer_id="b",
            retained_anchor_matched=True, retained_seq=1, retained_record_digest=scope["retained_digest"],
            expected_head_matched=True, head_seq=8, head_record_digest=approval["head_digest"],
            receipts_verified=8, extension_steps=7, custodian_id=scope["custodian_id"], run_id=scope["run_id"],
            enrollment_digest=scope["enrollment_digest"], history_id=scope["history_id"],
            latest_head_proven=False, live_freshness_verified=False, transition_semantics_verified=False,
            independence_proven=False, execution_verified=False, local_execution_authorized=False,
            operational_authority=False, retained_state_modified=False, bitcoin_finality_verified=False)
    signed = {k: execution[k] for k in ("count", "head", "checkpoint_digest", "envelope_sha256")}
    accepted = custodian._accepted_from_row(target)
    require(compact(report["witness_head"]) == compact(signed)
            and compact(report["accepted_head"]) == compact(accepted), "B heads")
    first = reader.anchor["record"]
    intent = custodian.intent_digest(dict(digest=target["package"], target=target))
    for seq, (receipt, step) in enumerate(zip(receipts, b.TRANSITIONS, strict=True), 1):
        record = receipt["record"]
        bound = seq >= 7
        b.exact(record, seq=seq, transition=step, peer_id="b", history_id=scope["history_id"],
                trust_sha256=scope["trust_sha256"], policy_digest=scope["policy_digest"],
                peer_generation=first["peer_generation"], config_generation=first["config_generation"],
                config_sha256=first["config_sha256"], reason_sha256=None,
                round=int(seq >= 4), attempts_consumed=min(2, max(0, seq - 4)),
                package_sha256=target["package"] if bound else None,
                decision_sha256=target["decision"] if bound else None,
                pending_intent_digest=intent if seq == 7 else None,
                new_witness_head=first["new_witness_head"] if seq == 1 else signed,
                new_accepted_head=accepted if seq == 8 else first["new_accepted_head"])
        if seq == 2:
            b.exact(record, new_state_sha256=record["prior_state_sha256"])
    return dict(seq=8, record_digest=approval["head_digest"], decision_sha256=target["decision"],
                local_policy_sha256=target["policy"]), compact(receipts)


def build(sources, pins, binaries):
    approval = parse(pins.approval, b.MAX_MANIFEST)
    b.fields(approval, "version", "challenge", "enrollment_sha256", "selection", "head_seq", "head_digest")
    require(sha(compact(approval)) == pins.approval_sha256, "B approval pin")
    b.digest_fields(approval, "challenge", "selection", "head_digest")
    b.exact(approval, version=APPROVAL, head_seq=8,
            enrollment_sha256=sha(compact(parse(pins.enrollment, custodian.MAX_ENROLLMENT_BYTES))))
    reader = SingleAdd(pins.enrollment, pins.trust_a, pins.trust_b, approval["challenge"], binaries)
    clock, heartbeat = binaries.rollover()
    require(compact(parse(sources.clock, b.MAX_CLOCK)) == clock, "B rollover")
    execution, target = reader.accepted_target(sources.package, heartbeat, approval["selection"])
    accepted, chain = _accept(reader, approval, sources.chain, execution, target)
    manifest = dict(version=VERSION, scope=reader.scope, heartbeat=heartbeat,
                    execution=execution, accepted=accepted)
    stage = dict(version="ailee-bridge-single-add-stage/1", commitment=_hash(b"manifest", manifest),
                 manifest=b.encode(manifest), clock=clock, package=sources.package, chain=chain)
    return wire.encode_strict_cbor(stage, max_bytes=b.MAX_STAGE, max_array_items=0, max_map_entries=6)


def publish(directory, sources, pins, binaries):
    raw = build(sources, pins, binaries)
    with op.directory_lock(directory):
        path = directory / "b-e1.cbor"
        if not path.exists():
            op.atomic_write_new_mode(path, raw, 0o400)
        require(evidence._read(path) == raw, "conflicting B stage")
        op.sync_directory(directory)


def load_pins(reader):
    root = reader.bridge / "pins"
    op.check_private_dir(root)
    return evidence.Pins(inc.read(root / "enrollment.json", custodian.MAX_ENROLLMENT_BYTES),
                         inc.read(root / "a.cbor", wire.MAX_TRUST_BYTES),
                         inc.read(root / "b.cbor", wire.MAX_TRUST_BYTES),
                         inc.read(root / "approval.json", b.MAX_MANIFEST), reader.approval_sha256)


class Reader(inc.Reader):
    def verify_bridge(self):
        inc.policy(self.minimum)
        store = self.bridge / "store"
        op.check_private_dir(store)
        op._check_disjoint_paths([store, self.bridge / "pins"], "B bridge")
        raw = evidence._read(store / "b-e1.cbor")
        doc = wire.decode_strict_cbor(raw, max_bytes=b.MAX_STAGE, max_array_items=0, max_map_entries=6)
        b.fields(doc, "version", "manifest", "commitment", "clock", "package", "chain")
        sources = evidence.Sources(doc["clock"], doc["package"], doc["chain"])
        require(build(sources, load_pins(self), self.binaries) == raw, "B stage disagreement")
        return doc["commitment"], sha(raw)
