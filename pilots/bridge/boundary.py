"""The local opening and closing ceremony uses public inputs only."""
from dataclasses import dataclass

from pilots.execution_history import profile as history, witness
from pilots.interchange import contract as wire, importer
from pilots.network import custodian
from . import contract as b
from .contract import require
from .native import parse, sha


@dataclass(frozen=True)
class Genesis:
    """Read-only subset of v47 importer inputs from the retained enrollment."""
    pin: dict
    state: dict
    local_policy_sha256: bytes


def _genesis(scope, trust):
    pin = dict(history_id=scope["history_id"], trust_sha256=scope["trust_sha256"],
               history_profile=wire.CATALOG_PROFILE, trust_version=wire.CATALOG_TRUST_VERSION,
               policy_digest=bytes.fromhex(scope["policy_digest"]), epoch=1, trust_cbor=trust,
               witness_key_hex=scope["witness_key"], require_witness=True, require_bitcoin=False,
               trusted_mainnet_tip=None, minimum_confirmations=None)
    policy = wire.local_policy_sha256(**{key: pin[key] for key in (
        "history_id", "trust_sha256", "policy_digest", "witness_key_hex", "require_witness",
        "require_bitcoin", "trusted_mainnet_tip", "minimum_confirmations")})
    return Genesis(pin, dict(count=0, head=history.GENESIS, checkpoint_digest=None), policy)


class Boundary:
    """Independent reader of the approved v48 public pins. No live client."""

    def __init__(self, enrollment, trust_a, trust_b, challenge, binaries):
        pin = custodian.CustodianPin.from_dict(parse(enrollment, custodian.MAX_ENROLLMENT_BYTES))
        require(pin.peer_ids == ("a", "b") and pin.history_ids["a"] != pin.history_ids["b"], "peers")
        keys = [bytes.fromhex(pin.custodian_pub_hex)]
        for pid, trust in (("a", trust_a), ("b", trust_b)):
            roles, catalog, _, _, policy = wire.load_v46_trust_bytes(trust, pin.trust_sha256s[pid])
            require(roles.history_id == pin.history_ids[pid] and policy.hex() == pin.policy_digests[pid]
                    and catalog == (pid == "a"), "peer trust")
            public = bytes.fromhex(pin.witness_keys[pid])
            witness.check_key(roles, public)
            keys.extend((roles.root, roles.issuer, roles.executor, public))
            record = pin.initial_receipts[pid]["record"]
            b.exact(record, custodian_id=pin.custodian_id, predecessor_digest=custodian.ZERO32,
                    prior_state_sha256=custodian.ZERO32, new_state_sha256=custodian.ZERO32,
                    prior_witness_head=record["new_witness_head"],
                    prior_accepted_head=record["new_accepted_head"])
            genesis = witness.checkpoint(roles, 0, history.GENESIS, catalog=catalog)
            b.exact(record["new_witness_head"], count=0, head=history.GENESIS.hex(),
                    checkpoint_digest=history.digest("checkpoint", genesis).hex())
            b.exact(record["new_accepted_head"], count=0, version=0)
        require(len(set(keys)) == len(keys) and set(keys).isdisjoint(
            (history.ROOT, history.ISSUER, history.EXECUTOR)), "role overlap")
        self.anchor = pin.initial_receipts["a"]
        self.scope = dict(history_id=pin.history_ids["a"], trust_sha256=pin.trust_sha256s["a"],
                          policy_digest=pin.policy_digests["a"], witness_key=pin.witness_keys["a"],
                          custodian_key=pin.custodian_pub_hex, custodian_id=pin.custodian_id,
                          run_id=pin.run_id, enrollment_digest=pin.enrollment_digest, peer_id="a",
                          retained_seq=1, retained_digest=self.anchor["record_digest"], challenge=challenge)
        self.open_digest = b.opening(self.scope)
        self.genesis = _genesis(self.scope, trust_a)
        b.exact(self.anchor["record"]["new_accepted_head"], policy=self.genesis.local_policy_sha256.hex())
        self.trust = trust_a
        self.binaries = binaries

    def _replay(self, pkg):
        report = self.binaries.history(self.scope, self.trust, pkg)
        importer._check_verifier_report(
            report, pkg, self.genesis, use_witness=pkg.witness_raw is not None,
            use_bitcoin=False, event_index=None, event_digest=None)
        b.exact(report, count=pkg.event_count, epoch=1, package_sha256=pkg.package_sha256,
                manifest_digest=pkg.manifest_digest.hex(), interchange_format=wire.FORMAT_VERSION,
                assessment="matched_offline_operator_replay", network="synthetic-offline",
                retained_relation="unpinned", authorization_scope="remote_peer_history_only",
                trust_policy_modified=False, local_execution_authorized=False)
        events = history.canonical(pkg.bundle_raw)["events"]
        for index, (event, assertion) in enumerate(zip(events, report["assertions"], strict=True)):
            req, rec = event["grant"]["request"], event["receipt"]
            operation, data = b.CALLS[index]
            b.exact(assertion, nonce=req["nonce"], sequence=index + 1, input_hex=req["input"].hex(),
                    operation=operation, module_sha256=req["module_sha256"].hex(),
                    reported_output_hex=rec["output"].hex(), node_version=rec["node_version"],
                    event_digest=history.digest("event", event).hex())
            require(assertion["input_hex"] == data, "workload")
        require(report["assertions"][0]["nonce"] == self.open_digest[:32], "opening nonce")
        return report

    def _before_witness(self, bundle, count):
        # Authenticate a handoff before selection. No import, CAS or trust writes.
        raw = wire.build_package(bundle, self.trust, self.scope["trust_sha256"])[0]
        pkg = wire.parse_package(raw)
        require(pkg.event_count == count, "handoff count")
        return pkg, self._replay(pkg)

    def rollover(self, first_bundle):
        first, _ = self._before_witness(first_bundle, 1)
        report, heartbeat = self.binaries.rollover()
        return report, b.closing(self.scope, heartbeat, first.head.hex())

    def _selection(self, pkg, report, heartbeat):
        first, last = report["assertions"]
        close = b.closing(self.scope, heartbeat, first["event_digest"])
        require(last["nonce"] == close[:32], "closing nonce")
        return b.selection(close, pkg.checkpoint_digest.hex())

    def select(self, final_bundle, retained_close):
        pkg, report = self._before_witness(final_bundle, len(b.CALLS))
        _, heartbeat = self.binaries.rollover()
        first = report["assertions"][0]["event_digest"]
        require(b.closing(self.scope, heartbeat, first) == retained_close, "changed first event or clock")
        return self._selection(pkg, report, heartbeat)

    def accepted_target(self, raw, heartbeat, selected):
        require(wire.is_bytes_len(raw, 1, wire.MAX_PACKAGE_BYTES_NO_ANCHOR), "package size")
        pkg = wire.parse_package(raw)
        importer._check_pin_compatibility(pkg, self.genesis)
        require(pkg.event_count == len(b.CALLS) and pkg.bitcoin_anchor_raw is None, "package profile")
        report = self._replay(pkg)
        require(self._selection(pkg, report, heartbeat) == selected, "retained selection")
        verdict = importer._build_verdict(pkg, self.genesis, report, event_index=None)
        target = dict(version=1, count=pkg.event_count, head=pkg.head.hex(),
                      checkpoint=pkg.checkpoint_raw.hex(), checkpoint_digest=pkg.checkpoint_digest.hex(),
                      policy=self.genesis.local_policy_sha256.hex(), package=pkg.package_sha256,
                      decision=wire.decision_digest(verdict))
        execution = dict(first_head=report["assertions"][0]["event_digest"],
                         count=pkg.event_count, head=pkg.head.hex(), checkpoint_digest=pkg.checkpoint_digest.hex(),
                         package_sha256=pkg.package_sha256, envelope_sha256=sha(pkg.witness_raw))
        return execution, target
