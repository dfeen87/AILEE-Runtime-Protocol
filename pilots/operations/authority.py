"""One signed P2PKH input, one change output and one v50J commitment.

Only the operator constructs Retained and supplies the local node capability.
The request boundary consists of two byte strings (hex transaction and permit).
There is no production enrollment, signer, wallet or mainnet port here.
"""
from dataclasses import asdict, dataclass
import json
import time
from pathlib import Path

from pilots.mainnet import administration as admin, anchor_set as anchors
from pilots.mainnet import chain_view as cv, evidence_density as batch
from pilots.mainnet import fee_policy as fees, observatory, peer_exchange
from pilots.network import components as op

DOMAIN = b"ailee-isolated-anchor-permit-1/submit\0"
require = cv.require


@dataclass(frozen=True)
class Funding:
    txid: str
    vout: int
    sats: int
    script: str


@dataclass(frozen=True)
class Retained:
    """Operator-side immutable enrollment. Never deserialize this from a request."""
    state: Path
    ledger: Path
    fence: Path
    operator: str
    wallet: str
    broadcaster: str
    funding: Funding
    evidence: batch.EvidenceContext
    manifest: bytes
    commitment: str
    policy: bytes
    quote: bytes
    nonce: str


def _identity(directory):
    info = op.check_private_dir(directory)
    return [info.st_dev, info.st_ino]


def terms(c, txid, ceiling, nonce, issued_at, expires_at, *, allow_replacement=False, replaces=None):
    """Unsigned operator review form. No authority until separately signed."""
    capsule = c.evidence.capsule
    sample = observatory.inspect_sample(capsule.selected, capsule.scope)
    chosen = sample["selected"]
    require(chosen and sample["selection_persisted"] and sample["snapshot_metadata_verified"]
            and sample["external_connected"] and not sample["quarantined"]
            and chosen["checkpoint_count"] == sample["count"], "ERR_SELECTION")
    return dict(version="ailee-isolated-anchor-permit/1", network="regtest",
                genesis=anchors.REGTEST_GENESIS, commitment=c.commitment,
                scope=capsule.scope, selection=chosen["selection_id"], root=chosen["root"],
                snapshot=sample["snapshot_pin"], operator=c.operator,
                view=anchors.view_selection(c.evidence.a_contexts[-1]),
                wallet=c.wallet, broadcaster=c.broadcaster, funding=asdict(c.funding),
                ledger=_identity(c.ledger), fence=_identity(c.fence),
                state=_identity(c.state), txid=txid,
                policy=cv.sha(c.policy), quote=cv.sha(c.quote), ceiling=ceiling,
                issued_at=issued_at, expires_at=expires_at, nonce=nonce,
                allow_replacement=allow_replacement, replaces=replaces)


def _decode(c, permit):
    env = cv.closed(permit, 8192, {"body", "signature"})
    b = env["body"]
    require(type(b) is dict and cv.source_id(c.wallet) and cv.source_id(c.broadcaster)
            and c.wallet != c.broadcaster, "ERR_ROLE")
    admin.verify_sig(admin.public_key(c.operator), env["signature"], DOMAIN, b)
    require(admin.digest_pin(b.get("nonce")) and admin.digest_pin(b.get("txid"))
            and cv.strict_int(b.get("ceiling"), 1, anchors.MAX_MONEY)
            and type(b.get("allow_replacement")) is bool
            and (b.get("replaces") is None or admin.digest_pin(b["replaces"]))
            and cv.strict_int(b.get("issued_at"), 1, fees.MAX_TIME)
            and cv.strict_int(b.get("expires_at"), b["issued_at"]+1, b["issued_at"]+60),
            "ERR_PERMIT")
    expected = terms(c, b["txid"], b["ceiling"], b["nonce"], b["issued_at"], b["expires_at"],
                     allow_replacement=b["allow_replacement"], replaces=b.get("replaces"))
    require(cv.canonical(expected) == cv.canonical(b), "ERR_TERMS")
    return b


def _transaction(c, b, raw):
    # v50E independently recomputes txid, parses canonical sizes and checks the
    # commitment. Restrict this handoff further to one exact legacy layout.
    data = anchors._transaction(raw, c.commitment, b["txid"])
    f = c.funding
    require(admin.digest_pin(f.txid) and cv.strict_int(f.vout, 0, 0xfffffffe)
            and cv.strict_int(f.sats, 1, anchors.MAX_MONEY) and cv.lower_hex(f.script, 50)
            and f.script.startswith("76a914") and f.script.endswith("88ac"), "ERR_FUNDING")
    outpoint = bytes.fromhex(f.txid)[::-1] + f.vout.to_bytes(4, "little")
    require(data[:41] == bytes.fromhex("0200000001")+outpoint and 1 <= data[41] <= 110,
            "ERR_INPUT")
    tail = data[42+data[41]:]
    sequence = "fdffffff" if b["allow_replacement"] or b["replaces"] else "feffffff"
    prefix = bytes.fromhex(sequence+"02"+"00"*8+"226a20"+c.commitment)
    suffix = bytes.fromhex("19"+f.script+"00000000")
    require(len(tail) == len(prefix)+8+len(suffix) and tail.startswith(prefix)
            and tail.endswith(suffix), "ERR_OUTPUT")
    change = int.from_bytes(tail[len(prefix):len(prefix)+8], "little")
    fee = f.sats-change
    require(change > 0 and 0 < fee <= b["ceiling"], "ERR_FUNDS_OR_CEILING")
    return dict(txid=b["txid"], fee=fee, vsize=len(data), replaces=b["replaces"])


def _current(c, b, tx, deadline):
    now = int(time.time())
    require(time.monotonic() < deadline and b["issued_at"] <= now < b["expires_at"]
            and 0 <= now-c.evidence.capsule.selected.sampled_at <= 60, "ERR_EXPIRED")
    p = fees.verify_policy(c.policy, b["policy"], b["scope"])
    q = fees.verify_quote(c.quote, b["quote"], c.nonce, now, p["max_quote_age_seconds"])
    rate = max(q["msat_vb"]["hourFee"], q["msat_vb"]["minimumFee"])
    require(rate <= p["max_fee_msat_vb"] and
            fees.ceildiv(rate*p["estimated_vbytes"], 1000) <= p["max_fee_sats"]
            and tx["fee"] <= p["max_fee_sats"]
            and tx["fee"]*1000 <= p["max_fee_msat_vb"]*tx["vsize"], "ERR_FEE_CAP")


def _snapshot(c):
    require({p.name for p in c.state.iterdir()} == {
        "runtime_meta.json", "continuity.lock", "heartbeat.ckpt", "checkpoints.json", "journal.json"
    }, "ERR_NATIVE_LAYOUT")
    op.read_checked_file(c.state/"continuity.lock", 0, secret=True)
    meta = op.read_checked_file(c.state/"runtime_meta.json", 65536)[0]
    require(meta == c.evidence.capsule.selected.snapshot_meta, "ERR_STALE_SELECTION")
    # The exact inventory names and hashes have already passed inspect_sample.
    for name, digest in json.loads(meta)["continuity_inventory"].items():
        current = op.read_checked_file(c.state/name, observatory.MAX_SAMPLE)[0]
        require(cv.sha(current) == digest, "ERR_STALE_COMPONENT")


def _replay(c):
    e = c.evidence
    trust, _ = peer_exchange.load_trust(e.trust, e.trust_pin)
    capsule = e.capsule
    enrollment, _ = admin.load_enrollment(capsule.admin.enrollment, capsule.pins["enrollment_sha256"],
                                          capsule.pins["now"], capsule.pins["minimum_generation"])
    for side in ("a", "b"):
        require(c.operator != trust[side]["public_key"] and
                all(c.operator != enrollment[side][role] for role in admin.KEY_FIELDS), "ERR_SHARED_KEY")
    result = batch.verify(c.manifest, c.commitment, e)
    m = result["manifest"]
    require(m["reconciliation_status"] == "common_chain_view"
            and m["reconciliation_required"] is False
            and e.a_contexts[-1].tip == e.b_contexts[-1].tip, "ERR_AMBIGUOUS_VIEW")


def _read(path):
    return op.read_checked_file(path, 65536, allowed_modes={0o400})[0]


def _append(path, data):
    op.atomic_write_new_mode(path, cv.canonical(data), 0o400)


def _history(c):
    """Two slots maximum. A durable claim without a receipt is ambiguous forever."""
    files = {path.name for path in c.ledger.iterdir()}
    fences = {p.name for p in c.fence.iterdir()}
    prior = None
    for slot in ("original", "replacement"):
        if slot not in files:
            break
        files.remove(slot)
        raw = _read(c.ledger/slot)
        require(slot in fences and _read(c.fence/slot) == cv.canonical(cv.sha(raw)), "ERR_FENCE")
        fences.remove(slot)
        entry = cv.closed(raw, 65536, {"permit", "raw", "intent", "manifest"})
        b = _decode(c, cv.canonical(entry["permit"]))
        tx = _transaction(c, b, entry["raw"])
        require(cv.canonical(entry["manifest"]) == c.manifest and
                cv.canonical(entry["intent"]) == c.evidence.capsule.upstream_intent, "ERR_HISTORY")
        _successor(prior, b, tx)
        state = "unknown"
        for suffix in ("ack", "observed"):
            name = slot+"."+suffix
            if name in files:
                files.remove(name)
                require(state == "unknown" and _read(c.ledger/name) == cv.canonical(tx), "ERR_RECEIPT")
                state = suffix
        prior = (b, tx, state, entry["raw"], slot)
    require(not files and not fences, "ERR_LEDGER_INVENTORY")
    return prior


def _successor(prior, b, tx):
    if prior is None:
        require(b["replaces"] is None, "ERR_MISSING_PARENT")
        return "original"
    old, parent, state, _, slot = prior
    require(slot == "original" and state == "ack" and old["allow_replacement"]
            and b["replaces"] == parent["txid"] and not b["allow_replacement"]
            and b["nonce"] != old["nonce"] and b["txid"] != parent["txid"]
            and b["issued_at"] >= old["issued_at"] and tx["fee"] > parent["fee"]
            and tx["fee"]*parent["vsize"] > parent["fee"]*tx["vsize"], "ERR_REPLAY_OR_RBF")
    return "replacement"


class Handoff:
    """Constructor belongs to the trusted operator process. No signing method."""

    def __init__(self, retained, node):
        self.c = retained
        self.node = node

    def submit(self, raw, permit):
        c = self.c
        deadline = time.monotonic()+30
        with op.directory_lock(c.state, timeout=0), op.directory_lock(c.ledger, timeout=0):
            b = _decode(c, permit)
            tx = _transaction(c, b, raw)
            slot = _successor(_history(c), b, tx)
            _current(c, b, tx, deadline)
            _snapshot(c)
            _replay(c)
            tip = c.evidence.a_contexts[-1].tip
            require(self.node.tip() == tip, "ERR_TIP")
            self.node.check(tx, raw, c.funding)
            _current(c, b, tx, deadline)
            # Exclusive publication and directory sync precede every possible send.
            entry = dict(permit=json.loads(permit), raw=raw,
                         intent=json.loads(c.evidence.capsule.upstream_intent),
                         manifest=json.loads(c.manifest))
            # A torn publication or rollback of either location blocks submission.
            _append(c.fence/slot, cv.sha(cv.canonical(entry)))
            _append(c.ledger/slot, entry)
            require(self.node.tip() == tip, "ERR_TIP")
            _snapshot(c)
            _current(c, b, tx, deadline)
            result = self.node.send(raw)
            require(result == tx["txid"], "ERR_AMBIGUOUS_HANDOFF")
            _current(c, b, tx, deadline)
            require(self.node.tip() == tip, "ERR_LATE_VIEW")
            _snapshot(c)
            _current(c, b, tx, deadline)
            _append(c.ledger/(slot+".ack"), tx)
            return result

    def reconcile(self):
        """Read-only node lookup. Absence never grants retry or replacement."""
        c = self.c
        with op.directory_lock(c.ledger, timeout=0):
            prior = _history(c)
            if prior is None:
                return "unused"
            _, tx, state, raw, slot = prior
            if state != "unknown":
                return state
            tip = self.node.tip()
            if self.node.lookup(tx["txid"]) != raw:
                return "unknown"
            require(tip == self.node.tip(), "ERR_TIP")
            _append(c.ledger/(slot+".observed"), tx)
            return "observed"
