"""Verify a fixed A/B closure pair and optionally compare two current regtest inclusions."""
import argparse
from pathlib import Path

if __name__ == "__main__":
    from pilots.network._sdk import isolated_sdk
    _sdk = isolated_sdk()

from pilots.network import components as op, custodian
from . import contract as b, evidence, inclusion as inc, settlement as s, single_add
from .contract import require
from .native import compact, parse, sha

PEERS = ("a", "b")
PAIR = "ailee-bridge-pair/1"
SELECTION = "ailee-bridge-pair-selection/1"


def readers(root, approvals, binaries, minimum):
    b.fields(approvals, *PEERS)
    b.digest_fields(approvals, *PEERS)
    op.check_private_dir(root)
    paths = [root / pid for pid in PEERS]
    for path in paths:
        op.check_private_dir(path)
    op._check_disjoint_paths(paths + [root / "views", root / "pair"], "pair")
    return (inc.Reader(paths[0], approvals["a"], binaries, minimum),
            single_add.Reader(paths[1], approvals["b"], binaries, minimum))


def _manifest(members, validated):
    # Called only after both stages have been replayed. Re-bind the public
    # enrollment reread to the two verifier-held approvals before combining.
    result = dict(version=PAIR, epoch=1, tick=50)
    for pid, reader, (digest, stage) in zip(PEERS, members, validated, strict=True):
        pins = single_add.load_pins(reader)
        approval = parse(pins.approval, b.MAX_MANIFEST)
        enrolled = parse(pins.enrollment, custodian.MAX_ENROLLMENT_BYTES)
        require(sha(compact(approval)) == reader.approval_sha256, "approval changed")
        b.exact(approval, enrollment_sha256=sha(compact(enrolled)))
        pin = custodian.CustodianPin.from_dict(enrolled)
        result[pid] = dict(peer_id=pid, commitment=digest, stage_sha256=stage,
                           approval_sha256=reader.approval_sha256, challenge=approval["challenge"],
                           enrollment_sha256=approval["enrollment_sha256"], history_id=pin.history_ids[pid],
                           trust_sha256=pin.trust_sha256s[pid], policy_digest=pin.policy_digests[pid],
                           witness_key=pin.witness_keys[pid], accepted_digest=approval["head_digest"])
    a, other = result["a"], result["b"]
    require(a["enrollment_sha256"] == other["enrollment_sha256"], "different enrollments")
    for key in a.keys() - {"enrollment_sha256"}:
        require(a[key] != other[key], "shared " + key)
    return b.encode(result)


def _selection(raw, pin, minimum):
    selection = inc.canonical(raw, b.MAX_MANIFEST)
    require(sha(raw) == pin, "pair selection pin")
    b.fields(selection, "version", "network", "pair_digest", "minimum_confirmations", "tip",
             "tip_sha256", "a", "b")
    b.exact(selection, version=SELECTION, network="regtest", minimum_confirmations=minimum)
    b.digest_fields(selection, "pair_digest", "a", "b")
    require(selection["a"] != selection["b"], "duplicate cursor")
    if selection["tip"] is None:
        b.exact(selection, tip_sha256=None)
    else:
        inc.trusted_tip(compact(selection["tip"]), selection["tip_sha256"])
    return selection


def _order(a, other):
    if any(v["status"] != "regtest_confirmation_qualified" for v in (a, other)):
        return "unresolved"
    left, right = a["anchor_height"], other["anchor_height"]
    if left == right:
        return "unresolved"
    return "a_before_b" if left < right else "b_before_a"


def assess(root, approvals, binaries, minimum, *, seal=False, selection=None, selection_sha256=None):
    members = readers(root, approvals, binaries, minimum)
    require(minimum <= s.WINDOW, "pair window")
    require((selection is None) == (selection_sha256 is None), "missing selection")
    views = {}
    if selection is None:
        validated = [reader.verify_bridge() for reader in members]
    else:
        require(not seal, "immutable pair required")
        current = _selection(selection, selection_sha256, minimum)
        op.check_private_dir(root / "views")
        for pid, reader in zip(PEERS, members, strict=True):
            view = s.reconcile(reader, root / "views" / pid, current[pid])
            tip = current["tip"]
            b.exact(view, network="regtest", minimum_confirmations=minimum,
                    tip_height=None if tip is None else tip["height"],
                    tip_hash=None if tip is None else tip["hash"])
            views[pid] = view
        validated = [(v["commitment"], v["stage_sha256"]) for v in views.values()]
    raw = _manifest(members, validated)
    digest = sha(b"ailee-bridge-pair-1/manifest\0" + raw)
    directory = root / "pair"
    with op.directory_lock(directory, shared=not seal):
        path = directory / "pair.cbor"
        if seal and not path.exists():
            op.atomic_write_new_mode(path, raw, 0o400)
        require(op.read_checked_file(path, b.MAX_MANIFEST, allowed_modes={0o400})[0] == raw,
                "pair disagreement")
        if seal:
            op.sync_directory(directory)
    order = "unresolved"
    if views:
        b.exact(current, pair_digest=digest)
        order = _order(views["a"], views["b"])
    return dict(version="ailee-bridge-pair-result/1", pair_digest=digest,
                commitments=dict(zip(PEERS, (row[0] for row in validated), strict=True)),
                selection_sha256=selection_sha256, views=views, anchor_order=order,
                execution_order_verified=False, **inc.NONCLAIMS)


def run():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("seal", "verify", "status"))
    inc.arguments(parser)
    parser.add_argument("--b-approval-sha256", required=True)
    parser.add_argument("--selection", type=Path)
    parser.add_argument("--selection-sha256")
    args = parser.parse_args()
    require((args.action == "status") == (args.selection is not None), "wrong action")
    r = inc.reader_from(args)
    return assess(r.bridge, dict(a=r.approval_sha256, b=args.b_approval_sha256), r.binaries, r.minimum,
                  seal=args.action == "seal", selection=inc.read(args.selection, b.MAX_MANIFEST)
                  if args.selection else None, selection_sha256=args.selection_sha256)


if __name__ == "__main__":
    inc.main(run)
