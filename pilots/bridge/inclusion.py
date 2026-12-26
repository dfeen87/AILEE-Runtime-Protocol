"""Conditional offline Bitcoin Core regtest inclusion for an immutable Bridge/1."""
import argparse
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import sys

if __name__ == "__main__":
    from pilots.network._sdk import isolated_sdk
    _sdk = isolated_sdk()

from pilots.interchange import contract as wire
from pilots.network import components as op, custodian
from . import contract as b, evidence
from .contract import require
from .native import Binaries, compact, parse, sha

ATTACHMENT = "ailee-bridge-regtest-inclusion/1"
TIP = "ailee-bridge-regtest-tip/1"
GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
MAX_PROOF = 24_576
MAX_DEPTH = 16
MAX_HEIGHT = 1_000_000
MINIMUM = 3
NONCLAIMS = dict(local_execution_authorized=False, signing_authorized=False,
                 operational_authority=False, trust_policy_modified=False,
                 historical_execution_verified=False, exact_execution_time_verified=False,
                 independence_proven=False, global_non_equivocation=False, history_complete=False,
                 mainnet_anchored=False, bitcoin_finality_verified=False, live_freshness_verified=False)


def display_hash(raw):
    return sha256(sha256(raw).digest()).digest()[::-1].hex()


def canonical(raw, limit):
    doc = parse(raw, limit)
    require(compact(doc) == raw, "noncanonical JSON")
    return doc


def read(path, limit):
    return op.read_checked_file(path, limit)[0]


def policy(minimum):
    require(wire.is_strict_int(minimum, MINIMUM, MAX_DEPTH), "confirmation policy")


def trusted_tip(raw, expected_sha256):
    tip = canonical(raw, 512)
    require(sha(raw) == expected_sha256, "tip pin")
    b.fields(tip, "version", "network", "genesis", "height", "hash")
    b.exact(tip, version=TIP, network="regtest", genesis=GENESIS)
    b.digest_fields(tip, "hash")
    require(wire.is_strict_int(tip["height"], 1, MAX_HEIGHT), "tip height")
    return tip


@dataclass(frozen=True)
class Reader:
    bridge: Path
    approval_sha256: str
    binaries: Binaries
    minimum: int

    def verify_bridge(self):
        policy(self.minimum)
        root, store = self.bridge / "pins", self.bridge / "store"
        op.check_private_dir(root)
        op.check_private_dir(store)
        op._check_disjoint_paths([root, store], "bridge")
        pins = evidence.Pins(read(root / "enrollment.json", custodian.MAX_ENROLLMENT_BYTES),
                             read(root / "a.cbor", wire.MAX_TRUST_BYTES),
                             read(root / "b.cbor", wire.MAX_TRUST_BYTES),
                             read(root / "approval.json", b.MAX_MANIFEST), self.approval_sha256)
        boundary, _ = pins.open(self.binaries)
        raw = evidence._read(evidence._path(store, boundary))
        report = evidence.verify(raw, pins, self.binaries)
        return report["commitment"], sha(raw)

    def assess(self, attachment, tip_raw, tip_sha256):
        commitment, stage_sha = self.verify_bridge()
        tip = trusted_tip(tip_raw, tip_sha256)
        return _assess(self, commitment, stage_sha, attachment, tip)


def _assess(reader, commitment, stage_sha, raw, tip):
    """Internal projection after Bridge/1 and the independent tip have been checked."""
    result = dict(version="ailee-bridge-regtest-result/1", network="regtest", commitment=commitment,
                  stage_sha256=stage_sha, tip_hash=tip["hash"], tip_height=tip["height"],
                  minimum_confirmations=reader.minimum, heartbeat="local_simulated", **NONCLAIMS)
    if raw is None:
        return dict(result, status="absent", confirmations=0, inclusion_verified=False)

    data = canonical(raw, MAX_PROOF)
    b.fields(data, "version", "network", "commitment_hex", "anchor_tx_hex", "txid",
             "tx_index", "merkle_branch_hex", "anchor_height", "anchor_block_hash", "headers_hex")
    b.exact(data, version=ATTACHMENT, network="regtest", commitment_hex=commitment, tx_index=1)
    b.digest_fields(data, "txid", "anchor_block_hash")
    tx = data["anchor_tx_hex"]
    require(type(tx) is str and 20 <= len(tx) <= 16_384 and wire.is_even_lower_hex(tx), "transaction")
    # A txid proof cannot authenticate arbitrary witness bytes. This profile
    # exports legacy transactions only, so every serialized byte is committed.
    transaction = bytes.fromhex(tx)
    require(transaction[4] != 0 and display_hash(transaction) == data["txid"], "legacy txid")
    branch, headers = data["merkle_branch_hex"], data["headers_hex"]
    require(type(branch) is list and len(branch) == 1 and wire.is_hex(branch[0], 64), "coinbase sibling")
    require(type(headers) is list and 1 <= len(headers) <= MAX_DEPTH, "header count")
    for header in headers:
        require(type(header) is str and len(header) == 160 and wire.is_even_lower_hex(header)
                and header[144:152] == "ffff7f20", "regtest header")
    depth = len(headers)
    height = tip["height"] - depth + 1
    require(height > 0, "anchor height")
    b.exact(data, anchor_height=height, anchor_block_hash=display_hash(bytes.fromhex(headers[0])))
    require(display_hash(bytes.fromhex(headers[-1])) == tip["hash"], "tip mismatch")

    # Ask 1.3.0 for inclusion at depth one even below the local policy floor.
    # No mainnet pin, Taproot parameters or publisher-selected minimum.
    bundle = dict(commitment_hex=commitment, anchor_tx_hex=tx, merkle_branch_hex=branch, tx_index=1,
                  headers_hex=headers, anchor_header_index=0, required_confirmations=1)
    native = reader.binaries._verify(
        ["verify-bitcoin-anchor", "--bundle", "proof", "--minimum-confirmations", "1"],
        {"proof": compact(bundle)})
    b.exact(native, verified=True, mainnet_anchored=False, trusted_tip_hash=None,
            consensus_or_freshness_independently_verified=False, commitment_kind="OP_RETURN_PUSH32",
            commitment_hex=commitment, txid=data["txid"], anchor_block_hash=data["anchor_block_hash"],
            confirmations=depth, required_confirmations=1)
    return dict(result, attachment_sha256=sha(raw), txid=native["txid"], anchor_height=height,
                anchor_block_hash=native["anchor_block_hash"], inclusion_verified=True, confirmations=depth,
                status="regtest_confirmation_qualified" if depth >= reader.minimum else "regtest_included")


def arguments(parser):
    parser.add_argument("--bridge", type=Path, required=True)
    for flag in ("approval-sha256", "clock", "clock-sha256", "verifier", "verifier-sha256"):
        parser.add_argument("--" + flag, required=True)
    parser.add_argument("--minimum-confirmations", type=int, required=True)


def reader_from(args):
    return Reader(args.bridge, args.approval_sha256,
                  Binaries(args.clock, args.clock_sha256, args.verifier, args.verifier_sha256),
                  args.minimum_confirmations)


def run():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    arguments(parser)
    parser.add_argument("--tip", type=Path, required=True)
    parser.add_argument("--tip-sha256", required=True)
    parser.add_argument("--attachment", type=Path)
    args = parser.parse_args()
    return reader_from(args).assess(read(args.attachment, MAX_PROOF) if args.attachment else None,
                                    read(args.tip, 512), args.tip_sha256)


def main(action):
    try:
        print(compact(action()).decode())
    except (ValueError, OSError, KeyError, TypeError, IndexError, RecursionError):
        print(compact(dict(error="ERR_BRIDGE_REGTEST_REFUSED", **NONCLAIMS)).decode(), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main(run)
