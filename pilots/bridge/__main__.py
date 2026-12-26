"""Stage or recheck an offline A bridge using externally retained public pins."""
import argparse
import json
from pathlib import Path
import sys

from pilots.network._sdk import isolated_sdk


def run():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("stage", "verify"))
    parser.add_argument("--store", type=Path, required=True)
    parser.add_argument("--pins", type=Path, required=True)
    parser.add_argument("--sources", type=Path)
    for option in ("approval-sha256", "clock", "clock-sha256", "verifier", "verifier-sha256"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args()
    if (args.action == "stage") != (args.sources is not None):
        parser.error("only stage requires --sources")
    from pilots.interchange import contract as wire
    from pilots.network import components as op, custodian
    from . import contract as b, evidence
    from .native import Binaries

    op.check_private_dir(args.pins)
    op.check_private_dir(args.store)
    op._check_disjoint_paths([args.pins, args.store] + ([args.sources] if args.sources else []), "bridge")

    def read(directory, name, limit):
        return op.read_checked_file(directory / name, limit)[0]

    pins = evidence.Pins(read(args.pins, "enrollment.json", custodian.MAX_ENROLLMENT_BYTES),
                         read(args.pins, "a.cbor", wire.MAX_TRUST_BYTES),
                         read(args.pins, "b.cbor", wire.MAX_TRUST_BYTES),
                         read(args.pins, "approval.json", b.MAX_MANIFEST), args.approval_sha256)
    binaries = Binaries(args.clock, args.clock_sha256, args.verifier, args.verifier_sha256)
    if args.action == "stage":
        op.check_private_dir(args.sources)
        sources = evidence.Sources(read(args.sources, "clock.json", b.MAX_CLOCK),
                                   read(args.sources, "package.cbor", wire.MAX_PACKAGE_BYTES_NO_ANCHOR),
                                   read(args.sources, "receipts.json", b.MAX_CHAIN))
        evidence.stage(args.store, sources, pins, binaries)
    return evidence.verify_staged(args.store, pins, binaries)


if __name__ == "__main__":
    try:
        with isolated_sdk():
            print(json.dumps(run(), sort_keys=True))
    except (ValueError, TypeError, KeyError, IndexError, OSError, ImportError, RecursionError):
        print(json.dumps(dict(error="ERR_BRIDGE_REFUSED", operational_authority=False,
                              local_execution_authorized=False, signing_authorized=False)), file=sys.stderr)
        sys.exit(1)
