#!/usr/bin/env python3
"""Assemble volunteered metadata; no wallet, payments, network or authentication claims."""
import argparse
import json
from pathlib import Path

MAX_LISTINGS = 256
MAX_LISTING_BYTES = 16 * 1024
MAX_FEED_BYTES = 1024 * 1024

def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result

def assemble(directory):
    paths = sorted(directory.glob("*.json"))
    if len(paths) > MAX_LISTINGS:
        raise ValueError("too many listings")
    records = []
    for path in paths:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_LISTING_BYTES:
            raise ValueError("invalid listing file")
        with path.open("rb") as handle:
            contents = handle.read(MAX_LISTING_BYTES + 1)
        if len(contents) > MAX_LISTING_BYTES:
            raise ValueError("listing exceeds size bound")
        item = json.loads(contents, object_pairs_hook=reject_duplicates)
        if not isinstance(item, dict) or set(item) != {"body", "signature"}:
            raise ValueError("expected a signed listing envelope")
        body = item["body"]
        if not isinstance(body, dict) or set(body) != {
            "version", "network", "issuer_key", "issued_at", "listing"
        } or body["version"] != "ailee-service-listing/1":
            raise ValueError("invalid listing body")
        records.append(item)
    # Canonically formatted JSON and deterministic ordering; recipient independently
    # verifies signatures with their own trust keys using the AILEE verifier.
    records.sort(key=lambda x: json.dumps(x, sort_keys=True, separators=(",", ":")))
    payload = (json.dumps(records, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(payload) > MAX_FEED_BYTES:
        raise ValueError("feed exceeds observation bound")
    return payload

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--listings", type=Path, required=True)
    args = p.parse_args()
    import sys
    sys.stdout.buffer.write(assemble(args.listings))
