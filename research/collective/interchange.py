"""Versioned, bounded, offline collective checkpoint and historical fee quote.

The recipient supplies its own plan and three expected digests. The frame
does not contain a trust policy, wallet, transaction or operational permit.
"""
import argparse
from dataclasses import asdict, fields
import os
from pathlib import Path
import stat
import sys

from pilots.mainnet import administration as ad, chain_view as cv
from . import measure, model as m

MAGIC = b"AILEE-COLLECTIVE\x01"
MAX_FRAME = 1_400_000
MAX_PACKAGE = len(MAGIC) + 4 + m.LIMIT + MAX_FRAME


def review_pin(terms):
    cv.require(type(terms) is m.Terms, "review terms")
    return m.digest("portable-review", asdict(terms))


def decode_plan(raw):
    doc = cv.closed(raw, m.LIMIT, {"round_id", "generation", "roster"})
    roster = doc["roster"]
    cv.require(type(roster) is list and 1 <= len(roster) <= 4, "roster")
    keys = {field.name for field in fields(m.Pin)}
    cv.require(all(type(row) is dict and row.keys() == keys for row in roster), "pin schema")
    plan = m.Plan(doc["round_id"], doc["generation"], tuple(m.Pin(**row) for row in roster))
    m.policy(plan)
    return plan


def export_package(plan, batch, terms, approvals):
    body = m.validate_consent(plan, terms, approvals)
    m.verify(plan, batch, terms.commitment)
    header = cv.canonical({"terms": body, "approvals": approvals})
    m.bounded(header)
    frame = measure.export(batch)
    m.bounded(frame, MAX_FRAME)
    return MAGIC + len(header).to_bytes(4, "big") + header + frame


def verify_package(plan, policy_pin, commitment_pin, expected_review, raw):
    m.bounded(raw, MAX_PACKAGE)
    cv.require(all(ad.digest_pin(x) for x in (policy_pin, commitment_pin, expected_review))
               and m.policy(plan) == policy_pin, "recipient pins")
    pos = len(MAGIC)
    cv.require(raw.startswith(MAGIC) and len(raw) >= pos+4, "package version")
    size = int.from_bytes(raw[pos:pos+4], "big")
    pos += 4
    cv.require(0 < size <= m.LIMIT and pos+size < len(raw), "review frame")
    doc = cv.closed(raw[pos:pos+size], m.LIMIT, {"terms", "approvals"})
    body, signatures = doc["terms"], doc["approvals"]
    cv.require(type(body) is dict and body.keys() == {field.name for field in fields(m.Terms)}
               and type(signatures) is list and len(signatures) == len(plan.roster), "review schema")
    terms = m.Terms(**body)
    cv.require(terms.commitment == commitment_pin and review_pin(terms) == expected_review,
               "recipient review pin")
    m.validate_consent(plan, terms, tuple(signatures))
    result = measure.replay(plan, policy_pin, commitment_pin, raw[pos+size:])
    total = m.fee(m.SIZE, terms.rate)
    members = tuple(p.member for p in plan.roster)
    separate_total = total*len(members)
    return dict(profile="collective-interchange/1", commitment=result.commitment,
                policy_pin=policy_pin, review_pin=expected_review,
                scoped_records=result.records, unique_payloads=result.unique_payloads,
                estimated_carrier_vbytes=m.SIZE, modeled_rate_msat_per_vbyte=terms.rate,
                modeled_total_sat=total, modeled_separate_sat=separate_total,
                modeled_savings_sat=separate_total-total, modeled_fee_ceiling_sat=terms.ceiling,
                modeled_shares_sat=dict(zip(members, m.shares(members, total), strict=True)),
                modeled_cost_per_unique_payload=dict(numerator_sat=total,
                                                    denominator=result.unique_payloads),
                signature_consent_verified=True, immutable_prefix_replay_verified=True,
                operational_authority=False, bitcoin_inclusion_verified=False,
                freshness_verified=False, independent_administration_verified=False,
                execution_verified=False, broadcast=False, mainnet_anchored=False,
                bitcoin_finality_verified=False)


def read_file(path, maximum):
    # No symlinks, pipes or unbounded reads. Content is validated against
    # separately retained digests after reading; fstat also detects mutation.
    parts = (Path.cwd()/path).parts
    cv.require(len(parts) >= 2 and parts[0] == "/" and ".." not in parts, "file path")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    parent = os.open("/", flags | os.O_DIRECTORY)
    try:
        for part in parts[1:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(parts[-1], flags, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        cv.require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= maximum, "file bounds")
        raw = stream.read(maximum+1)
        after = os.fstat(stream.fileno())
        cv.require(len(raw) == before.st_size == after.st_size
                   and before.st_mtime_ns == after.st_mtime_ns
                   and before.st_ctime_ns == after.st_ctime_ns, "file changed")
        return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "plan", "policy-pin", "commitment-pin", "review-pin"):
        parser.add_argument("--"+name, required=True)
    args = parser.parse_args()
    try:
        plan = decode_plan(read_file(args.plan, m.LIMIT))
        result = verify_package(plan, args.policy_pin, args.commitment_pin,
                                args.review_pin, read_file(args.package, MAX_PACKAGE))
    except (cv.ViewRefused, OSError, ValueError, TypeError, RecursionError):
        print("REFUSED: collective evidence or recipient policy invalid", file=sys.stderr)
        return 1
    print(cv.canonical(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
