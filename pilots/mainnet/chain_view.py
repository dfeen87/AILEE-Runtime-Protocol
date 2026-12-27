"""V50A: conditional, bounded mainnet header evidence under two external pins.

This is a read-only pilot, not a selecting/validating Bitcoin node. In particular,
source labels and digest pins do not prove administrative independence, live
freshness, full consensus validation, settlement, or operational authority.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

GENESIS = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
POW_LIMIT = (1 << 224) - 1
MAX_HEIGHT = 10_000_000
MIN_HEADERS, MAX_HEADERS = 12, 256
MAX_WINDOW_BYTES, MAX_OBSERVATION_BYTES = 44_000, 1024
WINDOW_FIELDS = {"version", "network", "genesis", "start_height", "headers_hex"}
OBSERVATION_FIELDS = {"version", "network", "genesis", "source_id", "request_nonce",
                      "observed_at", "tip_height", "tip_hash"}


class ViewRefused(ValueError):
    """Stable fail-closed rejection; no positive verdict is emitted."""


def require(ok, code):
    if not ok:
        raise ViewRefused(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def display_hash(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


def lower_hex(text, length):
    return type(text) is str and len(text) == length and re.fullmatch("[0-9a-f]+", text) is not None


def strict_int(value, low, high):
    return type(value) is int and low <= value <= high


def source_id(value):
    return type(value) is str and re.fullmatch("[a-z0-9][a-z0-9_.-]{0,63}", value) is not None


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def closed(raw, limit, fields):
    require(type(raw) is bytes and 0 < len(raw) <= limit, "ERR_VIEW_SIZE")
    try:
        value = json.loads(raw)
        encoded = canonical(value)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ViewRefused("ERR_VIEW_JSON") from None
    require(type(value) is dict and value.keys() == fields and encoded == raw, "ERR_VIEW_SCHEMA")
    return value


def observation(raw, expected_source, expected_digest, nonce, now, max_age, floor):
    value = closed(raw, MAX_OBSERVATION_BYTES, OBSERVATION_FIELDS)
    require(lower_hex(expected_digest, 64) and sha(raw) == expected_digest,
            "ERR_VIEW_OBSERVATION_PIN")
    require(value["version"] == "ailee-mainnet-tip-observation/1" and value["network"] == "mainnet"
            and value["genesis"] == GENESIS and value["source_id"] == expected_source
            and value["request_nonce"] == nonce, "ERR_VIEW_OBSERVATION_SCOPE")
    require(strict_int(value["observed_at"], max(0, now-max_age), now),
            "ERR_VIEW_OBSERVATION_AGE")
    require(strict_int(value["tip_height"], floor, MAX_HEIGHT) and lower_hex(value["tip_hash"], 64)
            and value["tip_hash"] != "0"*64, "ERR_VIEW_TIP")
    return value


def compact_target(bits):
    exponent, word = bits >> 24, bits & 0x007FFFFF
    require(word != 0 and not bits & 0x00800000 and exponent <= 34
            and not (exponent > 33 and word > 0xff)
            and not (exponent > 32 and word > 0xffff), "ERR_VIEW_TARGET")
    target = word >> (8*(3-exponent)) if exponent <= 3 else word << (8*(exponent-3))
    require(0 < target <= POW_LIMIT, "ERR_VIEW_TARGET")
    # Bitcoin difficulty nBits is the canonical compact representation.
    size = (target.bit_length()+7)//8
    mantissa = target << (8*(3-size)) if size <= 3 else target >> (8*(size-3))
    if mantissa & 0x00800000:
        mantissa >>= 8
        size += 1
    require(bits == (size << 24) | mantissa, "ERR_VIEW_TARGET")
    return target


def verify_view(headers_raw, a_raw, b_raw, *, a_source, a_sha256, b_source, b_sha256,
                request_nonce, now, max_age, minimum_tip_height):
    require(source_id(a_source) and source_id(b_source) and a_source != b_source,
            "ERR_VIEW_DISTINCT_SOURCES")
    require(lower_hex(request_nonce, 64) and request_nonce != "0"*64,
            "ERR_VIEW_CHALLENGE")
    require(strict_int(now, 0, (1<<63)-1) and strict_int(max_age, 1, 300)
            and strict_int(minimum_tip_height, 0, MAX_HEIGHT), "ERR_VIEW_POLICY")
    a = observation(a_raw, a_source, a_sha256, request_nonce, now, max_age, minimum_tip_height)
    b = observation(b_raw, b_source, b_sha256, request_nonce, now, max_age, minimum_tip_height)
    require(a_sha256 != b_sha256 and (a["tip_height"], a["tip_hash"]) == (b["tip_height"], b["tip_hash"]),
            "ERR_VIEW_DIVERGENT_TIPS")
    tip_height, tip_hash = a["tip_height"], a["tip_hash"]
    doc = closed(headers_raw, MAX_WINDOW_BYTES, WINDOW_FIELDS)
    require(doc["version"] == "ailee-mainnet-header-window/1" and doc["network"] == "mainnet"
            and doc["genesis"] == GENESIS, "ERR_VIEW_NETWORK")
    headers = doc["headers_hex"]
    require(type(headers) is list and MIN_HEADERS <= len(headers) <= MAX_HEADERS, "ERR_VIEW_WINDOW_LENGTH")
    start = doc["start_height"]
    require(strict_int(start, 0, MAX_HEIGHT) and start + len(headers)-1 == tip_height, "ERR_VIEW_HEIGHT")
    previous_hash = None
    previous_bits = None
    times = []
    first_hash = None
    work = 0
    mtp_checks = 0
    boundary_heights = []
    for i, encoded in enumerate(headers):
        require(lower_hex(encoded, 160), "ERR_VIEW_HEADER")
        raw = bytes.fromhex(encoded)
        height = start+i
        current_hash = display_hash(raw)
        timestamp = int.from_bytes(raw[68:72], "little")
        bits = int.from_bytes(raw[72:76], "little")
        target = compact_target(bits)
        require(int(current_hash, 16) <= target, "ERR_VIEW_POW")
        require(timestamp <= now+7200, "ERR_VIEW_FUTURE_HEADER")
        if i == 0:
            first_hash = current_hash
            if start > 0 and start % 2016 == 0:
                boundary_heights.append(start)
            if start == 0:
                require(current_hash == GENESIS and raw[4:36] == bytes(32) and bits == 0x1d00ffff,
                        "ERR_VIEW_GENESIS")
        else:
            require(raw[4:36][::-1].hex() == previous_hash, "ERR_VIEW_LINKAGE")
            if i >= 11 or start == 0:
                prior = sorted(times[-11:])
                require(timestamp > prior[len(prior)//2], "ERR_VIEW_MTP")
                mtp_checks += 1
            if height % 2016:
                require(bits == previous_bits, "ERR_VIEW_DIFFICULTY")
            else:
                # With at most 256 headers we cannot recompute the 2016-block
                # retarget. Declare it rather than silently claiming consensus.
                boundary_heights.append(height)
        times.append(timestamp)
        previous_hash, previous_bits = current_hash, bits
        work += (1<<256)//(target+1)
    require(previous_hash == tip_hash, "ERR_VIEW_TIP_HEADER")
    return {
        "version":"ailee-mainnet-chain-view-result/1", "status":"conditionally_verified_mainnet_view",
        "network":"mainnet", "genesis":GENESIS, "tip_hash":tip_hash, "tip_height":tip_height,
        "start_hash":first_hash, "start_height":start, "header_count":len(headers),
        "window_sha256":sha(headers_raw), "segment_work_hex":f"{work:064x}", "mtp_checks":mtp_checks,
        "retarget_boundaries_unrecomputed":boundary_heights,
        "request_nonce":request_nonce, "policy_now":now, "policy_max_age":max_age,
        "policy_minimum_tip_height":minimum_tip_height,
        "sources":[{"source_id":a_source,"observation_sha256":a_sha256,"observed_at":a["observed_at"]},
                   {"source_id":b_source,"observation_sha256":b_sha256,"observed_at":b["observed_at"]}],
        "tip_agreement":True, "window_pow_and_linkage_verified":True,
        "live_mainnet_observed":False, "full_consensus_verified":False,
        "freshness_independently_verified":False, "source_independence_proven":False,
        "bitcoin_finality_verified":False, "execution_authorized":False,
        "settlement_verified":False, "global_non_equivocation":False,
    }


def read_bounded(path: Path, limit: int) -> bytes:
    # No symlink final component, no special files, no unbounded reads.
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as f:
            info = os.fstat(f.fileno())
            require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "ERR_VIEW_FILE")
            data = f.read(limit+1)
            require(0 < len(data) <= limit, "ERR_VIEW_FILE")
            return data
    except OSError:
        raise ViewRefused("ERR_VIEW_FILE") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for field in ("header-window", "a-observation", "b-observation"):
        parser.add_argument("--"+field, type=Path, required=True)
    for field in ("a-source", "b-source", "a-sha256", "b-sha256", "request-nonce"):
        parser.add_argument("--"+field, required=True)
    for field in ("now", "max-age", "minimum-tip-height"):
        parser.add_argument("--"+field, type=int, required=True)
    args = parser.parse_args(argv)
    try:
        report = verify_view(
            read_bounded(args.header_window, MAX_WINDOW_BYTES),
            read_bounded(args.a_observation, MAX_OBSERVATION_BYTES),
            read_bounded(args.b_observation, MAX_OBSERVATION_BYTES),
            a_source=args.a_source, a_sha256=args.a_sha256, b_source=args.b_source, b_sha256=args.b_sha256,
            request_nonce=args.request_nonce, now=args.now, max_age=args.max_age,
            minimum_tip_height=args.minimum_tip_height,
        )
        print(canonical(report).decode("ascii"))
    except ViewRefused as exc:
        print(canonical({"error":str(exc),"execution_authorized":False,"settlement_verified":False}).decode("ascii"), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
