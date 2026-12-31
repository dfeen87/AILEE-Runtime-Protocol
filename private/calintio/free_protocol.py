"""Closed, wallet-free review protocol. The signed chain is separate from paid orders."""

import base64
import json
import re
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from premium import BIN, DRIVERS, EX, call, digest, encode, parse, require, sha

DOMAIN = "calintio/free-check/1"
MAX_BYTES = 262144
MAX_TOTAL = 1048576
MAX_JOBS = 5
PREDICATE = dict(
    web="graph_verified",
    history="replay_verified",
    custody="custody_chain_verified",
    reuse="local_deterministic_output_matched",
    collective="bitcoin_inclusion_verified",
)
KINDS = ("offer", "request", "accept", "release", "delivery")


def now():
    return int(time.time())


def number(value, maximum, minimum=1):
    require(type(value) is int and minimum <= value <= maximum, "Outside the allowed limit")
    return value


def exact(obj, fields):
    require(type(obj) is dict and set(obj) == set(fields.split()), "Unexpected or missing fields")


def destination(addr):
    # BIP173. Only lowercase regtest version 0, 20 byte witness programs.
    require(
        type(addr) is str and re.fullmatch("bcrt1q[ac-hj-np-z02-9]{38}", addr), "Use a regtest P2WPKH address"
    )
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    values = [ord(c) >> 5 for c in "bcrt"] + [0] + [ord(c) & 31 for c in "bcrt"]
    values += [alphabet.index(c) for c in addr[5:]]
    check = 1
    for v in values:
        top = check >> 25
        check = ((check & 0x1FFFFFF) << 5) ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            if (top >> i) & 1:
                check ^= g
    require(check == 1, "Check the regtest address checksum")
    return addr


def native_manifest(manifest):
    require(len(encode(manifest)) <= 8192, "Manifest too large")
    with tempfile.TemporaryDirectory() as td:
        d = Path(td).resolve()
        (d / "manifest").write_bytes(encode(manifest))
        m = call(BIN, [*EX, "manifest", "manifest"], d)
    require(m["required_true"] == PREDICATE[manifest["driver"]], "Unknown criterion")
    return m["evidence_sha256"]


def collect(folder, manifest):
    files = {}
    left = MAX_BYTES
    for name in DRIVERS[manifest["driver"]]:
        path = folder / name
        require(path.is_file() and not path.is_symlink(), "Missing or unsafe evidence file")
        with path.open("rb") as f:
            raw = f.read(left + 1)
        require(
            0 < len(raw) <= left and sha(raw) == manifest["files"][name], "Evidence changed or exceeds limit"
        )
        files[name] = base64.b64encode(raw).decode()
        left -= len(raw)
    return files, MAX_BYTES - left


def unpack(job, files):
    m = job["manifest"]
    require(type(files) is dict and set(files) == set(DRIVERS[m["driver"]]), "Unexpected evidence")
    data = {}
    total = 0
    for name, value in files.items():
        require(type(value) is str and len(value) <= (MAX_BYTES + 2) // 3 * 4, "File too large")
        raw = base64.b64decode(value, validate=True)
        total += len(raw)
        require(
            raw and total <= job["bytes"] and sha(raw) == m["files"][name], "Evidence does not match request"
        )
        data[name] = raw
    require(total == job["bytes"], "Input size mismatch")
    return data


def verify_native_full(job, files, binary=BIN):
    """Mirror economy/work.rs using only the fixed native, offline verification commands."""
    m = job["manifest"]
    native_manifest(m)
    dr = m["driver"]
    p = m["pins"]
    args = {
        "web": lambda: [
            "verify-web-graph",
            "--graph",
            "graph",
            "--pins",
            "policies",
            "--package",
            "origin=origin",
            "--package",
            "mirror=mirror",
            "--expected-graph-sha256",
            p["graph"],
        ],
        "history": lambda: [
            "verify-history-interchange",
            "--package",
            "history",
            "--history-id",
            p["history_id"],
            "--trust",
            "trust",
            "--trust-sha256",
            p["trust_sha256"],
            "--witness-key",
            p["witness_key"],
        ],
        "custody": lambda: (
            ["verify-custody-chain", "--receipts", "chain"]
            + [
                arg
                for k in (
                    "custodian_key",
                    "custodian_id",
                    "run_id",
                    "peer_id",
                    "enrollment_digest",
                    "retained_digest",
                    "retained_seq",
                    "expected_head_seq",
                    "expected_head_digest",
                )
                for arg in ("--" + k.replace("_", "-"), p[k])
            ]
        ),
        "reuse": lambda: [
            "verify-web-computation",
            "--snapshot",
            "snapshot",
            "--receipt",
            "receipt",
            "--expected-sha256",
            p["body"],
            "--chunk-bytes",
            p["chunk"],
        ],
        "collective": lambda: [
            "verify-collective-package",
            "--plan",
            "plan",
            "--package",
            "package",
            "--policy-pin",
            p["policy"],
            "--commitment-pin",
            p["commitment"],
            "--review-pin",
            p["review"],
            "--regtest-proof",
            "inclusion",
            "--trusted-regtest-tip",
            p["tip"],
        ],
    }[dr]()
    with tempfile.TemporaryDirectory() as td:
        d = Path(td).resolve()
        for name, raw in unpack(job, files).items():
            (d / name).write_bytes(raw)
        report = call(binary, args, d)
    require(report.get(PREDICATE[dr]) is True, "Required native check did not pass")
    encoded = json.dumps(
        ["ailee-service/2", "native-report", report],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()
    return sha(encoded + b"\n"), report


def verify_native(job, files, binary=BIN):
    return verify_native_full(job, files, binary=binary)[0]


def seal(keys, kind, body):
    return {"body": body, "signature": keys.sign(encode([DOMAIN, kind, body]))}


def authenticate(doc, issuer, kind):
    exact(doc, "body signature")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(digest(issuer))).verify(
            bytes.fromhex(doc["signature"]), encode([DOMAIN, kind, doc["body"]])
        )
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise ValueError("Unauthenticated " + kind) from exc
    require(re.fullmatch("[0-9a-f]{128}", doc["signature"]), "Invalid signature encoding")
    return doc["body"]


def fingerprint(doc):
    return sha(encode(doc))


def offer_body(doc, pins, current):
    o = authenticate(doc, pins["operator"], "offer")
    exact(
        o,
        "session operator customer network fee_sat drivers capacity limit jobs budget until destination_hash",
    )
    require(
        all(o[k] == pins[k] for k in ("session", "operator", "customer")) and o["operator"] != o["customer"],
        "Offer identity mismatch",
    )
    require(o["network"] == "regtest" and number(o["fee_sat"], 0, 0) == 0, "Free profile only")
    drivers = o["drivers"]
    require(
        type(drivers) is list
        and drivers
        and len(drivers) == len(set(drivers))
        and set(drivers) <= set(DRIVERS),
        "Select supported services",
    )
    number(o["capacity"], 1)
    number(o["limit"], MAX_BYTES)
    number(o["jobs"], MAX_JOBS)
    number(o["budget"], MAX_TOTAL)
    number(o["until"], 2**53 - 1, current + 1)
    if o["destination_hash"] is not None:
        digest(o["destination_hash"])
    return o


def validate(chain, pins, length, current=None):
    """Validate a prefix against independently held role and session pins."""
    current = now() if current is None else current
    require(type(chain) is list and len(chain) == length and 2 <= length <= 5, "Wrong stage")
    r = authenticate(chain[1], pins["customer"], "request")
    exact(r, "id offer manifest bytes at until")
    digest(r["id"])
    number(r["at"], current)
    o = offer_body(chain[0], pins, r["at"])
    require(r["offer"] == fingerprint(chain[0]) and r["manifest"]["driver"] in o["drivers"], "Scope mismatch")
    number(r["until"], min(o["until"], r["at"] + 900), r["at"] + 1)
    number(r["bytes"], min(o["limit"], o["budget"]))
    native_manifest(r["manifest"])
    at = r["at"]
    for i in range(2, length):
        body = authenticate(chain[i], pins["customer" if i == 3 else "operator"], KINDS[i])
        exact(body, "previous at report destination" if i == 4 else "previous at")
        require(body["previous"] == fingerprint(chain[i - 1]), "Different request or acceptance")
        at = number(body["at"], min(current, r["until"] - 1), at)
        if i == 4:
            digest(body["report"])
            addr = body["destination"]
            require(
                (fingerprint(destination(addr)) if addr is not None else None) == o["destination_hash"],
                "Receiving address differs from the signed offer",
            )
    return r


def replay_with_native(chain, pins, files, request_hash, binary=BIN):
    job = validate(chain, pins, 5)
    require(fingerprint(chain[1]) == digest(request_hash), "Unexpected request")
    report, native_report = verify_native_full(job, files, binary=binary)
    require(report == chain[-1]["body"]["report"], "Operator result differs from native replay")
    result = dict(
        request=request_hash,
        driver=job["manifest"]["driver"],
        predicate=PREDICATE[job["manifest"]["driver"]],
        report=report,
        locally_replayed=True,
        fee_sat=0,
        payment_verified=False,
        earnings_verified=False,
    )
    return result, native_report


def replay(chain, pins, files, request_hash):
    return replay_with_native(chain, pins, files, request_hash)[0]


if __name__ == "__main__":
    import argparse
    from platform_support import check_engine

    ap = argparse.ArgumentParser(
        description="Replay a saved verification against the original files and separately retained pins."
    )
    ap.add_argument("receipt", type=Path)
    ap.add_argument("evidence", type=Path)
    for field in ("operator", "customer", "session", "request"):
        ap.add_argument("--" + field, required=True)
    ap.add_argument("--report-format",choices=("json","html","markdown","text"),
                    help="After signed replay, print a redacted derived report instead of the replay summary")
    a = ap.parse_args()
    check_engine()
    pins = {k: digest(getattr(a, k)) for k in ("operator", "customer", "session")}
    require(a.receipt.stat().st_size <= 32768, "Receipt too large")
    records = parse(a.receipt.read_bytes())
    job = validate(records, pins, 5)
    files = collect(a.evidence, job["manifest"])[0]
    if a.report_format:
        import reporting
        import sys
        result, native = replay_with_native(records, pins, files, a.request)
        out = reporting.render_native(result["driver"], native, expected_commitment=result["report"],
            fmt=a.report_format, execution_mode="locally-replayed", receipt_format=DOMAIN,
            request_pin=a.request, manifest_sha256=native_manifest(job["manifest"]),
            declared_input_bytes=job["bytes"], native_exit_code=0)
        sys.stdout.buffer.write(reporting.as_bytes(out,a.report_format))
    else:
        print(json.dumps(replay(records, pins, files, a.request), indent=2))
