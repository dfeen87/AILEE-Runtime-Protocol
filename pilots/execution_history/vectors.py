"""Build deterministic public qualification vectors. Never load operator keys."""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes

from . import producer
from .profile import ARTIFACT, GENESIS, MAX_EVENTS, canonical, digest, policy, receipt

HISTORY = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
VERSION = "ailee-execution-history-matrix/1"
DESTINATION = Path(__file__).resolve().parents[2] / "sdk/ailee-verify/tests/fixtures/execution-history-matrix-v1"
# Artificial, maximum-width metadata for the size boundary. No Node version
# or historical execution is attested by these publicly signable vectors.
LABEL = "24.999.999"
PAIRS = [(a, b) for a in (17, 0x01020304, 0x7FFFFFFF, 0xFFFFFFFF) for b in (25, 1, 0x80000000, 0xFFFFFFFF)]


def reference(a: int, b: int) -> tuple[bytes, bytes]:
    return struct.pack("<II", a, b), struct.pack("<I", (a + b) & 0xFFFFFFFF)


def synthetic(pairs: list[tuple[int, int]], *, fault: str = "") -> dict:
    """Sign test data using only the existing public qualification identities."""
    events = []
    head = GENESIS
    for index, (a, b) in enumerate(pairs, 1):
        data, output = reference(a, b)
        nonce = 1 if fault == "repeat-slot" else index
        grant = canonical(producer.issue(HISTORY, f"{nonce:032x}", data, qualification=True))
        if fault == "false-result" and index == len(pairs):
            output = b"lie!"
        body = receipt(grant, index, head, LABEL, output)
        if fault == "boolean":
            body["sequence"] = True
        if fault == "broken-link" and index == 2:
            body["previous"] = GENESIS
        event = {"grant": grant, "receipt": body, "signature": producer._sign("executor", "receipt", body)}
        events.append(event)
        head = digest("event", event)
    return {
        "history_id": HISTORY,
        "policy": policy(),
        "policy_signature": producer._sign("root", "policy", policy()),
        "artifact": ARTIFACT,
        "events": events,
        "head": head,
    }


def files() -> dict[str, bytes]:
    output = {}
    cases = []

    def add(name, raw, assertions, replay=None):
        value = encode_cbor(raw) if isinstance(raw, dict) else raw
        output[name + ".cbor"] = value
        case = {
            "case": name,
            "bytes": len(value),
            "sha256": sha256_bytes(value).hex(),
            "assertions": assertions,
            "replay": replay or assertions,
        }
        if assertions == "ok":
            case["head"] = raw["head"].hex()
            case["outputs"] = [e["receipt"]["output"].hex() for e in raw["events"]]
        cases.append(case)

    assert len(PAIRS) == MAX_EVENTS
    add("max-events", synthetic(PAIRS), "ok")
    add("prefix", synthetic(PAIRS[:1]), "ok")
    add("alternate", synthetic([(42, 0)]), "ok")
    add("signed-false", synthetic(PAIRS[:2], fault="false-result"), "ok", "ERR_REPLAY_OUTPUT_MISMATCH")
    add("duplicate-slot", synthetic(PAIRS[:2], fault="repeat-slot"), "ERR_HISTORY_INVALID")
    add("wrong-link", synthetic(PAIRS[:2], fault="broken-link"), "ERR_HISTORY_INVALID")
    add("bool-sequence", synthetic(PAIRS[:1], fault="boolean"), "ERR_HISTORY_INVALID")
    add("empty", synthetic([]), "ERR_HISTORY_MISSING")
    add("too-many", synthetic(PAIRS + [(0, 0)]), "ERR_CBOR_ARRAY_LIMIT")
    changed = synthetic(PAIRS[:1])
    changed["artifact"] = ARTIFACT[:-2] + b"\x6c\x0b"
    add("wrong-artifact", changed, "ERR_HISTORY_INVALID")
    changed = synthetic(PAIRS[:1])
    changed["events"][0]["signature"] = bytes(64)
    changed["head"] = digest("event", changed["events"][0])
    add("bad-signature", changed, "ERR_SIGNATURE_INVALID")
    # Mutate the outer map only, so a permissive decoder would see the
    # original signed content. The first canonical pair is "head" and bstr32.
    valid = output["prefix.cbor"]
    head_pair = encode_cbor("head") + encode_cbor(canonical(valid)["head"])
    assert valid.startswith(b"\xa6" + head_pair)
    add("wide-length", b"\xb8\x06" + valid[1:], "ERR_CBOR_NONCANONICAL_INT")
    add("duplicate-key", b"\xa7" + head_pair + valid[1:], "ERR_CBOR_DUPLICATE_KEY")
    add("unsorted", b"\xa6" + valid[1 + len(head_pair) :] + head_pair, "ERR_CBOR_UNSORTED_KEYS")
    add("tagged", b"\xd2" + valid, "ERR_CBOR_UNSUPPORTED_TYPE")
    add("trailing", valid + b"\0", "ERR_CBOR_TRAILING_BYTES")
    add("truncated", valid[:-1], "ERR_CBOR_TRUNCATED")
    manifest = {
        "version": VERSION,
        "history_id": HISTORY,
        "public_qualification_only": True,
        "synthetic_node_label": LABEL,
        "cases": cases,
    }
    output["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--output", type=Path, help="write to a NEW directory instead of comparing checked-in bytes")
    args = parser.parse_args()
    generated = files()
    if args.output is not None:
        args.output.mkdir()
        for name, data in generated.items():
            with (args.output / name).open("xb") as stream:
                stream.write(data)
    else:
        if set(generated) != {p.name for p in DESTINATION.iterdir()}:
            raise SystemExit("public vector inventory mismatch")
        for name, data in generated.items():
            if (DESTINATION / name).read_bytes() != data:
                raise SystemExit("vector mismatch: " + name)
    print(
        json.dumps(
            {
                "matrix": VERSION,
                "vectors": len(generated) - 1,
                "manifest_sha256": sha256_bytes(generated["manifest.json"]).hex(),
            }
        )
    )


if __name__ == "__main__":
    main()
