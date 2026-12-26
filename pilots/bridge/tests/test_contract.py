"""Public structural vector. No private keys, signatures or success reports."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

import pytest

from pilots.bridge import contract as b

VECTOR = Path(__file__).with_name("vector.json")


def sample():
    def label(n):
        return f"{n:02x}" * 32

    return dict(
        version=b.VERSION,
        scope=dict(history_id="ab" * 16, trust_sha256=label(1), policy_digest=label(2),
                   witness_key=label(3), custodian_key=label(4), custodian_id="cust-c",
                   run_id=label(5), enrollment_digest=label(6), peer_id="a",
                   retained_seq=1, retained_digest=label(7), challenge=label(8)),
        heartbeat=dict(**b.TARGET, state_root=label(9), local_anchor=label(10),
                       journal_size=2, journal_head=label(11), report_sha256=label(12)),
        execution=dict(count=2, first_head=label(13), head=label(14), checkpoint_digest=label(15),
                       package_sha256=label(16), envelope_sha256=label(17)),
        accepted=dict(seq=8, record_digest=label(18), decision_sha256=label(19),
                      local_policy_sha256=label(20)),
    )


def vector():
    doc = sample()
    raw = b.manifest_bytes(doc)
    start = b.opening(doc["scope"])
    close = b.closing(doc["scope"], doc["heartbeat"], doc["execution"]["first_head"])
    return dict(manifest=doc, cbor_hex=raw.hex(), opening=start, closing=close,
                nonces=[start[:32], close[:32]],
                selection=b.selection(close, doc["execution"]["checkpoint_digest"]),
                commitment=b.commitment(raw))


def test_vector():
    expected = json.loads(VECTOR.read_bytes())
    assert vector() == expected
    raw = bytes.fromhex(expected["cbor_hex"])
    assert b.parse_manifest(raw) == expected["manifest"]
    assert b.manifest_bytes(dict(reversed(sample().items()))) == raw
    assert sha256(b"ailee-dual-clock-bridge-1/manifest\0" + raw).hexdigest() == expected["commitment"]


def leaves(doc, path=()):
    if type(doc) is dict:
        for key in doc:
            yield from leaves(doc[key], path + (key,))
    else:
        yield path


@pytest.mark.parametrize("path", list(leaves(sample())), ids=".".join)
def test_every_leaf_bound_and_required(path):
    doc = sample()
    parent = doc
    for key in path[:-1]:
        parent = parent[key]
    key = path[-1]
    value = parent.pop(key)
    with pytest.raises(ValueError):
        b.parse_manifest(b.encode(doc))
    for bad in [True, None, b"", [], {}, -1, "F" * 64, "", 1.0]:
        parent[key] = bad
        with pytest.raises(ValueError):
            b.parse_manifest(b.encode(doc))
    parent[key] = value + 1 if type(value) is int else "f" + value[1:]
    try:
        other = b.commitment(b.encode(doc))
    except ValueError:
        return
    assert other != b.commitment(b.manifest_bytes(sample()))


def test_closed_preimages():
    original = vector()
    doc = deepcopy(original["manifest"])
    for obj in [doc, *(v for v in doc.values() if type(v) is dict)]:
        obj["verified"] = True
        with pytest.raises(ValueError):
            b.parse_manifest(b.encode(doc))
        del obj["verified"]
    doc["scope"]["challenge"] = "ab" * 32
    assert b.opening(doc["scope"]) != original["opening"]
    for key, value in doc["heartbeat"].items():
        if key not in b.TARGET and key != "journal_size":
            changed = dict(doc["heartbeat"], **{key: "aa" * 32})
            assert b.closing(sample()["scope"], changed, doc["execution"]["first_head"]) != original["closing"]
    doc["scope"]["custodian_key"] = doc["scope"]["witness_key"]
    with pytest.raises(ValueError):
        b.manifest_bytes(doc)


def test_wire_ambiguities():
    raw = b.manifest_bytes(sample())
    for bad in (b"", raw + raw, raw[:-1], b"\xa2\x61x\x01\x61x\x02", b"\xbf\xff",
                b"\xb8\x05" + raw[1:], b"\xa1\x61x" * 18 + b"\x01", bytes(b.MAX_MANIFEST + 1)):
        with pytest.raises(ValueError):
            b.commitment(bad)


if __name__ == "__main__":
    print(json.dumps(vector(), indent=2, sort_keys=True))
