"""Unit and negative tests for strict RFC 8949 Section 4.2 CBOR and wire framing."""
from __future__ import annotations

import pytest

from ailee_interop.cbor import (
    MAX_ARRAY_ITEMS,
    MAX_CBOR_DEPTH,
    MAX_FRAME_BYTES,
    MAX_MAP_ENTRIES,
    WireParseError,
    decode_cbor,
    encode_cbor,
    frame_decode_length,
    frame_encode,
    parse_wire_frame,
)


def test_deterministic_cbor_round_trip() -> None:
    obj = {
        "z": [1, -1, 0, 23, 24, 255, 256, 65535, 65536, (1 << 32)],
        "a": b"\x00\x01\xff",
        10: {"nested": True, -5: None, "f": False},
    }
    raw = encode_cbor(obj)
    decoded = decode_cbor(raw, allow_tag18=False)
    assert decoded == obj
    assert encode_cbor(decoded) == raw
    framed = frame_encode(raw)
    assert frame_decode_length(framed[:4]) == len(raw)
    assert parse_wire_frame(framed, allow_tag18=False) == obj


def test_pre_auth_frame_bounds() -> None:
    with pytest.raises(WireParseError) as exc_empty:
        frame_decode_length(b"\x00\x00\x00\x00")
    assert exc_empty.value.code == "ERR_FRAME_EMPTY"

    with pytest.raises(WireParseError) as exc_big:
        frame_decode_length((MAX_FRAME_BYTES + 1).to_bytes(4, "big"))
    assert exc_big.value.code == "ERR_FRAME_TOO_LARGE"


def test_depth_and_container_limits() -> None:
    deep: object = 1
    for _ in range(MAX_CBOR_DEPTH + 1):
        deep = [deep]
    # Build raw nested arrays directly to bypass encode limit
    raw_deep = (b"\x81" * (MAX_CBOR_DEPTH + 2)) + b"\x01"
    with pytest.raises(WireParseError) as exc:
        decode_cbor(raw_deep)
    assert exc.value.code == "ERR_CBOR_DEPTH_EXCEEDED"

    # Array > MAX_ARRAY_ITEMS
    raw_arr = b"\x98" + bytes([MAX_ARRAY_ITEMS + 1]) + (b"\x01" * (MAX_ARRAY_ITEMS + 1))
    with pytest.raises(WireParseError) as exc_arr:
        decode_cbor(raw_arr)
    assert exc_arr.value.code == "ERR_CBOR_ARRAY_LIMIT"

    # Map > MAX_MAP_ENTRIES
    pairs = b"".join(encode_cbor(i) + b"\x01" for i in range(MAX_MAP_ENTRIES + 1))
    raw_map = b"\xb8" + bytes([MAX_MAP_ENTRIES + 1]) + pairs
    with pytest.raises(WireParseError) as exc_map:
        decode_cbor(raw_map)
    assert exc_map.value.code == "ERR_CBOR_MAP_LIMIT"


def test_indefinite_noncanonical_unsorted_duplicate_trailing() -> None:
    # Indefinite bytes (0x5f 0xff) and indefinite map (0xbf 0xff)
    for bad in (b"\x5f\x41aa\xff", b"\xbf\x61a\x01\xff"):
        with pytest.raises(WireParseError) as exc:
            decode_cbor(bad)
        assert exc.value.code == "ERR_CBOR_INDEFINITE_LENGTH"

    # Non-canonical int width (0x18 0x05 encodes 5 with 1-byte width)
    with pytest.raises(WireParseError) as exc_int:
        decode_cbor(b"\x18\x05")
    assert exc_int.value.code == "ERR_CBOR_NONCANONICAL_INT"

    # Unsorted map keys: {"b": 1, "a": 2}
    unsorted = b"\xa2\x61b\x01\x61a\x02"
    with pytest.raises(WireParseError) as exc_sort:
        decode_cbor(unsorted)
    assert exc_sort.value.code == "ERR_CBOR_UNSORTED_KEYS"

    # Duplicate map keys: {"a": 1, "a": 2}
    dup = b"\xa2\x61a\x01\x61a\x02"
    with pytest.raises(WireParseError) as exc_dup:
        decode_cbor(dup)
    assert exc_dup.value.code == "ERR_CBOR_DUPLICATE_KEY"

    # Trailing bytes
    with pytest.raises(WireParseError) as exc_trail:
        decode_cbor(encode_cbor({"a": 1}) + b"\x00")
    assert exc_trail.value.code == "ERR_CBOR_TRAILING_BYTES"

    # Tag 18 rejected when allow_tag18=False
    with pytest.raises(WireParseError) as exc_tag:
        decode_cbor(encode_cbor((18, [1, 2])), allow_tag18=False)
    assert exc_tag.value.code == "ERR_CBOR_UNSUPPORTED_TYPE"
