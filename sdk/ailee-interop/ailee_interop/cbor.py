"""Strict RFC 8949 Section 4.2 deterministic CBOR codec and bounded wire framing."""
from __future__ import annotations

import struct
from typing import Any

MAX_FRAME_BYTES = 65536
MAX_CBOR_DEPTH = 16
MAX_MAP_ENTRIES = 64
MAX_ARRAY_ITEMS = 64

_MIN_CANONICAL_UINT = {
    24: 24,
    25: 256,
    26: 65536,
    27: 4294967296,
}


class WireParseError(ValueError):
    """Pre-authentication framing or deterministic CBOR error with normative error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _encode_head(major: int, n: int) -> bytes:
    if n < 0:
        raise WireParseError("ERR_CBOR_UNSUPPORTED_INT", "negative length/unsigned value")
    base = major << 5
    if n < 24:
        return bytes([base | n])
    if n < 256:
        return bytes([base | 24, n])
    if n < 65536:
        return bytes([base | 25]) + n.to_bytes(2, "big")
    if n < (1 << 32):
        return bytes([base | 26]) + n.to_bytes(4, "big")
    if n < (1 << 64):
        return bytes([base | 27]) + n.to_bytes(8, "big")
    raise WireParseError("ERR_CBOR_INT_RANGE", "integer exceeds 64-bit CBOR bound")


def encode_cbor(
    value: Any,
    *,
    depth: int = 0,
    max_bytes: int = MAX_FRAME_BYTES,
    max_array_items: int = MAX_ARRAY_ITEMS,
    max_map_entries: int = MAX_MAP_ENTRIES,
) -> bytes:
    """Encode Python values into RFC 8949 Section 4.2 deterministic CBOR bytes."""
    if depth > MAX_CBOR_DEPTH:
        raise WireParseError("ERR_CBOR_DEPTH_EXCEEDED", f"depth > {MAX_CBOR_DEPTH}")
    if value is None:
        return b"\xf6"
    if type(value) is bool:
        return b"\xf5" if value else b"\xf4"
    if type(value) is int:
        return _encode_head(0, value) if value >= 0 else _encode_head(1, -1 - value)
    if type(value) is bytes:
        if len(value) > max_bytes:
            raise WireParseError("ERR_FRAME_TOO_LARGE", "byte string exceeds frame limit")
        return _encode_head(2, len(value)) + value
    if type(value) is str:
        raw = value.encode("utf-8")
        if len(raw) > max_bytes:
            raise WireParseError("ERR_FRAME_TOO_LARGE", "text string exceeds frame limit")
        return _encode_head(3, len(raw)) + raw
    if type(value) is list:
        if len(value) > max_array_items:
            raise WireParseError("ERR_CBOR_ARRAY_LIMIT", f"array length > {max_array_items}")
        return _encode_head(4, len(value)) + b"".join(
            encode_cbor(
                item,
                depth=depth + 1,
                max_bytes=max_bytes,
                max_array_items=max_array_items,
                max_map_entries=max_map_entries,
            )
            for item in value
        )
    if type(value) is dict:
        if len(value) > max_map_entries:
            raise WireParseError("ERR_CBOR_MAP_LIMIT", f"map entries > {max_map_entries}")
        encoded_pairs: list[tuple[bytes, bytes]] = []
        for k, v in value.items():
            if type(k) not in (int, str):
                raise WireParseError("ERR_CBOR_KEY_TYPE", f"unsupported map key type {type(k).__name__}")
            ek = encode_cbor(
                k,
                depth=depth + 1,
                max_bytes=max_bytes,
                max_array_items=max_array_items,
                max_map_entries=max_map_entries,
            )
            ev = encode_cbor(
                v,
                depth=depth + 1,
                max_bytes=max_bytes,
                max_array_items=max_array_items,
                max_map_entries=max_map_entries,
            )
            encoded_pairs.append((ek, ev))
        encoded_pairs.sort(key=lambda pair: pair[0])
        for i in range(1, len(encoded_pairs)):
            if encoded_pairs[i - 1][0] == encoded_pairs[i][0]:
                raise WireParseError("ERR_CBOR_DUPLICATE_KEY", "duplicate CBOR map key")
        return _encode_head(5, len(encoded_pairs)) + b"".join(k + v for k, v in encoded_pairs)
    if type(value) is tuple and len(value) == 2 and value[0] == 18:
        return b"\xd2" + encode_cbor(
            value[1],
            depth=depth + 1,
            max_bytes=max_bytes,
            max_array_items=max_array_items,
            max_map_entries=max_map_entries,
        )
    raise WireParseError("ERR_CBOR_UNSUPPORTED_TYPE", f"unsupported type {type(value).__name__}")


def decode_cbor(
    raw: bytes,
    *,
    allow_tag18: bool = True,
    max_bytes: int = MAX_FRAME_BYTES,
    max_array_items: int = MAX_ARRAY_ITEMS,
    max_map_entries: int = MAX_MAP_ENTRIES,
) -> Any:
    """Strictly parse RFC 8949 Section 4.2 deterministic CBOR with pre-auth bounds."""
    if type(raw) is not bytes:
        raise WireParseError("ERR_CBOR_TYPE", "expected bytes")
    if len(raw) == 0:
        raise WireParseError("ERR_CBOR_EMPTY", "empty CBOR payload")
    if len(raw) > max_bytes:
        raise WireParseError("ERR_FRAME_TOO_LARGE", f"length {len(raw)} > {max_bytes}")

    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(raw):
            raise WireParseError("ERR_CBOR_TRUNCATED", "unexpected end of CBOR data")
        chunk = raw[pos : pos + n]
        pos += n
        return chunk

    def read_uint(ai: int) -> int:
        if ai < 24:
            return ai
        if ai == 31:
            raise WireParseError("ERR_CBOR_INDEFINITE_LENGTH", "indefinite-length CBOR forbidden")
        if ai > 27:
            raise WireParseError("ERR_CBOR_UNSUPPORTED_AI", f"reserved additional info {ai}")
        width = 1 << (ai - 24)
        val = int.from_bytes(take(width), "big")
        if val < _MIN_CANONICAL_UINT[ai]:
            raise WireParseError("ERR_CBOR_NONCANONICAL_INT", f"non-canonical integer width ai={ai} val={val}")
        return val

    def parse_item(depth: int) -> Any:
        if depth > MAX_CBOR_DEPTH:
            raise WireParseError("ERR_CBOR_DEPTH_EXCEEDED", f"nesting depth > {MAX_CBOR_DEPTH}")
        initial = take(1)[0]
        major, ai = initial >> 5, initial & 31
        if major == 7:
            if ai == 20:
                return False
            if ai == 21:
                return True
            if ai == 22:
                return None
            if ai == 31:
                raise WireParseError("ERR_CBOR_INDEFINITE_LENGTH", "indefinite break marker forbidden")
            raise WireParseError("ERR_CBOR_UNSUPPORTED_TYPE", f"unsupported simple/float ai={ai}")
        n = read_uint(ai)
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major == 2:
            if n > max_bytes:
                raise WireParseError("ERR_FRAME_TOO_LARGE", "byte string exceeds frame bound")
            return take(n)
        if major == 3:
            if n > max_bytes:
                raise WireParseError("ERR_FRAME_TOO_LARGE", "text string exceeds frame bound")
            try:
                return take(n).decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise WireParseError("ERR_CBOR_INVALID_UTF8", str(exc)) from exc
        if major == 4:
            if n > max_array_items:
                raise WireParseError("ERR_CBOR_ARRAY_LIMIT", f"array items {n} > {max_array_items}")
            return [parse_item(depth + 1) for _ in range(n)]
        if major == 5:
            if n > max_map_entries:
                raise WireParseError("ERR_CBOR_MAP_LIMIT", f"map entries {n} > {max_map_entries}")
            out: dict[int | str, Any] = {}
            seen_raw: set[bytes] = set()
            prev_raw: bytes | None = None
            for _ in range(n):
                k_start = pos
                k = parse_item(depth + 1)
                k_raw = raw[k_start:pos]
                if type(k) not in (int, str):
                    raise WireParseError("ERR_CBOR_KEY_TYPE", f"unsupported CBOR map key type {type(k).__name__}")
                if k_raw in seen_raw:
                    raise WireParseError("ERR_CBOR_DUPLICATE_KEY", "duplicate CBOR map key")
                if prev_raw is not None and k_raw <= prev_raw:
                    raise WireParseError("ERR_CBOR_UNSORTED_KEYS", "map keys violate RFC 8949 §4.2 bytewise order")
                seen_raw.add(k_raw)
                prev_raw = k_raw
                out[k] = parse_item(depth + 1)
            return out
        if major == 6:
            if allow_tag18 and n == 18:
                return (18, parse_item(depth + 1))
            raise WireParseError("ERR_CBOR_UNSUPPORTED_TYPE", f"unsupported CBOR tag {n}")
        raise WireParseError("ERR_CBOR_UNSUPPORTED_TYPE", f"unsupported major type {major}")

    result = parse_item(0)
    if pos != len(raw):
        raise WireParseError("ERR_CBOR_TRAILING_BYTES", f"{len(raw) - pos} trailing byte(s) after CBOR object")
    return result


def frame_encode(cbor_bytes: bytes, *, max_bytes: int = MAX_FRAME_BYTES) -> bytes:
    """Wrap deterministic CBOR bytes in a 4-byte u32be length-prefixed wire frame."""
    if len(cbor_bytes) == 0:
        raise WireParseError("ERR_FRAME_EMPTY", "zero-length frame forbidden")
    if len(cbor_bytes) > max_bytes:
        raise WireParseError("ERR_FRAME_TOO_LARGE", f"invalid frame length {len(cbor_bytes)}")
    return struct.pack(">I", len(cbor_bytes)) + cbor_bytes


def frame_decode_length(header_bytes: bytes, *, max_bytes: int = MAX_FRAME_BYTES) -> int:
    """Validate 4-byte u32be wire frame header and enforce pre-auth length bounds."""
    if len(header_bytes) != 4:
        raise WireParseError("ERR_FRAME_HEADER_TRUNCATED", "expected 4-byte u32be frame header")
    length = struct.unpack(">I", header_bytes)[0]
    if length == 0:
        raise WireParseError("ERR_FRAME_EMPTY", "zero-length frame forbidden")
    if length > max_bytes:
        raise WireParseError("ERR_FRAME_TOO_LARGE", f"frame length {length} > {max_bytes}")
    return length


def parse_wire_frame(framed_bytes: bytes, *, allow_tag18: bool = True) -> dict[str, Any]:
    """Decode a full length-prefixed wire frame strictly prior to cryptographic verification."""
    if type(framed_bytes) is not bytes:
        raise WireParseError("ERR_CBOR_TYPE", "expected bytes")
    if len(framed_bytes) < 4:
        raise WireParseError("ERR_FRAME_HEADER_TRUNCATED", "wire frame shorter than 4-byte header")
    expected_len = frame_decode_length(framed_bytes[:4])
    body = framed_bytes[4:]
    if len(body) != expected_len:
        raise WireParseError("ERR_FRAME_LENGTH_MISMATCH", f"body len {len(body)} != header {expected_len}")
    obj = decode_cbor(body, allow_tag18=allow_tag18)
    if type(obj) is not dict:
        raise WireParseError("ERR_ENVELOPE_SHAPE", "outer wire frame must decode to CBOR map")
    return obj
