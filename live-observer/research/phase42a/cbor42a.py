"""Strict RFC 8949 Section 4.2 deterministic CBOR codec and bounded wire framing."""
import struct

MAX_FRAME_BYTES = 65536
MAX_CBOR_DEPTH = 16
MAX_MAP_ENTRIES = 64
MAX_ARRAY_ITEMS = 64


class WireParseError(ValueError):
    """Pre-authentication framing or deterministic CBOR rejection with machine code."""

    def __init__(self, code, detail):
        super().__init__(f'{code}: {detail}')
        self.code = code
        self.detail = detail


def _head(major, n):
    if n < 0:
        raise WireParseError('ERR_CBOR_UNSUPPORTED_INT', 'negative length/unsigned value')
    base = major << 5
    if n < 24:
        return bytes([base | n])
    if n < 256:
        return bytes([base | 24, n])
    if n < 65536:
        return bytes([base | 25]) + n.to_bytes(2, 'big')
    if n < (1 << 32):
        return bytes([base | 26]) + n.to_bytes(4, 'big')
    if n < (1 << 64):
        return bytes([base | 27]) + n.to_bytes(8, 'big')
    raise WireParseError('ERR_CBOR_INT_RANGE', 'integer exceeds 64-bit CBOR bound')


def encode_cbor(value, *, depth=0):
    """Encode Python values into RFC 8949 §4.2 deterministic CBOR bytes."""
    if depth > MAX_CBOR_DEPTH:
        raise WireParseError('ERR_CBOR_DEPTH_EXCEEDED', f'depth > {MAX_CBOR_DEPTH}')
    if value is None:
        return b'\xf6'
    if type(value) is bool:
        return b'\xf5' if value else b'\xf4'
    if type(value) is int:
        if value >= 0:
            return _head(0, value)
        return _head(1, -1 - value)
    if type(value) is bytes:
        if len(value) > MAX_FRAME_BYTES:
            raise WireParseError('ERR_FRAME_TOO_LARGE', 'byte string exceeds frame limit')
        return _head(2, len(value)) + value
    if type(value) is str:
        raw = value.encode('utf-8')
        if len(raw) > MAX_FRAME_BYTES:
            raise WireParseError('ERR_FRAME_TOO_LARGE', 'text string exceeds frame limit')
        return _head(3, len(raw)) + raw
    if type(value) is list:
        if len(value) > MAX_ARRAY_ITEMS:
            raise WireParseError('ERR_CBOR_ARRAY_LIMIT', f'array length > {MAX_ARRAY_ITEMS}')
        return _head(4, len(value)) + b''.join(encode_cbor(item, depth=depth + 1) for item in value)
    if type(value) is dict:
        if len(value) > MAX_MAP_ENTRIES:
            raise WireParseError('ERR_CBOR_MAP_LIMIT', f'map entries > {MAX_MAP_ENTRIES}')
        encoded_pairs = []
        for k, v in value.items():
            if type(k) not in (int, str):
                raise WireParseError('ERR_CBOR_KEY_TYPE', f'unsupported map key type {type(k).__name__}')
            ek = encode_cbor(k, depth=depth + 1)
            ev = encode_cbor(v, depth=depth + 1)
            encoded_pairs.append((ek, ev))
        encoded_pairs.sort(key=lambda pair: pair[0])
        for i in range(1, len(encoded_pairs)):
            if encoded_pairs[i - 1][0] == encoded_pairs[i][0]:
                raise WireParseError('ERR_CBOR_DUPLICATE_KEY', 'duplicate CBOR map key')
        return _head(5, len(encoded_pairs)) + b''.join(k + v for k, v in encoded_pairs)
    if type(value) is tuple and len(value) == 2 and value[0] == 18:
        return b'\xd2' + encode_cbor(value[1], depth=depth + 1)
    raise WireParseError('ERR_CBOR_UNSUPPORTED_TYPE', f'unsupported type {type(value).__name__}')


def decode_cbor(raw, *, allow_tag18=True):
    """Strictly parse RFC 8949 §4.2 deterministic CBOR with pre-auth bounds."""
    if type(raw) is not bytes:
        raise WireParseError('ERR_CBOR_TYPE', 'expected bytes')
    if len(raw) == 0:
        raise WireParseError('ERR_CBOR_EMPTY', 'empty CBOR payload')
    if len(raw) > MAX_FRAME_BYTES:
        raise WireParseError('ERR_FRAME_TOO_LARGE', f'length {len(raw)} > {MAX_FRAME_BYTES}')

    pos = 0

    def take(n):
        nonlocal pos
        if pos + n > len(raw):
            raise WireParseError('ERR_CBOR_TRUNCATED', 'unexpected end of CBOR data')
        chunk = raw[pos:pos + n]
        pos += n
        return chunk

    def read_uint(ai):
        if ai < 24:
            return ai
        if ai == 31:
            raise WireParseError('ERR_CBOR_INDEFINITE_LENGTH', 'indefinite-length CBOR forbidden')
        if ai > 27:
            raise WireParseError('ERR_CBOR_UNSUPPORTED_AI', f'reserved additional info {ai}')
        width = 1 << (ai - 24)
        val = int.from_bytes(take(width), 'big')
        min_val = {24: 24, 25: 256, 26: 65536, 27: 4294967296}[ai]
        if val < min_val:
            raise WireParseError('ERR_CBOR_NONCANONICAL_INT', f'non-canonical integer width ai={ai} val={val}')
        return val

    def parse_item(depth):
        if depth > MAX_CBOR_DEPTH:
            raise WireParseError('ERR_CBOR_DEPTH_EXCEEDED', f'nesting depth > {MAX_CBOR_DEPTH}')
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
                raise WireParseError('ERR_CBOR_INDEFINITE_LENGTH', 'indefinite break marker forbidden')
            raise WireParseError('ERR_CBOR_UNSUPPORTED_TYPE', f'unsupported simple/float ai={ai}')
        n = read_uint(ai)
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major == 2:
            if n > MAX_FRAME_BYTES:
                raise WireParseError('ERR_FRAME_TOO_LARGE', 'byte string exceeds frame bound')
            return take(n)
        if major == 3:
            if n > MAX_FRAME_BYTES:
                raise WireParseError('ERR_FRAME_TOO_LARGE', 'text string exceeds frame bound')
            try:
                return take(n).decode('utf-8', errors='strict')
            except UnicodeDecodeError as exc:
                raise WireParseError('ERR_CBOR_INVALID_UTF8', str(exc)) from exc
        if major == 4:
            if n > MAX_ARRAY_ITEMS:
                raise WireParseError('ERR_CBOR_ARRAY_LIMIT', f'array items {n} > {MAX_ARRAY_ITEMS}')
            return [parse_item(depth + 1) for _ in range(n)]
        if major == 5:
            if n > MAX_MAP_ENTRIES:
                raise WireParseError('ERR_CBOR_MAP_LIMIT', f'map entries {n} > {MAX_MAP_ENTRIES}')
            out = {}
            seen_raw = set()
            prev_raw = None
            for _ in range(n):
                k_start = pos
                k = parse_item(depth + 1)
                k_raw = raw[k_start:pos]
                if type(k) not in (int, str):
                    raise WireParseError('ERR_CBOR_KEY_TYPE', f'unsupported CBOR map key type {type(k).__name__}')
                if k_raw in seen_raw:
                    raise WireParseError('ERR_CBOR_DUPLICATE_KEY', 'duplicate CBOR map key')
                if prev_raw is not None and k_raw <= prev_raw:
                    raise WireParseError('ERR_CBOR_UNSORTED_KEYS', 'map keys violate RFC 8949 §4.2 bytewise order')
                seen_raw.add(k_raw)
                prev_raw = k_raw
                out[k] = parse_item(depth + 1)
            return out
        if major == 6:
            if allow_tag18 and n == 18:
                return (18, parse_item(depth + 1))
            raise WireParseError('ERR_CBOR_UNSUPPORTED_TYPE', f'unsupported CBOR tag {n}')
        raise WireParseError('ERR_CBOR_UNSUPPORTED_TYPE', f'unsupported major type {major}')

    result = parse_item(0)
    if pos != len(raw):
        raise WireParseError('ERR_CBOR_TRAILING_BYTES', f'{len(raw) - pos} trailing byte(s) after CBOR object')
    return result


def frame_encode(cbor_bytes):
    if len(cbor_bytes) == 0 or len(cbor_bytes) > MAX_FRAME_BYTES:
        raise WireParseError('ERR_FRAME_TOO_LARGE', f'invalid frame length {len(cbor_bytes)}')
    return struct.pack('>I', len(cbor_bytes)) + cbor_bytes


def frame_decode_length(header_bytes):
    if len(header_bytes) != 4:
        raise WireParseError('ERR_FRAME_HEADER_TRUNCATED', 'expected 4-byte u32be frame header')
    length = struct.unpack('>I', header_bytes)[0]
    if length == 0:
        raise WireParseError('ERR_FRAME_EMPTY', 'zero-length frame forbidden')
    if length > MAX_FRAME_BYTES:
        raise WireParseError('ERR_FRAME_TOO_LARGE', f'frame length {length} > {MAX_FRAME_BYTES}')
    return length
