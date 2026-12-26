"""Experimental catalog only. It does not authorize execution or produce evidence."""
from dataclasses import dataclass
from hashlib import sha256
from types import MappingProxyType

PROFILE = "ailee-bounded-i32/1-experimental"
INPUT_BYTES = 8
OUTPUT_BYTES = 4
MAX_MODULE_BYTES = 41
MAX_GUEST_INSTRUCTIONS = 4
TIMEOUT_MS = 3000

@dataclass(frozen=True)
class Module:
    artifact: bytes
    digest: bytes
    export: str
    abi: str = "i32le,i32le->i32le"

ADD = Module(bytes.fromhex("0061736d0100000001070160027f7f017f030201000707010361646400000a09010700200020016a0b"), bytes.fromhex("f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba"), "add")
MUL = Module(bytes.fromhex("0061736d0100000001070160027f7f017f03020100070701036d756c00000a09010700200020016c0b"), bytes.fromhex("887740eb3ee4bdebda9e3c13e06046464ae634f6e66cb537acb5fd2131ed2cf0"), "mul")
CATALOG = MappingProxyType({m.digest: m for m in (ADD, MUL)})

def select(artifact: bytes, allowed: frozenset[bytes], data: bytes) -> Module:
    """Caller must authenticate and bind allowed to its request before use."""
    if type(artifact) is not bytes or len(artifact) != MAX_MODULE_BYTES:
        raise ValueError("UNSUPPORTED_MODULE")
    if type(data) is not bytes or len(data) != INPUT_BYTES:
        raise ValueError("INVALID_INPUT")
    if type(allowed) is not frozenset or not allowed or not allowed.issubset(CATALOG):
        raise ValueError("INVALID_ALLOWLIST")
    digest = sha256(artifact).digest()
    module = CATALOG.get(digest)
    if module is None or module.artifact != artifact:
        raise ValueError("UNSUPPORTED_MODULE")
    if digest not in allowed:
        raise ValueError("UNAUTHORIZED_MODULE")
    return module
