"""Zero-SDK-import standalone independent conformance fixture & mutation auditor.

Imports ONLY Python standard library + cryptography. Never imports ailee_interop
or any live-observer/research module, ensuring conformance fixtures cannot mask SDK bugs.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import itertools
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

# Hard anti-circularity guard
assert "ailee_interop" not in sys.modules, "independent_fixture_audit MUST NOT import ailee_interop"

MAX_FRAME_BYTES = 65536
MAX_CBOR_DEPTH = 16
MAX_MAP_ENTRIES = 64
MAX_ARRAY_ITEMS = 64
ED_ALG = -19
PQ_ALG = -49
AILEE_HYBRID_PROFILE = "AILEE_ED25519_AND_MLDSA65_V1"
PROFILE_AILEE_COSE = "ailee-hybrid-ed25519-mldsa65-v1"
PROFILE_VCP_NATIVE = "ambient-vcp-v4-hybrid-auth"
VCP_CTX = b"ambient-vcp-v4-hybrid-auth"
WIRE_SCHEMA = "ailee-42a-wire-frame-v1"
SUPPORTED_WIRE_VERSIONS = (
    "ailee-vcp-wire/42a-v1",
    "ailee-vcp-wire/42b-v1",
    "ailee-vcp-wire/42d-v1",
)
ORIGIN = "ailee.invalid/42c-log"
COMMIT_DOMAIN = b"ailee-42e-commit-v1\x00"
VERTEX_DOMAIN = b"ailee-42e-vertex-v1\x00"
PUBLIC_GRAPH_SCOPE = "ailee-42e-public-graph-v1"
WITNESS_IDS = ("w0", "w1", "w2", "w3", "w4", "w5", "w6")
IDEMPOTENCY_CONFLICT_KEYS = frozenset({
    "authority_granted", "detail", "epoch", "error_code", "idempotency_key",
    "msg_type", "nonce", "pre_auth", "profile_id", "protocol_version",
    "receiver_node_id", "sender_node_id", "sender_tls_spki_sha256", "slot_key",
})
FORBIDDEN_PUBLIC_VERTEX_KEYS = frozenset({
    "slot_key", "idempotency_key", "nonce", "wasm_module_sha256", "input_digest",
    "output_digest", "input_hex", "output_hex", "advisory_utc_s", "advisory_utc_ns",
    "exec_elapsed_mono_ms", "elapsed_ms", "stdout", "stderr", "hostname",
    "host_a_ip", "host_b_ip", "file_path", "gas_used",
})
_KIND_BY_MSG_AND_VER = {
    ("ailee-vcp-wire/42a-v1", "NodeHello"): "ailee-42a-hello-v1",
    ("ailee-vcp-wire/42a-v1", "GrantEnvelopePreview"): "ailee-42a-preview-v1",
    ("ailee-vcp-wire/42b-v1", "NodeHello"): "ailee-42b-hello-v1",
    ("ailee-vcp-wire/42b-v1", "DispatchGrant"): "ailee-42b-dispatch-v1",
    ("ailee-vcp-wire/42b-v1", "StatusQuery"): "ailee-42b-status-query-v1",
    ("ailee-vcp-wire/42d-v1", "NodeHello"): "ailee-42d-hello-v1",
    ("ailee-vcp-wire/42d-v1", "DispatchGrant"): "ailee-42d-dispatch-v1",
    ("ailee-vcp-wire/42d-v1", "StatusQuery"): "ailee-42d-status-query-v1",
}


class AuditError(ValueError):
    """Independent conformance audit error with machine code."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _need(cond: bool, code: str, detail: str = "") -> None:
    if not cond:
        raise AuditError(code, detail)


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _raw_json(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def _hex(s: str, expected_len: int | None = None) -> bytes:
    _need(type(s) is str and re.fullmatch(r"(?:[0-9a-fA-F]{2})*", s) is not None, "ERR_HEX", "invalid hex")
    b = bytes.fromhex(s)
    if expected_len is not None:
        _need(len(b) == expected_len, "ERR_HEX_LEN", f"{len(b)} != {expected_len}")
    return b


def _b64_strict(s: str, expected_len: int | None = None) -> bytes:
    b = base64.b64decode(s.encode("ascii"), validate=True)
    _need(base64.b64encode(b).decode("ascii") == s, "ERR_C2SP_FRAMING", "noncanonical base64")
    if expected_len is not None:
        _need(len(b) == expected_len, "ERR_HEX_LEN", f"{len(b)} != {expected_len}")
    return b


# --- Independent strict RFC 8949 s4.2 CBOR codec ---

def _head(maj: int, n: int) -> bytes:
    _need(n >= 0, "ERR_CBOR_UNSUPPORTED_INT")
    base = maj << 5
    if n < 24:
        return bytes([base | n])
    if n < 256:
        return bytes([base | 24, n])
    if n < 65536:
        return bytes([base | 25]) + n.to_bytes(2, "big")
    if n < (1 << 32):
        return bytes([base | 26]) + n.to_bytes(4, "big")
    _need(n < (1 << 64), "ERR_CBOR_INT_RANGE")
    return bytes([base | 27]) + n.to_bytes(8, "big")


def _cbor_enc(v: Any, depth: int = 0, max_arr: int = MAX_ARRAY_ITEMS) -> bytes:
    _need(depth <= MAX_CBOR_DEPTH, "ERR_CBOR_DEPTH_EXCEEDED")
    if v is None:
        return b"\xf6"
    if type(v) is bool:
        return b"\xf5" if v else b"\xf4"
    if type(v) is int:
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if type(v) is bytes:
        _need(len(v) <= MAX_FRAME_BYTES, "ERR_FRAME_TOO_LARGE")
        return _head(2, len(v)) + v
    if type(v) is str:
        b = v.encode("utf-8")
        _need(len(b) <= MAX_FRAME_BYTES, "ERR_FRAME_TOO_LARGE")
        return _head(3, len(b)) + b
    if type(v) is list:
        _need(len(v) <= max_arr, "ERR_CBOR_ARRAY_LIMIT")
        return _head(4, len(v)) + b"".join(_cbor_enc(x, depth + 1, max_arr) for x in v)
    if type(v) is dict:
        _need(len(v) <= MAX_MAP_ENTRIES, "ERR_CBOR_MAP_LIMIT")
        items = []
        for k, val in v.items():
            _need(type(k) in (int, str), "ERR_CBOR_KEY_TYPE")
            items.append((_cbor_enc(k, depth + 1, max_arr), _cbor_enc(val, depth + 1, max_arr)))
        items.sort(key=lambda x: x[0])
        for i in range(1, len(items)):
            _need(items[i - 1][0] != items[i][0], "ERR_CBOR_DUPLICATE_KEY")
        return _head(5, len(items)) + b"".join(k + val for k, val in items)
    if type(v) is tuple and len(v) == 2 and v[0] == 18:
        return b"\xd2" + _cbor_enc(v[1], depth + 1, max_arr)
    raise AuditError("ERR_CBOR_UNSUPPORTED_TYPE")


def _cbor_dec(raw: bytes, *, allow_tag18: bool = True, max_arr: int = MAX_ARRAY_ITEMS) -> Any:
    _need(type(raw) is bytes and 0 < len(raw) <= MAX_FRAME_BYTES, "ERR_FRAME_TOO_LARGE" if len(raw) > MAX_FRAME_BYTES else "ERR_CBOR_EMPTY")
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        _need(pos + n <= len(raw), "ERR_CBOR_TRUNCATED")
        chunk = raw[pos : pos + n]
        pos += n
        return chunk

    def ruint(ai: int) -> int:
        if ai < 24:
            return ai
        _need(ai != 31, "ERR_CBOR_INDEFINITE_LENGTH")
        _need(ai <= 27, "ERR_CBOR_UNSUPPORTED_AI")
        w = 1 << (ai - 24)
        val = int.from_bytes(take(w), "big")
        _need(val >= {24: 24, 25: 256, 26: 65536, 27: 4294967296}[ai], "ERR_CBOR_NONCANONICAL_INT")
        return val

    def item(depth: int) -> Any:
        _need(depth <= MAX_CBOR_DEPTH, "ERR_CBOR_DEPTH_EXCEEDED")
        b0 = take(1)[0]
        maj, ai = b0 >> 5, b0 & 31
        if maj == 7:
            if ai == 20:
                return False
            if ai == 21:
                return True
            if ai == 22:
                return None
            _need(ai != 31, "ERR_CBOR_INDEFINITE_LENGTH")
            raise AuditError("ERR_CBOR_UNSUPPORTED_TYPE")
        n = ruint(ai)
        if maj == 0:
            return n
        if maj == 1:
            return -1 - n
        if maj == 2:
            _need(n <= MAX_FRAME_BYTES, "ERR_FRAME_TOO_LARGE")
            return take(n)
        if maj == 3:
            _need(n <= MAX_FRAME_BYTES, "ERR_FRAME_TOO_LARGE")
            try:
                return take(n).decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise AuditError("ERR_CBOR_INVALID_UTF8", str(exc)) from exc
        if maj == 4:
            _need(n <= max_arr, "ERR_CBOR_ARRAY_LIMIT")
            return [item(depth + 1) for _ in range(n)]
        if maj == 5:
            _need(n <= MAX_MAP_ENTRIES, "ERR_CBOR_MAP_LIMIT")
            m: dict[int | str, Any] = {}
            seen: set[bytes] = set()
            prev: bytes | None = None
            for _ in range(n):
                ks = pos
                k = item(depth + 1)
                kr = raw[ks:pos]
                _need(type(k) in (int, str), "ERR_CBOR_KEY_TYPE")
                _need(kr not in seen, "ERR_CBOR_DUPLICATE_KEY")
                _need(prev is None or kr > prev, "ERR_CBOR_UNSORTED_KEYS")
                seen.add(kr)
                prev = kr
                m[k] = item(depth + 1)
            return m
        if maj == 6:
            _need(allow_tag18 and n == 18, "ERR_CBOR_UNSUPPORTED_TYPE")
            return (18, item(depth + 1))
        raise AuditError("ERR_CBOR_UNSUPPORTED_TYPE")

    val = item(0)
    _need(pos == len(raw), "ERR_CBOR_TRAILING_BYTES")
    return val


# --- Independent raw key, crypto & Merkle primitives ---

def _collect_allowlist_entries_ind(allowlist: dict[str, Any]) -> list[dict[str, Any]]:
    schema = allowlist.get("schema")
    if schema == "ailee-42a-allowlist-v1":
        peers = allowlist.get("peers")
        _need(type(peers) is dict and len(peers) >= 2, "ERR_ALLOWLIST_PEERS")
        entries = list(peers.values())
        sec = allowlist.get("secondary_peers")
        if isinstance(sec, dict):
            entries.extend(sec.values())
        return entries
    if schema == "ailee-42d-allowlist-v1":
        ek = allowlist.get("epoch_keys")
        _need(type(ek) is dict and len(ek) >= 1, "ERR_ALLOWLIST_PEERS")
        entries = list(ek.values())
        for k in ("executor", "fenced_standby"):
            if isinstance(allowlist.get(k), dict):
                entries.append(allowlist[k])
        return entries
    raise AuditError("ERR_ALLOWLIST_SCHEMA")


def _assert_raw_keys_distinct_ind(roles: list[dict[str, Any]]) -> None:
    seen_ed: set[bytes] = set()
    seen_pq: set[bytes] = set()
    seen_spki: set[str] = set()
    for role in roles:
        ed_hex = role.get("ed25519_pub_hex") or role.get("ed_raw_hex")
        pq_hex = role.get("mldsa65_pub_hex") or role.get("pq_raw_hex")
        if ed_hex is not None:
            ed_b = _hex(ed_hex)
            _need(len(ed_b) == 32, "ERR_ALLOWLIST_KEY_LEN")
            _need(ed_b not in seen_ed, "ERR_RAW_KEY_ROLE_COLLISION", "duplicate Ed25519 pubkey")
            seen_ed.add(ed_b)
        if pq_hex is not None:
            pq_b = _hex(pq_hex)
            _need(len(pq_b) == 1952, "ERR_ALLOWLIST_KEY_LEN")
            _need(pq_b not in seen_pq, "ERR_RAW_KEY_ROLE_COLLISION", "duplicate ML-DSA-65 pubkey")
            seen_pq.add(pq_b)
        spki = role.get("tls_spki_sha256")
        if spki is not None:
            _hex(spki, 32)
            _need(spki not in seen_spki, "ERR_TLS_SPKI_COLLISION")
            seen_spki.add(spki)


def _validate_allowlist_ind(allowlist: dict[str, Any]) -> list[dict[str, Any]]:
    entries = _collect_allowlist_entries_ind(allowlist)
    for e in entries:
        ver = e.get("protocol_version")
        if ver is not None:
            _need(ver in SUPPORTED_WIRE_VERSIONS, "ERR_ALLOWLIST_VERSION")
        _hex(e["ed25519_pub_hex"], 32)
        _hex(e["mldsa65_pub_hex"], 1952)
        _hex(e["tls_spki_sha256"], 32)
        _hex(e["tls_cert_sha256"], 32)
    _assert_raw_keys_distinct_ind(entries)
    return entries


def _cose_thumb(alg: int, pub_raw: bytes) -> bytes:
    return _sha256(_cbor_enc({1: 1, -1: 6, -2: pub_raw} if alg == ED_ALG else {1: 7, 3: PQ_ALG, -1: pub_raw}))


def _cose_pair_digest(ed_b: bytes, pq_b: bytes) -> str:
    return _sha256_hex(
        b"ailee-vcp-cose-pair-v1\x00" + struct.pack(">I", len(ed_b)) + ed_b + struct.pack(">I", len(pq_b)) + pq_b
    )


def _verify_cose_single(
    raw_cose: bytes,
    ed_pub: bytes,
    pq_pub: bytes,
    *,
    role_name: str,
    epoch: int,
    kind: str,
    content_type: str | None = "application/cbor",
    extra_headers: list[tuple[int | str, Any]] | None = None,
    detached: bool = False,
    detached_payload: bytes | None = None,
    detached_ctx: bytes | None = None,
    pq_ctx: bytes = b"",
) -> dict[str, Any]:
    _need(len(ed_pub) == 32 and len(pq_pub) == 1952, "ERR_ALLOWLIST_KEY_LEN")
    t = _cbor_dec(raw_cose, allow_tag18=True)
    _need(type(t) is tuple and t[0] == 18 and type(t[1]) is list and len(t[1]) == 4, "ERR_COSE_SHAPE")
    ph, uh, payload, sig = t[1]
    _need(type(ph) is bytes and type(uh) is dict and type(sig) is bytes, "ERR_COSE_SHAPE")
    ph_map = _cbor_dec(ph, allow_tag18=False)
    alg = ph_map.get(1)
    _need(alg in (ED_ALG, PQ_ALG), "ERR_COSE_ALG")
    signed_pay = detached_payload if detached else payload
    _need((payload is None and detached_payload is not None) if detached else (type(payload) is bytes), "ERR_COSE_PAYLOAD")
    ctx_pay = detached_ctx if detached_ctx is not None else signed_pay
    pub = ed_pub if alg == ED_ALG else pq_pub
    kid = _cose_thumb(alg, pub)
    comp_kid = _cose_thumb(PQ_ALG, pq_pub) if alg == ED_ALG else _cose_thumb(ED_ALG, ed_pub)
    pair_id = _sha256_hex(_raw_json({
        "epoch": epoch,
        "ed_kid": _cose_thumb(ED_ALG, ed_pub).hex(),
        "kind": kind,
        "payload_sha256": _sha256_hex(ctx_pay),
        "pq_kid": _cose_thumb(PQ_ALG, pq_pub).hex(),
        "profile": AILEE_HYBRID_PROFILE,
    }))
    extra = list(extra_headers or [])
    exp_ph: dict[int | str, Any] = {
        1: alg,
        2: ["ailee-hybrid-profile", "ailee-pair-id", "ailee-companion-kid", "ailee-epoch", *[k for k, _ in extra if isinstance(k, str)]],
        4: kid,
        15: {1: f"urn:ailee:40j:{role_name}", 2: f"urn:ailee:40j:{kind}"},
        "ailee-hybrid-profile": AILEE_HYBRID_PROFILE,
        "ailee-pair-id": pair_id,
        "ailee-companion-kid": comp_kid,
        "ailee-epoch": epoch,
    }
    if content_type is not None:
        exp_ph[3] = content_type
    for k, v in extra:
        exp_ph[k] = v
    _need(ph == _cbor_enc(exp_ph), "ERR_SIGNATURE_INVALID", "protected header mismatch")
    pre = _cbor_enc(["Signature1", ph, b"", signed_pay])
    if alg == ED_ALG:
        _need(len(sig) == 64, "ERR_SIGNATURE_INVALID")
        ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, pre)
    else:
        _need(len(sig) == 3309, "ERR_SIGNATURE_INVALID")
        mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig, pre, context=pq_ctx)
    return {"alg": alg, "uh": uh, "payload": signed_pay}


def _verify_cose_pair(
    pair: list[bytes],
    ed_pub: bytes,
    pq_pub: bytes,
    payload: bytes,
    *,
    role_name: str,
    epoch: int,
    kind: str,
    content_type: str | None = "application/cbor",
    pq_ctx: bytes = b"",
) -> bool:
    try:
        _need(type(pair) is list and len(pair) == 2 and all(type(x) is bytes and len(x) > 0 for x in pair), "ERR_PAIR")
        r0 = _verify_cose_single(pair[0], ed_pub, pq_pub, role_name=role_name, epoch=epoch, kind=kind, content_type=content_type, pq_ctx=pq_ctx)
        r1 = _verify_cose_single(pair[1], ed_pub, pq_pub, role_name=role_name, epoch=epoch, kind=kind, content_type=content_type, pq_ctx=pq_ctx)
        return r0["alg"] == ED_ALG and r1["alg"] == PQ_ALG and r0["payload"] == payload and r1["payload"] == payload and r0["uh"] == {} and r1["uh"] == {}
    except (AuditError, ValueError, InvalidSignature):
        return False


def _lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, "little") + b


def _verify_vcp_bundle(
    bundle: dict,
    payload_cbor: bytes,
    ed_pub: bytes,
    pq_pub: bytes,
    epoch: int,
    *,
    signer_key_id: str | None = "vcp-executor",
    now: int | None = None,
    pq_ctx: bytes = VCP_CTX,
) -> bool:
    try:
        _need(type(bundle) is dict and len(ed_pub) == 32 and len(pq_pub) == 1952, "ERR_VCP")
        _need(bundle.get("algorithm") == "hybrid_ed25519_ml_dsa65" and int(bundle.get("epoch", -1)) == int(epoch), "ERR_VCP")
        if signer_key_id is not None:
            _need(bundle.get("signer_key_id") == signer_key_id, "ERR_VCP")
        _need(type(bundle.get("signer_key_id")) is str and len(bundle["signer_key_id"]) > 0, "ERR_VCP")
        _need(type(bundle.get("nonce")) is str and len(bundle["nonce"]) > 0, "ERR_VCP")
        expires_at = int(bundle.get("expires_at", 0))
        _need(expires_at > 0, "ERR_VCP_EXPIRED")
        if now is not None:
            _need(int(now) < expires_at, "ERR_VCP_EXPIRED")
        ed_sig = bundle["ed25519_sig"] if type(bundle.get("ed25519_sig")) is bytes else _hex(bundle["ed25519_sig_hex"], 64)
        pq_sig = bundle["mldsa65_sig"] if type(bundle.get("mldsa65_sig")) is bytes else _hex(bundle["mldsa65_sig_hex"], 3309)
        _need(len(ed_sig) == 64 and len(pq_sig) == 3309, "ERR_VCP")
        pre = b"".join([
            _lp(b"AMBIENT-VCP-V4-SIG-ENVELOPE-V1"),
            _lp(b"hybrid_ed25519_mldsa65"),
            _lp(bundle["signer_key_id"].encode("utf-8")),
            int(bundle["epoch"]).to_bytes(8, "little"),
            _lp(bundle["nonce"].encode("utf-8")),
            expires_at.to_bytes(8, "little"),
            _lp(payload_cbor),
        ])
        ed25519.Ed25519PublicKey.from_public_bytes(ed_pub).verify(ed_sig, pre)
        mldsa.MLDSA65PublicKey.from_public_bytes(pq_pub).verify(pq_sig, pre, context=pq_ctx)
        return True
    except (AuditError, ValueError, KeyError, TypeError, OverflowError, InvalidSignature):
        return False


def _split(n: int) -> int:
    k = 1 << (n.bit_length() - 1)
    return k if k < n else k >> 1


def _mroot(entries: list[bytes]) -> bytes:
    if not entries:
        return _sha256(b"")
    if len(entries) == 1:
        return _sha256(b"\x00" + entries[0])
    k = _split(len(entries))
    return _sha256(b"\x01" + _mroot(entries[:k]) + _mroot(entries[k:]))


def _verify_inc(entry: bytes, n: int, idx: int, path: list[bytes]) -> bytes:
    _need(1 <= n <= 128 and 0 <= idx < n and isinstance(path, list), "ERR_INCLUSION_PATH")
    _need(n == 1 or len(path) > 0, "ERR_INCLUSION_PATH")
    _need(all(type(x) is bytes and len(x) == 32 for x in path), "ERR_INCLUSION_PATH")
    j = 0

    def rec(sz: int, i: int) -> bytes:
        nonlocal j
        if sz == 1:
            return _sha256(b"\x00" + entry)
        k = _split(sz)
        if i < k:
            l = rec(k, i)
            _need(j < len(path), "ERR_INCLUSION_PATH")
            r = path[j]
            j += 1
            return _sha256(b"\x01" + l + r)
        r = rec(sz - k, i - k)
        _need(j < len(path), "ERR_INCLUSION_PATH")
        l = path[j]
        j += 1
        return _sha256(b"\x01" + l + r)

    out = rec(n, idx)
    _need(j == len(path), "ERR_INCLUSION_PATH")
    return out


def _verify_cons(m: int, n: int, old_r: bytes, new_r: bytes, path: list[bytes]) -> bool:
    _need(1 <= m < n <= 128 and len(path) > 0 and all(type(x) is bytes and len(x) == 32 for x in path), "ERR_CONS_BOUNDS")
    fn, sn = m - 1, n - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1
    j = 0
    fr = sr = old_r if fn == 0 else path[0]
    if fn != 0:
        j = 1
    while j < len(path):
        _need(sn != 0, "ERR_CONSISTENCY_MISMATCH")
        c = path[j]
        j += 1
        if (fn & 1) == 1 or fn == sn:
            fr = _sha256(b"\x01" + c + fr)
            sr = _sha256(b"\x01" + c + sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _sha256(b"\x01" + sr + c)
        fn >>= 1
        sn >>= 1
    _need(sn == 0 and fr == old_r and sr == new_r, "ERR_CONSISTENCY_MISMATCH")
    return True


def _verify_rfc9942_sidecar_ind(
    sidecar_entry: dict[str, Any],
    bare_entry: bytes,
    ts_ed_pub: bytes,
    ts_pq_pub: bytes,
    *,
    expected_root: bytes | None = None,
    expected_size: int | None = None,
    expected_index: int | None = None,
) -> None:
    eid = _sha256_hex(bare_entry)
    _need(sidecar_entry.get("entry_id") == eid, "ERR_MISSING_PUBLIC_RECEIPT")
    ed_hex = sidecar_entry.get("ed_receipt_hex") or sidecar_entry.get("receipt_hex")
    pq_hex = sidecar_entry.get("pq_receipt_hex")
    _need(bool(ed_hex and pq_hex), "ERR_MISSING_PUBLIC_RECEIPT")
    ed_rc = _hex(ed_hex)
    pq_rc = _hex(pq_hex)
    wrapped = _hex(sidecar_entry["wrapped_394_hex"])

    tb = _cbor_dec(bare_entry, allow_tag18=True)
    tw = _cbor_dec(wrapped, allow_tag18=True)
    _need(type(tb) is tuple and tb[0] == 18 and type(tw) is tuple and tw[0] == 18, "ERR_COSE_SHAPE")
    _need(tb[1][1] == {}, "ERR_COSE_SHAPE", "bare entry uh must be empty")
    _need(tw[1][0] == tb[1][0] and tw[1][2] == tb[1][2] and tw[1][3] == tb[1][3], "ERR_COSE_SHAPE")
    _need(tw[1][1] == {394: [ed_rc]}, "ERR_COSE_SHAPE")

    root_b = expected_root if expected_root is not None else _hex(sidecar_entry["root_hash"], 32)
    sz = expected_size if expected_size is not None else int(sidecar_entry["tree_size"])
    idx = expected_index if expected_index is not None else int(sidecar_entry["index"])

    for rc_bytes, exp_alg in ((ed_rc, ED_ALG), (pq_rc, PQ_ALG)):
        tr = _cbor_dec(rc_bytes, allow_tag18=True)
        _need(type(tr) is tuple and tr[0] == 18 and type(tr[1]) is list and len(tr[1]) == 4, "ERR_COSE_SHAPE")
        _ph, ruh, rpay, _sig = tr[1]
        _need(rpay is None and type(ruh) is dict and set(ruh.keys()) == {396} and set(ruh[396].keys()) == {-1}, "ERR_COSE_SHAPE")
        vdp_list = ruh[396][-1]
        _need(type(vdp_list) is list and len(vdp_list) == 1 and type(vdp_list[0]) is bytes, "ERR_COSE_SHAPE")
        proof_obj = _cbor_dec(vdp_list[0], allow_tag18=False)
        _need(type(proof_obj) is list and len(proof_obj) == 3, "ERR_INCLUSION_PATH")
        pn, pidx, ppath = proof_obj
        _need(pn == sz and pidx == idx, "ERR_INCLUSION_PATH")
        _need(_verify_inc(bare_entry, pn, pidx, ppath) == root_b, "ERR_INCLUSION_PATH")
        ctx_json = _raw_json({
            "kind": "RFC9162_INCLUSION",
            "entry_sha256": eid,
            "root": root_b.hex(),
            "size": pn,
            "index": pidx,
        })
        res = _verify_cose_single(
            rc_bytes,
            ts_ed_pub,
            ts_pq_pub,
            role_name="transparency",
            epoch=1,
            kind="inclusion",
            content_type=None,
            extra_headers=[(395, 1), ("ailee-tree-size", pn), ("ailee-leaf-index", pidx)],
            detached=True,
            detached_payload=root_b,
            detached_ctx=ctx_json,
        )
        _need(res["alg"] == exp_alg, "ERR_COSE_ALG")


def _c2sp_kid(name: str, typ: int, pub: bytes) -> bytes:
    return _sha256(name.encode("utf-8") + b"\n" + bytes([typ]) + pub)[:4]


def _parse_c2sp_note(raw: bytes, log_ed: bytes) -> dict[str, Any]:
    s = raw.decode("utf-8", errors="strict")
    _need(not re.search(r"[\x00-\x09\x0b-\x1f\x7f]", s) and s.endswith("\n"), "ERR_C2SP_FRAMING")
    piv = s.rfind("\n\n")
    _need(piv >= 0, "ERR_C2SP_FRAMING")
    body_s = s[: piv + 1]
    lines = body_s[:-1].split("\n")
    _need(len(lines) == 3, "ERR_C2SP_EXTENSION_REJECTED")
    _need(lines[0] == ORIGIN, "ERR_C2SP_ORIGIN")
    _need(re.fullmatch(r"0|[1-9][0-9]*", lines[1]) is not None, "ERR_C2SP_SIZE")
    sz = int(lines[1])
    _need(sz <= 128, "ERR_C2SP_SIZE")
    root_b = _b64_strict(lines[2], 32)
    body_b = body_s.encode("utf-8")
    _need(body_b == f"{ORIGIN}\n{sz}\n{lines[2]}\n".encode("utf-8"), "ERR_C2SP_FRAMING")
    kid = _c2sp_kid(ORIGIN, 1, log_ed)
    sig_lines = s[piv + 2 :].split("\n")[:-1]
    _need(len(sig_lines) >= 1, "ERR_C2SP_NO_SIG")
    ok = False
    for sl in sig_lines:
        m = re.fullmatch(r"— ([^+\s]+) ([A-Za-z0-9+/=]+)", sl)
        _need(m is not None, "ERR_C2SP_SIG_LINE")
        w = _b64_strict(m.group(2))
        if m.group(1) == ORIGIN and len(w) >= 4 and w[:4] == kid:
            _need(len(w) == 68, "ERR_C2SP_SIG_LEN")
            ed25519.Ed25519PublicKey.from_public_bytes(log_ed).verify(w[4:], body_b)
            ok = True
    _need(ok, "ERR_C2SP_SIG_MISSING")
    return {"size": sz, "root": root_b, "root_hex": root_b.hex(), "body": body_b, "body_sha256": _sha256_hex(body_b)}


def _verify_cosig(line: str, body: bytes, wid: str, w_ed: bytes) -> int:
    _need(not re.search(r"[\x00-\x09\x0b-\x1f\x7f]", line) and line.endswith("\n"), "ERR_C2SP_COSIG_LF")
    wname = f"ailee.invalid/witness/{wid}"
    m = re.fullmatch(r"— ([^+\s]+) ([A-Za-z0-9+/=]+)\n", line)
    _need(m is not None and m.group(1) == wname, "ERR_C2SP_COSIG_SIGNER")
    w = _b64_strict(m.group(2), 76)
    _need(w[:4] == _c2sp_kid(wname, 4, w_ed), "ERR_C2SP_COSIG_KID")
    ts = struct.unpack(">Q", w[4:12])[0]
    _need(ts <= (1 << 63) - 1, "ERR_C2SP_COSIG_TS")
    ed25519.Ed25519PublicKey.from_public_bytes(w_ed).verify(w[12:], f"cosignature/v1\ntime {ts}\n".encode("utf-8") + body)
    return ts


def _evaluate_corc_round_ind(
    cfg: dict[str, Any],
    req_obj: dict[str, Any],
    timely_votes: list[dict[str, Any]],
    witness_pubs: dict[str, tuple[bytes, bytes]],
    *,
    late_votes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    _need(cfg.get("schema") == "ailee-40k-config-v1", "ERR_CORC_SCHEMA")
    roster, roots = cfg["roster"], cfg["roots"]
    budget, q, min_ind = int(cfg["budget"]), int(cfg["q"]), int(cfg["min_independent_votes"])
    n = len(roster)
    eligible = [r["id"] for r in roots if r["eligible"] and r["id"] not in cfg["prior_roots"]]

    max_c, max_loss = -1, -1
    for k in range(budget + 1):
        for comb in itertools.combinations(eligible, k):
            hit = set(cfg["prior_roots"]) | set(comb)
            comp = sum(1 for w in roster if any(x in hit for x in w["roots"]))
            off = sum(1 for w in roster if (not w["available"]) and not any(x in hit for x in w["roots"]))
            max_c = max(max_c, comp)
            max_loss = max(max_loss, comp + off)
    struct_ok = (
        max(max_c + 1, (n + max_c) // 2 + 1) <= q <= n - max_loss
        and all(not w["unknown_dependencies"] for w in roster)
    )

    cfg_sha = _sha256_hex(_raw_json(cfg))
    boundary = {
        "bitcoin_settlement": False,
        "external_execution_authorized": False,
        "physical_execution_attested": False,
        "production_witness_independence_verified": False,
        "vcp_authorized": False,
    }
    seen_wids: list[str] = []
    for v in timely_votes:
        wid = v["witness_id"]
        _need(wid not in seen_wids and any(w["id"] == wid and w["available"] for w in roster), "ERR_CORC_VOTER")
        ed_pub, pq_pub = witness_pubs[wid]
        vote_body = _raw_json({
            "boundary": boundary,
            "checkpoint_sha256": req_obj["checkpoint"],
            "config_sha256": cfg_sha,
            "epoch": cfg["epoch"],
            "expires_ms": cfg["expires_ms"],
            "operation": "QUALIFY_LOCAL_CHECKPOINT_EVIDENCE_ONLY",
            "origin": req_obj.get("origin", ORIGIN),
            "root_hash": req_obj["root_hash"],
            "round_budget_ms": req_obj["budget_ms"],
            "round_id": req_obj["round_id"],
            "scenario": req_obj["scenario"],
            "schema": "ailee-42c-round-hybrid-vote-v1",
            "tree_size": req_obj["tree_size"],
            "witness_id": wid,
        })
        pair_raw = [_hex(x) for x in v["pair"]]
        _need(
            _verify_cose_pair(
                pair_raw,
                ed_pub,
                pq_pub,
                vote_body,
                role_name="witness",
                epoch=int(cfg["epoch"]),
                kind="wire-round-vote-42c-v1",
                content_type="application/json",
            ),
            "ERR_SIGNATURE_INVALID",
            f"invalid round vote sig from {wid}",
        )
        seen_wids.append(wid)

    if late_votes:
        late_ids = {v["witness_id"] for v in late_votes}
        _need(set(seen_wids).isdisjoint(late_ids), "ERR_LATE_VOTE_FOLDED")

    voted_roster = [w for w in roster if w["id"] in seen_wids]
    blasts = [
        {w["id"] for w in voted_roster if r["id"] in w["roots"]}
        for r in roots
        if r["eligible"] or r["id"] in cfg["prior_roots"]
    ]
    best_mis = 0
    for r_k in range(len(voted_roster) + 1):
        for comb in itertools.combinations(voted_roster, r_k):
            ids = [w["id"] for w in comb]
            if not any(a in b_set and b in b_set for b_set in blasts for a, b in itertools.combinations(ids, 2)):
                best_mis = max(best_mis, r_k)

    verdict = "QUALIFIED_TRANSPARENT_EVIDENCE"
    if not struct_ok:
        verdict = "HOLD_STRUCTURAL_THRESHOLD"
    elif len(seen_wids) < q:
        verdict = "HOLD_INSUFFICIENT_DISTINCT_VOTES"
    elif best_mis < min_ind:
        verdict = "HOLD_INSUFFICIENT_DIVERSE_VOTES"

    return {
        "structurally_eligible": struct_ok,
        "valid_votes": len(seen_wids),
        "eligible_independent_roots": best_mis,
        "verdict": verdict,
        "qualified": verdict == "QUALIFIED_TRANSPARENT_EVIDENCE",
    }


def _analyze_manifests_ind(
    *,
    expected_roles: dict[str, dict[str, Any]],
    manifests: list[dict[str, Any]],
    expected_epoch: int,
    observed_rounds: list[dict[str, Any]] | None = None,
    observed_endpoint_prefixes: dict[str, str] | None = None,
) -> dict[str, Any]:
    warnings: list[dict[str, Any]] = []
    verified: dict[str, dict[str, Any]] = {}
    seen_roles: set[str] = set()

    for m in manifests:
        rid = m.get("role_id")
        if rid not in expected_roles or rid in seen_roles:
            warnings.append({"code": "MISSING_OR_INVALID_MANIFEST", "role_id": rid})
            continue
        seen_roles.add(rid)
        role_ent = expected_roles[rid]
        sig_fmt = m.get("sig_format", "ailee_cose")
        exp_fmt = role_ent.get("sig_format", "ailee_cose")
        ok = False
        obj: dict[str, Any] = {}
        try:
            ed_p = _hex(role_ent["ed_raw_hex"], 32)
            pq_p = _hex(role_ent["pq_raw_hex"], 1952)
            cb = _hex(m["payload_cbor_hex"])
            obj = _cbor_dec(cb, allow_tag18=False)
            if sig_fmt == "vcp_hybrid_bundle" and exp_fmt == "vcp_hybrid_bundle":
                ok = _verify_vcp_bundle(
                    m.get("vcp_bundle") or {},
                    cb,
                    ed_p,
                    pq_p,
                    int(expected_epoch),
                    signer_key_id=role_ent.get("signer_key_id"),
                )
            elif sig_fmt == "ailee_cose" and exp_fmt == "ailee_cose":
                pair = [_hex(x) for x in m.get("pair_hex", [])]
                ok = _verify_cose_pair(pair, ed_p, pq_p, cb, role_name="issuer", epoch=int(expected_epoch), kind="ailee-42e-manifest-v1")
        except (AuditError, ValueError, KeyError, TypeError):
            ok = False
            obj = {}

        if (
            not ok
            or obj.get("role_id") != rid
            or obj.get("epoch") != int(expected_epoch)
            or obj.get("ed25519_pub_hex") != role_ent["ed_raw_hex"]
            or obj.get("mldsa65_pub_hex") != role_ent["pq_raw_hex"]
        ):
            warnings.append({"code": "MISSING_OR_INVALID_MANIFEST", "role_id": rid})
            continue
        verified[rid] = obj

    for rid in sorted(expected_roles):
        if rid not in seen_roles:
            warnings.append({"code": "MISSING_OR_INVALID_MANIFEST", "role_id": rid})

    attr_map = (
        ("declared_operator_id", "SHARED_DECLARED_OPERATOR"),
        ("declared_provider", "SHARED_DECLARED_PROVIDER"),
        ("declared_asn", "SHARED_DECLARED_ASN"),
        ("declared_region", "SHARED_DECLARED_REGION"),
        ("declared_pki_ca", "SHARED_DECLARED_PKI_CA"),
        ("declared_trust_root", "SHARED_DECLARED_TRUST_ROOT"),
    )
    for field_name, wc in attr_map:
        buckets: dict[Any, list[str]] = {}
        for rid, o in sorted(verified.items()):
            buckets.setdefault(o[field_name], []).append(rid)
        for _val, rids in sorted(buckets.items(), key=lambda x: str(x[0])):
            if len(rids) > 1:
                warnings.append({"code": wc, "roles": sorted(rids)})

    wit_rids = [rid for rid in verified if rid.startswith("w") or verified[rid].get("role_kind") == "witness"]
    for field_name in ("declared_provider", "declared_asn", "declared_operator_id", "declared_trust_root"):
        vals: dict[Any, list[str]] = {}
        for wid in wit_rids:
            vals.setdefault(verified[wid][field_name], []).append(wid)
        if any(len(g) >= 2 for g in vals.values()):
            warnings.append({"code": "CORC_POTENTIAL_COLLECTIVE_CASCADE_WARNING"})

    timeout_pairs: dict[tuple[str, str], int] = {}
    for rnd in observed_rounds or []:
        late_or_err = sorted({
            a["witness_id"]
            for a in rnd.get("late_archive", {}).get("arrivals_telemetry", [])
            if (not a.get("timely")) or a.get("status", 200) != 200
        })
        for i in range(len(late_or_err)):
            for j in range(i + 1, len(late_or_err)):
                pair = (late_or_err[i], late_or_err[j])
                timeout_pairs[pair] = timeout_pairs.get(pair, 0) + 1
    if any(cnt >= 2 for cnt in timeout_pairs.values()):
        warnings.append({"code": "OBSERVED_CORRELATED_TIMEOUT_OVERLAP"})

    if observed_endpoint_prefixes:
        pfx_buckets: dict[str, list[str]] = {}
        for rid, pfx in sorted(observed_endpoint_prefixes.items()):
            pfx_buckets.setdefault(str(pfx), []).append(rid)
        if any(len(rids) > 1 for rids in pfx_buckets.values()):
            warnings.append({"code": "OBSERVED_SHARED_ENDPOINT_PREFIX"})

    return {
        "schema": "ailee-42e-dependency-report-v1",
        "warning_codes": sorted({w["code"] for w in warnings}),
        "overlap_status": "OVERLAP_WARNINGS_PRESENT" if warnings else "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED",
        "independence_proven": False,
    }


def _verify_pub_bundle_ind(pb: dict[str, Any], pc: dict[str, Any]) -> None:
    _need(pb.get("schema") == "ailee-42e-public-graph-v1", "ERR_SCHEMA")
    _need(pc.get("schema") == "ailee-42e-public-context-v1", "ERR_SCHEMA")
    if "reported_public_verdict" in pb:
        rv = pb["reported_public_verdict"]
        _need(rv.get("private_workload_verified") is False, "ERR_EPISTEMIC_VIOLATION")
        _need(rv.get("independence_proven") is False, "ERR_EPISTEMIC_VIOLATION")

    pub_ed = _hex(pc["graph_publisher"]["ed_raw_hex"], 32)
    pub_pq = _hex(pc["graph_publisher"]["pq_raw_hex"], 1952)
    tb = pc["public_trust_bundle"]
    ts_ed = _hex(tb["ts_role"]["ed_raw_hex"], 32)
    ts_pq = _hex(tb["ts_role"]["pq_raw_hex"], 1952)
    log_ed = _hex(tb["log_key"]["ed_raw_hex"], 32)
    witness_pubs = {
        w: (_hex(tb["witnesses"][w]["ed_raw_hex"], 32), _hex(tb["witnesses"][w]["pq_raw_hex"], 1952))
        for w in WITNESS_IDS
    }
    all_ed = [pub_ed, ts_ed, log_ed, *[witness_pubs[w][0] for w in WITNESS_IDS]]
    all_pq = [pub_pq, ts_pq, *[witness_pubs[w][1] for w in WITNESS_IDS]]
    _need(len(set(all_ed)) == len(all_ed) and len(set(all_pq)) == len(all_pq), "ERR_RAW_KEY_ROLE_COLLISION")

    vmap: dict[str, dict[str, Any]] = {}
    for v in pb["vertices"]:
        cb = _hex(v["payload_cbor_hex"])
        vo = _cbor_dec(cb, allow_tag18=False)
        _need(set(vo.keys()).isdisjoint(FORBIDDEN_PUBLIC_VERTEX_KEYS), "ERR_PUBLIC_LEAKAGE_DETECTED")
        _need(v["payload_obj"] == vo and vo.get("schema") == "ailee-42e-public-vertex-v1", "ERR_VERTEX_SCHEMA")
        _need(vo["coarse_window_seconds"] == int(pb["coarse_window_seconds"]), "ERR_WINDOW_SECONDS")
        _need(_verify_cose_pair([_hex(v["bare_ed_hex"]), _hex(v["bare_pq_hex"])], pub_ed, pub_pq, cb, role_name="issuer", epoch=int(vo["epoch"]), kind="ailee-42e-public-vertex-v1"), "ERR_SIGNATURE_INVALID")
        cm = vo["commitments"]
        _need(set(cm.keys()) == {"commit_grant_ref", "commit_io_pair", "commit_private_continuity_ref", "commit_workload_spec"}, "ERR_COMMITMENT_SHAPE")
        for hval in cm.values():
            _hex(hval, 32)
        _need(v["public_event_id"] == vo["public_event_id"] and v["public_event_id"] not in vmap, "ERR_VERTEX_ID_DUP")
        vmap[vo["public_event_id"]] = vo

    prev_batch_dig = "0" * 64
    seen_vertices: list[str] = []
    for b in pb["window_batches"]:
        bcb = _hex(b["payload_cbor_hex"])
        bo = _cbor_dec(bcb, allow_tag18=False)
        _need(set(bo.keys()).isdisjoint(FORBIDDEN_PUBLIC_VERTEX_KEYS), "ERR_PUBLIC_LEAKAGE_DETECTED")
        _need(bo.get("schema") == "ailee-42e-window-batch-v1" and b["payload_obj"] == bo, "ERR_BATCH_SCHEMA")
        _need(_verify_cose_pair([_hex(b["bare_ed_hex"]), _hex(b["bare_pq_hex"])], pub_ed, pub_pq, bcb, role_name="issuer", epoch=int(bo["epoch"]), kind="ailee-42e-window-batch-v1"), "ERR_SIGNATURE_INVALID")
        _need(bo["prev_window_batch_digest"] == prev_batch_dig, "ERR_BATCH_CHAIN_BROKEN")
        bdig = _sha256_hex(bcb)
        _need(bdig == b["batch_digest"], "ERR_BATCH_DIGEST_MISMATCH")

        vids = bo["vertex_ids"]
        _need(vids == sorted(vids, key=lambda x: bytes.fromhex(x)), "ERR_NON_LEXICOGRAPHIC_BATCH")
        _need(_mroot([_hex(vid, 32) for vid in vids]).hex() == bo["window_batch_root"], "ERR_BATCH_ROOT_MISMATCH")

        exp_counts = {"TERMINAL_HOLD": 0, "VERIFIED_EXECUTION_FAILURE": 0, "VERIFIED_SUCCESS": 0}
        for vid in vids:
            _need(vid in vmap and vmap[vid]["coarse_window_id"] == bo["coarse_window_id"], "ERR_BATCH_VERTEX_WINDOW")
            oc = vmap[vid]["outcome_class"]
            exp_counts[oc] = exp_counts.get(oc, 0) + 1
            seen_vertices.append(vid)
        _need(bo["outcome_counts"] == exp_counts, "ERR_BATCH_OUTCOME_COUNTS")

        ecb = _hex(b["edges_cbor_hex"])
        eo = _cbor_dec(ecb, allow_tag18=False, max_arr=256)
        _need(set(eo.keys()).isdisjoint(FORBIDDEN_PUBLIC_VERTEX_KEYS), "ERR_PUBLIC_LEAKAGE_DETECTED")
        _need(eo["batch_digest"] == bdig, "ERR_EDGES_BATCH_DIGEST")
        _need(_verify_cose_pair([_hex(x) for x in b["edges_pair_hex"]], pub_ed, pub_pq, ecb, role_name="issuer", epoch=int(bo["epoch"]), kind="ailee-42e-graph-edges-v1"), "ERR_SIGNATURE_INVALID")
        prev_batch_dig = bdig

    _need(set(seen_vertices) == set(vmap.keys()) and len(seen_vertices) == len(vmap), "ERR_ORPHAN_VERTEX")

    ts_entries = [_hex(x) for x in pb["public_ts_entries_hex"]]
    sidecar = pb["public_receipts_sidecar"]["entries"]
    expected_leaves: list[bytes] = []
    for v in pb["vertices"]:
        expected_leaves.extend([_hex(v["bare_ed_hex"]), _hex(v["bare_pq_hex"])])
    for b in pb["window_batches"]:
        expected_leaves.extend([_hex(b["bare_ed_hex"]), _hex(b["bare_pq_hex"])])
    _need(len(ts_entries) == len(expected_leaves), "ERR_TS_LEAF_COUNT")
    pub_root = _mroot(ts_entries)
    ts_idx = {_sha256_hex(entry): i for i, entry in enumerate(ts_entries)}
    for leaf_b in expected_leaves:
        eid = _sha256_hex(leaf_b)
        _need(eid in ts_idx and eid in sidecar, "ERR_MISSING_PUBLIC_RECEIPT")
        _verify_rfc9942_sidecar_ind(
            sidecar[eid],
            leaf_b,
            ts_ed,
            ts_pq,
            expected_root=pub_root,
            expected_size=len(ts_entries),
            expected_index=ts_idx[eid],
        )
        _need(sidecar[eid]["root_hash"] == pub_root.hex(), "ERR_STALE_RECEIPT_ROOT")

    old_cp_sz, old_cp_root = 0, _sha256(b"")
    for rnd in pb["public_witness_rounds"]:
        cp_info = rnd["checkpoint_info"]
        note = _parse_c2sp_note(_hex(cp_info["note_hex"]), log_ed)
        if old_cp_sz > 0 and note["size"] > old_cp_sz:
            proof_nodes = [base64.b64decode(x.encode("ascii"), validate=True) for x in cp_info["consistency_proof_b64"]]
            _verify_cons(old_cp_sz, note["size"], old_cp_root, note["root"], proof_nodes)
        old_cp_sz, old_cp_root = note["size"], note["root"]
        for wid, line in rnd["cosignatures"].items():
            _verify_cosig(line, note["body"], wid, witness_pubs[wid][0])
        fr = rnd["frozen_record"]
        corc = _evaluate_corc_round_ind(
            tb["configs"][rnd["topology"]],
            rnd["wire_req"],
            fr["timely_votes"],
            witness_pubs,
            late_votes=rnd.get("late_archive", {}).get("late_votes"),
        )
        _need(corc["verdict"] == fr["evaluation"]["verdict"], "ERR_WITNESS_VERDICT_MISMATCH")

    exp_role_pubs = {
        wid: {"ed_raw_hex": tb["witnesses"][wid]["ed_raw_hex"], "pq_raw_hex": tb["witnesses"][wid]["pq_raw_hex"], "sig_format": "ailee_cose"}
        for wid in WITNESS_IDS
    }
    exp_role_pubs["receipt_service"] = {"ed_raw_hex": tb["ts_role"]["ed_raw_hex"], "pq_raw_hex": tb["ts_role"]["pq_raw_hex"], "sig_format": "ailee_cose"}
    exp_role_pubs["node_issuer"] = {"ed_raw_hex": pc["issuer_pub"]["ed_raw_hex"], "pq_raw_hex": pc["issuer_pub"]["pq_raw_hex"], "sig_format": "ailee_cose"}
    exp_role_pubs["node_executor"] = {
        "ed_raw_hex": pc["executor_pub"]["ed_raw_hex"],
        "pq_raw_hex": pc["executor_pub"]["pq_raw_hex"],
        "sig_format": "vcp_hybrid_bundle",
        "signer_key_id": pc["executor_pub"].get("signer_key_id"),
    }
    for dep_case in pb.get("dependency_analyses", []):
        rep = dep_case["report"]
        _need(rep.get("independence_proven") is False, "ERR_EPISTEMIC_VIOLATION")
        derived = _analyze_manifests_ind(
            expected_roles=exp_role_pubs,
            manifests=dep_case["manifests"],
            expected_epoch=int(dep_case["epoch"]),
            observed_rounds=dep_case.get("observed_rounds", []),
            observed_endpoint_prefixes=dep_case.get("observed_endpoint_prefixes"),
        )
        _need(derived["warning_codes"] == rep["warning_codes"], "ERR_OVERLAP_STATUS")
        _need(derived["overlap_status"] == rep["overlap_status"], "ERR_OVERLAP_STATUS")


# --- Independent fixture evaluator ---

def evaluate_vector_independent(vec: dict[str, Any]) -> tuple[bool, str]:
    kind = vec["vector_kind"]
    try:
        if kind == "wire_frame":
            _validate_allowlist_ind(vec["allowlist"])
            framed = _hex(vec["frame_hex"])
            _need(len(framed) >= 4, "ERR_FRAME_HEADER_TRUNCATED")
            fl = struct.unpack(">I", framed[:4])[0]
            _need(fl > 0, "ERR_FRAME_EMPTY")
            _need(fl <= MAX_FRAME_BYTES and len(framed[4:]) == fl, "ERR_FRAME_TOO_LARGE")
            outer = _cbor_dec(framed[4:], allow_tag18=True)
            _need(type(outer) is dict and set(outer) == {"auth", "msg_type", "payload_cbor", "profile_id", "protocol_version", "wire_schema"}, "ERR_ENVELOPE_SHAPE")
            _need(outer["wire_schema"] == WIRE_SCHEMA, "ERR_WIRE_SCHEMA")
            ver = outer["protocol_version"]
            _need(ver in SUPPORTED_WIRE_VERSIONS, "ERR_VERSION_MISMATCH")
            if vec.get("expected_protocol_version") is not None:
                _need(ver == vec["expected_protocol_version"], "ERR_VERSION_MISMATCH")
            prof = outer["profile_id"]
            _need(prof in (PROFILE_AILEE_COSE, PROFILE_VCP_NATIVE), "ERR_PROFILE_MISMATCH")
            _need(type(outer["payload_cbor"]) is bytes, "ERR_PAYLOAD_TYPE")
            pay = _cbor_dec(outer["payload_cbor"], allow_tag18=False)
            _need(type(pay) is dict and _cbor_enc(pay) == outer["payload_cbor"], "ERR_PAYLOAD_SHAPE")
            _need(pay.get("protocol_version") == ver and pay.get("profile_id") == prof, "ERR_DOWNGRADE_OR_PROFILE_MISMATCH")
            _need(pay.get("msg_type") == outer["msg_type"], "ERR_MSG_TYPE_SPLICE")
            sender_id = pay.get("sender_node_id")
            if vec.get("peer_node_id") is not None:
                _need(sender_id == vec["peer_node_id"], "ERR_SENDER_NODE_ID_MISMATCH")
            if vec.get("expected_receiver_id") is not None:
                _need(pay.get("receiver_node_id") == vec["expected_receiver_id"], "ERR_RECEIVER_NODE_ID_MISMATCH")
            if vec.get("peer_spki_sha256"):
                _need(pay.get("sender_tls_spki_sha256") == vec["peer_spki_sha256"], "ERR_TLS_SPKI_BINDING_MISMATCH")
            ep = pay.get("epoch")
            _need(type(ep) is int and ep >= 1, "ERR_EPOCH_SHAPE")
            _need(ep >= int(vec.get("min_epoch", 1)), "ERR_STALE_EPOCH")
            _need(type(pay.get("nonce")) is str and len(pay["nonce"]) > 0, "ERR_NONCE_SHAPE")

            peer = next((e for e in _collect_allowlist_entries_ind(vec["allowlist"]) if e.get("node_id") == sender_id and e.get("tls_spki_sha256") == pay.get("sender_tls_spki_sha256")), None)
            _need(peer is not None, "ERR_PEER_NOT_ALLOWLISTED")
            auth = outer["auth"]
            if prof == PROFILE_AILEE_COSE:
                _need(type(auth) is dict and set(auth) == {"kind", "pair"} and auth["kind"] == "cose_pair_v1", "ERR_AUTH_SHAPE")
                _need(type(auth["pair"]) is list and len(auth["pair"]) == 2 and all(type(x) is bytes and len(x) > 0 for x in auth["pair"]), "ERR_HYBRID_PAIR_INCOMPLETE")
                k_str = _KIND_BY_MSG_AND_VER.get((ver, outer["msg_type"]), f"ailee-wire-{outer['msg_type'].lower()}-v1")
                ok = _verify_cose_pair(
                    auth["pair"],
                    _hex(peer["ed25519_pub_hex"], 32),
                    _hex(peer["mldsa65_pub_hex"], 1952),
                    outer["payload_cbor"],
                    role_name="issuer",
                    epoch=ep,
                    kind=k_str,
                )
            else:
                _need(type(auth) is dict and set(auth) == {"bundle", "kind"} and auth["kind"] == "vcp_hybrid_v1", "ERR_AUTH_SHAPE")
                ok = _verify_vcp_bundle(
                    auth["bundle"],
                    outer["payload_cbor"],
                    _hex(peer["ed25519_pub_hex"], 32),
                    _hex(peer["mldsa65_pub_hex"], 1952),
                    ep,
                    now=vec.get("now"),
                )
            _need(ok, "ERR_SIGNATURE_INVALID")
            return True, "OK"

        if kind == "allowlist_validate":
            _validate_allowlist_ind(vec["allowlist"])
            return True, "OK"

        if kind == "cose_pair_verify":
            ok = _verify_cose_pair(
                [_hex(x) for x in vec["pair_hex"]],
                _hex(vec["ed_pub_hex"], 32),
                _hex(vec["pq_pub_hex"], 1952),
                _hex(vec["payload_hex"]),
                role_name=vec.get("role_name", "issuer"),
                epoch=int(vec["epoch"]),
                kind=vec["kind"],
                content_type=vec.get("content_type", "application/cbor"),
                pq_ctx=_hex(vec.get("pq_context_hex", "")),
            )
            return (True, "OK") if ok else (False, "ERR_SIGNATURE_INVALID")

        if kind == "vcp_bundle_verify":
            ok = _verify_vcp_bundle(
                vec["bundle"],
                _hex(vec["payload_hex"]),
                _hex(vec["ed_pub_hex"], 32),
                _hex(vec["pq_pub_hex"], 1952),
                int(vec["epoch"]),
                now=vec.get("now"),
                pq_ctx=_hex(vec.get("pq_context_hex", VCP_CTX.hex())),
            )
            return (True, "OK") if ok else (False, "ERR_SIGNATURE_INVALID")

        if kind == "raw_keys_distinct":
            _assert_raw_keys_distinct_ind(vec["roles"])
            return True, "OK"

        if kind == "idempotency_keys":
            sk = _sha256_hex(b"ailee-42b-slot-v1\x00" + _cbor_enc([vec["issuer_node_id"], vec["executor_node_id"], int(vec["epoch"]), vec["nonce"]]))
            ik = _sha256_hex(b"ailee-42b-idem-v1\x00" + _cbor_enc([vec["issuer_node_id"], vec["executor_node_id"], vec["canonical_request_digest"], int(vec["epoch"]), vec["nonce"]]))
            _need(sk == vec["expected_slot_key"] and ik == vec["expected_idempotency_key"], "ERR_IDEMPOTENCY_TUPLE_MISMATCH")
            return True, "OK"

        if kind == "verbatim_receipt_match":
            _need(_sha256_hex(_hex(vec["first_receipt_hex"])) == _sha256_hex(_hex(vec["retry_receipt_hex"])) == vec["expected_sha256"], "ERR_RECEIPT_MISMATCH")
            return True, "OK"

        if kind == "idempotency_conflict_reject":
            rp = vec["reject_payload"]
            _need(type(rp) is dict, "ERR_REJECT_PAYLOAD_TYPE")
            _need(not (set(rp.keys()) - IDEMPOTENCY_CONFLICT_KEYS), "ERR_IDEMPOTENCY_CONFLICT_LEAKAGE")
            _need(set(rp.keys()) == IDEMPOTENCY_CONFLICT_KEYS, "ERR_IDEMPOTENCY_CONFLICT_SHAPE")
            _need(rp["authority_granted"] is False and rp["pre_auth"] is False and rp["error_code"] == "IDEMPOTENCY_CONFLICT", "ERR_REJECT_SHAPE")
            _hex(rp["slot_key"], 32)
            _hex(rp["idempotency_key"], 32)
            _hex(rp["sender_tls_spki_sha256"], 32)
            return True, "OK"

        if kind == "terminal_transition":
            cur = vec["current_state"]
            prop = vec["proposed_state"]
            if cur in ("VERIFIED_SUCCESS", "VERIFIED_EXECUTION_FAILURE", "TERMINAL_HOLD"):
                _need(prop == cur, "ERR_TERMINAL_STATE_IMMUTABLE")
                if vec.get("current_receipt_sha256") and vec.get("proposed_receipt_sha256"):
                    _need(vec["current_receipt_sha256"] == vec["proposed_receipt_sha256"], "ERR_TERMINAL_RECEIPT_MUTATED")
            return True, "OK"

        if kind == "five_axis_eval":
            _need(len(vec["axes"]) == 5 and all(bool(x) for x in vec["axes"]), "REJECT")
            return True, "ADMIT_QUALIFIED"

        if kind == "chain_walk_completeness":
            ts_entries = [_hex(x) for x in vec["ts_entries_hex"]]
            ts_set = set(ts_entries)
            rh = vec["retained_head"]
            iss_ed = _hex(vec["issuer_ed_hex"], 32)
            iss_pq = _hex(vec["issuer_pq_hex"], 1952)
            _need(len(vec["bare_records"]) == int(rh["expected_count"]) and int(rh["expected_count"]) > 0, "INCOMPLETE_HISTORY_HOLD")
            prev = "0" * 64
            walked = []
            for i, b in enumerate(vec["bare_records"], 1):
                _need(b.get("seq") == i and b.get("prev_event") == prev, "INCOMPLETE_HISTORY_HOLD")
                ed_b, pq_b = _hex(b["bare_ed_hex"]), _hex(b["bare_pq_hex"])
                p_dig = _cose_pair_digest(ed_b, pq_b)
                _need(p_dig == b.get("pair_digest"), "ERR_PAIR_DIGEST_MISMATCH")
                pay_b = _hex(b["payload_hex"]) if "payload_hex" in b else _raw_json(b["payload"])
                ep = int(b["payload"]["epoch"])
                _need(
                    _verify_cose_pair(
                        [ed_b, pq_b],
                        iss_ed,
                        iss_pq,
                        pay_b,
                        role_name="issuer",
                        epoch=ep,
                        kind=vec.get("kind", "ailee-42c-bare-continuity-v1"),
                        content_type=vec.get("content_type", "application/json"),
                    ),
                    "ERR_SIGNATURE_INVALID",
                )
                _need(ed_b in ts_set and pq_b in ts_set, "INCOMPLETE_HISTORY_HOLD")
                walked.append(p_dig)
                prev = p_dig
            _need(prev == rh["head_digest"], "INCOMPLETE_HISTORY_HOLD")
            if "entry_digests" in rh:
                _need(walked == rh["entry_digests"], "INCOMPLETE_HISTORY_HOLD")
            if vec.get("consistency_check"):
                cc = vec["consistency_check"]
                _verify_cons(
                    int(cc["old_size"]),
                    int(cc["new_size"]),
                    _hex(cc["old_root_hex"], 32),
                    _hex(cc["new_root_hex"], 32),
                    [base64.b64decode(x.encode("ascii"), validate=True) for x in cc["proof_b64"]],
                )
            return True, "OK"

        if kind == "c2sp_note":
            _parse_c2sp_note(_hex(vec["note_hex"]), _hex(vec["log_ed_hex"], 32))
            return True, "OK"

        if kind == "c2sp_cosig":
            _verify_cosig(vec["cosignature"], _hex(vec["checkpoint_body_hex"]), vec["witness_id"], _hex(vec["witness_ed_hex"], 32))
            return True, "OK"

        if kind == "corc_round":
            wpubs = {w: (_hex(p["ed_raw_hex"], 32), _hex(p["pq_raw_hex"], 1952)) for w, p in vec["witness_pubs"].items()}
            res = _evaluate_corc_round_ind(vec["config"], vec["req"], vec["timely_votes"], wpubs, late_votes=vec.get("late_votes"))
            _need(res["qualified"], res["verdict"])
            return True, res["verdict"]

        if kind == "c2sp_equivocation_fork":
            log_ed = _hex(vec["log_ed_hex"], 32)
            n1 = _parse_c2sp_note(_hex(vec["note_a_hex"]), log_ed)
            n2 = _parse_c2sp_note(_hex(vec["note_b_hex"]), log_ed)
            _need(not (n1["size"] == n2["size"] and n1["root"] != n2["root"]), "ERR_C2SP_EQUIVOCATION")
            return True, "OK"

        if kind == "opening_verify":
            pb, pc, op = vec["public_bundle"], vec["public_context"], vec["opening"]
            _verify_pub_bundle_ind(pb, pc)
            vmap = {v["public_event_id"]: v["payload_obj"] for v in pb["vertices"]}
            vid = op["public_event_id"]
            _need(vid in vmap, "ERR_UNKNOWN_VERTEX")
            vo = vmap[vid]
            cm = vo["commitments"]
            v_id_calc = _sha256_hex(VERTEX_DOMAIN + _hex(op["vertex_salt_hex"], 32) + _cbor_enc([cm["commit_grant_ref"], cm["commit_workload_spec"], cm["commit_io_pair"]]))
            _need(v_id_calc == vid, "ERR_OPENING_COMMITMENT_MISMATCH")
            tags = {"grant_ref": ("commit_grant_ref", "grant_ref"), "workload_spec": ("commit_workload_spec", "workload_spec"), "io_pair": ("commit_io_pair", "io_pair"), "continuity_ref": ("commit_private_continuity_ref", "continuity_ref")}
            if op["schema"] == "ailee-42e-selective-opening-v1":
                _need(op["all_commitments"] == cm, "ERR_OPENING_COMMITMENT_MISMATCH")
                _need(type(op.get("revealed_fields")) is dict and len(op["revealed_fields"]) >= 1, "ERR_EMPTY_OPENING")
                for fk, rec in op["revealed_fields"].items():
                    _need(fk in tags, "ERR_UNKNOWN_OPENING_FIELD")
                    ck, ft = tags[fk]
                    c_calc = _sha256_hex(COMMIT_DOMAIN + ft.encode() + _hex(rec["salt_hex"], 32) + _cbor_enc(rec["value"]))
                    _need(c_calc == cm[ck], "ERR_OPENING_COMMITMENT_MISMATCH")
            else:
                _need(op.get("schema") == "ailee-42e-authorized-opening-v1", "ERR_OPENING_SCHEMA")
                for fk, (ck, ft) in tags.items():
                    rec = op["fields"][fk]
                    c_calc = _sha256_hex(COMMIT_DOMAIN + ft.encode() + _hex(rec["salt_hex"], 32) + _cbor_enc(rec["value"]))
                    _need(c_calc == cm[ck], "ERR_OPENING_COMMITMENT_MISMATCH")
                prec = op["private_record"]
                _need(prec["outcome"] == vo["outcome_class"], "ERR_OUTCOME_CLASS_MISMATCH")
                dec = op["opt_in_decision"]
                dec_cbor = _hex(dec["payload_cbor_hex"])
                dec_obj = _cbor_dec(dec_cbor, allow_tag18=False)
                _need(dec_obj["publish_opt_in"] is True and dec_obj["public_graph_scope"] == PUBLIC_GRAPH_SCOPE and dec_obj["idempotency_key"] == prec["idempotency_key"], "ERR_OPT_IN_CONSENT_MISMATCH")
                pctx = vec.get("private_keys_ctx")
                if pctx is not None:
                    iss_ed, iss_pq = _hex(pctx["issuer"]["ed_raw_hex"], 32), _hex(pctx["issuer"]["pq_raw_hex"], 1952)
                    exe_ed, exe_pq = _hex(pctx["executor"]["ed_raw_hex"], 32), _hex(pctx["executor"]["pq_raw_hex"], 1952)
                    _need(iss_ed != exe_ed and iss_pq != exe_pq, "ERR_RAW_KEY_ROLE_COLLISION")
                    _need(_verify_cose_pair([_hex(x) for x in dec["pair_hex"]], iss_ed, iss_pq, dec_cbor, role_name="issuer", epoch=int(prec["epoch"]), kind="ailee-42e-optin-v1"), "ERR_OPT_IN_SIGNATURE_INVALID")
                    _need(int(prec["spawn_count"]) == 1, "ERR_SPAWN_COUNT")
                    if "grant_payload_cbor_hex" in prec and "receipt_payload_cbor_hex" in prec:
                        g_cb, r_cb, b_cb = _hex(prec["grant_payload_cbor_hex"]), _hex(prec["receipt_payload_cbor_hex"]), _hex(prec["private_bare_payload_cbor_hex"])
                        g_o, r_o, b_o = _cbor_dec(g_cb, allow_tag18=False), _cbor_dec(r_cb, allow_tag18=False), _cbor_dec(b_cb, allow_tag18=False)
                        _need(_verify_cose_pair([_hex(prec["grant_pair_ed_hex"]), _hex(prec["grant_pair_pq_hex"])], iss_ed, iss_pq, g_cb, role_name="issuer", epoch=int(prec["epoch"]), kind=prec.get("dispatch_kind", "ailee-42d-dispatch-v1")), "ERR_SIGNATURE_INVALID")
                        rb = json.loads(prec["receipt_bundle_json"]) if isinstance(prec.get("receipt_bundle_json"), str) else prec["receipt_bundle"]
                        _need(_verify_vcp_bundle(rb, r_cb, exe_ed, exe_pq, int(prec["epoch"])), "ERR_SIGNATURE_INVALID")
                        _need(_verify_cose_pair([_hex(prec["private_bare_ed_hex"]), _hex(prec["private_bare_pq_hex"])], iss_ed, iss_pq, b_cb, role_name="issuer", epoch=int(prec["epoch"]), kind=prec.get("bare_kind", "ailee-42d-bare-continuity-v1"), content_type="application/json"), "ERR_SIGNATURE_INVALID")
                        _need(g_o["slot_key"] == r_o["slot_key"] == prec["slot_key"] and g_o["idempotency_key"] == r_o["idempotency_key"] == prec["idempotency_key"] and g_o["canonical_request_digest"] == r_o["canonical_request_digest"] == b_o["canonical_request_digest"] and r_o["outcome"] == b_o["outcome"] == prec["outcome"], "ERR_SHARED_CONTEXT_BINDING")
            return True, "OK"

        if kind == "public_graph_verify":
            _verify_pub_bundle_ind(vec["public_bundle"], vec["public_context"])
            return True, "OK"

        if kind == "dependency_analyze":
            rep = _analyze_manifests_ind(
                expected_roles=vec["expected_roles"],
                manifests=vec["manifests"],
                expected_epoch=int(vec["epoch"]),
                observed_rounds=vec.get("observed_rounds"),
                observed_endpoint_prefixes=vec.get("observed_endpoint_prefixes"),
            )
            _need(rep["independence_proven"] is False, "ERR_EPISTEMIC_VIOLATION")
            for code in vec.get("expected_warning_codes", []):
                _need(code in rep["warning_codes"], f"missing expected warning {code}")
            if "expected_overlap_status" in vec:
                _need(rep["overlap_status"] == vec["expected_overlap_status"], "ERR_OVERLAP_STATUS")
            return True, rep["overlap_status"]

        if kind == "dependency_report_guard":
            _need(vec["report"].get("independence_proven") is False, "ERR_EPISTEMIC_VIOLATION")
            _need(vec["report"].get("overlap_status") in ("OVERLAP_WARNINGS_PRESENT", "NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED"), "ERR_DEPENDENCY_REPORT_STATUS")
            return True, "OK"

        raise AuditError("ERR_UNKNOWN_KIND", kind)
    except (AuditError, ValueError, InvalidSignature, KeyError, TypeError) as exc:
        return False, str(exc)


def verify_conformance_manifest(
    manifest: dict[str, Any],
    vectors_by_path: dict[str, bytes],
    *,
    disk_vector_paths: set[str] | None = None,
) -> dict[str, Any]:
    assert "ailee_interop" not in sys.modules, "independent_fixture_audit MUST NOT import ailee_interop"
    _need(manifest.get("schema") == "ailee-conformance-manifest-v1", "ERR_MANIFEST_SCHEMA")
    entries = manifest["fixtures"]
    _need(len(entries) >= 42, "ERR_INSUFFICIENT_FIXTURES")
    indexed_paths = {ent["path"] for ent in entries}
    if disk_vector_paths is not None:
        _need(disk_vector_paths == indexed_paths, "ERR_UNINDEXED_VECTOR_DRIFT", f"disk={sorted(disk_vector_paths ^ indexed_paths)}")

    layers = set()
    for ent in entries:
        _need(ent["path"] in vectors_by_path, "ERR_FIXTURE_SHA256", ent["path"])
        raw = vectors_by_path[ent["path"]]
        _need(_sha256_hex(raw) == ent["sha256"], "ERR_FIXTURE_SHA256", ent["id"])
        vec = json.loads(raw)
        ok, detail = evaluate_vector_independent(vec)
        _need(ok == bool(ent["expected_accept"]), "ERR_VERDICT_MISMATCH", f"{ent['id']}: got {ok} ({detail}), expected {ent['expected_accept']}")
        if not ok and "expected_error_substring" in ent:
            _need(ent["expected_error_substring"] in detail, "ERR_CODE_MISMATCH", f"{ent['id']}: {detail}")
        layers.add(ent["layer"])
    return {
        "schema": "ailee-conformance-independent-audit-v1",
        "fixture_count": len(entries),
        "all_fixtures_passed": True,
        "layers": sorted(layers),
        "sdk_imported": "ailee_interop" in sys.modules,
    }


def run_mutations(manifest: dict[str, Any], vectors_by_path: dict[str, bytes]) -> dict[str, Any]:
    """Apply 16 adversarial mutations across manifest, crypto, sidecars, CORC votes, and vector drift."""
    mutated_cases: list[tuple[str, Any]] = []
    base_disk = set(vectors_by_path.keys())

    def add_mut(name: str, fn) -> None:
        m_copy = copy.deepcopy(manifest)
        v_copy = dict(vectors_by_path)
        d_copy = set(base_disk)
        fn(m_copy, v_copy, d_copy)
        try:
            verify_conformance_manifest(m_copy, v_copy, disk_vector_paths=d_copy)
        except AuditError as exc:
            mutated_cases.append((name, exc.code))
            return
        raise AssertionError(f"Mutation {name} unexpectedly accepted by independent auditor!")

    def m01_manifest_hash_tamper(m, _v, _d):
        m["fixtures"][0]["sha256"] = "00" * 32

    def m02_flip_positive_expected(m, _v, _d):
        m["fixtures"][0]["expected_accept"] = False

    def m03_flip_negative_expected(m, _v, _d):
        m["fixtures"][1]["expected_accept"] = True

    def m04_corrupt_w01_sig(m, v, _d):
        obj = json.loads(v["vectors/w01_valid_node_hello.json"])
        fb = bytearray.fromhex(obj["frame_hex"])
        fb[-2] ^= 0xFF
        obj["frame_hex"] = fb.hex()
        raw = _raw_json(obj)
        v["vectors/w01_valid_node_hello.json"] = raw
        m["fixtures"][0]["sha256"] = _sha256_hex(raw)

    def m05_accept_oversized_frame(m, _v, _d):
        next(x for x in m["fixtures"] if x["id"] == "w02_oversized_frame_pre_auth")["expected_accept"] = True

    def m06_accept_cross_context(m, _v, _d):
        next(x for x in m["fixtures"] if x["id"] == "c04_cross_context_misuse")["expected_accept"] = True

    def m07_accept_leaking_conflict(m, _v, _d):
        next(x for x in m["fixtures"] if x["id"] == "i04_idempotency_conflict_leaking_extra_keys")["expected_accept"] = True

    def m08_accept_broken_5axis(m, _v, _d):
        next(x for x in m["fixtures"] if x["id"] == "t02_valid_receipt_witness_broken_binding")["expected_accept"] = True

    def m09_accept_omitted_hold(m, _v, _d):
        next(x for x in m["fixtures"] if x["id"] == "t03_valid_consistency_omitted_terminal_hold")["expected_accept"] = True

    def m10_accept_c2sp_ext(m, _v, _d):
        next(x for x in m["fixtures"] if x["id"] == "t04_validly_signed_c2sp_4line_extension")["expected_accept"] = True

    def m11_accept_tampered_salt(m, _v, _d):
        next(x for x in m["fixtures"] if x["id"] == "g03_tampered_one_byte_salt")["expected_accept"] = True

    def m12_accept_non_lex_batch(m, _v, _d):
        next(x for x in m["fixtures"] if x["id"] == "g06_wrong_chronological_window_batch_order")["expected_accept"] = True

    def m13_accept_independence_true(m, _v, _d):
        next(x for x in m["fixtures"] if x["id"] == "d03_mutated_report_claiming_independence_true")["expected_accept"] = True

    def m14_drop_fixture_count(m, _v, _d):
        m["fixtures"] = m["fixtures"][:10]

    def m15_tamper_public_sidecar_receipt(m, v, _d):
        path = "vectors/g02_valid_full_authorized_opening.json"
        obj = json.loads(v[path])
        entries = obj["public_bundle"]["public_receipts_sidecar"]["entries"]
        first_k = next(iter(entries))
        rc_b = bytearray.fromhex(entries[first_k]["ed_receipt_hex"])
        rc_b[-2] ^= 0xFF
        entries[first_k]["ed_receipt_hex"] = rc_b.hex()
        raw = _raw_json(obj)
        v[path] = raw
        next(x for x in m["fixtures"] if x["path"] == path)["sha256"] = _sha256_hex(raw)

    def m16_tamper_corc_vote_sig(m, v, _d):
        path = "vectors/g02_valid_full_authorized_opening.json"
        obj = json.loads(v[path])
        vote0 = obj["public_bundle"]["public_witness_rounds"][0]["frozen_record"]["timely_votes"][0]
        sb = bytearray.fromhex(vote0["pair"][0])
        sb[-2] ^= 0xFF
        vote0["pair"][0] = sb.hex()
        raw = _raw_json(obj)
        v[path] = raw
        next(x for x in m["fixtures"] if x["path"] == path)["sha256"] = _sha256_hex(raw)

    def m17_unindexed_vector_drift(_m, _v, d):
        d.add("vectors/unindexed_phantom.json")

    for name, fn in (
        ("m01_manifest_hash_tamper", m01_manifest_hash_tamper),
        ("m02_flip_positive_expected", m02_flip_positive_expected),
        ("m03_flip_negative_expected", m03_flip_negative_expected),
        ("m04_corrupt_w01_sig", m04_corrupt_w01_sig),
        ("m05_accept_oversized_frame", m05_accept_oversized_frame),
        ("m06_accept_cross_context", m06_accept_cross_context),
        ("m07_accept_leaking_conflict", m07_accept_leaking_conflict),
        ("m08_accept_broken_5axis", m08_accept_broken_5axis),
        ("m09_accept_omitted_hold", m09_accept_omitted_hold),
        ("m10_accept_c2sp_ext", m10_accept_c2sp_ext),
        ("m11_accept_tampered_salt", m11_accept_tampered_salt),
        ("m12_accept_non_lex_batch", m12_accept_non_lex_batch),
        ("m13_accept_independence_true", m13_accept_independence_true),
        ("m14_drop_fixture_count", m14_drop_fixture_count),
        ("m15_tamper_public_sidecar_receipt", m15_tamper_public_sidecar_receipt),
        ("m16_tamper_corc_vote_sig", m16_tamper_corc_vote_sig),
        ("m17_unindexed_vector_drift", m17_unindexed_vector_drift),
    ):
        add_mut(name, fn)

    return {
        "mutations_tested": len(mutated_cases),
        "mutations_rejected": len(mutated_cases),
        "all_mutations_rejected": True,
        "rejected": dict(mutated_cases),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Zero-SDK independent conformance auditor")
    ap.add_argument("--conformance-dir", default=str(Path(__file__).resolve().parent))
    ap.add_argument("--mutations", action="store_true")
    args = ap.parse_args()

    cdir = Path(args.conformance_dir).resolve()
    manifest = json.loads((cdir / "FIXTURES_MANIFEST.json").read_bytes())
    vectors_by_path = {
        ent["path"]: (cdir / ent["path"]).read_bytes()
        for ent in manifest["fixtures"]
    }
    disk_vector_paths = {
        f"vectors/{p.name}"
        for p in sorted((cdir / "vectors").glob("*.json"))
    }
    res = verify_conformance_manifest(manifest, vectors_by_path, disk_vector_paths=disk_vector_paths)
    if args.mutations:
        res["mutation_audit"] = run_mutations(manifest, vectors_by_path)
    sys.stdout.write(json.dumps(res, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
