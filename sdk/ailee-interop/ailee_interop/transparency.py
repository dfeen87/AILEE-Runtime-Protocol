"""Transparency (RFC 9162, RFC 9942), restricted C2SP witnessing, CORC D02+D14, and 5-axis verification."""
from __future__ import annotations

import base64
import itertools
import json
import re
import struct
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from ailee_interop.cbor import decode_cbor, encode_cbor
from ailee_interop.crypto import (
    ED25519_PUB_BYTES,
    ED_ALG,
    MLDSA65_PUB_BYTES,
    PQ_ALG,
    RoleKeyPair,
    cose_pair_digest_hex,
    decode_hex,
    raw_json,
    sha256_bytes,
    sha256_hex,
    sign_ailee_cose_pair,
    verify_ailee_cose_pair,
    verify_ailee_cose_single,
)

ORIGIN = "ailee.invalid/42c-log"
LOGNAME = ORIGIN
WITNESS_IDS = ("w0", "w1", "w2", "w3", "w4", "w5", "w6")
STRATA = (
    "ADMINISTRATOR",
    "SIGNING_SYSTEM",
    "KEY_STORE",
    "INFRASTRUCTURE",
    "RECOVERY_AUTHORITY",
    "POLICY_CONTROL",
    "CRYPTO_MATH",
)


def _split(n: int) -> int:
    k = 1 << (n.bit_length() - 1)
    return k if k < n else k >> 1


def merkle_leaf(entry: bytes) -> bytes:
    """RFC 9162 leaf hash: SHA-256(0x00 || entry)."""
    return sha256_bytes(b"\x00" + entry)


def merkle_parent(left: bytes, right: bytes) -> bytes:
    """RFC 9162 interior node hash: SHA-256(0x01 || left || right)."""
    return sha256_bytes(b"\x01" + left + right)


def merkle_root(entries: list[bytes]) -> bytes:
    """Compute RFC 9162 Merkle tree hash over entry byte strings."""
    if not entries:
        return sha256_bytes(b"")
    if len(entries) == 1:
        return merkle_leaf(entries[0])
    k = _split(len(entries))
    return merkle_parent(merkle_root(entries[:k]), merkle_root(entries[k:]))


def merkle_inclusion_proof(entries: list[bytes], index: int) -> list[bytes]:
    """Compute RFC 9162 Merkle audit path for entry at index."""
    if not (0 <= index < len(entries)):
        raise ValueError("inclusion index out of bounds")
    if len(entries) == 1:
        return []
    k = _split(len(entries))
    if index < k:
        return [*merkle_inclusion_proof(entries[:k], index), merkle_root(entries[k:])]
    return [*merkle_inclusion_proof(entries[k:], index - k), merkle_root(entries[:k])]


def verify_merkle_inclusion(entry: bytes, n: int, idx: int, path: list[bytes]) -> bytes:
    """Reconstruct and return RFC 9162 Merkle root from entry, tree size, index, and proof path."""
    if not (1 <= n <= 128 and 0 <= idx < n and isinstance(path, list)):
        raise ValueError("invalid RFC 9162 inclusion bounds")
    if n >= 2 and not path:
        raise ValueError("empty inclusion path forbidden for tree_size >= 2")
    if not all(type(x) is bytes and len(x) == 32 for x in path):
        raise ValueError("inclusion path elements must be 32-byte digests")
    j = 0

    def rec(sz: int, i: int) -> bytes:
        nonlocal j
        if sz == 1:
            return merkle_leaf(entry)
        k = _split(sz)
        if i < k:
            left = rec(k, i)
            if j >= len(path):
                raise ValueError("short inclusion path")
            right = path[j]
            j += 1
            return merkle_parent(left, right)
        right = rec(sz - k, i - k)
        if j >= len(path):
            raise ValueError("short inclusion path")
        left = path[j]
        j += 1
        return merkle_parent(left, right)

    root_bytes = rec(n, idx)
    if j != len(path):
        raise ValueError("extra inclusion path hash")
    return root_bytes


def merkle_consistency_proof(entries: list[bytes], m: int) -> list[bytes]:
    """Compute RFC 9162 consistency proof from tree size m to len(entries)."""
    n = len(entries)
    if not (1 <= m < n):
        raise ValueError("consistency requires 1 <= m < n")

    def sub(xs: list[bytes], old_m: int, complete: bool) -> list[bytes]:
        if old_m == len(xs):
            return [] if complete else [merkle_root(xs)]
        k = _split(len(xs))
        if old_m <= k:
            return [*sub(xs[:k], old_m, complete), merkle_root(xs[k:])]
        return [*sub(xs[k:], old_m - k, False), merkle_root(xs[:k])]

    return sub(entries, m, True)


def verify_merkle_consistency(
    m: int,
    n: int,
    old_root: bytes,
    new_root: bytes,
    path: list[bytes],
) -> bool:
    """Verify RFC 9162 append-only consistency proof between old_root(m) and new_root(n)."""
    if not (1 <= m < n <= 128 and len(path) > 0 and all(type(x) is bytes and len(x) == 32 for x in path)):
        raise ValueError("invalid RFC 9162 consistency shape")
    fn, sn = m - 1, n - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1
    j = 0
    if fn == 0:
        fr = sr = old_root
    else:
        fr = sr = path[0]
        j = 1
    while j < len(path):
        if sn == 0:
            raise ValueError("extra consistency hash")
        c = path[j]
        j += 1
        if (fn & 1) == 1 or fn == sn:
            fr = merkle_parent(c, fr)
            sr = merkle_parent(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = merkle_parent(sr, c)
        fn >>= 1
        sn >>= 1
    if sn != 0 or fr != old_root or sr != new_root:
        raise ValueError("RFC 9162 consistency proof root mismatch")
    return True


def make_scrapi_receipt(
    ts_kp: RoleKeyPair,
    log_entries: list[bytes],
    index: int,
    *,
    epoch: int = 1,
) -> dict[str, Any]:
    """Produce paired Ed25519 + ML-DSA-65 detached RFC 9942 inclusion receipts (nonempty profile n >= 2)."""
    if len(log_entries) < 2:
        raise ValueError("restricted nonempty proof profile requires tree_size >= 2")
    n = len(log_entries)
    root_bytes = merkle_root(log_entries)
    path = merkle_inclusion_proof(log_entries, index)
    uh = {396: {-1: [encode_cbor([n, index, path])]}}
    ctx_json = raw_json({
        "kind": "RFC9162_INCLUSION",
        "entry_sha256": sha256_hex(log_entries[index]),
        "root": root_bytes.hex(),
        "size": n,
        "index": index,
    })
    ed_rc, pq_rc = sign_ailee_cose_pair(
        ts_kp,
        root_bytes,
        epoch,
        "inclusion",
        role_name="transparency",
        content_type=None,
        extra_headers=[(395, 1), ("ailee-tree-size", n), ("ailee-leaf-index", index)],
        unprotected=uh,
        detached=True,
        detached_context_payload=ctx_json,
    )
    return {
        "ed_receipt": ed_rc,
        "pq_receipt": pq_rc,
        "root_hash": root_bytes.hex(),
        "tree_size": n,
        "index": index,
    }


def wrap_header_394(bare_entry: bytes, ed_receipt: bytes) -> bytes:
    """Attach RFC 9942 receipt in unprotected header 394 on a copy while preserving bare COSE fields verbatim."""
    t = decode_cbor(bare_entry, allow_tag18=True)
    if type(t) is not tuple or t[0] != 18 or type(t[1]) is not list or len(t[1]) != 4:
        raise ValueError("expected tagged COSE_Sign1 bare entry")
    ph, uh, payload, sig = t[1]
    if uh != {}:
        raise ValueError("bare registration entry must have empty unprotected headers")
    return encode_cbor((18, [ph, {394: [ed_receipt]}, payload, sig]))


def verify_rfc9942_inclusion_receipt(
    receipt_bytes: bytes,
    bare_entry: bytes,
    ts_ed_pub: bytes,
    ts_pq_pub: bytes,
    *,
    expected_root: bytes,
    expected_size: int,
    expected_index: int,
    expected_alg: int,
    receipt_epoch: int = 1,
) -> dict[str, Any]:
    """Verify a detached RFC 9942 inclusion receipt and its RFC 9162 path against expected_root."""
    t = decode_cbor(receipt_bytes, allow_tag18=True)
    if type(t) is not tuple or t[0] != 18 or type(t[1]) is not list or len(t[1]) != 4:
        raise ValueError("receipt must be tagged COSE_Sign1")
    ph, uh, payload, sig = t[1]
    if payload is not None:
        raise ValueError("detached RFC 9942 receipt payload must be null")
    if type(uh) is not dict or set(uh.keys()) != {396} or type(uh[396]) is not dict or set(uh[396].keys()) != {-1}:
        raise ValueError("receipt missing RFC 9942 VDP header 396")
    vdp_list = uh[396][-1]
    if type(vdp_list) is not list or len(vdp_list) != 1 or type(vdp_list[0]) is not bytes:
        raise ValueError("invalid RFC 9942 VDP entry")
    proof_obj = decode_cbor(vdp_list[0], allow_tag18=False)
    if type(proof_obj) is not list or len(proof_obj) != 3:
        raise ValueError("invalid inclusion proof payload")
    p_n, p_idx, p_path = proof_obj
    if p_n != expected_size or p_idx != expected_index:
        raise ValueError("receipt tree_size or leaf_index mismatch")
    reconstructed = verify_merkle_inclusion(bare_entry, p_n, p_idx, p_path)
    if reconstructed != expected_root:
        raise ValueError("Merkle inclusion root mismatch")

    ctx_json = raw_json({
        "kind": "RFC9162_INCLUSION",
        "entry_sha256": sha256_hex(bare_entry),
        "root": expected_root.hex(),
        "size": p_n,
        "index": p_idx,
    })
    res = verify_ailee_cose_single(
        receipt_bytes,
        ts_ed_pub,
        ts_pq_pub,
        role_name="transparency",
        epoch=receipt_epoch,
        kind="inclusion",
        content_type=None,
        extra_headers=[(395, 1), ("ailee-tree-size", p_n), ("ailee-leaf-index", p_idx)],
        detached=True,
        detached_payload=expected_root,
        detached_context_payload=ctx_json,
    )
    if res["alg"] != expected_alg:
        raise ValueError(f"receipt algorithm {res['alg']} != expected {expected_alg}")
    return {"tree_size": p_n, "index": p_idx, "root_hash": expected_root.hex()}


def verify_rfc9942_sidecar(
    sidecar_entry: dict[str, Any],
    bare_entry: bytes,
    ts_ed_pub: bytes,
    ts_pq_pub: bytes,
    *,
    expected_root: bytes | None = None,
    expected_size: int | None = None,
    expected_index: int | None = None,
) -> dict[str, Any]:
    """Verify header-394 copy invariance and both Ed25519 + ML-DSA-65 RFC 9942 receipts."""
    eid = sha256_hex(bare_entry)
    if sidecar_entry.get("entry_id") != eid:
        raise ValueError("sidecar entry_id mismatch")
    ed_hex = sidecar_entry.get("ed_receipt_hex") or sidecar_entry.get("receipt_hex")
    pq_hex = sidecar_entry.get("pq_receipt_hex")
    if not ed_hex or not pq_hex:
        raise ValueError("sidecar missing ed/pq receipt hex")
    ed_rc = decode_hex(ed_hex)
    pq_rc = decode_hex(pq_hex)
    wrapped = decode_hex(sidecar_entry["wrapped_394_hex"])

    tw = decode_cbor(wrapped, allow_tag18=True)
    tb = decode_cbor(bare_entry, allow_tag18=True)
    if type(tw) is not tuple or tw[0] != 18 or type(tb) is not tuple or tb[0] != 18:
        raise ValueError("wrapped and bare entries must be COSE_Sign1")
    if tb[1][1] != {}:
        raise ValueError("bare COSE entry corrupted: unprotected header not empty")
    if tw[1][0] != tb[1][0] or tw[1][2] != tb[1][2] or tw[1][3] != tb[1][3]:
        raise ValueError("header 394 wrapper mutated bare COSE fields")
    if tw[1][1] != {394: [ed_rc]}:
        raise ValueError("header 394 attachment mismatch")

    root_b = expected_root if expected_root is not None else decode_hex(sidecar_entry["root_hash"], expected_bytes=32)
    sz = expected_size if expected_size is not None else int(sidecar_entry["tree_size"])
    idx = expected_index if expected_index is not None else int(sidecar_entry["index"])

    verify_rfc9942_inclusion_receipt(
        ed_rc,
        bare_entry,
        ts_ed_pub,
        ts_pq_pub,
        expected_root=root_b,
        expected_size=sz,
        expected_index=idx,
        expected_alg=ED_ALG,
    )
    verify_rfc9942_inclusion_receipt(
        pq_rc,
        bare_entry,
        ts_ed_pub,
        ts_pq_pub,
        expected_root=root_b,
        expected_size=sz,
        expected_index=idx,
        expected_alg=PQ_ALG,
    )
    return {"entry_id": eid, "tree_size": sz, "index": idx, "root_hash": root_b.hex()}


def _b64_strict(s: str, expected_len: int | None = None) -> bytes:
    b = base64.b64decode(s.encode("ascii"), validate=True)
    if base64.b64encode(b).decode("ascii") != s:
        raise ValueError("noncanonical base64")
    if expected_len is not None and len(b) != expected_len:
        raise ValueError(f"base64 decoded length {len(b)} != {expected_len}")
    return b


def c2sp_key_id(name: str, key_type: int, raw_pub: bytes) -> bytes:
    """Compute C2SP 4-byte key ID: SHA-256(name || '\\n' || type_byte || raw_pub)[:4]."""
    return sha256_bytes(name.encode("utf-8") + b"\n" + bytes([key_type]) + raw_pub)[:4]


def signed_c2sp_checkpoint_note(
    size: int,
    root_bytes: bytes,
    log_ed_priv: ed25519.Ed25519PrivateKey,
    *,
    origin: str = ORIGIN,
    logname: str = LOGNAME,
) -> bytes:
    """Construct signed 3-line C2SP tlog-witness v1.1.0 checkpoint note."""
    if len(root_bytes) != 32:
        raise ValueError("checkpoint root must be 32 bytes")
    body = f"{origin}\n{int(size)}\n{base64.b64encode(root_bytes).decode('ascii')}\n".encode("utf-8")
    pub_raw = log_ed_priv.public_key().public_bytes_raw()
    kid = c2sp_key_id(logname, 1, pub_raw)
    sig = log_ed_priv.sign(body)
    line = f"— {logname} {base64.b64encode(kid + sig).decode('ascii')}\n".encode("utf-8")
    return body + b"\n" + line


def parse_c2sp_checkpoint_note(
    note_bytes: bytes,
    log_ed_pub: bytes,
    *,
    origin: str = ORIGIN,
    logname: str = LOGNAME,
) -> dict[str, Any]:
    """Parse and verify restricted 3-line C2SP checkpoint note; rejects extension lines (>= 4 lines)."""
    s = note_bytes.decode("utf-8", errors="strict")
    if re.search(r"[\x00-\x09\x0b-\x1f\x7f]", s) or not s.endswith("\n"):
        raise ValueError("ERR_C2SP_FRAMING: restricted LF encoding violated")
    pivot = s.rfind("\n\n")
    if pivot < 0:
        raise ValueError("ERR_C2SP_FRAMING: missing blank separator line")
    body_str = s[: pivot + 1]
    lines = body_str[:-1].split("\n")
    if len(lines) != 3:
        raise ValueError(
            f"ERR_C2SP_EXTENSION_REJECTED: restricted profile requires exact 3-line body, got {len(lines)}"
        )
    if lines[0] != origin:
        raise ValueError(f"ERR_C2SP_ORIGIN: unexpected origin {lines[0]}")
    if re.fullmatch(r"0|[1-9][0-9]*", lines[1]) is None:
        raise ValueError("ERR_C2SP_SIZE: noncanonical checkpoint size")
    sz = int(lines[1])
    if sz > 128:
        raise ValueError("ERR_C2SP_SIZE: checkpoint size exceeds bound")
    root_bytes = _b64_strict(lines[2], 32)
    body_bytes = body_str.encode("utf-8")
    if body_bytes != f"{origin}\n{sz}\n{lines[2]}\n".encode("utf-8"):
        raise ValueError("ERR_C2SP_FRAMING: noncanonical checkpoint body")

    sig_lines = s[pivot + 2 :].split("\n")[:-1]
    if not sig_lines:
        raise ValueError("ERR_C2SP_NO_SIG: missing log signature line")
    exp_kid = c2sp_key_id(logname, 1, log_ed_pub)
    verified = False
    for sl in sig_lines:
        m = re.fullmatch(r"— ([^+\s]+) ([A-Za-z0-9+/=]+)", sl)
        if m is None:
            raise ValueError("ERR_C2SP_SIG_LINE: malformed signature line")
        wire = _b64_strict(m.group(2))
        if m.group(1) == logname and len(wire) >= 4 and wire[:4] == exp_kid:
            if len(wire) != 68:
                raise ValueError("ERR_C2SP_SIG_LEN: Ed25519 signature must be 68 bytes with key_id")
            ed25519.Ed25519PublicKey.from_public_bytes(log_ed_pub).verify(wire[4:], body_bytes)
            verified = True
    if not verified:
        raise ValueError("ERR_C2SP_SIG_MISSING: no valid log signature found")
    return {
        "origin": origin,
        "size": sz,
        "root_bytes": root_bytes,
        "root_hex": root_bytes.hex(),
        "body": body_bytes,
        "body_sha256": sha256_hex(body_bytes),
    }


def cosign_c2sp_checkpoint(
    checkpoint_body: bytes,
    wid: str,
    witness_ed_priv: ed25519.Ed25519PrivateKey,
    *,
    timestamp_s: int | None = None,
) -> str:
    """Sign C2SP cosignature/v1 line for a verified checkpoint body."""
    ts = int(time.time()) if timestamp_s is None else int(timestamp_s)
    pub_raw = witness_ed_priv.public_key().public_bytes_raw()
    wname = f"ailee.invalid/witness/{wid}"
    kid = c2sp_key_id(wname, 4, pub_raw)
    msg = f"cosignature/v1\ntime {ts}\n".encode("utf-8") + checkpoint_body
    sig = witness_ed_priv.sign(msg)
    wire = kid + struct.pack(">Q", ts) + sig
    return f"— {wname} {base64.b64encode(wire).decode('ascii')}\n"


def verify_c2sp_cosignature(
    cosig_line: str,
    checkpoint_body: bytes,
    w_ed_pub: bytes,
    wid: str,
) -> int:
    """Verify restricted C2SP Ed25519 cosignature v1.0.1 line against checkpoint_body."""
    if re.search(r"[\x00-\x09\x0b-\x1f\x7f]", cosig_line) or not cosig_line.endswith("\n"):
        raise ValueError("ERR_C2SP_COSIG_LF: cosignature LF encoding violation")
    wname = f"ailee.invalid/witness/{wid}"
    m = re.fullmatch(r"— ([^+\s]+) ([A-Za-z0-9+/=]+)\n", cosig_line)
    if m is None or m.group(1) != wname:
        raise ValueError(f"ERR_C2SP_COSIG_SIGNER: signer mismatch for {wid}")
    wire = _b64_strict(m.group(2), 76)
    if wire[:4] != c2sp_key_id(wname, 4, w_ed_pub):
        raise ValueError(f"ERR_C2SP_COSIG_KID: key_id mismatch for {wid}")
    ts = struct.unpack(">Q", wire[4:12])[0]
    if ts > (1 << 63) - 1:
        raise ValueError("ERR_C2SP_COSIG_TS: timestamp overflow")
    preimage = f"cosignature/v1\ntime {ts}\n".encode("utf-8") + checkpoint_body
    ed25519.Ed25519PublicKey.from_public_bytes(w_ed_pub).verify(wire[12:], preimage)
    return ts


def verify_bare_continuity_chain(
    bare_records: list[dict[str, Any]],
    retained_head: dict[str, Any],
    issuer_ed_pub: bytes,
    issuer_pq_pub: bytes,
    *,
    kind: str = "ailee-42c-bare-continuity-v1",
    content_type: str = "application/json",
    ts_entries: list[bytes] | None = None,
) -> dict[str, Any]:
    """Walk prev_event from genesis through retained_head (head_digest, expected_count) and check TS coverage."""
    exp_count = int(retained_head["expected_count"])
    if len(bare_records) != exp_count or exp_count <= 0:
        raise ValueError("INCOMPLETE_HISTORY_HOLD: bare continuity count != retained expected_count")
    prev_ev = "0" * 64
    walked_digests: list[str] = []
    ts_set = set(ts_entries) if ts_entries is not None else None
    for idx, brec in enumerate(bare_records, start=1):
        if brec.get("seq") != idx or brec.get("prev_event") != prev_ev:
            raise ValueError(f"INCOMPLETE_HISTORY_HOLD: prev_event chain broken at seq={idx}")
        ed_b = decode_hex(brec["bare_ed_hex"])
        pq_b = decode_hex(brec["bare_pq_hex"])
        p_dig = cose_pair_digest_hex([ed_b, pq_b])
        if p_dig != brec.get("pair_digest"):
            raise ValueError(f"ERR_PAIR_DIGEST_MISMATCH at seq={idx}")
        payload_bytes = (
            decode_hex(brec["payload_hex"])
            if "payload_hex" in brec
            else raw_json(brec["payload"])
        )
        ep = int(brec["payload"]["epoch"])
        if not verify_ailee_cose_pair(
            [ed_b, pq_b],
            issuer_ed_pub,
            issuer_pq_pub,
            payload_bytes,
            role_name="issuer",
            epoch=ep,
            kind=kind,
            content_type=content_type,
            require_empty_uh=True,
        ):
            raise ValueError(f"ERR_SIGNATURE_INVALID: bare COSE signature invalid at seq={idx}")
        if ts_set is not None and (ed_b not in ts_set or pq_b not in ts_set):
            raise ValueError(f"INCOMPLETE_HISTORY_HOLD: persisted bare event seq={idx} omitted from TS log")
        walked_digests.append(p_dig)
        prev_ev = p_dig

    if walked_digests[-1] != retained_head["head_digest"]:
        raise ValueError("INCOMPLETE_HISTORY_HOLD: walked chain head != retained head_digest")
    if "entry_digests" in retained_head and walked_digests != retained_head["entry_digests"]:
        raise ValueError("INCOMPLETE_HISTORY_HOLD: walked digests != retained entry_digests")
    return {"count": len(walked_digests), "head_digest": walked_digests[-1]}


def evaluate_corc_round(
    cfg: dict[str, Any],
    req_obj: dict[str, Any],
    timely_votes: list[dict[str, Any]],
    witness_pubs: dict[str, tuple[bytes, bytes]],
    *,
    late_votes: list[dict[str, Any]] | None = None,
    origin: str = ORIGIN,
) -> dict[str, Any]:
    """Evaluate CORC D02+D14 structural threshold and exact blast-radius MIS diversity over timely votes."""
    if cfg.get("schema") != "ailee-40k-config-v1":
        raise ValueError("ERR_CORC_SCHEMA: invalid CORC config schema")
    roster = cfg["roster"]
    roots = cfg["roots"]
    budget = int(cfg["budget"])
    q = int(cfg["q"])
    min_ind = int(cfg["min_independent_votes"])
    n = len(roster)
    eligible = [r["id"] for r in roots if r["eligible"] and r["id"] not in cfg["prior_roots"]]

    max_c, max_loss = -1, -1
    for r_k in range(budget + 1):
        for comb in itertools.combinations(eligible, r_k):
            hit = set(cfg["prior_roots"]) | set(comb)
            comp = sum(1 for w in roster if any(x in hit for x in w["roots"]))
            off = sum(1 for w in roster if (not w["available"]) and not any(x in hit for x in w["roots"]))
            max_c = max(max_c, comp)
            max_loss = max(max_loss, comp + off)

    struct_ok = (
        max(max_c + 1, (n + max_c) // 2 + 1) <= q <= n - max_loss
        and all(not w["unknown_dependencies"] for w in roster)
    )

    cfg_sha = sha256_hex(raw_json(cfg))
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
        if wid in seen_wids or not any(w["id"] == wid and w["available"] for w in roster):
            raise ValueError(f"ERR_CORC_VOTER: duplicate or ineligible voter {wid}")
        ed_pub, pq_pub = witness_pubs[wid]
        vote_body = raw_json({
            "boundary": boundary,
            "checkpoint_sha256": req_obj["checkpoint"],
            "config_sha256": cfg_sha,
            "epoch": cfg["epoch"],
            "expires_ms": cfg["expires_ms"],
            "operation": "QUALIFY_LOCAL_CHECKPOINT_EVIDENCE_ONLY",
            "origin": req_obj.get("origin", origin),
            "root_hash": req_obj["root_hash"],
            "round_budget_ms": req_obj["budget_ms"],
            "round_id": req_obj["round_id"],
            "scenario": req_obj["scenario"],
            "schema": "ailee-42c-round-hybrid-vote-v1",
            "tree_size": req_obj["tree_size"],
            "witness_id": wid,
        })
        pair_raw = [decode_hex(x) for x in v["pair"]]
        if not verify_ailee_cose_pair(
            pair_raw,
            ed_pub,
            pq_pub,
            vote_body,
            role_name="witness",
            epoch=int(cfg["epoch"]),
            kind="wire-round-vote-42c-v1",
            content_type="application/json",
        ):
            raise ValueError(f"ERR_SIGNATURE_INVALID: invalid round vote from {wid}")
        seen_wids.append(wid)

    if late_votes:
        late_ids = {v["witness_id"] for v in late_votes}
        if not set(seen_wids).isdisjoint(late_ids):
            raise ValueError("ERR_LATE_VOTE_FOLDED: late vote leaked into frozen timely admission")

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


def evaluate_five_axes(
    *,
    ailee_native_cose_valid: bool,
    vcp_native_bundle_valid: bool,
    raw_key_roles_distinct: bool,
    shared_context_binding_valid: bool,
    transparency_and_witness_valid: bool,
) -> dict[str, Any]:
    """Fail-closed 5-axis admission gate (inclusion never overrides authorization/binding failures)."""
    vector = [
        bool(ailee_native_cose_valid),
        bool(vcp_native_bundle_valid),
        bool(raw_key_roles_distinct),
        bool(shared_context_binding_valid),
        bool(transparency_and_witness_valid),
    ]
    admitted = all(vector)
    return {
        "ailee_native_cose_valid": vector[0],
        "vcp_native_bundle_valid": vector[1],
        "raw_key_roles_distinct": vector[2],
        "shared_context_binding_valid": vector[3],
        "transparency_and_witness_valid": vector[4],
        "verdict_vector": vector,
        "admitted": admitted,
        "verdict": "ADMIT_QUALIFIED" if admitted else "REJECT",
    }
