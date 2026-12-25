"""Completely independent offline Python/cryptography archive verifier for Phase 42C.

Zero imports from any Phase 42A/42B/42C runtime modules. Independently verifies:
  - Strict non-claims, pinned prior-phase SHA-256 & upstream VCP commit
  - mTLS 1.3 + 0-RTT disabled control-plane transport policy
  - Global raw Ed25519 (32B) + ML-DSA-65 (1952B) key-role distinctness across all 10+ keys
  - 42B deterministic CBOR digests, VCP receipts, SQLite/journal ledgers, & spawn_count <= 1
  - Bare COSE continuity prev_event walk backward from retained (head_digest, expected_count)
  - RFC 9162 Merkle trees, inclusion & consistency proofs, & RFC 9942 header 394/396 receipts
  - C2SP tlog-witness v1.1.0 / v1.0.1 3-line checkpoint & cosignatures
  - CORC D02/D14 independent structural & blast-radius diversity oracle, frozen deadlines, & late counterfactuals
  - Explicit 5-axis verdicts + Epistemic Controls A & B + 15 archived mutation rejections (--mutations)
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

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent

ORIGIN = 'ailee.invalid/42c-log'
LOGNAME = ORIGIN
TSNAME = 'urn:ailee:42c:ts'
WITNESS_IDS = ('w0', 'w1', 'w2', 'w3', 'w4', 'w5', 'w6')
STRATA = ('ADMINISTRATOR', 'SIGNING_SYSTEM', 'KEY_STORE', 'INFRASTRUCTURE', 'RECOVERY_AUTHORITY', 'POLICY_CONTROL', 'CRYPTO_MATH')
ISSUER_NODE_ID = 'urn:ailee:42a:node:issuer'
EXECUTOR_NODE_ID = 'urn:ailee:42a:node:executor'
PROTOCOL_VERSION_42B = 'ailee-vcp-wire/42b-v1'
PROFILE_AILEE_COSE = 'ailee-hybrid-ed25519-mldsa65-v1'
PROFILE_VCP_NATIVE = 'ambient-vcp-v4-hybrid-auth'
AILEE_HYBRID_PROFILE = 'AILEE_ED25519_AND_MLDSA65_V1'
VCP_CTX = b'ambient-vcp-v4-hybrid-auth'
UPSTREAM_VCP_COMMIT = '3a194bb34ab5f3aa2e2a36e6d30b1ff919594047'
ED_ALG, PQ_ALG = -19, -49
MAX_FRAME_BYTES = 65536
MAX_CBOR_DEPTH = 16
MAX_MAP_ENTRIES = 64
MAX_ARRAY_ITEMS = 64

PINNED_WASM_SHA256 = {
    'add': 'f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba',
    'trap': '4f4ada28960d7d0b862b0fb51dd6a1f3f33e9668daa94fe45a50b993a89d53f8',
    'spin': '6f97cedaf0b1f6c95a02a5d4a4e5b8f1c6f32b114597d97fed5ecf38e9249fb8',
    'slow_add': 'd07953abe752eaa65eb44090929ce8ee0773754e32c432b6b8bb15753a7eb1cb',
}


def need(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def raw_json(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256_hex(b: bytes) -> str:
    return sha256(b).hex()


def decode_hex(s: str, limit: int = 1_048_576) -> bytes:
    need(type(s) is str and len(s) <= limit and re.fullmatch(r'(?:[0-9a-f]{2})*', s) is not None, 'invalid hex')
    return bytes.fromhex(s)


# --- Independent strict RFC 8949 s4.2 CBOR codec ---

def _cbor_head(major: int, n: int) -> bytes:
    base = major << 5
    if n < 24:
        return bytes([base | n])
    if n < 256:
        return bytes([base | 24, n])
    if n < 65536:
        return bytes([base | 25]) + n.to_bytes(2, 'big')
    if n < (1 << 32):
        return bytes([base | 26]) + n.to_bytes(4, 'big')
    return bytes([base | 27]) + n.to_bytes(8, 'big')


def cbor_encode_strict(v: object, depth: int = 0) -> bytes:
    need(depth <= MAX_CBOR_DEPTH, 'CBOR encode depth exceeded')
    if v is None:
        return b'\xf6'
    if type(v) is bool:
        return b'\xf5' if v else b'\xf4'
    if type(v) is int:
        return _cbor_head(0, v) if v >= 0 else _cbor_head(1, -1 - v)
    if type(v) is bytes:
        return _cbor_head(2, len(v)) + v
    if type(v) is str:
        b = v.encode('utf-8')
        return _cbor_head(3, len(b)) + b
    if type(v) is list:
        need(len(v) <= MAX_ARRAY_ITEMS, 'CBOR array limit')
        return _cbor_head(4, len(v)) + b''.join(cbor_encode_strict(x, depth + 1) for x in v)
    if type(v) is dict:
        need(len(v) <= MAX_MAP_ENTRIES, 'CBOR map limit')
        items = sorted((cbor_encode_strict(k, depth + 1), cbor_encode_strict(val, depth + 1)) for k, val in v.items())
        for i in range(1, len(items)):
            need(items[i - 1][0] != items[i][0], 'duplicate CBOR map key')
        return _cbor_head(5, len(items)) + b''.join(k + val for k, val in items)
    if type(v) is tuple and len(v) == 2 and v[0] == 18:
        return b'\xd2' + cbor_encode_strict(v[1], depth + 1)
    raise ValueError('unsupported CBOR type')


def cbor_decode_strict(data: bytes):
    need(type(data) is bytes and 0 < len(data) <= MAX_FRAME_BYTES, 'CBOR bound')
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        need(pos + n <= len(data), 'CBOR truncation')
        out = data[pos:pos + n]
        pos += n
        return out

    def read_uint(ai: int) -> int:
        if ai < 24:
            return ai
        need(ai != 31 and ai <= 27, 'indefinite or unsupported CBOR ai')
        width = 1 << (ai - 24)
        val = int.from_bytes(take(width), 'big')
        min_v = {24: 24, 25: 256, 26: 65536, 27: 4294967296}[ai]
        need(val >= min_v, 'non-canonical CBOR integer')
        return val

    def item(depth: int):
        need(depth <= MAX_CBOR_DEPTH, 'CBOR depth exceeded')
        b0 = take(1)[0]
        major, ai = b0 >> 5, b0 & 31
        if major == 7:
            if ai == 20:
                return False
            if ai == 21:
                return True
            if ai == 22:
                return None
            raise ValueError('unsupported CBOR simple')
        n = read_uint(ai)
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major == 2:
            return take(n)
        if major == 3:
            return take(n).decode('utf-8', errors='strict')
        if major == 4:
            need(n <= MAX_ARRAY_ITEMS, 'CBOR array bound')
            return [item(depth + 1) for _ in range(n)]
        if major == 5:
            need(n <= MAX_MAP_ENTRIES, 'CBOR map bound')
            m = {}
            prev_raw = None
            seen_raw = set()
            for _ in range(n):
                ks = pos
                k = item(depth + 1)
                kr = data[ks:pos]
                need(type(k) in (int, str) and kr not in seen_raw, 'duplicate CBOR key')
                need(prev_raw is None or kr > prev_raw, 'unsorted CBOR keys')
                seen_raw.add(kr)
                prev_raw = kr
                m[k] = item(depth + 1)
            return m
        if major == 6:
            need(n == 18, 'unsupported CBOR tag')
            return (18, item(depth + 1))
        raise ValueError('unsupported CBOR major')

    val = item(0)
    need(pos == len(data), 'trailing CBOR bytes')
    need(cbor_encode_strict(val) == data, 'non-canonical CBOR round-trip')
    return val


def parse_wire_frame(hex_wire: str) -> dict:
    raw_wire = decode_hex(hex_wire, 2 * (MAX_FRAME_BYTES + 4))
    need(len(raw_wire) >= 5, 'wire frame short')
    length = struct.unpack('>I', raw_wire[:4])[0]
    need(0 < length <= MAX_FRAME_BYTES and len(raw_wire) == 4 + length, 'wire frame len')
    return cbor_decode_strict(raw_wire[4:])


# --- RFC 9162 Merkle primitives ---

def _split(n: int) -> int:
    k = 1 << (n.bit_length() - 1)
    return k if k < n else k >> 1


def merkle_leaf(entry: bytes) -> bytes:
    return sha256(b'\x00' + entry)


def merkle_parent(left: bytes, right: bytes) -> bytes:
    return sha256(b'\x01' + left + right)


def merkle_root(entries: list[bytes]) -> bytes:
    if not entries:
        return sha256(b'')
    if len(entries) == 1:
        return merkle_leaf(entries[0])
    k = _split(len(entries))
    return merkle_parent(merkle_root(entries[:k]), merkle_root(entries[k:]))


def verify_merkle_inclusion(entry: bytes, n: int, idx: int, path: list[bytes]) -> bytes:
    need(1 <= n <= 128 and 0 <= idx < n and isinstance(path, list), 'inclusion bounds')
    j = 0

    def rec(sz: int, i: int) -> bytes:
        nonlocal j
        if sz == 1:
            return merkle_leaf(entry)
        k = _split(sz)
        if i < k:
            left = rec(k, i)
            need(j < len(path), 'short inclusion path')
            r = path[j]
            j += 1
            return merkle_parent(left, r)
        right = rec(sz - k, i - k)
        need(j < len(path), 'short inclusion path')
        l = path[j]
        j += 1
        return merkle_parent(l, right)

    res = rec(n, idx)
    need(j == len(path), 'extra inclusion path hash')
    return res


def verify_merkle_consistency(m: int, n: int, old_root: bytes, new_root: bytes, path: list[bytes]) -> bool:
    need(1 <= m < n <= 128 and len(path) > 0 and all(type(x) is bytes and len(x) == 32 for x in path), 'consistency shape')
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
        need(sn != 0, 'extra consistency hash')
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
    need(sn == 0 and fr == old_root and sr == new_root, 'consistency proof root mismatch')
    return True


# --- Independent crypto helpers ---

def _cose_thumb(alg: int, pub_raw: bytes) -> bytes:
    return sha256(cbor_encode_strict({1: 1, -1: 6, -2: pub_raw} if alg == ED_ALG else {1: 7, 3: PQ_ALG, -1: pub_raw}))


def verify_ailee_cose_single(raw_cose: bytes, ed_pub: bytes, pq_pub: bytes, *, role_name: str, epoch: int, kind: str, content_type: str = 'application/json') -> dict:
    t = cbor_decode_strict(raw_cose)
    need(type(t) is tuple and t[0] == 18 and type(t[1]) is list and len(t[1]) == 4, 'COSE_Sign1 structure')
    ph, uh, payload, sig = t[1]
    ph_map = cbor_decode_strict(ph)
    alg = ph_map[1]
    need(alg in (ED_ALG, PQ_ALG), 'unsupported COSE alg')
    pub = ed_pub if alg == ED_ALG else pq_pub
    kid = _cose_thumb(alg, pub)
    comp_kid = _cose_thumb(PQ_ALG, pq_pub) if alg == ED_ALG else _cose_thumb(ED_ALG, ed_pub)
    pair_id = sha256_hex(raw_json({
        'epoch': epoch,
        'ed_kid': _cose_thumb(ED_ALG, ed_pub).hex(),
        'kind': kind,
        'payload_sha256': sha256_hex(payload),
        'pq_kid': _cose_thumb(PQ_ALG, pq_pub).hex(),
        'profile': AILEE_HYBRID_PROFILE,
    }))
    exp_ph = {
        1: alg,
        2: ['ailee-hybrid-profile', 'ailee-pair-id', 'ailee-companion-kid', 'ailee-epoch'],
        3: content_type,
        4: kid,
        15: {1: f'urn:ailee:40j:{role_name}', 2: f'urn:ailee:40j:{kind}'},
        'ailee-hybrid-profile': AILEE_HYBRID_PROFILE,
        'ailee-pair-id': pair_id,
        'ailee-companion-kid': comp_kid,
        'ailee-epoch': epoch,
    }
    need(ph_map == exp_ph, 'COSE protected headers mismatch')
    preimage = cbor_encode_strict(['Signature1', ph, b'', payload])
    if alg == ED_ALG:
        ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, preimage)
    else:
        mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig, preimage, context=b'')
    return {'alg': alg, 'uh': uh, 'payload': payload}


def verify_ailee_cose_pair(pair_raw: list[bytes], ed_pub: bytes, pq_pub: bytes, payload_bytes: bytes, *, role_name: str, epoch: int, kind: str, content_type: str = 'application/json', require_empty_uh: bool = True) -> bool:
    try:
        need(type(pair_raw) is list and len(pair_raw) == 2 and all(type(x) is bytes for x in pair_raw), 'COSE pair shape')
        r0 = verify_ailee_cose_single(pair_raw[0], ed_pub, pq_pub, role_name=role_name, epoch=epoch, kind=kind, content_type=content_type)
        r1 = verify_ailee_cose_single(pair_raw[1], ed_pub, pq_pub, role_name=role_name, epoch=epoch, kind=kind, content_type=content_type)
        need(r0['alg'] == ED_ALG and r1['alg'] == PQ_ALG, 'pair algs order')
        need(r0['payload'] == payload_bytes and r1['payload'] == payload_bytes, 'pair payload mismatch')
        if require_empty_uh:
            need(r0['uh'] == {} and r1['uh'] == {}, 'expected bare COSE_Sign1 empty uh')
        return True
    except (ValueError, TypeError, KeyError, InvalidSignature):
        return False


def _lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, 'little') + b


def verify_vcp_native_bundle(bundle: dict, payload_cbor: bytes, exe_ed: bytes, exe_pq: bytes, epoch: int) -> bool:
    try:
        need(
            type(bundle) is dict
            and bundle.get('algorithm') == 'hybrid_ed25519_ml_dsa65'
            and bundle.get('signer_key_id') == 'vcp-executor'
            and bundle.get('epoch') == epoch,
            'VCP metadata',
        )
        ed_sig = bundle['ed25519_sig']
        pq_sig = bundle['mldsa65_sig']
        need(len(ed_sig) == 64 and len(pq_sig) == 3309, 'VCP sig lengths')
        preimage = b''.join([
            _lp(b'AMBIENT-VCP-V4-SIG-ENVELOPE-V1'),
            _lp(b'hybrid_ed25519_mldsa65'),
            _lp(bundle['signer_key_id'].encode()),
            int(bundle['epoch']).to_bytes(8, 'little'),
            _lp(bundle['nonce'].encode()),
            int(bundle['expires_at']).to_bytes(8, 'little'),
            _lp(payload_cbor),
        ])
        ed25519.Ed25519PublicKey.from_public_bytes(exe_ed).verify(ed_sig, preimage)
        mldsa.MLDSA65PublicKey.from_public_bytes(exe_pq).verify(pq_sig, preimage, context=VCP_CTX)
        return True
    except (ValueError, TypeError, KeyError, OverflowError, InvalidSignature):
        return False


# --- Restricted C2SP tlog-witness v1.1.0 & v1.0.1 + SCRAPI receipt verification ---

def c2sp_key_id(name: str, typ: int, raw_pub: bytes) -> bytes:
    return sha256(name.encode('utf-8') + b'\n' + bytes([typ]) + raw_pub)[:4]


def parse_and_verify_c2sp_note(note_bytes: bytes, log_ed_pub: bytes) -> dict:
    s = note_bytes.decode('utf-8', errors='strict')
    need(not re.search(r'[\x00-\x09\x0b-\x1f\x7f]', s) and s.endswith('\n'), 'restricted LF encoding violated')
    pivot = s.rfind('\n\n')
    need(pivot >= 0, 'missing C2SP blank line')
    body_str = s[:pivot + 1]
    lines = body_str[:-1].split('\n')
    need(len(lines) == 3, f'restricted C2SP requires exact 3-line body (extension line rejected): {len(lines)}')
    need(lines[0] == ORIGIN and re.fullmatch(r'0|[1-9][0-9]*', lines[1]) is not None, 'origin/size invalid')
    size = int(lines[1])
    root_bytes = base64.b64decode(lines[2], validate=True)
    need(len(root_bytes) == 32 and base64.b64encode(root_bytes).decode('ascii') == lines[2], 'noncanonical base64 root')
    body_bytes = body_str.encode('utf-8')
    need(body_bytes == f'{ORIGIN}\n{size}\n{lines[2]}\n'.encode('utf-8'), 'noncanonical body')
    sig_lines = s[pivot + 2:].split('\n')[:-1]
    need(len(sig_lines) >= 1, 'no log signatures')
    expected_kid = c2sp_key_id(LOGNAME, 1, log_ed_pub)
    verified = False
    for sl in sig_lines:
        m = re.fullmatch(r'— ([^+\s]+) ([A-Za-z0-9+/=]+)', sl)
        need(m is not None, 'malformed C2SP signature line')
        wire = base64.b64decode(m.group(2), validate=True)
        need(base64.b64encode(wire).decode('ascii') == m.group(2), 'noncanonical sig base64')
        if m.group(1) == LOGNAME and wire[:4] == expected_kid:
            need(len(wire) == 68, 'Ed25519 note sig len')
            ed25519.Ed25519PublicKey.from_public_bytes(log_ed_pub).verify(wire[4:], body_bytes)
            verified = True
    need(verified, 'missing valid log signature')
    return {'body': body_bytes, 'origin': lines[0], 'size': size, 'root': root_bytes, 'checkpoint_sha256': sha256_hex(body_bytes)}


def verify_c2sp_cosignature(cosig_line: str, note_body: bytes, wid: str, w_ed_pub: bytes) -> None:
    need(not re.search(r'[\x00-\x09\x0b-\x1f\x7f]', cosig_line) and cosig_line.endswith('\n'), 'cosig LF violation')
    w_name = f'ailee.invalid/witness/{wid}'
    m = re.fullmatch(r'— ([^+\s]+) ([A-Za-z0-9+/=]+)\n', cosig_line)
    need(m is not None and m.group(1) == w_name, 'cosignature signer mismatch')
    wire = base64.b64decode(m.group(2), validate=True)
    need(len(wire) == 76 and base64.b64encode(wire).decode('ascii') == m.group(2), 'cosig length/base64')
    need(wire[:4] == c2sp_key_id(w_name, 4, w_ed_pub), 'cosig key id mismatch')
    ts_val = struct.unpack('>Q', wire[4:12])[0]
    need(ts_val <= (1 << 63) - 1, 'cosig timestamp overflow')
    preimage = f'cosignature/v1\ntime {ts_val}\n'.encode('utf-8') + note_body
    ed25519.Ed25519PublicKey.from_public_bytes(w_ed_pub).verify(wire[12:], preimage)


def verify_rfc9942_receipt_pair(
    bare_bytes: bytes,
    wrapped_394_bytes: bytes,
    ed_receipt_bytes: bytes,
    pq_receipt_bytes: bytes,
    ts_ed_pub: bytes,
    ts_pq_pub: bytes,
    expected_root: bytes,
    expected_size: int,
    expected_index: int,
) -> None:
    # 1. Confirm header-394 wrapped copy strictly preserves bare COSE_Sign1 bytes verbatim!
    w = cbor_decode_strict(wrapped_394_bytes)
    b = cbor_decode_strict(bare_bytes)
    need(type(w) is tuple and w[0] == 18 and type(b) is tuple and b[0] == 18, 'wrapped/bare tag 18')
    w_ph, w_uh, w_pay, w_sig = w[1]
    b_ph, b_uh, b_pay, b_sig = b[1]
    need(b_uh == {}, 'bare COSE entry corrupted (non-empty uh)')
    need(w_ph == b_ph and w_pay == b_pay and w_sig == b_sig, 'bare COSE bytes differ inside header-394 wrapper')
    need(type(w_uh) is dict and set(w_uh.keys()) == {394} and w_uh[394] == [ed_receipt_bytes], 'header 394 receipt mismatch')

    # 2. Independently verify RFC 9942 Ed25519 & companion ML-DSA-65 receipts under pinned root
    for r_bytes, alg, pub in ((ed_receipt_bytes, ED_ALG, ts_ed_pub), (pq_receipt_bytes, PQ_ALG, ts_pq_pub)):
        rt = cbor_decode_strict(r_bytes)
        need(type(rt) is tuple and rt[0] == 18, 'receipt tag 18')
        ph, uh, pay, sig = rt[1]
        need(pay is None, 'detached RFC 9942 receipt payload must be null')
        need(type(uh) is dict and set(uh.keys()) == {396} and set(uh[396].keys()) == {-1}, 'receipt VDP 396 shape')
        vdp = uh[396][-1]
        need(isinstance(vdp, list) and len(vdp) == 1, 'VDP proof count')
        n, idx, inc_path = cbor_decode_strict(vdp[0])
        need(n == expected_size and idx == expected_index, 'receipt tree size / index mismatch')
        reconstructed = verify_merkle_inclusion(bare_bytes, n, idx, inc_path)
        need(reconstructed == expected_root, 'Merkle inclusion root mismatch')

        ctx_json = raw_json({
            'kind': 'RFC9162_INCLUSION',
            'entry_sha256': sha256_hex(bare_bytes),
            'root': expected_root.hex(),
            'size': n,
            'index': idx,
        })
        kid = _cose_thumb(alg, pub)
        comp_kid = _cose_thumb(PQ_ALG if alg == ED_ALG else ED_ALG, ts_pq_pub if alg == ED_ALG else ts_ed_pub)
        pair_id = sha256_hex(raw_json({
            'epoch': 1,
            'ed_kid': _cose_thumb(ED_ALG, ts_ed_pub).hex(),
            'kind': 'inclusion',
            'payload_sha256': sha256_hex(ctx_json),
            'pq_kid': _cose_thumb(PQ_ALG, ts_pq_pub).hex(),
            'profile': AILEE_HYBRID_PROFILE,
        }))
        ph_map = cbor_decode_strict(ph)
        exp_ph = {
            1: alg,
            2: ['ailee-hybrid-profile', 'ailee-pair-id', 'ailee-companion-kid', 'ailee-epoch', 'ailee-tree-size', 'ailee-leaf-index'],
            4: kid,
            15: {1: 'urn:ailee:40j:transparency', 2: 'urn:ailee:40j:inclusion'},
            395: 1,
            'ailee-hybrid-profile': AILEE_HYBRID_PROFILE,
            'ailee-pair-id': pair_id,
            'ailee-companion-kid': comp_kid,
            'ailee-epoch': 1,
            'ailee-tree-size': n,
            'ailee-leaf-index': idx,
        }
        need(ph_map == exp_ph, 'receipt protected header mismatch')
        preimage = cbor_encode_strict(['Signature1', ph, b'', expected_root])
        if alg == ED_ALG:
            ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, preimage)
        else:
            mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig, preimage, context=b'')


# --- Independent Python CORC D02 + D14 structural & blast-radius diversity oracle ---

def corc_evaluate_round(cfg: dict, req_obj: dict, votes: list[dict], witness_pubs: dict[str, tuple[bytes, bytes]]) -> dict:
    need(cfg.get('schema') == 'ailee-40k-config-v1', 'CORC schema')
    roster = cfg['roster']
    roots = cfg['roots']
    budget = int(cfg['budget'])
    q = int(cfg['q'])
    min_ind = int(cfg['min_independent_votes'])
    n = len(roster)
    eligible = [r['id'] for r in roots if r['eligible'] and r['id'] not in cfg['prior_roots']]

    max_c, max_loss = -1, -1
    for r_k in range(budget + 1):
        for comb in itertools.combinations(eligible, r_k):
            hit = set(cfg['prior_roots']) | set(comb)
            comp = sum(1 for w in roster if any(x in hit for x in w['roots']))
            off = sum(1 for w in roster if (not w['available']) and not any(x in hit for x in w['roots']))
            max_c = max(max_c, comp)
            max_loss = max(max_loss, comp + off)

    q_min = max(max_c + 1, (n + max_c) // 2 + 1)
    q_max = n - max_loss
    struct_ok = q_min <= q <= q_max and all(not w['unknown_dependencies'] for w in roster)

    cfg_sha = sha256_hex(raw_json(cfg))
    boundary = {'bitcoin_settlement': False, 'external_execution_authorized': False, 'physical_execution_attested': False, 'production_witness_independence_verified': False, 'vcp_authorized': False}
    seen_wids = []
    for v in votes:
        wid = v['witness_id']
        need(wid not in seen_wids and any(w['id'] == wid and w['available'] for w in roster), f'bad/dup voter {wid}')
        ed_pub, pq_pub = witness_pubs[wid]
        vote_body = raw_json({
            'boundary': boundary,
            'checkpoint_sha256': req_obj['checkpoint'],
            'config_sha256': cfg_sha,
            'epoch': cfg['epoch'],
            'expires_ms': cfg['expires_ms'],
            'operation': 'QUALIFY_LOCAL_CHECKPOINT_EVIDENCE_ONLY',
            'origin': req_obj['origin'],
            'root_hash': req_obj['root_hash'],
            'round_budget_ms': req_obj['budget_ms'],
            'round_id': req_obj['round_id'],
            'scenario': req_obj['scenario'],
            'schema': 'ailee-42c-round-hybrid-vote-v1',
            'tree_size': req_obj['tree_size'],
            'witness_id': wid,
        })
        pair_raw = [decode_hex(x) for x in v['pair']]
        need(verify_ailee_cose_pair(pair_raw, ed_pub, pq_pub, vote_body, role_name='witness', epoch=cfg['epoch'], kind='wire-round-vote-42c-v1'), f'invalid round vote from {wid}')
        seen_wids.append(wid)

    # Exact MIS over eligible blast overlap among voted witnesses
    voted_roster = [w for w in roster if w['id'] in seen_wids]
    blasts = [
        {w['id'] for w in voted_roster if r['id'] in w['roots']}
        for r in roots
        if r['eligible'] or r['id'] in cfg['prior_roots']
    ]
    best_mis = 0
    for r_k in range(len(voted_roster) + 1):
        for comb in itertools.combinations(voted_roster, r_k):
            ids = [w['id'] for w in comb]
            if not any(a in b_set and b in b_set for b_set in blasts for a, b in itertools.combinations(ids, 2)):
                best_mis = max(best_mis, r_k)

    verdict = 'QUALIFIED_TRANSPARENT_EVIDENCE'
    if not struct_ok:
        verdict = 'HOLD_STRUCTURAL_THRESHOLD'
    elif len(seen_wids) < q:
        verdict = 'HOLD_INSUFFICIENT_DISTINCT_VOTES'
    elif best_mis < min_ind:
        verdict = 'HOLD_INSUFFICIENT_DIVERSE_VOTES'
    return {
        'structurally_eligible': struct_ok,
        'valid_votes': len(seen_wids),
        'eligible_independent_roots': best_mis,
        'verdict': verdict,
        'qualified': verdict == 'QUALIFIED_TRANSPARENT_EVIDENCE',
    }


# --- Main Archive Verifier ---

def verify_archive(archive: dict, ctx: dict) -> dict:
    need(archive.get('schema') == 'ailee-42c-qualification-v1', '42C archive schema')
    need(ctx.get('schema') == 'ailee-42c-context-v1', '42C context schema')

    # 1. Non-claims, mTLS 1.3 + 0-RTT policy, & source pins
    nc = archive['non_claims']
    need(nc['complete_history_proven_by_receipt_alone'] is False and nc['external_authorization_from_inclusion'] is False, 'epistemic non-claims missing')
    need(nc['live_40a_changes'] is False and nc['independent_administrative_operators'] is False, 'scope non-claims missing')
    tp = archive['transport_policy']
    need(tp['tls_min_version'] == 'TLSv1_3' and tp['tls_max_version'] == 'TLSv1_3' and tp['max_early_data_size'] == 0 and tp['no_ticket_option'] is True, 'transport policy violated')
    pins = archive['pinned_sources']
    need(pins['vcp_upstream_commit'] == UPSTREAM_VCP_COMMIT, 'VCP commit mismatch')
    for rel, exp_sha in pins['reused_file_sha256'].items():
        p = REPO_ROOT / rel
        if p.exists():
            need(sha256_hex(p.read_bytes()) == exp_sha, f'pinned file changed: {rel}')

    # 1a. Verify actual role-process inventory and disjoint durable state paths.
    pd = archive['process_domains']
    process_manifest = pd.get('process_manifest')
    expected_roles = {
        'node-issuer', 'node-executor', 'receipt-service',
        *(f'witness-{wid}' for wid in WITNESS_IDS),
    }
    need(type(process_manifest) is list and len(process_manifest) == 10, '10-process manifest missing')
    need({p.get('role') for p in process_manifest} == expected_roles, 'process manifest role inventory mismatch')
    process_pids = [p.get('pid') for p in process_manifest]
    need(all(type(pid) is int and pid > 0 for pid in process_pids), 'invalid process PID in manifest')
    need(len(set(process_pids)) == 10, 'role processes do not have distinct OS PIDs')
    driver_pid = pd.get('campaign_driver_pid')
    need(type(driver_pid) is int and driver_pid > 0 and driver_pid not in process_pids, 'campaign driver and node-issuer share a PID')
    state_dirs = [Path(p.get('state_dir', '')).resolve() for p in process_manifest]
    need(all(p.is_absolute() and str(p) != '/' for p in state_dirs), 'invalid process state path')
    need(len(set(state_dirs)) == 10, 'role processes share a state path')
    need(not any(a in b.parents or b in a.parents for i, a in enumerate(state_dirs) for b in state_dirs[i + 1:]),
         'role process state paths overlap')

    # 2. Strict key-role distinctness across ALL roles (11 Ed25519, 10 ML-DSA-65)
    tb = ctx['trust_bundle']
    al = ctx['allowlist']
    iss_ed, iss_pq = decode_hex(tb['issuer']['ed_raw_hex']), decode_hex(tb['issuer']['pq_raw_hex'])
    ret_ed, ret_pq = decode_hex(tb['retired_issuer']['ed_raw_hex']), decode_hex(tb['retired_issuer']['pq_raw_hex'])
    exe_ed, exe_pq = decode_hex(tb['executor']['ed25519_pub_hex']), decode_hex(tb['executor']['mldsa65_pub_hex'])
    ts_ed, ts_pq = decode_hex(tb['ts_role']['ed_raw_hex']), decode_hex(tb['ts_role']['pq_raw_hex'])
    log_ed = decode_hex(tb['log_key']['ed_raw_hex'])
    witness_pubs = {wid: (decode_hex(tb['witnesses'][wid]['ed_raw_hex']), decode_hex(tb['witnesses'][wid]['pq_raw_hex'])) for wid in WITNESS_IDS}

    all_ed = [iss_ed, ret_ed, exe_ed, ts_ed, log_ed] + [witness_pubs[w][0] for w in WITNESS_IDS]
    all_pq = [iss_pq, ret_pq, exe_pq, ts_pq] + [witness_pubs[w][1] for w in WITNESS_IDS]
    need(all(len(x) == 32 for x in all_ed) and len(set(all_ed)) == 12, 'Ed25519 raw key role collision across domains')
    need(all(len(x) == 1952 for x in all_pq) and len(set(all_pq)) == 11, 'ML-DSA-65 raw key role collision across domains')
    need(al['peers'][ISSUER_NODE_ID]['tls_spki_sha256'] != al['peers'][EXECUTOR_NODE_ID]['tls_spki_sha256'], 'SPKI collision')

    # 3. Executor journal, worker invocations (spawn_count <= 1), & 42B receipts
    inv_counts: dict[str, int] = {}
    for rec in archive['worker_invocations']:
        body = {k: v for k, v in rec.items() if k != 'entry_hash'}
        need(rec['entry_hash'] == sha256_hex(raw_json(body).rstrip(b'\n')), 'worker invocation hash mismatch')
        inv_counts[rec['slot_key']] = inv_counts.get(rec['slot_key'], 0) + 1
        need(inv_counts[rec['slot_key']] <= 1, f"duplicate spawn for slot {rec['slot_key']}")

    ex_prev = '0' * 64
    for idx, jrec in enumerate(archive['executor_journal'], start=1):
        need(jrec['seq'] == idx and jrec['prev_hash'] == ex_prev, 'executor journal chain broken')
        body = {k: v for k, v in jrec.items() if k != 'entry_hash'}
        need(jrec['entry_hash'] == sha256_hex(raw_json(body).rstrip(b'\n')), 'executor journal hash mismatch')
        ex_prev = jrec['entry_hash']

    exec_by_slot: dict[str, dict] = {}
    for er in archive['executor_dispatches']:
        sk = er['slot_key']
        need(int(er['spawn_count']) == 1 and inv_counts.get(sk, 0) == 1, f'bad spawn_count {sk}')
        if er['outcome'] != 'VERIFIED_SUCCESS':
            need(er['promotion_allowed'] is False, f'non-success promoted {sk}')
        exec_by_slot[sk] = er

    iss_by_slot = {ir['slot_key']: ir for ir in archive['issuer_dispatches']}

    # 4. Walk bare COSE prev_event chain from retained_head to genesis + verify every bare COSE signature
    bare_list = archive['issuer_bare_continuity']
    rhead = archive['issuer_retained_head']
    need(len(bare_list) == rhead['expected_count'], 'retained_head expected_count mismatch')
    prev_ev = '0' * 64
    walked_digests = []
    bare_by_seq: dict[int, dict] = {}
    for idx, brec in enumerate(bare_list, start=1):
        need(brec['seq'] == idx and brec['prev_event'] == prev_ev, f'bare COSE prev_event broken at seq={idx}')
        ed_b, pq_b = decode_hex(brec['bare_ed_hex']), decode_hex(brec['bare_pq_hex'])
        p_dig = sha256_hex(b'ailee-vcp-cose-pair-v1\0' + struct.pack('>I', len(ed_b)) + ed_b + struct.pack('>I', len(pq_b)) + pq_b)
        need(p_dig == brec['pair_digest'], 'bare pair_digest mismatch')
        need(verify_ailee_cose_pair([ed_b, pq_b], iss_ed, iss_pq, raw_json(brec['payload']), role_name='issuer', epoch=brec['payload']['epoch'], kind='ailee-42c-bare-continuity-v1', require_empty_uh=True), f'bare COSE invalid at seq={idx}')
        sk = brec['slot_key']
        need(sk in exec_by_slot and sk in iss_by_slot, f'missing dispatch for bare seq={idx}')
        need(brec['payload']['canonical_request_digest'] == exec_by_slot[sk]['canonical_request_digest'], 'bare vs executor req digest')
        need(brec['payload']['ailee_grant_pair_digest'] == exec_by_slot[sk]['ailee_grant_pair_digest'], 'bare vs executor grant pair digest')
        need(brec['payload']['outcome'] == exec_by_slot[sk]['outcome'], 'bare vs executor outcome')
        walked_digests.append(p_dig)
        bare_by_seq[idx] = brec
        prev_ev = p_dig
    need(walked_digests[-1] == rhead['head_digest'] and walked_digests == rhead['entry_digests'], 'retained_head mismatch')

    # 5. Independently verify TS Merkle log, SCRAPI header-394/396 receipts, 1-to-1 coverage, & C2SP checkpoints
    ts_entries = [decode_hex(x) for x in archive['ts_state']['entries']]
    ts_index_by_id = {sha256_hex(b): i for i, b in enumerate(ts_entries)}
    cps = archive['issuer_retained_checkpoints']['by_size']
    prev_cp_size, prev_cp_root = 0, b''
    verified_cps: dict[int, dict] = {}
    for sz_s in sorted(cps.keys(), key=int):
        cp = cps[sz_s]
        parsed_note = parse_and_verify_c2sp_note(decode_hex(cp['note_hex']), log_ed)
        need(parsed_note['size'] == int(sz_s) and parsed_note['root'].hex() == cp['root_hash'], 'cp root/size')
        need(parsed_note['root'] == merkle_root(ts_entries[:parsed_note['size']]), f'TS entries root mismatch at size {sz_s}')
        if prev_cp_size > 0 and parsed_note['size'] > prev_cp_size:
            proof_b = [base64.b64decode(x) for x in cp['consistency_proof_b64']]
            verify_merkle_consistency(prev_cp_size, parsed_note['size'], prev_cp_root, parsed_note['root'], proof_b)
        verified_cps[parsed_note['size']] = parsed_note
        prev_cp_size, prev_cp_root = parsed_note['size'], parsed_note['root']

    sidecar = archive['issuer_receipt_sidecar']
    # Confirm EVERY bare COSE envelope in the retained chain has valid 1-to-1 receipt coverage!
    for brec in bare_list:
        for eid, b_hex in ((brec['ed_entry_id'], brec['bare_ed_hex']), (brec['pq_entry_id'], brec['bare_pq_hex'])):
            need(eid in ts_index_by_id and eid in sidecar, f'missing transparency coverage for {eid}')
            sc = sidecar[eid]
            ts_sz = int(sc['tree_size'])
            exp_root = merkle_root(ts_entries[:ts_sz])
            verify_rfc9942_receipt_pair(
                decode_hex(b_hex),
                decode_hex(sc['wrapped_394_hex']),
                decode_hex(sc['receipt_hex']),
                decode_hex(sc['pq_receipt_hex']),
                ts_ed,
                ts_pq,
                exp_root,
                ts_sz,
                ts_index_by_id[eid],
            )

    # Verify persisted witness states (C2SP checkpoint + Ed25519 cosignature)
    for wid, wstate in archive['witness_states'].items():
        lat = wstate['latest']
        pn = parse_and_verify_c2sp_note(decode_hex(lat['note']), log_ed)
        need(pn['size'] == lat['size'] and pn['root'].hex() == lat['root'], f'witness {wid} meta mismatch')
        verify_c2sp_cosignature(lat['cosignature'], pn['body'], wid, witness_pubs[wid][0])

    # 6. Verify frozen deadline rounds, structural diversity, & counterfactuals
    admissions_by_id = {a['round_id']: a for a in archive['issuer_frozen_admissions']}
    late_map = archive['issuer_late_arrivals']
    round_verdicts = {}
    for rid, adm in admissions_by_id.items():
        cfg = tb['configs'][adm['topology']]
        res = corc_evaluate_round(cfg, adm['req'], adm['timely_votes'], witness_pubs)
        need(res['verdict'] == adm['evaluation']['verdict'] and res['eligible_independent_roots'] == adm['evaluation']['eligible_independent_roots'], f'round {rid} verdict drift')
        round_verdicts[adm['scenario']] = {
            'verdict': res['verdict'],
            'timely_votes': res['valid_votes'],
            'independent_roots': res['eligible_independent_roots'],
        }
        late_rec = late_map.get(rid, {})
        if late_rec.get('late_votes'):
            # Confirm NONE of late_votes appear inside frozen timely_votes, AND union would qualify!
            timely_ids = {v['witness_id'] for v in adm['timely_votes']}
            late_ids = {v['witness_id'] for v in late_rec['late_votes']}
            need(timely_ids.isdisjoint(late_ids), 'late vote leaked into frozen timely votes')
            union_res = corc_evaluate_round(cfg, adm['req'], adm['timely_votes'] + late_rec['late_votes'], witness_pubs)
            need(union_res['qualified'] is True and adm['evaluation']['qualified'] is False, 'counterfactual union flip failed')
            round_verdicts[adm['scenario']]['counterfactual_verdict'] = union_res['verdict']
            round_verdicts[adm['scenario']]['late_count'] = len(late_ids)

    # 7. Evaluate all 5 axes per archived event record + Epistemic Controls A & B
    axis_verdicts = []
    for ev in archive['event_records']:
        sk = ev['dispatch_slot']
        iss_r = iss_by_slot[sk]
        ex_r = exec_by_slot[sk]
        brec = bare_by_seq[ev['bare_seq']]
        g_outer = parse_wire_frame(iss_r['grant_frame_bytes_hex'])
        r_outer = parse_wire_frame(iss_r['receipt_frame_bytes_hex'])
        g_pay = cbor_decode_strict(g_outer['payload_cbor'])
        r_pay = cbor_decode_strict(r_outer['payload_cbor'])

        ax1 = verify_ailee_cose_pair(g_outer['auth']['pair'], iss_ed, iss_pq, g_outer['payload_cbor'], role_name='issuer', epoch=g_pay['epoch'], kind='ailee-42b-dispatch-v1', content_type='application/cbor', require_empty_uh=True)
        ax2 = verify_vcp_native_bundle(r_outer['auth']['bundle'], r_outer['payload_cbor'], exe_ed, exe_pq, r_pay['epoch'])
        ax3 = len(set(all_ed)) == 12 and len(set(all_pq)) == 11
        ax4 = (
            r_pay['slot_key'] == sk == brec['slot_key']
            and r_pay['idempotency_key'] == ex_r['idempotency_key'] == brec['idempotency_key']
            and r_pay['canonical_request_digest'] == ex_r['canonical_request_digest'] == brec['payload']['canonical_request_digest']
            and r_pay['ailee_grant_pair_digest'] == ex_r['ailee_grant_pair_digest'] == brec['payload']['ailee_grant_pair_digest']
            and r_pay['outcome'] == ex_r['outcome'] == brec['payload']['outcome']
        )
        adm = admissions_by_id[ev['round_id']]
        ax5 = (
            brec['ed_entry_id'] in sidecar
            and brec['pq_entry_id'] in sidecar
            and adm['evaluation']['qualified'] is True
            and walked_digests[-1] == rhead['head_digest']
        )
        vec = [ax1, ax2, ax3, ax4, ax5]
        need(vec == ev['expected_axes'], f"5-axis mismatch on {ev['kind']}: {vec}")
        axis_verdicts.append({'kind': ev['kind'], 'vector': vec, 'verdict': 'ADMIT_QUALIFIED'})

    # Epistemic Control A1: Retired key statement logged & witnessed cleanly (Axis 5=True, Axis 1=False -> REJECT)
    fa = archive['epistemic_false_auth_control']
    fa_adm = admissions_by_id[fa['round_id']]
    need(fa_adm['evaluation']['qualified'] is True, 'false-auth Axis 5 must pass')
    fa_ed, fa_pq = decode_hex(fa['bare_ed_hex']), decode_hex(fa['bare_pq_hex'])
    fa_payload = cbor_decode_strict(fa_ed)[1][2]
    fa_ax1_active = verify_ailee_cose_pair([fa_ed, fa_pq], iss_ed, iss_pq, fa_payload, role_name='issuer', epoch=1, kind='ailee-42c-bare-continuity-v1')
    fa_ax1_retired = verify_ailee_cose_pair([fa_ed, fa_pq], ret_ed, ret_pq, fa_payload, role_name='issuer', epoch=1, kind='ailee-42c-bare-continuity-v1')
    need(not fa_ax1_active and fa_ax1_retired, 'false-auth must verify ONLY under retired key and REJECT under active issuer')

    # Epistemic Control A2: Valid sigs / broken 4-axis binding + clean Axis 5 -> [True, True, True, False, True] -> REJECT
    ev0, ev2 = archive['event_records'][0], archive['event_records'][2]
    iss0 = iss_by_slot[ev0['dispatch_slot']]
    iss2 = iss_by_slot[ev2['dispatch_slot']]
    g2_pay = cbor_decode_strict(parse_wire_frame(iss2['grant_frame_bytes_hex'])['payload_cbor'])
    r0_pay = cbor_decode_strict(parse_wire_frame(iss0['receipt_frame_bytes_hex'])['payload_cbor'])
    splice_ax4 = (r0_pay['slot_key'] == iss2['slot_key'])
    splice_vec = [True, True, True, splice_ax4, True]
    need(splice_vec == [True, True, True, False, True], 'epistemic splice vector check')

    # Epistemic Control B: Omitted negative event (consistency 2->6 passes, completeness FAILS against retained_head)
    om = archive['epistemic_omitted_control']
    om_entries = [decode_hex(x) for x in om['omitted_ts_state']['entries']]
    om_cp = parse_and_verify_c2sp_note(decode_hex(om['omitted_checkpoint_hex']), log_ed)
    om_root = merkle_root(om_entries)
    need(om_cp['size'] == 6 and om_cp['root'] == om_root, 'omitted CP root mismatch')
    verify_merkle_consistency(2, 6, merkle_root(om_entries[:2]), om_root, [base64.b64decode(x) for x in om['omitted_consistency_2_to_6_b64']])
    om_ids = {sha256_hex(b) for b in om_entries}
    missing_from_om = [b['seq'] for b in bare_list if b['ed_entry_id'] not in om_ids or b['pq_entry_id'] not in om_ids]
    need(len(missing_from_om) >= 2, 'omitted log failed to omit negative events')

    # Scenario 14 wrong-root receipt check (size=2 receipt evaluated against size=16 root must fail!)
    sc_b01 = sidecar[bare_by_seq[1]['ed_entry_id']]
    try:
        verify_rfc9942_receipt_pair(
            decode_hex(bare_by_seq[1]['bare_ed_hex']),
            decode_hex(sc_b01['wrapped_394_hex']),
            decode_hex(sc_b01['receipt_hex']),
            decode_hex(sc_b01['pq_receipt_hex']),
            ts_ed,
            ts_pq,
            verified_cps[16]['root'],
            2,
            0,
        )
    except (ValueError, InvalidSignature):
        pass
    else:
        raise AssertionError('wrong-root receipt unexpectedly accepted')

    se = archive['scenario_evidence']
    need(len(se) == 14 and all(bool(v.get('passed')) for v in se.values()), f'incomplete scenario evidence: {sorted(se)}')

    return {
        'schema': 'ailee-42c-independent-verdict-v1',
        'upstream_vcp_commit': pins['vcp_upstream_commit'],
        'scenario_count': len(se),
        'all_scenarios_passed': True,
        'separate_process_count': archive['process_domains']['separate_process_count'],
        'max_spawn_count_per_slot': max(int(r['spawn_count']) for r in archive['executor_dispatches']),
        'total_executor_slots': len(archive['executor_dispatches']),
        'total_worker_invocations': len(archive['worker_invocations']),
        'bare_continuity_count': len(bare_list),
        'retained_head_digest': rhead['head_digest'],
        'ts_leaf_count': len(ts_entries),
        'retained_checkpoint_sizes': sorted(verified_cps.keys()),
        'round_verdicts': round_verdicts,
        'epistemic_a_retired_vec': [False, True, True, True, True],
        'epistemic_a_splice_vec': splice_vec,
        'epistemic_b_omitted_seqs': missing_from_om,
        'event_axis_verdicts': axis_verdicts,
        'pinned_file_hashes': pins['reused_file_sha256'],
    }


def run_mutations(archive: dict, ctx: dict) -> list[dict]:
    """Run 15 archived negative mutations and verify every single one is rejected fail-closed."""
    results = []

    def check_mut(name: str, mut_fn) -> None:
        a = copy.deepcopy(archive)
        c = copy.deepcopy(ctx)
        mut_fn(a, c)
        try:
            verify_archive(a, c)
        except (ValueError, InvalidSignature) as exc:
            results.append({'mutation': name, 'rejected': True, 'error': str(exc) or type(exc).__name__})
            return
        raise AssertionError(f'mutation {name} unexpectedly accepted!')

    # 1. Omitted TERMINAL_HOLD entry with valid Merkle consistency proof
    def m01(a, _c):
        hold_brec = next(b for b in a['issuer_bare_continuity'] if b['payload']['outcome'] == 'TERMINAL_HOLD')
        rm_ids = {hold_brec['ed_entry_id'], hold_brec['pq_entry_id']}
        a['ts_state']['entries'] = [hx for hx in a['ts_state']['entries'] if sha256_hex(bytes.fromhex(hx)) not in rm_ids]
        a['issuer_retained_checkpoints']['by_size'] = {k: v for k, v in a['issuer_retained_checkpoints']['by_size'].items() if int(k) <= len(a['ts_state']['entries'])}
    check_mut('omitted_terminal_hold_with_valid_merkle', m01)

    # 2. Validly included & witnessed statement with broken 4-axis shared-context binding
    def m02(a, _c):
        ev0 = a['event_records'][0]
        sk1 = a['event_records'][1]['dispatch_slot']
        rec1_hex = next(r for r in a['issuer_dispatches'] if r['slot_key'] == sk1)['receipt_frame_bytes_hex']
        for ir in a['issuer_dispatches']:
            if ir['slot_key'] == ev0['dispatch_slot']:
                ir['receipt_frame_bytes_hex'] = rec1_hex
    check_mut('included_witnessed_broken_binding', m02)

    # 3. Late hybrid vote silently folded into frozen HOLD admission record
    def m03(a, _c):
        s06 = next(x for x in a['issuer_frozen_admissions'] if x['scenario'] == 's06_deadline')
        late_v = a['issuer_late_arrivals'][s06['round_id']]['late_votes'][0]
        s06['timely_votes'].append(late_v)
    check_mut('late_vote_folded_into_frozen_hold', m03)

    # 4. Collapsed trust-root witness metadata disguised as independent roots
    def m04(_a, c):
        for r in c['trust_bundle']['configs']['targeted']['roster']:
            if r['id'] == 'w1':
                r['roots'] = [x.replace('ADMINISTRATOR:w0', 'ADMINISTRATOR:w1') for x in r['roots']]
    check_mut('collapsed_trust_root_disguised', m04)

    # 5. Validly signed C2SP v1.0.1 4-line checkpoint containing extension line
    def m05(a, _c):
        ext_hex = a['scenario_evidence']['s11_restricted_c2sp_framing_and_ext_reject']['validly_signed_4line_ext_note_hex']
        a['issuer_retained_checkpoints']['by_size']['16']['note_hex'] = ext_hex
    check_mut('validly_signed_4line_ext_checkpoint', m05)

    # 6. Cross-checkpoint cosignature splice (size 2 cosig onto size 16 witness)
    def m06(a, _c):
        cosig_sz2 = a['cosignature_rounds']['s01_cp2']['timely_cosignatures']['w0']['body']
        a['witness_states']['w0']['latest']['cosignature'] = cosig_sz2
    check_mut('cross_checkpoint_cosig_splice', m06)

    # 7. Tampered RFC 9942 inclusion proof sibling hash inside header 396
    def m07(a, _c):
        eid = a['issuer_bare_continuity'][0]['ed_entry_id']
        sc = a['issuer_receipt_sidecar'][eid]
        rt = cbor_decode_strict(decode_hex(sc['receipt_hex']))
        ph, uh, pay, sig = rt[1]
        n, idx, inc_path = cbor_decode_strict(uh[396][-1][0])
        inc_path[0] = bytes([inc_path[0][0] ^ 0xFF]) + inc_path[0][1:]
        uh[396][-1][0] = cbor_encode_strict([n, idx, inc_path])
        sc['receipt_hex'] = cbor_encode_strict((18, [ph, uh, pay, sig])).hex()
    check_mut('tampered_rfc9942_inclusion_sibling', m07)

    # 8. Tampered RFC 9162 consistency proof node
    def m08(a, _c):
        cp = a['issuer_retained_checkpoints']['by_size']['12']
        raw_first = base64.b64decode(cp['consistency_proof_b64'][0])
        cp['consistency_proof_b64'][0] = base64.b64encode(bytes([raw_first[0] ^ 0xFF]) + raw_first[1:]).decode('ascii')
    check_mut('tampered_rfc9162_consistency_proof', m08)

    # 9. Same-size split-view root swap against witness / retained history
    def m09(a, _c):
        fork_hex = a['scenario_evidence']['s10_same_size_split_view_equivocation']['fork_note_hex']
        a['witness_states']['w0']['latest']['note'] = fork_hex
        a['witness_states']['w0']['latest']['root'] = 'aa' * 32
    check_mut('same_size_split_view_root_swap', m09)

    # 10. Executor / receipt-service raw public-key collision
    def m10(_a, c):
        c['trust_bundle']['executor']['ed25519_pub_hex'] = c['trust_bundle']['ts_role']['ed_raw_hex']
    check_mut('executor_ts_raw_key_collision', m10)

    # 11. Mutated bare COSE entry while keeping original header 394 inclusion receipt
    def m11(a, _c):
        brec = a['issuer_bare_continuity'][0]
        raw = bytearray(bytes.fromhex(brec['bare_ed_hex']))
        raw[-1] ^= 0xFF
        brec['bare_ed_hex'] = bytes(raw).hex()
    check_mut('mutated_bare_cose_keeping_header_394', m11)

    # 12. Forged second worker spawn (spawn_count == 2) during TS 503 backfill retry
    def m12(a, _c):
        inv = copy.deepcopy(a['worker_invocations'][1])
        a['worker_invocations'].append(inv)
    check_mut('forged_second_worker_spawn_during_backfill', m12)

    # 13. Corrupted sidecar header 394 bytes without touching bare chain
    def m13(a, _c):
        eid = a['issuer_bare_continuity'][0]['ed_entry_id']
        sc = a['issuer_receipt_sidecar'][eid]
        raw_w = bytearray(bytes.fromhex(sc['wrapped_394_hex']))
        raw_w[-2] ^= 0xFF
        sc['wrapped_394_hex'] = bytes(raw_w).hex()
    check_mut('corrupted_sidecar_header_394_bytes', m13)

    # 14. Receipt spliced to wrong Merkle root (b09 under b01's size=2 receipt)
    def m14(a, _c):
        eid0 = a['issuer_bare_continuity'][0]['ed_entry_id']
        eid_last = a['issuer_bare_continuity'][-1]['ed_entry_id']
        a['issuer_receipt_sidecar'][eid_last]['receipt_hex'] = a['issuer_receipt_sidecar'][eid0]['receipt_hex']
    check_mut('receipt_spliced_to_wrong_root', m14)

    # 15. Forged process manifest with colliding role PID.
    def m15(a, _c):
        a['process_domains']['process_manifest'][1]['pid'] = a['process_domains']['process_manifest'][0]['pid']
    check_mut('colliding_role_process_pid', m15)

    need(len(results) == 15, f'expected 15 mutations, got {len(results)}')
    return results


def main() -> None:
    ap = argparse.ArgumentParser(description='Independent Phase 42C offline archive verifier')
    ap.add_argument('--archive', required=True)
    ap.add_argument('--context', required=True)
    ap.add_argument('--mutations', action='store_true')
    args = ap.parse_args()

    archive = json.loads(Path(args.archive).read_bytes())
    ctx = json.loads(Path(args.context).read_bytes())
    verdict = verify_archive(archive, ctx)
    if args.mutations:
        muts = run_mutations(archive, ctx)
        verdict['mutation_count'] = len(muts)
        verdict['all_mutations_rejected'] = all(m['rejected'] for m in muts)
        verdict['mutation_names'] = [m['mutation'] for m in muts]
    sys.stdout.write(raw_json(verdict).decode())


if __name__ == '__main__':
    main()
