"""Completely independent offline Python/cryptography archive verifier for Phase 42B.

Zero imports from cbor42a.py, transport.py, protocol42b.py, executor_node.py,
issuer_node.py, or campaign.py. Independently enforces:
  - Pinned source file SHA-256 & upstream VCP commit pin
  - Non-claims and TLS 1.3 + 0-RTT disabled transport policy invariants
  - Strict RFC 8949 s4.2 deterministic CBOR decoding & size/depth caps
  - Raw Ed25519 (32B) + ML-DSA-65 (1952B) key role distinctness across all roles
  - Domain-separated digest recomputations directly from raw canonical wire bytes
  - Standalone 4-axis verification (AILEE COSE ctx="", VCP native ctx="ambient-vcp-v4-hybrid-auth",
    raw key distinctness, shared-context binding) including [True, True, True, False] splice proof
  - Hash-chain integrity for executor_journal, worker_invocations, issuer_continuity (main & crash)
  - Strict spawn_count <= 1 per slot_key & 1-to-1 worker invocation ledger consistency
  - Strict TERMINAL_HOLD / VERIFIED_EXECUTION_FAILURE finality & promotion block
  - 14 distinct archived mutation controls (--mutations) proving fail-closed detection
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent

MAX_FRAME_BYTES = 65536
MAX_CBOR_DEPTH = 16
MAX_MAP_ENTRIES = 64
MAX_ARRAY_ITEMS = 64

WIRE_SCHEMA = 'ailee-42a-wire-frame-v1'
PROTOCOL_VERSION_42A = 'ailee-vcp-wire/42a-v1'
PROTOCOL_VERSION_42B = 'ailee-vcp-wire/42b-v1'
PROFILE_AILEE_COSE = 'ailee-hybrid-ed25519-mldsa65-v1'
PROFILE_VCP_NATIVE = 'ambient-vcp-v4-hybrid-auth'
AILEE_HYBRID_PROFILE = 'AILEE_ED25519_AND_MLDSA65_V1'
ISSUER_NODE_ID = 'urn:ailee:42a:node:issuer'
EXECUTOR_NODE_ID = 'urn:ailee:42a:node:executor'
PEER_OBSERVER_NODE_ID = 'urn:ailee:42b:node:peer-b'
VCP_CTX = b'ambient-vcp-v4-hybrid-auth'
UPSTREAM_VCP_COMMIT = '3a194bb34ab5f3aa2e2a36e6d30b1ff919594047'
ED_ALG, PQ_ALG = -19, -49

CANONICAL_REQUEST_KEYS = (
    'execution_timeout_ms',
    'fuel_limit',
    'input_digest',
    'max_output_bytes',
    'memory_limit_bytes',
    'profile_id',
    'protocol_version',
    'wasm_module_sha256',
)

TERMINAL_OUTCOMES = ('VERIFIED_SUCCESS', 'VERIFIED_EXECUTION_FAILURE', 'TERMINAL_HOLD')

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
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256_hex(b: bytes) -> str:
    return sha256(b).hex()


def decode_hex(s: str, limit: int = 1_048_576) -> bytes:
    need(type(s) is str and len(s) <= limit and re.fullmatch(r'(?:[0-9a-f]{2})*', s) is not None, 'invalid hex')
    return bytes.fromhex(s)


# --- Independent strict RFC 8949 s4.2 deterministic CBOR ---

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
    need(type(data) is bytes and 0 < len(data) <= MAX_FRAME_BYTES, 'CBOR frame bound')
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
            raise ValueError('unsupported CBOR simple/float')
        n = read_uint(ai)
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major == 2:
            need(n <= MAX_FRAME_BYTES, 'CBOR bytes bound')
            return take(n)
        if major == 3:
            need(n <= MAX_FRAME_BYTES, 'CBOR text bound')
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
                need(type(k) in (int, str) and kr not in seen_raw, 'duplicate or invalid CBOR key')
                need(prev_raw is None or kr > prev_raw, 'unsorted CBOR map keys')
                seen_raw.add(kr)
                prev_raw = kr
                m[k] = item(depth + 1)
            return m
        if major == 6:
            need(n == 18, 'unsupported CBOR tag')
            return (18, item(depth + 1))
        raise ValueError('unsupported CBOR major type')

    val = item(0)
    need(pos == len(data), 'trailing CBOR bytes')
    need(cbor_encode_strict(val) == data, 'non-canonical CBOR round-trip mismatch')
    return val


def parse_wire_frame(hex_wire: str) -> dict:
    raw_wire = decode_hex(hex_wire, 2 * (MAX_FRAME_BYTES + 4))
    need(len(raw_wire) >= 5, 'wire frame too short')
    length = struct.unpack('>I', raw_wire[:4])[0]
    need(0 < length <= MAX_FRAME_BYTES and len(raw_wire) == 4 + length, 'wire frame length mismatch')
    outer = cbor_decode_strict(raw_wire[4:])
    need(type(outer) is dict and outer.get('wire_schema') == WIRE_SCHEMA, 'outer wire_schema mismatch')
    need(outer.get('protocol_version') == PROTOCOL_VERSION_42B, 'outer protocol_version mismatch')
    return outer


def frame_encode_strict(outer: dict) -> bytes:
    body = cbor_encode_strict(outer)
    return struct.pack('>I', len(body)) + body


# --- Independent cryptographic and digest verification ---

def cose_thumb(alg: int, pub_raw: bytes) -> bytes:
    return sha256(cbor_encode_strict({1: 1, -1: 6, -2: pub_raw} if alg == ED_ALG else {1: 7, 3: PQ_ALG, -1: pub_raw}))


def verify_context(ctx: dict) -> dict:
    need(ctx.get('schema') == 'ailee-42b-context-v1', 'context schema mismatch')
    need(ctx.get('protocol_version') == PROTOCOL_VERSION_42B, 'context protocol_version mismatch')
    allow = ctx['allowlist']
    need(allow.get('schema') == 'ailee-42a-allowlist-v1', 'allowlist schema mismatch')
    peers = allow.get('peers')
    need(type(peers) is dict and set(peers) == {ISSUER_NODE_ID, EXECUTOR_NODE_ID}, 'core peer set mismatch')
    secondary = allow.get('secondary_peers', {})
    retired = ctx.get('retired_issuer')
    need(type(retired) is dict, 'missing retired_issuer in context')

    all_role_records = []
    for nid, p in {**peers, **secondary}.items():
        need(p.get('node_id') == nid and p.get('protocol_version') == PROTOCOL_VERSION_42A, 'peer version/id mismatch')
        ed = decode_hex(p['ed25519_pub_hex'], 128)
        pq = decode_hex(p['mldsa65_pub_hex'], 8192)
        need(len(ed) == 32 and len(pq) == 1952, 'raw public key length mismatch')
        need(len(decode_hex(p['tls_spki_sha256'], 128)) == 32, 'SPKI shape')
        all_role_records.append((nid, ed, pq, p['tls_spki_sha256']))
    ret_ed = decode_hex(retired['ed25519_pub_hex'], 128)
    ret_pq = decode_hex(retired['mldsa65_pub_hex'], 8192)
    need(len(ret_ed) == 32 and len(ret_pq) == 1952, 'retired raw key len')

    need(len({r[1] for r in all_role_records} | {ret_ed}) == len(all_role_records) + 1, 'raw Ed25519 key collision across roles')
    need(len({r[2] for r in all_role_records} | {ret_pq}) == len(all_role_records) + 1, 'raw ML-DSA-65 key collision across roles')
    need(len({r[3] for r in all_role_records}) == len(all_role_records), 'TLS SPKI collision across roles')

    iss = peers[ISSUER_NODE_ID]
    exe = peers[EXECUTOR_NODE_ID]
    iss_ed_k = cbor_decode_strict(decode_hex(iss['ed_cose_key_hex'], 512))
    iss_pq_k = cbor_decode_strict(decode_hex(iss['pq_cose_key_hex'], 8192))
    need(iss_ed_k == {1: 1, 2: cose_thumb(ED_ALG, bytes.fromhex(iss['ed25519_pub_hex'])), 3: ED_ALG, -1: 6, -2: bytes.fromhex(iss['ed25519_pub_hex'])}, 'issuer Ed COSE_Key mismatch')
    need(iss_pq_k == {1: 7, 2: cose_thumb(PQ_ALG, bytes.fromhex(iss['mldsa65_pub_hex'])), 3: PQ_ALG, -1: bytes.fromhex(iss['mldsa65_pub_hex'])}, 'issuer PQ COSE_Key mismatch')

    out_peers = {
        ISSUER_NODE_ID: {
            'ed': bytes.fromhex(iss['ed25519_pub_hex']),
            'pq': bytes.fromhex(iss['mldsa65_pub_hex']),
            'ed_kid': iss_ed_k[2],
            'pq_kid': iss_pq_k[2],
            'spki': iss['tls_spki_sha256'],
        },
        EXECUTOR_NODE_ID: {
            'ed': bytes.fromhex(exe['ed25519_pub_hex']),
            'pq': bytes.fromhex(exe['mldsa65_pub_hex']),
            'spki': exe['tls_spki_sha256'],
        },
    }
    if PEER_OBSERVER_NODE_ID in secondary:
        pb = secondary[PEER_OBSERVER_NODE_ID]
        pb_ed_k = cbor_decode_strict(decode_hex(pb['ed_cose_key_hex'], 512))
        pb_pq_k = cbor_decode_strict(decode_hex(pb['pq_cose_key_hex'], 8192))
        out_peers[PEER_OBSERVER_NODE_ID] = {
            'ed': bytes.fromhex(pb['ed25519_pub_hex']),
            'pq': bytes.fromhex(pb['mldsa65_pub_hex']),
            'ed_kid': pb_ed_k[2],
            'pq_kid': pb_pq_k[2],
            'spki': pb['tls_spki_sha256'],
        }
    return out_peers


def verify_ailee_cose_pair(pair: list, signer_keys: dict, payload_cbor: bytes, epoch: int, kind: str, *, pq_context: bytes = b'') -> bool:
    try:
        need(type(pair) is list and len(pair) == 2 and all(type(x) is bytes for x in pair), 'COSE pair shape')
        pair_id = sha256_hex(raw_json({
            'epoch': epoch,
            'ed_kid': signer_keys['ed_kid'].hex(),
            'kind': kind,
            'payload_sha256': sha256_hex(payload_cbor),
            'pq_kid': signer_keys['pq_kid'].hex(),
            'profile': AILEE_HYBRID_PROFILE,
        }))
        for env_bytes, alg, pub, kid, comp_kid in [
            (pair[0], ED_ALG, signer_keys['ed'], signer_keys['ed_kid'], signer_keys['pq_kid']),
            (pair[1], PQ_ALG, signer_keys['pq'], signer_keys['pq_kid'], signer_keys['ed_kid']),
        ]:
            t = cbor_decode_strict(env_bytes)
            need(type(t) is tuple and t[0] == 18 and type(t[1]) is list and len(t[1]) == 4, 'COSE_Sign1 shape')
            ph, uh, body, sig = t[1]
            need(uh == {} and body == payload_cbor, 'COSE header/body mismatch')
            expected_h = {
                1: alg,
                2: ['ailee-hybrid-profile', 'ailee-pair-id', 'ailee-companion-kid', 'ailee-epoch'],
                3: 'application/cbor',
                4: kid,
                15: {1: 'urn:ailee:40j:issuer', 2: 'urn:ailee:40j:' + kind},
                'ailee-hybrid-profile': AILEE_HYBRID_PROFILE,
                'ailee-pair-id': pair_id,
                'ailee-companion-kid': comp_kid,
                'ailee-epoch': epoch,
            }
            need(ph == cbor_encode_strict(expected_h), 'COSE protected headers mismatch')
            preimage = cbor_encode_strict(['Signature1', ph, b'', payload_cbor])
            if alg == ED_ALG:
                need(len(sig) == 64, 'Ed25519 sig length')
                ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, preimage)
            else:
                need(len(sig) == 3309, 'ML-DSA-65 sig length')
                mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig, preimage, context=pq_context)
        return True
    except (ValueError, TypeError, KeyError, InvalidSignature):
        return False


def _lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, 'little') + b


def verify_vcp_native_bundle(bundle: dict, payload_cbor: bytes, exe_keys: dict, epoch: int, *, pq_context: bytes = VCP_CTX) -> bool:
    try:
        need(
            type(bundle) is dict
            and set(bundle) == {'algorithm', 'signer_key_id', 'epoch', 'nonce', 'expires_at', 'ed25519_sig', 'mldsa65_sig'}
            and bundle['algorithm'] == 'hybrid_ed25519_ml_dsa65'
            and bundle['signer_key_id'] == 'vcp-executor'
            and bundle['epoch'] == epoch
            and type(bundle['expires_at']) is int
            and bundle['expires_at'] > 0
            and type(bundle['nonce']) is str
            and len(bundle['nonce']) > 0,
            'VCP bundle metadata mismatch',
        )
        ed_sig = bundle['ed25519_sig']
        pq_sig = bundle['mldsa65_sig']
        need(type(ed_sig) is bytes and type(pq_sig) is bytes and len(ed_sig) == 64 and len(pq_sig) == 3309, 'VCP sig lengths')
        preimage = b''.join([
            _lp(b'AMBIENT-VCP-V4-SIG-ENVELOPE-V1'),
            _lp(b'hybrid_ed25519_mldsa65'),
            _lp(bundle['signer_key_id'].encode()),
            int(bundle['epoch']).to_bytes(8, 'little'),
            _lp(bundle['nonce'].encode()),
            int(bundle['expires_at']).to_bytes(8, 'little'),
            _lp(payload_cbor),
        ])
        ed25519.Ed25519PublicKey.from_public_bytes(exe_keys['ed']).verify(ed_sig, preimage)
        mldsa.MLDSA65PublicKey.from_public_bytes(exe_keys['pq']).verify(pq_sig, preimage, context=pq_context)
        return True
    except (ValueError, TypeError, KeyError, OverflowError, InvalidSignature):
        return False


def recompute_digests(req_bytes: bytes, input_bytes: bytes, issuer_id: str, executor_id: str, epoch: int, nonce: str, pair: list[bytes]) -> tuple[str, str, str, str]:
    req_obj = cbor_decode_strict(req_bytes)
    need(type(req_obj) is dict and tuple(sorted(req_obj.keys())) == CANONICAL_REQUEST_KEYS, 'canonical_request keys mismatch')
    need(req_obj['protocol_version'] == PROTOCOL_VERSION_42B and req_obj['profile_id'] == PROFILE_AILEE_COSE, 'req version/profile mismatch')
    need(req_obj['wasm_module_sha256'] in PINNED_WASM_SHA256.values(), 'unpinned wasm_module_sha256')
    need(req_obj['input_digest'] == sha256_hex(input_bytes), 'input_digest mismatch')
    req_digest = sha256_hex(b'ailee-42b-req-v1\0' + req_bytes)
    slot_key = sha256_hex(b'ailee-42b-slot-v1\0' + cbor_encode_strict([issuer_id, executor_id, epoch, nonce]))
    idem_key = sha256_hex(b'ailee-42b-idem-v1\0' + cbor_encode_strict([issuer_id, executor_id, req_digest, epoch, nonce]))
    pair_digest = sha256_hex(
        b'ailee-vcp-cose-pair-v1\0'
        + struct.pack('>I', len(pair[0])) + pair[0]
        + struct.pack('>I', len(pair[1])) + pair[1]
    )
    return req_digest, slot_key, idem_key, pair_digest


def evaluate_grant_receipt_axes(grant_frame_hex: str, receipt_frame_hex: str, peers: dict) -> dict:
    """Independently compute 4-axis verdict directly from archived raw wire frames."""
    g_outer = parse_wire_frame(grant_frame_hex)
    r_outer = parse_wire_frame(receipt_frame_hex)
    need(g_outer['msg_type'] == 'DispatchGrant' and r_outer['msg_type'] == 'ExecutionReceipt', 'frame msg_types')
    g_cbor = g_outer['payload_cbor']
    r_cbor = r_outer['payload_cbor']
    g_body = cbor_decode_strict(g_cbor)
    r_body = cbor_decode_strict(r_cbor)
    pair = g_outer['auth']['pair']

    ax_ailee = verify_ailee_cose_pair(pair, peers[ISSUER_NODE_ID], g_cbor, g_body['epoch'], 'ailee-42b-dispatch-v1', pq_context=b'')
    ax_vcp = verify_vcp_native_bundle(r_outer['auth']['bundle'], r_cbor, peers[EXECUTOR_NODE_ID], r_body['epoch'], pq_context=VCP_CTX)
    ax_distinct = peers[ISSUER_NODE_ID]['ed'] != peers[EXECUTOR_NODE_ID]['ed'] and peers[ISSUER_NODE_ID]['pq'] != peers[EXECUTOR_NODE_ID]['pq']

    req_dig, s_key, i_key, p_dig = recompute_digests(
        g_body['canonical_request_bytes'],
        g_body['input_bytes'],
        ISSUER_NODE_ID,
        EXECUTOR_NODE_ID,
        g_body['epoch'],
        g_body['nonce'],
        pair,
    )
    need(g_body['canonical_request_digest'] == req_dig and g_body['slot_key'] == s_key and g_body['idempotency_key'] == i_key, 'grant internal digest mismatch')

    ax_binding = (
        r_body.get('protocol_version') == PROTOCOL_VERSION_42B
        and r_body.get('profile_id') == PROFILE_VCP_NATIVE
        and r_body.get('sender_node_id') == EXECUTOR_NODE_ID
        and r_body.get('receiver_node_id') == ISSUER_NODE_ID
        and r_body.get('sender_tls_spki_sha256') == peers[EXECUTOR_NODE_ID]['spki']
        and r_body.get('slot_key') == s_key
        and r_body.get('idempotency_key') == i_key
        and r_body.get('canonical_request_digest') == req_dig
        and r_body.get('ailee_grant_pair_digest') == p_dig
        and r_body.get('epoch') == g_body['epoch']
        and r_body.get('nonce') == g_body['nonce']
    )
    vector = [ax_ailee, ax_vcp, ax_distinct, ax_binding]
    return {
        'slot_key': s_key,
        'idempotency_key': i_key,
        'canonical_request_digest': req_dig,
        'ailee_grant_pair_digest': p_dig,
        'verdict_vector': vector,
        'admitted': all(vector),
        'outcome': r_body.get('outcome'),
        'output_digest': r_body.get('output_digest'),
        'gas_used': r_body.get('gas_used'),
        'promotion_allowed': r_body.get('promotion_allowed'),
        'spawn_count': r_body.get('spawn_count'),
    }


def verify_executor_journal(entries: list[dict], meta: dict) -> tuple[str, set[str]]:
    prev = '0' * 64
    need(len(entries) == int(meta['journal_count']), 'executor journal count mismatch')
    admitted_slots = set()
    for idx, rec in enumerate(entries, start=1):
        need(rec.get('seq') == idx and rec.get('prev_hash') == prev, f'executor journal link broken at {idx}')
        claimed = rec.get('entry_hash')
        body = {k: v for k, v in rec.items() if k != 'entry_hash'}
        actual = sha256_hex(json.dumps(body, sort_keys=True, separators=(',', ':')).encode())
        need(claimed == actual, f'executor journal entry hash mismatch at {idx}')
        if rec.get('event') == 'ADMITTED_PRE_SPAWN':
            admitted_slots.add(rec['slot_key'])
        prev = claimed
    need(prev == meta['journal_head_sha256'], 'executor journal head mismatch')
    return prev, admitted_slots


def verify_worker_invocations(invocations: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for rec in invocations:
        claimed = rec.get('entry_hash')
        body = {k: v for k, v in rec.items() if k != 'entry_hash'}
        actual = sha256_hex(json.dumps(body, sort_keys=True, separators=(',', ':')).encode())
        need(claimed == actual, 'worker invocation hash mismatch')
        sk = rec['slot_key']
        counts[sk] = counts.get(sk, 0) + 1
        need(counts[sk] <= 1, f'duplicate worker spawn recorded for slot {sk}')
    return counts


def verify_continuity_log(entries: list[dict], label: str) -> str:
    prev = '0' * 64
    logical_prev = '0' * 64
    for idx, rec in enumerate(entries, start=1):
        need(rec.get('seq') == idx and rec.get('prev_hash') == prev, f'{label} continuity link broken at {idx}')
        claimed = rec.get('entry_hash')
        body = {k: v for k, v in rec.items() if k != 'entry_hash'}
        actual = sha256_hex(json.dumps(body, sort_keys=True, separators=(',', ':')).encode())
        need(claimed == actual, f'{label} continuity entry hash mismatch at {idx}')
        if rec['outcome'] != 'VERIFIED_SUCCESS':
            need(rec['promotion_allowed'] is False and rec['event'] == 'PROMOTION_BLOCKED', f'non-success promoted in {label} continuity')
        else:
            need(rec['promotion_allowed'] is True and rec['event'] == 'PROMOTION_GRANTED', f'success missing promotion in {label} continuity')
        # Compute platform-independent logical digest (omitting receipt_frame_sha256 which binds wall-clock execution_time_ms).
        logical_body = {k: v for k, v in body.items() if k not in ('prev_hash', 'receipt_frame_sha256')}
        logical_body['logical_prev'] = logical_prev
        logical_prev = sha256_hex(json.dumps(logical_body, sort_keys=True, separators=(',', ':')).encode())
        prev = claimed
    return logical_prev


def verify_archive(archive: dict, ctx: dict) -> dict:
    need(archive.get('schema') == 'ailee-42b-qualification-v1', 'archive schema mismatch')
    need(archive.get('protocol_version') == PROTOCOL_VERSION_42B, 'archive protocol_version mismatch')

    nc = archive.get('non_claims', {})
    need(nc.get('universal_exactly_once_claimed') is False, 'must disclaim universal exactly-once')
    need(nc.get('single_executor_at_most_once_qualified') is True, 'missing scoped claim')
    need(nc.get('external_witnesses_42c') is False and nc.get('live_40a_changes') is False, 'unexpected non_claims')

    tp = archive.get('transport_policy', {})
    need(
        tp.get('tls_min_version') == 'TLSv1_3'
        and tp.get('tls_max_version') == 'TLSv1_3'
        and tp.get('verify_mode') == 'CERT_REQUIRED'
        and tp.get('max_early_data_size') == 0
        and tp.get('no_ticket_option') is True
        and tp.get('num_tickets') == 0,
        'transport policy 0-RTT / TLS 1.3 violation',
    )

    pins = archive.get('pinned_sources', {})
    need(pins.get('vcp_upstream_commit') == UPSTREAM_VCP_COMMIT, 'upstream VCP commit mismatch')
    for rel, expected_sha in pins.get('reused_file_sha256', {}).items():
        p = REPO_ROOT / rel
        if p.exists():
            need(sha256_hex(p.read_bytes()) == expected_sha, f'pinned file modified: {rel}')

    peers = verify_context(ctx)
    ex_journal_head, admitted_slots = verify_executor_journal(archive['executor_journal'], archive['executor_meta'])
    inv_counts = verify_worker_invocations(archive['worker_invocations'])
    cont_main_head = verify_continuity_log(archive['issuer_continuity_main'], 'main')
    cont_crash_head = verify_continuity_log(archive['issuer_continuity_crash'], 'crash')

    exec_by_slot: dict[str, dict] = {}
    spawn_counts_by_slot: dict[str, int] = {}
    for row in archive['executor_dispatches']:
        sk = row['slot_key']
        need(sk in admitted_slots, f'executor slot {sk} missing ADMITTED_PRE_SPAWN journal record')
        need(0 <= int(row['spawn_count']) <= 1, f'executor spawn_count > 1 for {sk}')
        need(inv_counts.get(sk, 0) == int(row['spawn_count']), f'invocation ledger count mismatch for {sk}')
        need(row['state'] in TERMINAL_OUTCOMES, f'unterminated executor slot {sk}')
        req_dig = sha256_hex(b'ailee-42b-req-v1\0' + decode_hex(row['canonical_request_bytes_hex']))
        calc_sk = sha256_hex(b'ailee-42b-slot-v1\0' + cbor_encode_strict([row['issuer_node_id'], row['executor_node_id'], row['epoch'], row['nonce']]))
        calc_ik = sha256_hex(b'ailee-42b-idem-v1\0' + cbor_encode_strict([row['issuer_node_id'], row['executor_node_id'], req_dig, row['epoch'], row['nonce']]))
        need(req_dig == row['canonical_request_digest'] and calc_sk == sk and calc_ik == row['idempotency_key'], f'executor slot digest mismatch {sk}')
        need(row['receipt_frame_bytes_hex'] is not None, f'missing receipt for {sk}')
        need(sha256_hex(decode_hex(row['receipt_frame_bytes_hex'])) == row['receipt_frame_sha256'], f'receipt sha mismatch {sk}')
        if row['outcome'] != 'VERIFIED_SUCCESS':
            need(row['promotion_allowed'] is False, f'non-success executor slot promoted {sk}')
        exec_by_slot[sk] = row
        spawn_counts_by_slot[sk] = int(row['spawn_count'])

    issuer_summary = {}
    for row in archive['issuer_dispatches']:
        sk = row['slot_key']
        nonces = row['retry_nonces']
        need(len(nonces) >= 1 and len(set(nonces)) == 1 and nonces[0] == row['nonce'], f'issuer altered nonce across retries for {sk}')
        g_outer = parse_wire_frame(row['grant_frame_bytes_hex'])
        pair = g_outer['auth']['pair']
        calc_pair_dig = sha256_hex(b'ailee-vcp-cose-pair-v1\0' + struct.pack('>I', len(pair[0])) + pair[0] + struct.pack('>I', len(pair[1])) + pair[1])
        need(calc_pair_dig == row['ailee_grant_pair_digest'], f'ailee_grant_pair_digest mismatch {sk}')
        # Re-verify issuer COSE signature directly from persisted grant frame even if spliced/unknown hold
        g_body = cbor_decode_strict(g_outer['payload_cbor'])
        need(verify_ailee_cose_pair(pair, peers[ISSUER_NODE_ID], g_outer['payload_cbor'], g_body['epoch'], 'ailee-42b-dispatch-v1', pq_context=b''), f'issuer COSE_Sign1 invalid for {sk}')
        need(g_body['nonce'] == row['nonce'] and g_body['canonical_request_bytes'] == decode_hex(row['canonical_request_bytes_hex']), 'grant payload mismatch')
        req_dig, calc_sk, calc_ik, _ = recompute_digests(g_body['canonical_request_bytes'], decode_hex(row['input_bytes_hex']), ISSUER_NODE_ID, EXECUTOR_NODE_ID, row['epoch'], row['nonce'], pair)
        need(req_dig == row['canonical_request_digest'] and calc_sk == sk and calc_ik == row['idempotency_key'], f'issuer digest recompute failed {sk}')

        if row['state'] in TERMINAL_OUTCOMES:
            if row['outcome'] != 'VERIFIED_SUCCESS':
                need(row['promotion_allowed'] is False, f'non-success issuer slot promoted {sk}')
            if row['reason'] == 'DISPATCH_UNKNOWN_HOLD':
                need(row['outcome'] == 'TERMINAL_HOLD' and row['receipt_frame_bytes_hex'] is None, 'unknown hold unexpectedly had receipt')
            else:
                need(sk in exec_by_slot, f'issuer slot {sk} absent from executor DB')
                need(row['receipt_frame_sha256'] == exec_by_slot[sk]['receipt_frame_sha256'], f'issuer receipt diverges from executor canonical receipt for {sk}')
                ev = evaluate_grant_receipt_axes(row['grant_frame_bytes_hex'], row['receipt_frame_bytes_hex'], peers)
                need(ev['admitted'] and ev['verdict_vector'] == [True, True, True, True], f'4-axis rejection on accepted slot {sk}')
                need(ev['outcome'] == row['outcome'], f'outcome mismatch for {sk}')
                issuer_summary[sk] = {
                    'outcome': ev['outcome'],
                    'canonical_request_digest': ev['canonical_request_digest'],
                    'ailee_grant_pair_digest': ev['ailee_grant_pair_digest'],
                    'verdict_vector': ev['verdict_vector'],
                    'promotion_allowed': bool(row['promotion_allowed']),
                    'spawn_count': exec_by_slot[sk]['spawn_count'],
                }
        else:
            # Spliced grant (Scenario 12) must remain non-terminal & unpromoted with recorded [True, True, True, False]
            need(row['last_error_code'] == 'ERR_FOUR_AXIS_REJECTED' and row['last_verdict_vector'] == [True, True, True, False] and not row['promotion_allowed'], f'unexpected non-terminal issuer slot {sk}')

    # Verify adversarial wire captures independently
    adv_map = {a['kind']: a for a in archive.get('adversarial_frames', [])}
    need({'s09_conflict_reject', 's10b_unauth_reject', 's11_stripped_mldsa65', 's11_wrong_fips204_ctx', 's12_spliced_pair'}.issubset(adv_map.keys()), 'missing adversarial captures')

    # S09 signed WireReject(IDEMPOTENCY_CONFLICT)
    s09_rx = parse_wire_frame(adv_map['s09_conflict_reject']['rx_hex'])
    s09_pay = cbor_decode_strict(s09_rx['payload_cbor'])
    need(s09_rx['msg_type'] == 'WireReject' and s09_pay['error_code'] == 'IDEMPOTENCY_CONFLICT' and verify_vcp_native_bundle(s09_rx['auth']['bundle'], s09_rx['payload_cbor'], peers[EXECUTOR_NODE_ID], s09_pay['epoch']), 'S09 reject check')
    need(set(s09_pay) == {
        'authority_granted', 'detail', 'epoch', 'error_code', 'idempotency_key',
        'msg_type', 'nonce', 'pre_auth', 'profile_id', 'protocol_version',
        'receiver_node_id', 'sender_node_id', 'sender_tls_spki_sha256', 'slot_key',
    }, 'S09 idempotency conflict leaked a receipt or carried unrecognized fields')

    # S10b signed WireReject(UNAUTHORIZED_REQUESTER)
    s10_rx = parse_wire_frame(adv_map['s10b_unauth_reject']['rx_hex'])
    s10_pay = cbor_decode_strict(s10_rx['payload_cbor'])
    need(s10_rx['msg_type'] == 'WireReject' and s10_pay['error_code'] == 'UNAUTHORIZED_REQUESTER' and verify_vcp_native_bundle(s10_rx['auth']['bundle'], s10_rx['payload_cbor'], peers[EXECUTOR_NODE_ID], s10_pay['epoch']), 'S10b reject check')

    # S11 wrong FIPS-204 context must FAIL ctx="" and ONLY pass wrong ctx
    s11_outer = parse_wire_frame(adv_map['s11_wrong_fips204_ctx']['tx_hex'])
    s11_body = cbor_decode_strict(s11_outer['payload_cbor'])
    need(not verify_ailee_cose_pair(s11_outer['auth']['pair'], peers[ISSUER_NODE_ID], s11_outer['payload_cbor'], s11_body['epoch'], 'ailee-42b-dispatch-v1', pq_context=b''), 'wrong-ctx COSE passed with empty ctx')
    need(verify_ailee_cose_pair(s11_outer['auth']['pair'], peers[ISSUER_NODE_ID], s11_outer['payload_cbor'], s11_body['epoch'], 'ailee-42b-dispatch-v1', pq_context=VCP_CTX), 'wrong-ctx COSE failed even under VCP_CTX')

    # S12 spliced receipt yields exact [True, True, True, False]
    s12_ev = evaluate_grant_receipt_axes(adv_map['s12_spliced_pair']['grant_frame_hex'], adv_map['s12_spliced_pair']['spliced_receipt_frame_hex'], peers)
    need(s12_ev['verdict_vector'] == [True, True, True, False] and not s12_ev['admitted'], 'S12 splice check failed')

    # Verify all 13 scenarios passed
    se = archive.get('scenario_evidence', {})
    need(len(se) == 13 and all(bool(v.get('passed')) for v in se.values()), f'incomplete scenario evidence: {sorted(se.keys())}')

    return {
        'schema': 'ailee-42b-independent-verdict-v1',
        'protocol_version': PROTOCOL_VERSION_42B,
        'upstream_vcp_commit': pins.get('vcp_upstream_commit'),
        'scenario_count': len(se),
        'all_scenarios_passed': True,
        'max_spawn_count_per_slot': max(spawn_counts_by_slot.values()) if spawn_counts_by_slot else 0,
        'total_executor_slots': len(exec_by_slot),
        'total_worker_invocations': len(archive['worker_invocations']),
        'executor_journal_count': len(archive['executor_journal']),
        'executor_journal_head_sha256': ex_journal_head,
        'continuity_main_count': len(archive['issuer_continuity_main']),
        'continuity_main_logical_digest': cont_main_head,
        'continuity_crash_count': len(archive['issuer_continuity_crash']),
        'continuity_crash_logical_digest': cont_crash_head,
        'splice_verdict_vector': s12_ev['verdict_vector'],
        'pinned_file_hashes': pins.get('reused_file_sha256'),
        'issuer_slot_verdicts': issuer_summary,
    }


def run_mutations(archive: dict, ctx: dict) -> list[dict]:
    """Apply 14 targeted mutations to archived evidence and assert fail-closed rejection on every one."""
    results = []

    def check_mut(name: str, mutate_fn) -> None:
        a = copy.deepcopy(archive)
        c = copy.deepcopy(ctx)
        mutate_fn(a, c)
        try:
            verify_archive(a, c)
        except ValueError as exc:
            results.append({'mutation': name, 'rejected': True, 'error': str(exc)})
            return
        raise AssertionError(f'mutation {name} unexpectedly accepted!')

    # 1. Forged second spawn for same slot_key
    def m01(a, _c):
        inv = copy.deepcopy(a['worker_invocations'][0])
        a['worker_invocations'].append(inv)
    check_mut('forged_second_spawn_same_slot', m01)

    # 2. Issuer retry with altered nonce
    def m02(a, _c):
        for row in a['issuer_dispatches']:
            if len(row['retry_nonces']) >= 2:
                row['retry_nonces'][1] = 'f' * 32
                return
    check_mut('issuer_retry_altered_nonce', m02)

    # 3. Flipped TERMINAL_HOLD -> VERIFIED_SUCCESS
    def m03(a, _c):
        for row in a['issuer_dispatches']:
            if row['outcome'] == 'TERMINAL_HOLD' and row['receipt_frame_bytes_hex']:
                row['outcome'] = 'VERIFIED_SUCCESS'
                row['state'] = 'VERIFIED_SUCCESS'
                row['promotion_allowed'] = True
                return
    check_mut('flipped_terminal_hold_to_success', m03)

    # 4. Mutated canonical_request_bytes under same slot_key
    def m04(a, _c):
        row = a['executor_dispatches'][0]
        req = cbor_decode_strict(bytes.fromhex(row['canonical_request_bytes_hex']))
        req['fuel_limit'] += 1
        row['canonical_request_bytes_hex'] = cbor_encode_strict(req).hex()
    check_mut('mutated_canonical_request_under_same_slot', m04)

    # 5. Spliced receipt across grants
    def m05(a, _c):
        r0 = a['issuer_dispatches'][0]['receipt_frame_bytes_hex']
        s0 = a['issuer_dispatches'][0]['receipt_frame_sha256']
        a['issuer_dispatches'][1]['receipt_frame_bytes_hex'] = r0
        a['issuer_dispatches'][1]['receipt_frame_sha256'] = s0
    check_mut('spliced_receipt_across_grants', m05)

    # 6. Missing pre-dispatch persist entry (ADMITTED_PRE_SPAWN omitted & re-chained)
    def m06(a, _c):
        kept = [r for r in a['executor_journal'] if not (r['event'] == 'ADMITTED_PRE_SPAWN' and r['slot_key'] == a['executor_dispatches'][0]['slot_key'])]
        prev = '0' * 64
        for idx, rec in enumerate(kept, start=1):
            rec['seq'] = idx
            rec['prev_hash'] = prev
            body = {k: v for k, v in rec.items() if k != 'entry_hash'}
            rec['entry_hash'] = sha256_hex(json.dumps(body, sort_keys=True, separators=(',', ':')).encode())
            prev = rec['entry_hash']
        a['executor_journal'] = kept
        a['executor_meta']['journal_count'] = str(len(kept))
        a['executor_meta']['journal_head_sha256'] = prev
    check_mut('missing_pre_dispatch_persist_entry', m06)

    # 7. Stripped ML-DSA-65 signature inside archived ExecutionReceipt
    def m07(a, _c):
        row = a['issuer_dispatches'][0]
        outer = parse_wire_frame(row['receipt_frame_bytes_hex'])
        outer['auth']['bundle']['mldsa65_sig'] = b'\x00' * 3309
        new_frame = frame_encode_strict(outer)
        row['receipt_frame_bytes_hex'] = new_frame.hex()
        row['receipt_frame_sha256'] = sha256_hex(new_frame)
        for er in a['executor_dispatches']:
            if er['slot_key'] == row['slot_key']:
                er['receipt_frame_bytes_hex'] = new_frame.hex()
                er['receipt_frame_sha256'] = row['receipt_frame_sha256']
    check_mut('stripped_mldsa65_signature', m07)

    # 8. Wrong FIPS-204 ML-DSA-65 context (valid Ed25519 + wrong-ctx PQ swapped into grant)
    def m08(a, _c):
        wctx_entry = next(x for x in a['adversarial_frames'] if x['kind'] == 's11_wrong_fips204_ctx')
        target_sk = wctx_entry['slot_key']
        wrong_pq = bytes.fromhex(wctx_entry['g01a_wrong_ctx_pq_cose_hex'])
        row = next(r for r in a['issuer_dispatches'] if r['slot_key'] == target_sk)
        outer = parse_wire_frame(row['grant_frame_bytes_hex'])
        outer['auth']['pair'][1] = wrong_pq
        new_grant = frame_encode_strict(outer)
        row['grant_frame_bytes_hex'] = new_grant.hex()
        row['grant_pair_pq_hex'] = wrong_pq.hex()
        pair = outer['auth']['pair']
        new_pd = sha256_hex(b'ailee-vcp-cose-pair-v1\0' + struct.pack('>I', len(pair[0])) + pair[0] + struct.pack('>I', len(pair[1])) + pair[1])
        row['ailee_grant_pair_digest'] = new_pd
        for er in a['executor_dispatches']:
            if er['slot_key'] == target_sk:
                er['ailee_grant_pair_digest'] = new_pd
    check_mut('wrong_fips204_context', m08)

    # 9. Raw public-key role collision between issuer and executor
    def m09(_a, c):
        c['allowlist']['peers'][EXECUTOR_NODE_ID]['ed25519_pub_hex'] = c['allowlist']['peers'][ISSUER_NODE_ID]['ed25519_pub_hex']
    check_mut('raw_key_role_collision', m09)

    # 10. Non-canonical RFC 8949 CBOR integer width encoding inside grant canonical_request_bytes
    def m10(a, _c):
        # Replace uint 16..31 bytes? Encode canonical_request map entry using overlong uint24 header (0x18 0x05) or alter frame.
        row = a['executor_dispatches'][0]
        raw = bytearray(bytes.fromhex(row['canonical_request_bytes_hex']))
        # Replace exact small integer with non-canonical 0x18 encoding by tweaking length/value inside wire grant frame
        # Even simpler: replace frame's small epoch integer (0x01) with non-canonical 0x18 0x01 in outer map/body.
        g_row = a['issuer_dispatches'][0]
        gf = bytes.fromhex(g_row['grant_frame_bytes_hex'])
        outer = parse_wire_frame(g_row['grant_frame_bytes_hex'])
        body_cbor = outer['payload_cbor']
        # Replace epoch field value byte (b'\x65epoch\x01' -> b'\x65epoch\x18\x01') preserving length framing.
        patched_body = body_cbor.replace(b'\x65epoch\x01', b'\x65epoch\x18\x01', 1)
        need(patched_body != body_cbor, 'failed to locate canonical epoch byte')
        outer['payload_cbor'] = patched_body
        patched_outer = cbor_encode_strict(outer)
        g_row['grant_frame_bytes_hex'] = (struct.pack('>I', len(patched_outer)) + patched_outer).hex()
    check_mut('non_canonical_cbor_framing', m10)

    # 11. Altered ailee_grant_pair_digest in receipt vs dispatch
    def m11(a, _c):
        row = a['issuer_dispatches'][0]
        row['ailee_grant_pair_digest'] = ('0' if row['ailee_grant_pair_digest'][0] != '0' else '1') + row['ailee_grant_pair_digest'][1:]
    check_mut('altered_ailee_grant_pair_digest', m11)

    # 12. Tampered continuity log prev_hash link
    def m12(a, _c):
        a['issuer_continuity_main'][-1]['prev_hash'] = 'e' * 64
    check_mut('tampered_continuity_link', m12)

    # 13. Tampered executor journal entry without re-hashing
    def m13(a, _c):
        a['executor_journal'][-1]['event'] = 'FORGED_EVENT'
    check_mut('tampered_executor_journal_chain', m13)

    # 14. HOLD grant illegally promoted in continuity log (re-hashed chain)
    def m14(a, _c):
        for rec in a['issuer_continuity_main']:
            if rec['outcome'] == 'TERMINAL_HOLD':
                rec['promotion_allowed'] = True
                rec['event'] = 'PROMOTION_GRANTED'
                break
        prev = '0' * 64
        for rec in a['issuer_continuity_main']:
            rec['prev_hash'] = prev
            body = {k: v for k, v in rec.items() if k != 'entry_hash'}
            rec['entry_hash'] = sha256_hex(json.dumps(body, sort_keys=True, separators=(',', ':')).encode())
            prev = rec['entry_hash']
    check_mut('hold_grant_promoted_in_continuity', m14)

    need(len(results) == 14, f'expected 14 mutations, got {len(results)}')
    return results


def main() -> None:
    p = argparse.ArgumentParser(description='Independent Phase 42B archive verifier')
    p.add_argument('--archive', required=True)
    p.add_argument('--context', required=True)
    p.add_argument('--mutations', action='store_true')
    args = p.parse_args()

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
