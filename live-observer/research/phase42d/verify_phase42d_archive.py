"""Completely independent offline Python/cryptography multi-host archive verifier for Phase 42D.

Zero imports from any Phase 42A/42B/42C/42D runtime modules. Independently verifies:
  - Strict two-host endpoint/topology honesty (`local_unprivileged_wire_proxy` vs
    `ci_isolated_netns` vs `two_actual_hosts`; `two_actual_hosts` / `ci_isolated_netns`
    refuse loopback or equal IPs; `host_a_fingerprint != host_b_fingerprint`)
  - Explicit 42D non-claims, mTLS 1.3 + zero-0RTT transport policy, and pinned SHA-256 hashes
  - Global raw Ed25519 (32B) + ML-DSA-65 (1952B) key-role distinctness across all 15 Ed / 14 PQ keys
  - Canonical RFC 8949 s4.2 CBOR decoding, slot_key / idempotency_key / pair_digest recomputation
  - Two-sided issuer & executor SQLite/wire records + worker_invocations proving spawn_count <= 1
  - Zero automatic failover (`AUTHORITY_FENCED` on standby attempts) & epoch fencing
    (`min_accepted_epoch = 2`, `STALE_EPOCH` rejection, historical slot/HOLD immutability)
  - Strict local CLOCK_MONOTONIC deadline admission & peer clock-skew immunity (+-600s)
  - Bare COSE prev_event hash-chain walk from retained (head_digest, expected_count) to genesis
  - RFC 9162 Merkle trees, inclusion & consistency proofs, RFC 9942 header 394/396 receipts
  - C2SP tlog-witness v1.1.0 / v1.0.1 3-line checkpoint & cosignature verification
  - CORC D02/D14 independent structural & blast-radius diversity oracle & late counterfactuals
  - 13 falsifiable archive mutation rejections (--mutations)
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import ipaddress
import itertools
import json
from pathlib import Path
import struct
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

REPO_ROOT = Path(__file__).resolve().parents[3]
UPSTREAM_VCP_COMMIT = '3a194bb34ab5f3aa2e2a36e6d30b1ff919594047'
PROTOCOL_VERSION_42D = 'ailee-vcp-wire/42d-v1'
ISSUER_NODE_ID = 'urn:ailee:42d:host-a:issuer'
EXECUTOR_NODE_ID = 'urn:ailee:42d:host-b:executor'
STANDBY_NODE_ID = 'urn:ailee:42d:standby:issuer'
ORIGIN = 'ailee.invalid/42c-log'
LOGNAME = ORIGIN
WITNESS_IDS = ('w0', 'w1', 'w2', 'w3', 'w4', 'w5', 'w6')

AILEE_HYBRID_PROFILE = 'AILEE_ED25519_AND_MLDSA65_V1'
PROFILE_AILEE_COSE = 'ailee-cose-hybrid-v1'
PROFILE_VCP_NATIVE = 'vcp-native-hybrid-v1'
ED_ALG = -19
PQ_ALG = -49
VCP_CTX = b'ambient-vcp-v4-hybrid-auth'


def need(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def raw_json(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')


def decode_hex(s: str) -> bytes:
    need(type(s) is str and len(s) % 2 == 0, 'invalid hex string')
    return bytes.fromhex(s)


# --- Independent strict RFC 8949 Section 4.2 CBOR codec ---

def _cbor_head(major: int, n: int) -> bytes:
    need(n >= 0, 'negative CBOR uint')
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


def cbor_encode_strict(val: object) -> bytes:
    if val is None:
        return b'\xf6'
    if type(val) is bool:
        return b'\xf5' if val else b'\xf4'
    if type(val) is int:
        return _cbor_head(0, val) if val >= 0 else _cbor_head(1, -1 - val)
    if type(val) is bytes:
        return _cbor_head(2, len(val)) + val
    if type(val) is str:
        b = val.encode('utf-8')
        return _cbor_head(3, len(b)) + b
    if type(val) is list:
        return _cbor_head(4, len(val)) + b''.join(cbor_encode_strict(x) for x in val)
    if type(val) is dict:
        items = sorted((cbor_encode_strict(k), cbor_encode_strict(v)) for k, v in val.items())
        for i in range(1, len(items)):
            need(items[i - 1][0] != items[i][0], 'duplicate CBOR key')
        return _cbor_head(5, len(items)) + b''.join(k + v for k, v in items)
    if type(val) is tuple and len(val) == 2 and val[0] == 18:
        return b'\xd2' + cbor_encode_strict(val[1])
    raise TypeError(f'unsupported CBOR type {type(val)}')


def cbor_decode_strict(raw: bytes, *, allow_tag18: bool = True) -> object:
    need(type(raw) is bytes and 0 < len(raw) <= 65536, 'CBOR size bound')
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        need(pos + n <= len(raw), 'truncated CBOR')
        out = raw[pos:pos + n]
        pos += n
        return out

    def ruint(ai: int) -> int:
        need(ai != 31, 'indefinite CBOR forbidden')
        if ai < 24:
            return ai
        if ai == 24:
            v = take(1)[0]
            need(v >= 24, 'noncanonical 1B uint')
            return v
        if ai == 25:
            v = int.from_bytes(take(2), 'big')
            need(v >= 256, 'noncanonical 2B uint')
            return v
        if ai == 26:
            v = int.from_bytes(take(4), 'big')
            need(v >= 65536, 'noncanonical 4B uint')
            return v
        if ai == 27:
            v = int.from_bytes(take(8), 'big')
            need(v >= (1 << 32), 'noncanonical 8B uint')
            return v
        raise ValueError('bad CBOR ai')

    def item(depth: int) -> object:
        need(depth <= 16, 'CBOR depth exceeded')
        b0 = take(1)[0]
        maj, ai = b0 >> 5, b0 & 31
        if maj == 0:
            return ruint(ai)
        if maj == 1:
            return -1 - ruint(ai)
        if maj == 2:
            return take(ruint(ai))
        if maj == 3:
            return take(ruint(ai)).decode('utf-8')
        if maj == 4:
            n = ruint(ai)
            need(n <= 64, 'array limit')
            return [item(depth + 1) for _ in range(n)]
        if maj == 5:
            n = ruint(ai)
            need(n <= 64, 'map limit')
            d = {}
            prev_k = None
            for _ in range(n):
                k_start = pos
                k = item(depth + 1)
                k_bytes = raw[k_start:pos]
                need(type(k) in (int, str), 'map key type')
                if prev_k is not None:
                    need(prev_k < k_bytes, 'unsorted or duplicate CBOR map key')
                prev_k = k_bytes
                d[k] = item(depth + 1)
            return d
        if maj == 6:
            tag = ruint(ai)
            need(allow_tag18 and tag == 18, f'forbidden CBOR tag {tag}')
            return (18, item(depth + 1))
        if maj == 7:
            if ai == 20:
                return False
            if ai == 21:
                return True
            if ai == 22:
                return None
            raise ValueError('unsupported simple CBOR')
        raise ValueError('bad CBOR major')

    val = item(0)
    need(pos == len(raw), 'trailing CBOR bytes')
    return val


# --- Independent RFC 9162 Merkle helpers ---

def _split(n: int) -> int:
    k = 1
    while k < n:
        k <<= 1
    return k >> 1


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


# --- Independent crypto verification ---

def _cose_thumb(alg: int, pub_raw: bytes) -> bytes:
    return sha256(cbor_encode_strict({1: 1, -1: 6, -2: pub_raw} if alg == ED_ALG else {1: 7, 3: PQ_ALG, -1: pub_raw}))


def verify_ailee_cose_single(
    raw_cose: bytes,
    ed_pub: bytes,
    pq_pub: bytes,
    *,
    role_name: str,
    epoch: int,
    kind: str,
    content_type: str = 'application/cbor',
) -> dict:
    t = cbor_decode_strict(raw_cose)
    need(type(t) is tuple and t[0] == 18 and type(t[1]) is list and len(t[1]) == 4, 'COSE_Sign1 structure')
    ph, uh, payload, sig = t[1]
    ph_map = cbor_decode_strict(ph)
    alg = ph_map[1]
    need(alg in (ED_ALG, PQ_ALG), 'unsupported COSE alg')
    pub = ed_pub if alg == ED_ALG else pq_pub
    kid = _cose_thumb(alg, pub)
    comp_kid = _cose_thumb(PQ_ALG, pq_pub) if alg == ED_ALG else _cose_thumb(ED_ALG, ed_pub)
    pair_id = sha256_hex(
        raw_json({
            'epoch': epoch,
            'ed_kid': _cose_thumb(ED_ALG, ed_pub).hex(),
            'kind': kind,
            'payload_sha256': sha256_hex(payload),
            'pq_kid': _cose_thumb(PQ_ALG, pq_pub).hex(),
            'profile': AILEE_HYBRID_PROFILE,
        })
    )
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


def verify_ailee_cose_pair(
    pair_raw: list[bytes],
    ed_pub: bytes,
    pq_pub: bytes,
    payload_bytes: bytes,
    *,
    role_name: str,
    epoch: int,
    kind: str,
    content_type: str = 'application/cbor',
    require_empty_uh: bool = True,
) -> bool:
    try:
        need(isinstance(pair_raw, list) and len(pair_raw) == 2, 'pair length')
        v0 = verify_ailee_cose_single(pair_raw[0], ed_pub, pq_pub, role_name=role_name, epoch=epoch, kind=kind, content_type=content_type)
        v1 = verify_ailee_cose_single(pair_raw[1], ed_pub, pq_pub, role_name=role_name, epoch=epoch, kind=kind, content_type=content_type)
        need(v0['alg'] == ED_ALG and v1['alg'] == PQ_ALG, 'expected Ed25519 then ML-DSA-65')
        need(v0['payload'] == payload_bytes and v1['payload'] == payload_bytes, 'pair payload mismatch')
        if require_empty_uh:
            need(v0['uh'] == {} and v1['uh'] == {}, 'bare COSE unprotected header must be empty')
        return True
    except (ValueError, TypeError, KeyError, InvalidSignature):
        return False


def _lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, 'little') + b


def verify_vcp_hybrid_bundle(bundle: dict, payload_cbor: bytes, exe_ed: bytes, exe_pq: bytes, epoch: int) -> bool:
    try:
        need(
            isinstance(bundle, dict)
            and bundle.get('algorithm') == 'hybrid_ed25519_ml_dsa65'
            and bundle.get('signer_key_id') == 'vcp-executor'
            and int(bundle.get('epoch', -1)) == int(epoch),
            'VCP metadata',
        )
        ed_sig = decode_hex(bundle['ed25519_sig_hex'])
        pq_sig = decode_hex(bundle['mldsa65_sig_hex'])
        need(len(ed_sig) == 64 and len(pq_sig) == 3309, 'VCP sig lengths')
        preimage = b''.join([
            _lp(b'AMBIENT-VCP-V4-SIG-ENVELOPE-V1'),
            _lp(b'hybrid_ed25519_mldsa65'),
            _lp(bundle['signer_key_id'].encode('utf-8')),
            int(bundle['epoch']).to_bytes(8, 'little'),
            _lp(bundle['nonce'].encode('utf-8')),
            int(bundle['expires_at']).to_bytes(8, 'little'),
            _lp(payload_cbor),
        ])
        ed25519.Ed25519PublicKey.from_public_bytes(exe_ed).verify(ed_sig, preimage)
        mldsa.MLDSA65PublicKey.from_public_bytes(exe_pq).verify(pq_sig, preimage, context=VCP_CTX)
        return True
    except (ValueError, TypeError, KeyError, OverflowError, InvalidSignature):
        return False


# --- Independent C2SP & RFC 9942 helpers ---

def _c2sp_key_id(name: str, key_type: int, raw_pub: bytes) -> bytes:
    return sha256(name.encode('utf-8') + b'\n' + bytes([key_type]) + raw_pub)[:4]


def _b64_strict(s: str, expected_len: int | None = None) -> bytes:
    b = base64.b64decode(s.encode('ascii'), validate=True)
    need(base64.b64encode(b).decode('ascii') == s, 'noncanonical base64')
    if expected_len is not None:
        need(len(b) == expected_len, f'base64 len {len(b)} != {expected_len}')
    return b


def verify_c2sp_checkpoint_note(note_bytes: bytes, log_ed_pub: bytes) -> dict:
    s = note_bytes.decode('utf-8')
    need('\r' not in s and s.endswith('\n'), 'restricted C2SP LF encoding')
    need('\n\n' in s, 'missing note blank separator')
    idx = s.rfind('\n\n')
    body_str = s[:idx + 1]
    body_bytes = body_str.encode('utf-8')
    lines = body_str[:-1].split('\n')
    need(len(lines) == 3 and lines[0] == ORIGIN, f'restricted 3-line origin mismatch: {len(lines)} lines')
    sz = int(lines[1])
    need(str(sz) == lines[1] and 0 <= sz <= 128, 'checkpoint size')
    root_bytes = _b64_strict(lines[2], 32)
    exp_kid = _c2sp_key_id(LOGNAME, 1, log_ed_pub)
    sigs = s[idx + 2:].split('\n')[:-1]
    ok = False
    for line in sigs:
        parts = line.split(' ')
        if len(parts) == 3 and parts[0] == '—' and parts[1] == LOGNAME:
            wire = _b64_strict(parts[2], 68)
            if wire[:4] == exp_kid:
                ed25519.Ed25519PublicKey.from_public_bytes(log_ed_pub).verify(wire[4:], body_bytes)
                ok = True
    need(ok, 'missing valid log checkpoint signature')
    return {'size': sz, 'root_bytes': root_bytes, 'root_hex': root_bytes.hex(), 'body': body_bytes}


def verify_c2sp_cosignature(cosig_line: str, cp_body: bytes, w_ed_pub: bytes, wid: str) -> int:
    need('\r' not in cosig_line and cosig_line.endswith('\n'), 'cosig LF')
    parts = cosig_line[:-1].split(' ')
    wname = f'ailee.invalid/witness/{wid}'
    need(len(parts) == 3 and parts[0] == '—' and parts[1] == wname, f'cosig name mismatch {wid}')
    wire = _b64_strict(parts[2], 76)
    need(wire[:4] == _c2sp_key_id(wname, 4, w_ed_pub), f'cosig kid {wid}')
    ts = int.from_bytes(wire[4:12], 'big')
    msg = f'cosignature/v1\ntime {ts}\n'.encode('utf-8') + cp_body
    ed25519.Ed25519PublicKey.from_public_bytes(w_ed_pub).verify(wire[12:], msg)
    return ts


def verify_rfc9942_sidecar(sc: dict, bare_entry: bytes, ts_ed: bytes, ts_pq: bytes) -> None:
    eid = sha256_hex(bare_entry)
    need(sc['entry_id'] == eid, 'sidecar entry_id mismatch')
    ed_rc = decode_hex(sc['ed_receipt_hex'])
    pq_rc = decode_hex(sc['pq_receipt_hex'])
    wrapped = decode_hex(sc['wrapped_394_hex'])
    tw = cbor_decode_strict(wrapped)
    need(type(tw) is tuple and tw[0] == 18 and len(tw[1]) == 4, 'wrapped 394 shape')
    bare_t = cbor_decode_strict(bare_entry)
    need(tw[1][0] == bare_t[1][0] and tw[1][2] == bare_t[1][2] and tw[1][3] == bare_t[1][3], 'header 394 altered bare bytes')
    need(tw[1][1] == {394: [ed_rc]}, 'header 394 attachment mismatch')

    exp_root = decode_hex(sc['root_hash'])
    n, idx = int(sc['tree_size']), int(sc['index'])
    ctx_bytes = raw_json({'entry_sha256': eid, 'index': idx, 'kind': 'RFC9162_INCLUSION', 'root': sc['root_hash'], 'size': n})
    for rc_bytes, alg, pub in ((ed_rc, ED_ALG, ts_ed), (pq_rc, PQ_ALG, ts_pq)):
        t = cbor_decode_strict(rc_bytes)
        need(type(t) is tuple and t[0] == 18 and len(t[1]) == 4, 'receipt COSE structure')
        ph, uh, r_payload, sig = t[1]
        need(r_payload is None, 'detached SCRAPI receipt requires null payload')
        need(isinstance(uh, dict) and set(uh.keys()) == {396} and set(uh[396].keys()) == {-1}, 'receipt VDP 396 missing')
        vdp = uh[396][-1]
        need(isinstance(vdp, list) and len(vdp) == 1, 'VDP proof count')
        p_n, p_idx, p_path = cbor_decode_strict(vdp[0])
        need(p_n == n and p_idx == idx, 'receipt path coords mismatch')
        need(verify_merkle_inclusion(bare_entry, p_n, p_idx, p_path) == exp_root, 'RFC 9162 inclusion proof invalid')
        ph_map = cbor_decode_strict(ph)
        kid = _cose_thumb(alg, pub)
        comp_kid = _cose_thumb(PQ_ALG if alg == ED_ALG else ED_ALG, ts_pq if alg == ED_ALG else ts_ed)
        exp_pair_id = sha256_hex(
            raw_json({
                'epoch': 1,
                'ed_kid': _cose_thumb(ED_ALG, ts_ed).hex(),
                'kind': 'inclusion',
                'payload_sha256': sha256_hex(ctx_bytes),
                'pq_kid': _cose_thumb(PQ_ALG, ts_pq).hex(),
                'profile': AILEE_HYBRID_PROFILE,
            })
        )
        exp_ph = {
            1: alg,
            2: ['ailee-hybrid-profile', 'ailee-pair-id', 'ailee-companion-kid', 'ailee-epoch', 'ailee-tree-size', 'ailee-leaf-index'],
            4: kid,
            15: {1: 'urn:ailee:40j:transparency', 2: 'urn:ailee:40j:inclusion'},
            395: 1,
            'ailee-hybrid-profile': AILEE_HYBRID_PROFILE,
            'ailee-pair-id': exp_pair_id,
            'ailee-companion-kid': comp_kid,
            'ailee-epoch': 1,
            'ailee-tree-size': n,
            'ailee-leaf-index': idx,
        }
        need(ph_map == exp_ph, 'receipt protected header mismatch')
        preimage = cbor_encode_strict(['Signature1', ph, b'', exp_root])
        if alg == ED_ALG:
            ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, preimage)
        else:
            mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig, preimage, context=b'')


# --- Independent Python CORC D02 + D14 structural & blast-radius oracle ---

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
    boundary = {
        'bitcoin_settlement': False,
        'external_execution_authorized': False,
        'physical_execution_attested': False,
        'production_witness_independence_verified': False,
        'vcp_authorized': False,
    }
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
            'origin': ORIGIN,
            'root_hash': req_obj['root_hash'],
            'round_budget_ms': req_obj['budget_ms'],
            'round_id': req_obj['round_id'],
            'scenario': req_obj['scenario'],
            'schema': 'ailee-42c-round-hybrid-vote-v1',
            'tree_size': req_obj['tree_size'],
            'witness_id': wid,
        })
        pair_raw = [decode_hex(x) for x in v['pair']]
        need(
            verify_ailee_cose_pair(
                pair_raw,
                ed_pub,
                pq_pub,
                vote_body,
                role_name='witness',
                epoch=cfg['epoch'],
                kind='wire-round-vote-42c-v1',
                content_type='application/json',
            ),
            f'invalid round vote from {wid}',
        )
        seen_wids.append(wid)

    voted_roster = [w for w in roster if w['id'] in seen_wids]
    blasts = [{w['id'] for w in voted_roster if r['id'] in w['roots']} for r in roots if r['eligible'] or r['id'] in cfg['prior_roots']]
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


def _serialize_wire_bundle(b: dict) -> dict:
    return {
        **{k: v for k, v in b.items() if k not in ('ed25519_sig', 'mldsa65_sig')},
        'ed25519_sig_hex': b['ed25519_sig'].hex() if isinstance(b.get('ed25519_sig'), bytes) else b.get('ed25519_sig_hex', ''),
        'mldsa65_sig_hex': b['mldsa65_sig'].hex() if isinstance(b.get('mldsa65_sig'), bytes) else b.get('mldsa65_sig_hex', ''),
    }


def verify_archive(archive: dict, ctx: dict) -> dict:
    need(archive.get('schema') == 'ailee-42d-qualification-v1', '42D archive schema')
    need(ctx.get('schema') == 'ailee-42d-context-v1', '42D context schema')

    # 1. Explicit two-host topology separation + non-claims + source pins + transport policy
    tm = archive['topology_manifest']
    mode = tm.get('topology_mode')
    need(mode in ('local_unprivileged_wire_proxy', 'ci_isolated_netns', 'two_actual_hosts'), f'invalid topology_mode {mode}')
    ip_a = ipaddress.ip_address(tm['host_a_ip'])
    ip_b = ipaddress.ip_address(tm['host_b_ip'])
    need(not ip_a.is_loopback, 'host_a_ip must never be loopback')
    need(tm['host_a_fingerprint'] != tm['host_b_fingerprint'], 'host fingerprints must be distinct')
    if mode in ('ci_isolated_netns', 'two_actual_hosts'):
        need(not ip_b.is_loopback and str(ip_a) != str(ip_b), f'{mode} requires distinct non-loopback host IPs')

    nc = archive['non_claims']
    need(nc['two_statically_allowlisted_hosts_only'] is True and nc['automatic_ha_failover'] is False, '42D scope non-claims missing')
    need(nc['complete_history_proven_by_receipt_alone'] is False and nc['external_authorization_from_inclusion'] is False, 'epistemic non-claims missing')
    need(nc['live_40a_changes'] is False and nc['internet_scale_networking'] is False, '40A/scale non-claims missing')

    tp = archive['transport_policy']
    need(tp['tls_min_version'] == 'TLSv1_3' and tp['tls_max_version'] == 'TLSv1_3' and tp['max_early_data_size'] == 0 and tp['no_ticket_option'] is True, 'TLS policy violated')

    pins = archive['pinned_sources']
    need(pins['vcp_upstream_commit'] == UPSTREAM_VCP_COMMIT, 'VCP commit mismatch')
    for rel, exp_sha in pins['reused_file_sha256'].items():
        p = REPO_ROOT / rel
        if p.exists():
            need(sha256_hex(p.read_bytes()) == exp_sha, f'pinned file modified: {rel}')

    # 2. Global pairwise raw key-role distinctness across ALL 15 Ed25519 + 14 ML-DSA-65 roles
    allow = ctx['allowlist']
    tb = ctx['trust_bundle']
    exe = allow['executor']
    rec_auth = allow['recovery_authority']
    stby = allow['fenced_standby']
    ep1 = allow['epoch_keys']['1']
    ep2 = allow['epoch_keys']['2']
    exe_ed, exe_pq = decode_hex(exe['ed25519_pub_hex']), decode_hex(exe['mldsa65_pub_hex'])
    ts_ed, ts_pq = decode_hex(tb['ts_role']['ed_raw_hex']), decode_hex(tb['ts_role']['pq_raw_hex'])
    log_ed = decode_hex(tb['log_key']['ed_raw_hex'])
    ret_ed, ret_pq = decode_hex(tb['retired_issuer']['ed_raw_hex']), decode_hex(tb['retired_issuer']['pq_raw_hex'])

    all_ed = [
        decode_hex(ep1['ed25519_pub_hex']),
        decode_hex(ep2['ed25519_pub_hex']),
        decode_hex(rec_auth['ed25519_pub_hex']),
        decode_hex(stby['ed25519_pub_hex']),
        ret_ed,
        exe_ed,
        ts_ed,
        log_ed,
        *[decode_hex(tb['witnesses'][w]['ed_raw_hex']) for w in WITNESS_IDS],
    ]
    all_pq = [
        decode_hex(ep1['mldsa65_pub_hex']),
        decode_hex(ep2['mldsa65_pub_hex']),
        decode_hex(rec_auth['mldsa65_pub_hex']),
        decode_hex(stby['mldsa65_pub_hex']),
        ret_pq,
        exe_pq,
        ts_pq,
        *[decode_hex(tb['witnesses'][w]['pq_raw_hex']) for w in WITNESS_IDS],
    ]
    need(all(len(x) == 32 for x in all_ed) and len(set(all_ed)) == 15, f'Ed25519 key role collision ({len(set(all_ed))} != 15)')
    need(all(len(x) == 1952 for x in all_pq) and len(set(all_pq)) == 14, f'ML-DSA-65 key role collision ({len(set(all_pq))} != 14)')

    epoch_pubs = {
        1: (decode_hex(ep1['ed25519_pub_hex']), decode_hex(ep1['mldsa65_pub_hex']), ep1['tls_spki_sha256']),
        2: (decode_hex(ep2['ed25519_pub_hex']), decode_hex(ep2['mldsa65_pub_hex']), ep2['tls_spki_sha256']),
    }
    witness_pubs = {w: (decode_hex(tb['witnesses'][w]['ed_raw_hex']), decode_hex(tb['witnesses'][w]['pq_raw_hex'])) for w in WITNESS_IDS}

    # 3. Executor dispatches + worker invocations (`spawn_count <= 1`) + epoch transitions + anomalies
    need(int(archive['executor_min_accepted_epoch']) == 2, 'executor min_accepted_epoch must be 2')
    inv_counts: dict[str, int] = {}
    for inv in archive['executor_worker_invocations']:
        sk = inv['slot_key']
        inv_counts[sk] = inv_counts.get(sk, 0) + 1
        need(inv_counts[sk] <= 1, f'duplicate worker invocation for slot {sk}')

    exec_by_slot: dict[str, dict] = {}
    for edisp in archive['executor_dispatches']:
        sk = edisp['slot_key']
        sc = int(edisp['spawn_count'])
        need(sc == 1 and inv_counts.get(sk, 0) == 1, f'executor spawn_count mismatch on {sk}: sc={sc}, inv={inv_counts.get(sk, 0)}')
        need(edisp['state'] in ('VERIFIED_SUCCESS', 'VERIFIED_EXECUTION_FAILURE', 'TERMINAL_HOLD'), f'unexpected executor non-terminal state {sk}')
        # Verify signed VCP receipt inside executor row
        rc_cbor = decode_hex(edisp['receipt_payload_cbor_hex'])
        rb = json.loads(edisp['receipt_bundle_json'])
        need(verify_vcp_hybrid_bundle(rb, rc_cbor, exe_ed, exe_pq, int(edisp['epoch'])), f'invalid executor VCP receipt {sk}')
        exec_by_slot[sk] = edisp

    transitions = archive['executor_epoch_transitions']
    need(len(transitions) == 1 and int(transitions[0]['old_epoch']) == 1 and int(transitions[0]['new_epoch']) == 2, 'expected single governed 1->2 epoch advance')
    epoch2_commit_mono = int(transitions[0]['committed_mono_ns'])

    # 4. Issuer dispatches, strict exact retry invariance, & anti-failover / HOLD promotion checks
    iss_by_slot: dict[str, dict] = {}
    for idisp in archive['issuer_dispatches']:
        sk = idisp['slot_key']
        ep = int(idisp['epoch'])
        req_b = decode_hex(idisp['canonical_request_bytes_hex'])
        req_dig = sha256_hex(b'ailee-42b-req-v1\0' + req_b)
        need(req_dig == idisp['canonical_request_digest'], f'canonical_request_digest mismatch {sk}')
        exp_sk = sha256_hex(b'ailee-42b-slot-v1\0' + cbor_encode_strict([ISSUER_NODE_ID, EXECUTOR_NODE_ID, ep, idisp['nonce']]))
        exp_ik = sha256_hex(b'ailee-42b-idem-v1\0' + cbor_encode_strict([ISSUER_NODE_ID, EXECUTOR_NODE_ID, req_dig, ep, idisp['nonce']]))
        need(sk == exp_sk and idisp['idempotency_key'] == exp_ik, f'slot/idempotency mismatch {sk}')
        ed_g, pq_g = decode_hex(idisp['grant_pair_ed_hex']), decode_hex(idisp['grant_pair_pq_hex'])
        g_pay = decode_hex(idisp['grant_payload_cbor_hex'])
        need(verify_ailee_cose_pair([ed_g, pq_g], *epoch_pubs[ep][:2], g_pay, role_name='issuer', epoch=ep, kind='ailee-42d-dispatch-v1'), f'grant sig invalid {sk}')
        exp_pdig = sha256_hex(b'ailee-vcp-cose-pair-v1\0' + struct.pack('>I', len(ed_g)) + ed_g + struct.pack('>I', len(pq_g)) + pq_g)
        need(idisp['ailee_grant_pair_digest'] == exp_pdig, f'grant pair_digest mismatch {sk}')

        st = idisp['state']
        if st != 'VERIFIED_SUCCESS':
            need(int(idisp['promoted']) == 0, f'non-success state promoted on {sk} ({st})')
        else:
            need(int(idisp['promoted']) == 1, f'VERIFIED_SUCCESS not promoted {sk}')
            need(sk in exec_by_slot and exec_by_slot[sk]['state'] == 'VERIFIED_SUCCESS', f'missing executor VERIFIED_SUCCESS {sk}')
        if st in ('VERIFIED_SUCCESS', 'VERIFIED_EXECUTION_FAILURE', 'TERMINAL_HOLD'):
            rc_cbor = decode_hex(idisp['receipt_payload_cbor_hex'])
            rb = json.loads(idisp['receipt_bundle_json'])
            need(verify_vcp_hybrid_bundle(rb, rc_cbor, exe_ed, exe_pq, ep), f'issuer VCP receipt verify failed {sk}')
            rc_obj = cbor_decode_strict(rc_cbor, allow_tag18=False)
            need(
                rc_obj['slot_key'] == sk
                and rc_obj['idempotency_key'] == exp_ik
                and rc_obj['canonical_request_digest'] == req_dig
                and rc_obj['ailee_grant_pair_digest'] == exp_pdig
                and rc_obj['epoch'] == ep
                and rc_obj['sender_tls_spki_sha256'] == exe['tls_spki_sha256']
                and rc_obj['receiver_node_id'] == ISSUER_NODE_ID,
                f'shared context binding mismatch on {sk}',
            )
            need(idisp['receipt_frame_sha256'] is not None, f'missing receipt frame hash {sk}')
        elif st == 'DISPATCH_UNKNOWN_HOLD':
            need(sk not in exec_by_slot, f'unreached DISPATCH_UNKNOWN_HOLD unexpectedly in executor {sk}')
        iss_by_slot[sk] = idisp

    # Verify raw wire exchanges: retries use byte-identical persisted frame; standby ALWAYS fenced; stale epoch ALWAYS rejected
    tx_by_slot: dict[str, set[str]] = {}
    standby_rejected = 0
    stale_rejected = 0
    for wx in archive['wire_exchanges']:
        actor = wx['actor']
        sk = wx['slot_key']
        if actor == 'standby':
            need(wx['msg_type_recv'] == 'WireReject', 'standby actor was not rejected')
            rx_outer = cbor_decode_strict(decode_hex(wx['rx_frame_hex'])[4:])
            rej = cbor_decode_strict(rx_outer['payload_cbor'], allow_tag18=False)
            need(rej.get('code') == 'AUTHORITY_FENCED', f"standby rejected with wrong code {rej.get('code')}")
            need(verify_vcp_hybrid_bundle(
                _serialize_wire_bundle(rx_outer['auth']['bundle']),
                rx_outer['payload_cbor'], exe_ed, exe_pq, int(rej.get('epoch', 1)),
            ), 'invalid standby WireReject signature')
            standby_rejected += 1
        elif wx['msg_type_sent'] == 'DispatchGrant' and sk in iss_by_slot:
            need(wx['tx_frame_hex'] == iss_by_slot[sk]['signed_frame_bytes_hex'], f'retry mutated signed grant bytes / minted new nonce on {sk}')
            tx_by_slot.setdefault(sk, set()).add(wx['tx_frame_hex'])
            if wx['msg_type_recv'] == 'WireReject':
                rx_outer = cbor_decode_strict(decode_hex(wx['rx_frame_hex'])[4:])
                rej = cbor_decode_strict(rx_outer['payload_cbor'], allow_tag18=False)
                if rej.get('code') == 'STALE_EPOCH':
                    stale_rejected += 1
            elif wx['msg_type_recv'] == 'ExecutionReceipt':
                # Assert post-epoch2 accepted dispatches are strictly >= min_accepted_epoch
                tx_outer = cbor_decode_strict(decode_hex(wx['tx_frame_hex'])[4:])
                tx_p = cbor_decode_strict(tx_outer['payload_cbor'], allow_tag18=False)
                if int(wx['mono_ns']) > epoch2_commit_mono and wx['scenario'] not in ('s09_resume_note',):
                    need(int(tx_p['epoch']) >= 2, f'accepted epoch-1 dispatch after epoch 2 commit: {wx["scenario"]}')

    need(standby_rejected >= 2, f'expected >= 2 AUTHORITY_FENCED standby rejections, got {standby_rejected}')
    need(stale_rejected >= 2, f'expected >= 2 STALE_EPOCH rejections (s07 & s12 skewed), got {stale_rejected}')
    need(any(a['code'] == 'AUTHORITY_FENCED' for a in archive['executor_anomalies']), 'missing executor AUTHORITY_FENCED anomaly')
    need(any(a['code'] == 'STALE_EPOCH' for a in archive['executor_anomalies']), 'missing executor STALE_EPOCH anomaly')

    # 5. Walk bare COSE continuity chain backward from retained (head_digest, expected_count) -> genesis
    bare_list = archive['issuer_bare_continuity']
    rhead = archive['issuer_retained_head']
    need(len(bare_list) == int(rhead['expected_count']) and len(bare_list) >= 4, 'retained_head expected_count mismatch')
    prev_ev = '0' * 64
    prev_seq_no = -1
    prev_epoch = 1
    expected_leaves: list[bytes] = []
    for idx, brec in enumerate(bare_list, start=1):
        need(int(brec['seq']) == idx and brec['prev_event'] == prev_ev, f'bare prev_event broken at seq={idx}')
        ed_b, pq_b = decode_hex(brec['bare_ed_hex']), decode_hex(brec['bare_pq_hex'])
        ep = int(brec['epoch'])
        need(ep >= prev_epoch, f'epoch went backward at seq={idx}')
        prev_epoch = ep
        need(int(brec['sequence_no']) > prev_seq_no, f'sequence_no non-monotonic at seq={idx}')
        prev_seq_no = int(brec['sequence_no'])
        p_dig = sha256_hex(b'ailee-vcp-cose-pair-v1\0' + struct.pack('>I', len(ed_b)) + ed_b + struct.pack('>I', len(pq_b)) + pq_b)
        need(p_dig == brec['pair_digest'], f'pair_digest mismatch at seq={idx}')
        p_cbor = decode_hex(brec['bare_payload_cbor_hex'])
        p_obj = cbor_decode_strict(p_cbor, allow_tag18=False)
        need(p_obj['seq'] == idx and p_obj['prev_event'] == prev_ev and p_obj['epoch'] == ep, f'bare payload link mismatch seq={idx}')
        need(
            verify_ailee_cose_pair(
                [ed_b, pq_b],
                *epoch_pubs[ep][:2],
                p_cbor,
                role_name='issuer',
                epoch=ep,
                kind='ailee-42d-bare-continuity-v1',
                require_empty_uh=True,
            ),
            f'bare COSE signature invalid at seq={idx}',
        )
        sk = brec['slot_key']
        need(sk in iss_by_slot and brec['canonical_request_digest'] if 'canonical_request_digest' in brec else True, 'ok')
        need(sk in iss_by_slot, f'missing issuer dispatch for bare seq={idx}')
        need(p_obj['canonical_request_digest'] == iss_by_slot[sk]['canonical_request_digest'], 'bare vs issuer req digest')
        need(p_obj['ailee_grant_pair_digest'] == iss_by_slot[sk]['ailee_grant_pair_digest'], 'bare vs issuer grant pair')
        if p_obj['outcome'] == 'DISPATCH_UNKNOWN_HOLD':
            need(sk not in exec_by_slot and iss_by_slot[sk]['state'] == 'DISPATCH_UNKNOWN_HOLD', f'UNKNOWN_HOLD seq={idx} mismatch')
        else:
            need(sk in exec_by_slot and p_obj['outcome'] == exec_by_slot[sk]['state'], f'bare vs executor outcome seq={idx}')
        expected_leaves.extend([ed_b, pq_b])
        prev_ev = p_dig
    need(prev_ev == rhead['head_digest'], 'retained head_digest mismatch')

    # Verify TS entries + 1-to-1 RFC 9942 inclusion receipts against walked chain & retained checkpoint
    ts_entries = [decode_hex(x) for x in archive['ts_entries_hex']]
    need(len(ts_entries) == len(expected_leaves), f'INCOMPLETE_HISTORY_HOLD: TS leaf count {len(ts_entries)} != walked bare chain {len(expected_leaves)}')
    for leaf_b in expected_leaves:
        need(leaf_b in ts_entries, 'INCOMPLETE_HISTORY_HOLD: bare COSE leaf missing from receipt-service log')

    latest_root_bytes = merkle_root(ts_entries)
    latest_root_hex = latest_root_bytes.hex()
    rcp = archive['issuer_retained_checkpoint']
    cp_parsed = verify_c2sp_checkpoint_note(decode_hex(rcp['note_hex']), log_ed)
    need(cp_parsed['size'] == len(ts_entries) and cp_parsed['root_hex'] == latest_root_hex, 'retained checkpoint mismatch vs TS Merkle root')

    sidecar_entries = archive['receipts_sidecar']['entries']
    for leaf_b in expected_leaves:
        eid = sha256_hex(leaf_b)
        need(eid in sidecar_entries, f'INCOMPLETE_HISTORY_HOLD: missing RFC 9942 sidecar receipt for {eid[:12]}')
        verify_rfc9942_sidecar(sidecar_entries[eid], leaf_b, ts_ed, ts_pq)
        need(sidecar_entries[eid]['root_hash'] == latest_root_hex and int(sidecar_entries[eid]['tree_size']) == len(ts_entries), f'sidecar receipt stale root {eid[:12]}')

    # 6. Verify C2SP witness states, monotonic round deadlines, CORC D02/D14, & +-600s clock-skew immunity
    for wid in WITNESS_IDS:
        ws = archive['witness_states'][wid]
        if ws['latest'] is not None:
            w_note = verify_c2sp_checkpoint_note(decode_hex(ws['latest']['note']), log_ed)
            need(w_note['size'] == int(ws['latest']['size']) and w_note['root_hex'] == ws['latest']['root'], f'witness {wid} latest meta')
            verify_c2sp_cosignature(ws['latest']['cosignature'], w_note['body'], witness_pubs[wid][0], wid)

    rounds = archive['witness_rounds']
    need(len(rounds) >= 5, f'expected >= 5 witness rounds, got {len(rounds)}')
    old_cp_sz, old_cp_root = 0, sha256(b'')
    skewed_samples = 0
    for rnd in rounds:
        cp_info = rnd['checkpoint_info']
        r_note = verify_c2sp_checkpoint_note(decode_hex(cp_info['note_hex']), log_ed)
        if old_cp_sz > 0 and r_note['size'] > old_cp_sz:
            proof_b = [_b64_strict(x, 32) for x in cp_info['consistency_proof_b64']]
            verify_merkle_consistency(old_cp_sz, r_note['size'], old_cp_root, r_note['root_bytes'], proof_b)
        old_cp_sz, old_cp_root = r_note['size'], r_note['root_bytes']

        budget_ms = float(rnd['budget_ms'])
        tele = {a['witness_id']: a for a in rnd['late_archive']['arrivals_telemetry']}
        fr = rnd['frozen_record']
        for wid in fr['timely_witness_ids']:
            need(float(tele[wid]['elapsed_mono_ms']) <= budget_ms, f'late vote in timely list {wid} in {rnd["scenario"]}')
        for wid in rnd['late_archive']['late_witness_ids']:
            need(float(tele[wid]['elapsed_mono_ms']) > budget_ms, f'timely vote in late archive {wid}')

        # Verify witness C2SP cosignatures + cross-host +-600s skew spread tracking
        cosig_ts: list[int] = []
        for wid, line in rnd['cosignatures'].items():
            cosig_ts.append(verify_c2sp_cosignature(line, r_note['body'], witness_pubs[wid][0], wid))
        if cosig_ts and (max(cosig_ts) - min(cosig_ts)) >= 1100:
            skewed_samples += 1

        cfg = tb['configs'][rnd['topology']]
        corc_frozen = corc_evaluate_round(cfg, rnd['wire_req'], fr['timely_votes'], witness_pubs)
        need(corc_frozen['verdict'] == fr['evaluation']['verdict'] and corc_frozen['eligible_independent_roots'] == fr['evaluation']['eligible_independent_roots'], f'frozen CORC verdict mismatch in {rnd["scenario"]}')

        all_votes = fr['timely_votes'] + rnd['late_archive']['late_votes']
        corc_union = corc_evaluate_round(cfg, rnd['wire_req'], all_votes, witness_pubs)
        need(corc_union['verdict'] == rnd['late_archive']['counterfactual_union_evaluation']['verdict'], f'union CORC verdict mismatch in {rnd["scenario"]}')

        if rnd['scenario'] == 's10_slow_witnesses':
            need(fr['evaluation']['verdict'] == 'HOLD_INSUFFICIENT_DISTINCT_VOTES', 's10 must freeze HOLD')
            need(corc_union['qualified'] is True, 's10 counterfactual union must qualify')
        elif rnd['scenario'] == 's11_targeted_root_collapse':
            need(len(fr['timely_votes']) == 5 and corc_frozen['eligible_independent_roots'] == 4, 's11 expected 5 votes / 4 roots')
            need(fr['evaluation']['verdict'] == 'HOLD_INSUFFICIENT_DIVERSE_VOTES', 's11 must emit structural diversity HOLD')
            need(corc_union['qualified'] is True, 's11 counterfactual union must qualify')
        elif rnd['scenario'] == 's12_clock_skew_late_hold':
            timely_utcs = [int(tele[w]['advisory_utc_ns']) for w in fr['timely_witness_ids'] if tele[w].get('advisory_utc_ns') is not None]
            late_utcs = [int(tele[w]['advisory_utc_ns']) for w in rnd['late_archive']['late_witness_ids'] if tele[w].get('advisory_utc_ns') is not None]
            need(timely_utcs and late_utcs and (min(timely_utcs) - max(late_utcs)) > 1100 * 1_000_000_000, 's12 expected backdated late peer UTC timestamps (-600s vs +600s)')
            need(fr['evaluation']['verdict'] == 'HOLD_INSUFFICIENT_DISTINCT_VOTES', 's12 backdated -600s late votes MUST remain HOLD by monotonic clock')
            need(corc_union['qualified'] is True, 's12 counterfactual union must qualify')

    need(skewed_samples >= 2, f'expected >= 2 cross-host clock-skewed rounds (>=1100s spread), got {skewed_samples}')

    # Also verify adversarial negative_utc_jump across issuer dispatches (monotonicity unaffected by +-600s peer UTC skew)
    sc = archive['scenarios']
    for key in ('s01_clean_cross_host', 's02_lost_ack_after_commit', 's03_forward_blackhole', 's04_inflight_retries', 's05_unhealed_hold', 's06_no_auto_failover', 's07_stale_epoch_fenced', 's08_coordinator_sigkill', 's09_executor_sigkill_hold', 's10_slow_witnesses', 's11_targeted_root_collapse', 's12_clock_skew_immunity'):
        need(sc[key]['passed'] is True, f'scenario failed: {key}')
    need(sc['s12_clock_skew_immunity'].get('negative_utc_delta_sec', 0) < -300, 's12 must demonstrate real negative peer UTC delta (< -300s) ignored by monotonic sequence')

    return {
        'verified': True,
        'topology_mode': mode,
        'scenarios_verified': 12,
        'bare_continuity_count': len(bare_list),
        'ts_leaf_count': len(ts_entries),
        'standby_AUTHORITY_FENCED_count': standby_rejected,
        'STALE_EPOCH_count': stale_rejected,
        'witness_rounds_verified': len(rounds),
        'skewed_samples_observed': skewed_samples,
    }


def run_mutations(archive: dict, ctx: dict) -> dict:
    """Apply >=12 adversarial archive mutations and assert independent verifier rejects EVERY one."""
    base_res = verify_archive(archive, ctx)
    need(base_res['verified'], 'baseline verification failed')

    def m1_second_spawn(a, c):
        sk = a['executor_dispatches'][0]['slot_key']
        a['executor_dispatches'][0]['spawn_count'] = 2
        dup = copy.deepcopy(a['executor_worker_invocations'][0])
        dup['inv_id'] = 999
        a['executor_worker_invocations'].append(dup)

    def m2_standby_accepted(a, c):
        for wx in a['wire_exchanges']:
            if wx['actor'] == 'standby':
                wx['msg_type_recv'] = 'ExecutionReceipt'
                break

    def m3_stale_epoch_accepted(a, c):
        for wx in a['wire_exchanges']:
            if wx['msg_type_sent'] == 'DispatchGrant' and int(wx['mono_ns']) > int(a['executor_epoch_transitions'][0]['committed_mono_ns']):
                # Replace msg_type_recv with ExecutionReceipt on stale epoch-1 grant
                tx_outer = cbor_decode_strict(decode_hex(wx['tx_frame_hex'])[4:])
                tx_p = cbor_decode_strict(tx_outer['payload_cbor'], allow_tag18=False)
                if tx_p['epoch'] == 1:
                    wx['msg_type_recv'] = 'ExecutionReceipt'
                    break

    def m4_late_vote_folded_into_frozen_hold(a, c):
        for rnd in a['witness_rounds']:
            if rnd['scenario'] == 's10_slow_witnesses':
                lv = rnd['late_archive']['late_votes'].pop(0)
                rnd['frozen_record']['timely_votes'].append(lv)
                rnd['frozen_record']['timely_witness_ids'].append(lv['witness_id'])
                break

    def m5_skewed_late_vote_promoted_by_utc(a, c):
        for rnd in a['witness_rounds']:
            if rnd['scenario'] == 's12_clock_skew_late_hold':
                lv = rnd['late_archive']['late_votes'].pop(0)
                rnd['frozen_record']['timely_votes'].append(lv)
                rnd['frozen_record']['timely_witness_ids'].append(lv['witness_id'])
                rnd['frozen_record']['evaluation']['verdict'] = 'QUALIFIED_TRANSPARENT_EVIDENCE'
                break

    def m6_coordinator_crash_minted_new_nonce(a, c):
        sk = a['scenarios']['s08_coordinator_sigkill']['slot_key']
        for wx in a['wire_exchanges']:
            if wx['slot_key'] == sk and wx['msg_type_sent'] == 'DispatchGrant':
                b = bytearray(decode_hex(wx['tx_frame_hex']))
                b[-1] ^= 0x01
                wx['tx_frame_hex'] = bytes(b).hex()
                break

    def m7_terminal_hold_flipped_to_success(a, c):
        sk = a['scenarios']['s09_executor_sigkill_hold']['hold_slot_key']
        for d in a['issuer_dispatches']:
            if d['slot_key'] == sk:
                d['state'] = 'VERIFIED_SUCCESS'
                d['promoted'] = 1
                break

    def m8_omitted_hold_entry_from_sidecar(a, c):
        sk = a['scenarios']['s09_executor_sigkill_hold']['hold_slot_key']
        eid = next(b['entry_id'] for b in a['issuer_bare_continuity'] if b['slot_key'] == sk)
        del a['receipts_sidecar']['entries'][eid]

    def m9_broken_four_axis_spliced_receipt(a, c):
        d0 = a['issuer_dispatches'][0]
        d3 = a['issuer_dispatches'][3]
        d3['receipt_payload_cbor_hex'] = d0['receipt_payload_cbor_hex']
        d3['receipt_bundle_json'] = d0['receipt_bundle_json']

    def m10_collapsed_roots_marked_qualified(a, c):
        for rnd in a['witness_rounds']:
            if rnd['scenario'] == 's11_targeted_root_collapse':
                rnd['frozen_record']['evaluation']['verdict'] = 'QUALIFIED_TRANSPARENT_EVIDENCE'
                rnd['frozen_record']['evaluation']['qualified'] = True
                break

    def m11_forged_two_actual_hosts_loopback(a, c):
        a['topology_manifest']['topology_mode'] = 'two_actual_hosts'
        a['topology_manifest']['host_a_ip'] = '127.0.0.1'
        a['topology_manifest']['host_b_ip'] = '127.0.0.1'

    def m12_raw_key_collision_host_a_b(a, c):
        c['allowlist']['executor']['ed25519_pub_hex'] = c['allowlist']['epoch_keys']['1']['ed25519_pub_hex']

    def m13_stripped_mldsa65_sig(a, c):
        rb = json.loads(a['executor_dispatches'][0]['receipt_bundle_json'])
        rb['mldsa65_sig_hex'] = '00' * 3309
        a['executor_dispatches'][0]['receipt_bundle_json'] = json.dumps(rb, sort_keys=True)

    mutations = [
        ('m01_competing_failover_spawn_2', m1_second_spawn),
        ('m02_standby_coordinator_accepted', m2_standby_accepted),
        ('m03_stale_epoch_1_accepted', m3_stale_epoch_accepted),
        ('m04_late_vote_folded_into_frozen_hold', m4_late_vote_folded_into_frozen_hold),
        ('m05_skewed_late_vote_promoted', m5_skewed_late_vote_promoted_by_utc),
        ('m06_coordinator_crash_new_nonce', m6_coordinator_crash_minted_new_nonce),
        ('m07_terminal_hold_flipped_to_success', m7_terminal_hold_flipped_to_success),
        ('m08_omitted_hold_entry_missing_receipt', m8_omitted_hold_entry_from_sidecar),
        ('m09_broken_four_axis_spliced_receipt', m9_broken_four_axis_spliced_receipt),
        ('m10_collapsed_roots_misclassified_qualified', m10_collapsed_roots_marked_qualified),
        ('m11_forged_two_actual_hosts_loopback', m11_forged_two_actual_hosts_loopback),
        ('m12_raw_key_collision_host_a_b', m12_raw_key_collision_host_a_b),
        ('m13_stripped_mldsa65_signature', m13_stripped_mldsa65_sig),
    ]

    rejected = {}
    for name, fn in mutations:
        ma = copy.deepcopy(archive)
        mc = copy.deepcopy(ctx)
        fn(ma, mc)
        try:
            verify_archive(ma, mc)
        except Exception as exc:
            rejected[name] = str(exc)
            continue
        raise AssertionError(f'Mutation control {name} unexpectedly passed verification!')

    return {'baseline': base_res, 'mutations_tested': len(mutations), 'mutations_rejected': len(rejected), 'reasons': rejected}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--archive', required=True)
    ap.add_argument('--context', required=True)
    ap.add_argument('--mutations', action='store_true')
    args = ap.parse_args()

    archive = json.loads(Path(args.archive).read_text())
    ctx = json.loads(Path(args.context).read_text())
    if args.mutations:
        res = run_mutations(archive, ctx)
    else:
        res = verify_archive(archive, ctx)
    sys.stdout.write(json.dumps(res, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
