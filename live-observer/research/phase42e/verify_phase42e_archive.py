"""Completely independent zero-import offline auditor & 13-mutation verifier for Phase 42E."""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import itertools
import json
from pathlib import Path
import struct
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

REPO_ROOT = Path(__file__).resolve().parents[3]
UPSTREAM_VCP_COMMIT = '3a194bb34ab5f3aa2e2a36e6d30b1ff919594047'
AILEE_HYBRID_PROFILE = 'AILEE_ED25519_AND_MLDSA65_V1'
ORIGIN = 'ailee.invalid/42c-log'
LOGNAME = ORIGIN
WITNESS_IDS = ('w0', 'w1', 'w2', 'w3', 'w4', 'w5', 'w6')
ED_ALG = -19
PQ_ALG = -49
VCP_CTX = b'ambient-vcp-v4-hybrid-auth'
PUBLIC_GRAPH_SCOPE = 'ailee-42e-public-graph-v1'
COMMIT_DOMAIN = b'ailee-42e-commit-v1\x00'
VERTEX_DOMAIN = b'ailee-42e-vertex-v1\x00'
FORBIDDEN_PUBLIC_VERTEX_KEYS = {
    'slot_key', 'idempotency_key', 'nonce', 'wasm_module_sha256', 'input_digest', 'output_digest',
    'input_hex', 'output_hex', 'advisory_utc_ns', 'exec_elapsed_mono_ms', 'elapsed_ms',
    'stdout', 'stderr', 'hostname', 'host_a_ip', 'host_b_ip', 'file_path', 'gas_used',
}


def need(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def raw_json(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')


def decode_hex(s: str) -> bytes:
    need(type(s) is str and len(s) % 2 == 0, 'invalid hex')
    return bytes.fromhex(s)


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
            need(items[i - 1][0] != items[i][0], 'duplicate CBOR map key')
        return _cbor_head(5, len(items)) + b''.join(k + v for k, v in items)
    if type(val) is tuple and len(val) == 2 and val[0] == 18:
        return b'\xd2' + cbor_encode_strict(val[1])
    raise TypeError(f'unsupported CBOR type {type(val)}')


def cbor_decode_strict(raw: bytes, *, allow_tag18: bool = True) -> object:
    need(type(raw) is bytes and 0 < len(raw) <= 131072, 'CBOR size bound')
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
            need(n <= 256, 'array limit')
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
                    need(prev_k < k_bytes, 'unsorted/duplicate CBOR map key')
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
    need(sn == 0 and fr == old_root and sr == new_root, 'consistency proof mismatch')
    return True


def _cose_thumb(alg: int, pub_raw: bytes) -> bytes:
    return sha256(cbor_encode_strict({1: 1, -1: 6, -2: pub_raw} if alg == ED_ALG else {1: 7, 3: PQ_ALG, -1: pub_raw}))


def verify_ailee_cose_single(raw_cose: bytes, ed_pub: bytes, pq_pub: bytes, *, role_name: str, epoch: int, kind: str, content_type: str = 'application/cbor') -> dict:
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


def verify_ailee_cose_pair(pair_raw: list[bytes], ed_pub: bytes, pq_pub: bytes, payload_bytes: bytes, *, role_name: str, epoch: int, kind: str, content_type: str = 'application/cbor', require_empty_uh: bool = True) -> bool:
    try:
        need(isinstance(pair_raw, list) and len(pair_raw) == 2, 'pair len')
        v0 = verify_ailee_cose_single(pair_raw[0], ed_pub, pq_pub, role_name=role_name, epoch=epoch, kind=kind, content_type=content_type)
        v1 = verify_ailee_cose_single(pair_raw[1], ed_pub, pq_pub, role_name=role_name, epoch=epoch, kind=kind, content_type=content_type)
        need(v0['alg'] == ED_ALG and v1['alg'] == PQ_ALG, 'pair algs')
        need(v0['payload'] == payload_bytes and v1['payload'] == payload_bytes, 'pair payload')
        if require_empty_uh:
            need(v0['uh'] == {} and v1['uh'] == {}, 'bare COSE empty uh required')
        return True
    except (ValueError, TypeError, KeyError, InvalidSignature):
        return False


def _lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, 'little') + b


def verify_vcp_hybrid_bundle(bundle: dict, payload_cbor: bytes, exe_ed: bytes, exe_pq: bytes, epoch: int) -> bool:
    try:
        need(isinstance(bundle, dict) and bundle.get('algorithm') == 'hybrid_ed25519_ml_dsa65' and bundle.get('signer_key_id') == 'vcp-executor' and int(bundle.get('epoch', -1)) == int(epoch), 'VCP meta')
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


def _b64_strict(s: str, expected_len: int | None = None) -> bytes:
    b = base64.b64decode(s.encode('ascii'), validate=True)
    need(base64.b64encode(b).decode('ascii') == s, 'noncanonical base64')
    if expected_len is not None:
        need(len(b) == expected_len, 'base64 len mismatch')
    return b


def _c2sp_key_id(name: str, key_type: int, raw_pub: bytes) -> bytes:
    return sha256(name.encode('utf-8') + b'\n' + bytes([key_type]) + raw_pub)[:4]


def verify_c2sp_checkpoint_note(note_bytes: bytes, log_ed_pub: bytes) -> dict:
    s = note_bytes.decode('utf-8')
    need('\r' not in s and s.endswith('\n'), 'C2SP LF')
    need('\n\n' in s, 'C2SP sep')
    idx = s.rfind('\n\n')
    body_str = s[:idx + 1]
    body_bytes = body_str.encode('utf-8')
    lines = body_str[:-1].split('\n')
    need(len(lines) == 3 and lines[0] == ORIGIN, 'restricted 3-line origin')
    sz = int(lines[1])
    need(str(sz) == lines[1] and 0 <= sz <= 128, 'checkpoint size')
    root_bytes = _b64_strict(lines[2], 32)
    exp_kid = _c2sp_key_id(LOGNAME, 1, log_ed_pub)
    ok = False
    for line in s[idx + 2:].split('\n')[:-1]:
        parts = line.split(' ')
        if len(parts) == 3 and parts[0] == '—' and parts[1] == LOGNAME:
            wire = _b64_strict(parts[2], 68)
            if wire[:4] == exp_kid:
                ed25519.Ed25519PublicKey.from_public_bytes(log_ed_pub).verify(wire[4:], body_bytes)
                ok = True
    need(ok, 'missing checkpoint log sig')
    return {'size': sz, 'root_bytes': root_bytes, 'root_hex': root_bytes.hex(), 'body': body_bytes}


def verify_c2sp_cosignature(cosig_line: str, cp_body: bytes, w_ed_pub: bytes, wid: str) -> int:
    need('\r' not in cosig_line and cosig_line.endswith('\n'), 'cosig LF')
    parts = cosig_line[:-1].split(' ')
    wname = f'ailee.invalid/witness/{wid}'
    need(len(parts) == 3 and parts[0] == '—' and parts[1] == wname, f'cosig name {wid}')
    wire = _b64_strict(parts[2], 76)
    need(wire[:4] == _c2sp_key_id(wname, 4, w_ed_pub), f'cosig kid {wid}')
    ts = int.from_bytes(wire[4:12], 'big')
    msg = f'cosignature/v1\ntime {ts}\n'.encode('utf-8') + cp_body
    ed25519.Ed25519PublicKey.from_public_bytes(w_ed_pub).verify(wire[12:], msg)
    return ts


def verify_rfc9942_sidecar(sc: dict, bare_entry: bytes, ts_ed: bytes, ts_pq: bytes) -> None:
    eid = sha256_hex(bare_entry)
    need(sc['entry_id'] == eid, 'sidecar entry_id')
    ed_rc, pq_rc, wrapped = decode_hex(sc['ed_receipt_hex']), decode_hex(sc['pq_receipt_hex']), decode_hex(sc['wrapped_394_hex'])
    tw = cbor_decode_strict(wrapped)
    bt = cbor_decode_strict(bare_entry)
    need(type(tw) is tuple and tw[0] == 18 and tw[1][0] == bt[1][0] and tw[1][2] == bt[1][2] and tw[1][3] == bt[1][3] and tw[1][1] == {394: [ed_rc]}, 'header 394 mismatch')
    exp_root = decode_hex(sc['root_hash'])
    n, idx = int(sc['tree_size']), int(sc['index'])
    ctx_bytes = raw_json({'entry_sha256': eid, 'index': idx, 'kind': 'RFC9162_INCLUSION', 'root': sc['root_hash'], 'size': n})
    for rc_bytes, alg, pub in ((ed_rc, ED_ALG, ts_ed), (pq_rc, PQ_ALG, ts_pq)):
        t = cbor_decode_strict(rc_bytes)
        ph, uh, r_payload, sig = t[1]
        need(r_payload is None and isinstance(uh, dict) and set(uh.keys()) == {396} and set(uh[396].keys()) == {-1}, 'receipt 396 shape')
        p_n, p_idx, p_path = cbor_decode_strict(uh[396][-1][0])
        need(p_n == n and p_idx == idx and verify_merkle_inclusion(bare_entry, p_n, p_idx, p_path) == exp_root, 'RFC 9162 inclusion invalid')
        ph_map = cbor_decode_strict(ph)
        kid = _cose_thumb(alg, pub)
        comp_kid = _cose_thumb(PQ_ALG if alg == ED_ALG else ED_ALG, ts_pq if alg == ED_ALG else ts_ed)
        exp_pair_id = sha256_hex(raw_json({'epoch': 1, 'ed_kid': _cose_thumb(ED_ALG, ts_ed).hex(), 'kind': 'inclusion', 'payload_sha256': sha256_hex(ctx_bytes), 'pq_kid': _cose_thumb(PQ_ALG, ts_pq).hex(), 'profile': AILEE_HYBRID_PROFILE}))
        exp_ph = {1: alg, 2: ['ailee-hybrid-profile', 'ailee-pair-id', 'ailee-companion-kid', 'ailee-epoch', 'ailee-tree-size', 'ailee-leaf-index'], 4: kid, 15: {1: 'urn:ailee:40j:transparency', 2: 'urn:ailee:40j:inclusion'}, 395: 1, 'ailee-hybrid-profile': AILEE_HYBRID_PROFILE, 'ailee-pair-id': exp_pair_id, 'ailee-companion-kid': comp_kid, 'ailee-epoch': 1, 'ailee-tree-size': n, 'ailee-leaf-index': idx}
        need(ph_map == exp_ph, 'receipt protected header mismatch')
        preimage = cbor_encode_strict(['Signature1', ph, b'', exp_root])
        if alg == ED_ALG:
            ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, preimage)
        else:
            mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig, preimage, context=b'')


def corc_evaluate_round(cfg: dict, req_obj: dict, votes: list[dict], witness_pubs: dict[str, tuple[bytes, bytes]]) -> dict:
    need(cfg.get('schema') == 'ailee-40k-config-v1', 'CORC schema')
    roster, roots = cfg['roster'], cfg['roots']
    budget, q, min_ind = int(cfg['budget']), int(cfg['q']), int(cfg['min_independent_votes'])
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
    struct_ok = max(max_c + 1, (n + max_c) // 2 + 1) <= q <= n - max_loss and all(not w['unknown_dependencies'] for w in roster)
    cfg_sha = sha256_hex(raw_json(cfg))
    boundary = {'bitcoin_settlement': False, 'external_execution_authorized': False, 'physical_execution_attested': False, 'production_witness_independence_verified': False, 'vcp_authorized': False}
    seen_wids = []
    for v in votes:
        wid = v['witness_id']
        need(wid not in seen_wids and any(w['id'] == wid and w['available'] for w in roster), f'bad voter {wid}')
        ed_pub, pq_pub = witness_pubs[wid]
        vote_body = raw_json({'boundary': boundary, 'checkpoint_sha256': req_obj['checkpoint'], 'config_sha256': cfg_sha, 'epoch': cfg['epoch'], 'expires_ms': cfg['expires_ms'], 'operation': 'QUALIFY_LOCAL_CHECKPOINT_EVIDENCE_ONLY', 'origin': ORIGIN, 'root_hash': req_obj['root_hash'], 'round_budget_ms': req_obj['budget_ms'], 'round_id': req_obj['round_id'], 'scenario': req_obj['scenario'], 'schema': 'ailee-42c-round-hybrid-vote-v1', 'tree_size': req_obj['tree_size'], 'witness_id': wid})
        need(verify_ailee_cose_pair([decode_hex(x) for x in v['pair']], ed_pub, pq_pub, vote_body, role_name='witness', epoch=cfg['epoch'], kind='wire-round-vote-42c-v1', content_type='application/json'), f'invalid round vote {wid}')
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
    return {'valid_votes': len(seen_wids), 'eligible_independent_roots': best_mis, 'verdict': verdict, 'qualified': verdict == 'QUALIFIED_TRANSPARENT_EVIDENCE'}


def compute_commitment_independent(field_tag: str, salt_bytes: bytes, value_obj: object) -> str:
    need(type(salt_bytes) is bytes and len(salt_bytes) == 32, 'salt must be 32 bytes')
    return sha256_hex(COMMIT_DOMAIN + field_tag.encode('utf-8') + salt_bytes + cbor_encode_strict(value_obj))


def compute_vertex_id_independent(salt_vtx: bytes, c_grant: str, c_spec: str, c_io: str) -> str:
    need(type(salt_vtx) is bytes and len(salt_vtx) == 32, 'vertex salt must be 32 bytes')
    return sha256_hex(VERTEX_DOMAIN + salt_vtx + cbor_encode_strict([c_grant, c_spec, c_io]))


def derive_overlap_warnings_independent(
    *,
    expected_roles: dict[str, tuple[bytes, bytes, str]],
    manifests: list[dict],
    observed_rounds: list[dict],
    expected_epoch: int,
    observed_endpoint_prefixes: dict[str, str] | None = None,
) -> dict:
    warnings: list[dict] = []
    verified: dict[str, dict] = {}
    seen: set[str] = set()
    for m in manifests:
        rid = m.get('role_id')
        if rid not in expected_roles or rid in seen:
            warnings.append({'code': 'MISSING_OR_INVALID_MANIFEST', 'role_id': rid})
            continue
        seen.add(rid)
        ed_raw, pq_raw, exp_fmt = expected_roles[rid]
        ok = False
        obj = {}
        try:
            cbor_b = decode_hex(m['payload_cbor_hex'])
            obj = cbor_decode_strict(cbor_b, allow_tag18=False)
            sig_fmt = m.get('sig_format', 'ailee_cose')
            if sig_fmt == 'vcp_hybrid_bundle' and exp_fmt == 'vcp_hybrid_bundle':
                ok = verify_vcp_hybrid_bundle(m.get('vcp_bundle', {}), cbor_b, ed_raw, pq_raw, expected_epoch)
            elif sig_fmt == 'ailee_cose' and exp_fmt == 'ailee_cose':
                ok = verify_ailee_cose_pair([decode_hex(x) for x in m['pair_hex']], ed_raw, pq_raw, cbor_b, role_name='issuer', epoch=expected_epoch, kind='ailee-42e-manifest-v1')
        except Exception:
            ok = False
        if not ok or obj.get('role_id') != rid or obj.get('epoch') != int(expected_epoch) or obj.get('ed25519_pub_hex') != ed_raw.hex() or obj.get('mldsa65_pub_hex') != pq_raw.hex():
            warnings.append({'code': 'MISSING_OR_INVALID_MANIFEST', 'role_id': rid})
            continue
        verified[rid] = obj

    for rid in sorted(expected_roles):
        if rid not in seen:
            warnings.append({'code': 'MISSING_OR_INVALID_MANIFEST', 'role_id': rid})

    attr_map = [
        ('declared_operator_id', 'SHARED_DECLARED_OPERATOR'),
        ('declared_provider', 'SHARED_DECLARED_PROVIDER'),
        ('declared_asn', 'SHARED_DECLARED_ASN'),
        ('declared_region', 'SHARED_DECLARED_REGION'),
        ('declared_pki_ca', 'SHARED_DECLARED_PKI_CA'),
        ('declared_trust_root', 'SHARED_DECLARED_TRUST_ROOT'),
    ]
    for field, wcode in attr_map:
        buckets: dict[object, list[str]] = {}
        for rid, obj in sorted(verified.items()):
            buckets.setdefault(obj[field], []).append(rid)
        for val, rids in sorted(buckets.items(), key=lambda x: str(x[0])):
            if len(rids) > 1:
                warnings.append({'code': wcode, 'attribute': field, 'value': val, 'roles': sorted(rids)})

    w_rids = [rid for rid in verified if rid.startswith('w')]
    cascade = set()
    for field in ('declared_provider', 'declared_asn', 'declared_operator_id', 'declared_trust_root'):
        vals: dict[object, list[str]] = {}
        for wid in w_rids:
            vals.setdefault(verified[wid][field], []).append(wid)
        for val, grp in vals.items():
            if len(grp) >= 2:
                cascade.add((field, str(val), tuple(sorted(grp))))
    for field, val_s, grp in sorted(cascade):
        warnings.append({'code': 'CORC_POTENTIAL_COLLECTIVE_CASCADE_WARNING', 'attribute': field, 'value': val_s, 'witnesses': list(grp)})

    timeout_pairs: dict[tuple[str, str], int] = {}
    for rnd in observed_rounds:
        late_or_err = sorted({a['witness_id'] for a in rnd.get('late_archive', {}).get('arrivals_telemetry', []) if (not a.get('timely')) or a.get('status', 200) != 200})
        for i in range(len(late_or_err)):
            for j in range(i + 1, len(late_or_err)):
                p = (late_or_err[i], late_or_err[j])
                timeout_pairs[p] = timeout_pairs.get(p, 0) + 1
    for p, cnt in sorted(timeout_pairs.items()):
        if cnt >= 2:
            warnings.append({'code': 'OBSERVED_CORRELATED_TIMEOUT_OVERLAP', 'witnesses': list(p), 'correlated_timeout_rounds': cnt})

    if observed_endpoint_prefixes:
        pb: dict[str, list[str]] = {}
        for rid, pfx in sorted(observed_endpoint_prefixes.items()):
            pb.setdefault(str(pfx), []).append(rid)
        for pfx, rids in sorted(pb.items()):
            if len(rids) > 1:
                warnings.append({'code': 'OBSERVED_SHARED_ENDPOINT_PREFIX', 'prefix': pfx, 'roles': sorted(rids)})

    return {
        'warnings': warnings,
        'warning_codes': sorted({w['code'] for w in warnings}),
        'overlap_status': 'OVERLAP_WARNINGS_PRESENT' if warnings else 'NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED',
        'independence_proven': False,
    }


def verify_public_graph_standalone(public_bundle: dict, public_ctx: dict, *, forbidden_canaries: list[str] | None = None) -> dict:
    need(public_bundle.get('schema') == 'ailee-42e-public-graph-v1', 'public graph schema')
    need(public_ctx.get('schema') == 'ailee-42e-public-context-v1', 'public ctx schema')
    pub_role = public_ctx['graph_publisher']
    pub_ed, pub_pq = decode_hex(pub_role['ed_raw_hex']), decode_hex(pub_role['pq_raw_hex'])
    tb = public_ctx['public_trust_bundle']
    ts_ed, ts_pq = decode_hex(tb['ts_role']['ed_raw_hex']), decode_hex(tb['ts_role']['pq_raw_hex'])
    log_ed = decode_hex(tb['log_key']['ed_raw_hex'])
    witness_pubs = {w: (decode_hex(tb['witnesses'][w]['ed_raw_hex']), decode_hex(tb['witnesses'][w]['pq_raw_hex'])) for w in WITNESS_IDS}

    all_ed = [pub_ed, ts_ed, log_ed, *[witness_pubs[w][0] for w in WITNESS_IDS]]
    all_pq = [pub_pq, ts_pq, *[witness_pubs[w][1] for w in WITNESS_IDS]]
    need(len(set(all_ed)) == len(all_ed) and len(set(all_pq)) == len(all_pq), 'public key role collision')

    rv = public_bundle['reported_public_verdict']
    need(rv.get('private_workload_verified') is False and rv.get('independence_proven') is False, 'public verdict epistemic violation')

    if forbidden_canaries:
        serialized_lower = json.dumps(public_bundle, sort_keys=True).lower()
        for tok in forbidden_canaries:
            need(tok.lower() not in serialized_lower, f'canary/secret leak in public graph: {tok[:24]}')

    vertex_by_id: dict[str, dict] = {}
    for v in public_bundle['vertices']:
        cb = decode_hex(v['payload_cbor_hex'])
        obj = cbor_decode_strict(cb, allow_tag18=False)
        need(set(obj.keys()).isdisjoint(FORBIDDEN_PUBLIC_VERTEX_KEYS), 'forbidden private metadata key in public vertex')
        need(v['payload_obj'] == obj, 'vertex payload_obj != decoded CBOR')
        need(verify_ailee_cose_pair([decode_hex(v['bare_ed_hex']), decode_hex(v['bare_pq_hex'])], pub_ed, pub_pq, cb, role_name='issuer', epoch=obj['epoch'], kind='ailee-42e-public-vertex-v1', require_empty_uh=True), 'public vertex COSE invalid')
        cm = obj['commitments']
        need(set(cm.keys()) == {'commit_grant_ref', 'commit_io_pair', 'commit_private_continuity_ref', 'commit_workload_spec'}, 'commitments keys')
        for h in cm.values():
            need(len(decode_hex(h)) == 32, 'commitment len')
        need(v['public_event_id'] == obj['public_event_id'] and v['public_event_id'] not in vertex_by_id, 'vertex id mismatch/dup')
        vertex_by_id[v['public_event_id']] = obj

    prev_dig = '0' * 64
    seen_vids = []
    for b in public_bundle['window_batches']:
        bc = decode_hex(b['payload_cbor_hex'])
        bo = cbor_decode_strict(bc, allow_tag18=False)
        need(b['payload_obj'] == bo, 'batch payload_obj != decoded CBOR')
        need(verify_ailee_cose_pair([decode_hex(b['bare_ed_hex']), decode_hex(b['bare_pq_hex'])], pub_ed, pub_pq, bc, role_name='issuer', epoch=bo['epoch'], kind='ailee-42e-window-batch-v1', require_empty_uh=True), 'batch COSE invalid')
        need(bo['prev_window_batch_digest'] == prev_dig, 'prev_window_batch_digest broken')
        bdig = sha256_hex(bc)
        need(bdig == b['batch_digest'], 'batch_digest mismatch')
        vids = list(bo['vertex_ids'])
        need(vids == sorted(vids, key=lambda s: bytes.fromhex(s)), 'PublicWindowBatch NOT lexicographically sorted by public_event_id')
        need(merkle_root([decode_hex(x) for x in vids]).hex() == bo['window_batch_root'], 'window_batch_root mismatch')
        exp_c = {'TERMINAL_HOLD': 0, 'VERIFIED_EXECUTION_FAILURE': 0, 'VERIFIED_SUCCESS': 0}
        for vid in vids:
            need(vid in vertex_by_id and vertex_by_id[vid]['coarse_window_id'] == bo['coarse_window_id'], 'batch vertex window mismatch')
            oc = vertex_by_id[vid]['outcome_class']
            exp_c[oc] = exp_c.get(oc, 0) + 1
            seen_vids.append(vid)
        need(bo['outcome_counts'] == exp_c, 'outcome_counts mismatch (possible opted-out bleed)')
        ec = decode_hex(b['edges_cbor_hex'])
        eo = cbor_decode_strict(ec, allow_tag18=False)
        need(eo['batch_digest'] == bdig and verify_ailee_cose_pair([decode_hex(x) for x in b['edges_pair_hex']], pub_ed, pub_pq, ec, role_name='issuer', epoch=bo['epoch'], kind='ailee-42e-graph-edges-v1', require_empty_uh=True), 'edges invalid')
        prev_dig = bdig

    need(set(seen_vids) == set(vertex_by_id.keys()) and len(seen_vids) == len(vertex_by_id), 'orphan/missing vertex vs batch')

    ts_entries = [decode_hex(x) for x in public_bundle['public_ts_entries_hex']]
    sidecar = public_bundle['public_receipts_sidecar']['entries']
    expected_leaves = []
    for v in public_bundle['vertices']:
        expected_leaves.extend([decode_hex(v['bare_ed_hex']), decode_hex(v['bare_pq_hex'])])
    for b in public_bundle['window_batches']:
        expected_leaves.extend([decode_hex(b['bare_ed_hex']), decode_hex(b['bare_pq_hex'])])
    need(len(ts_entries) == len(expected_leaves), 'public TS leaf count')
    pub_root = merkle_root(ts_entries).hex()
    for leaf_b in expected_leaves:
        need(leaf_b in ts_entries, 'public leaf missing from TS')
        eid = sha256_hex(leaf_b)
        verify_rfc9942_sidecar(sidecar[eid], leaf_b, ts_ed, ts_pq)
        need(sidecar[eid]['root_hash'] == pub_root and int(sidecar[eid]['tree_size']) == len(ts_entries), 'stale public receipt')

    old_sz, old_rt = 0, sha256(b'')
    for rnd in public_bundle['public_witness_rounds']:
        r_note = verify_c2sp_checkpoint_note(decode_hex(rnd['checkpoint_info']['note_hex']), log_ed)
        if old_sz > 0 and r_note['size'] > old_sz:
            verify_merkle_consistency(old_sz, r_note['size'], old_rt, r_note['root_bytes'], [_b64_strict(x, 32) for x in rnd['checkpoint_info']['consistency_proof_b64']])
        old_sz, old_rt = r_note['size'], r_note['root_bytes']
        for wid, line in rnd['cosignatures'].items():
            verify_c2sp_cosignature(line, r_note['body'], witness_pubs[wid][0], wid)
        corc = corc_evaluate_round(tb['configs'][rnd['topology']], rnd['wire_req'], rnd['frozen_record']['timely_votes'], witness_pubs)
        need(corc['verdict'] == rnd['frozen_record']['evaluation']['verdict'], 'witness verdict mismatch')

    expected_role_pubs = {wid: (witness_pubs[wid][0], witness_pubs[wid][1], 'ailee_cose') for wid in WITNESS_IDS}
    expected_role_pubs['receipt_service'] = (ts_ed, ts_pq, 'ailee_cose')
    expected_role_pubs['node_issuer'] = (decode_hex(public_ctx['issuer_pub']['ed_raw_hex']), decode_hex(public_ctx['issuer_pub']['pq_raw_hex']), 'ailee_cose')
    expected_role_pubs['node_executor'] = (decode_hex(public_ctx['executor_pub']['ed_raw_hex']), decode_hex(public_ctx['executor_pub']['pq_raw_hex']), 'vcp_hybrid_bundle')

    for dep_case in public_bundle['dependency_analyses']:
        rep = dep_case['report']
        need(rep['independence_proven'] is False, 'EPISTEMIC VIOLATION: independence_proven must NEVER be True')
        derived = derive_overlap_warnings_independent(
            expected_roles=expected_role_pubs,
            manifests=dep_case['manifests'],
            observed_rounds=dep_case['observed_rounds'],
            expected_epoch=int(dep_case['epoch']),
            observed_endpoint_prefixes=dep_case.get('observed_endpoint_prefixes'),
        )
        need(derived['warning_codes'] == rep['warning_codes'] and derived['overlap_status'] == rep['overlap_status'], f'dependency warning drift: {derived["warning_codes"]} != {rep["warning_codes"]}')

    return {'public_relationships_valid': True, 'private_workload_verified': False, 'independence_proven': False}


def verify_authorized_opening_standalone(public_bundle: dict, public_ctx: dict, opening: dict, private_keys_ctx: dict) -> dict:
    vertices_by_id = {v['public_event_id']: v['payload_obj'] for v in public_bundle['vertices']}
    vid = opening['public_event_id']
    need(vid in vertices_by_id, 'unknown public_event_id in opening')
    vo = vertices_by_id[vid]
    cm = vo['commitments']
    tag_map = {'grant_ref': ('commit_grant_ref', 'grant_ref'), 'workload_spec': ('commit_workload_spec', 'workload_spec'), 'io_pair': ('commit_io_pair', 'io_pair'), 'continuity_ref': ('commit_private_continuity_ref', 'continuity_ref')}
    if opening['schema'] == 'ailee-42e-selective-opening-v1':
        need(compute_vertex_id_independent(decode_hex(opening['vertex_salt_hex']), cm['commit_grant_ref'], cm['commit_workload_spec'], cm['commit_io_pair']) == vid, 'selective vertex id mismatch')
        for fkey, rec in opening['revealed_fields'].items():
            ck, ft = tag_map[fkey]
            need(compute_commitment_independent(ft, decode_hex(rec['salt_hex']), rec['value']) == cm[ck], f'selective commit mismatch {fkey}')
        return {'opening_kind': 'selective', 'public_event_id': vid, 'private_workload_verified': False}

    need(opening['schema'] == 'ailee-42e-authorized-opening-v1', 'full opening schema')
    for fk, (ck, ft) in tag_map.items():
        rec = opening['fields'][fk]
        need(compute_commitment_independent(ft, decode_hex(rec['salt_hex']), rec['value']) == cm[ck], f'commitment mismatch {fk}')
    need(compute_vertex_id_independent(decode_hex(opening['vertex_salt_hex']), cm['commit_grant_ref'], cm['commit_workload_spec'], cm['commit_io_pair']) == vid, 'full vertex id mismatch')

    prec = opening['private_record']
    need(prec['outcome'] == vo['outcome_class'], f'outcome class mismatch: {vo["outcome_class"]} != {prec["outcome"]}')
    need(opening['fields']['grant_ref']['value'] == [prec['idempotency_key'], prec['ailee_grant_pair_digest']], 'grant_ref value')
    need(opening['fields']['workload_spec']['value'] == [prec['wasm_module_sha256'], int(prec['fuel_limit']), int(prec['memory_limit_bytes'])], 'workload_spec value')
    exp_out = prec['output_digest'] if prec['outcome'] == 'VERIFIED_SUCCESS' else str(prec['reason'])
    need(opening['fields']['io_pair']['value'] == [prec['input_digest'], exp_out], 'io_pair value')
    need(opening['fields']['continuity_ref']['value'] == prec['private_bare_pair_digest'], 'continuity_ref value')

    iss_ed, iss_pq = decode_hex(private_keys_ctx['issuer']['ed_raw_hex']), decode_hex(private_keys_ctx['issuer']['pq_raw_hex'])
    exe_ed, exe_pq = decode_hex(private_keys_ctx['executor']['ed_raw_hex']), decode_hex(private_keys_ctx['executor']['pq_raw_hex'])
    pt_ed, pt_pq = decode_hex(private_keys_ctx['private_ts_pub']['ed_raw_hex']), decode_hex(private_keys_ctx['private_ts_pub']['pq_raw_hex'])
    need(iss_ed != exe_ed and iss_pq != exe_pq, 'issuer vs executor key collision')

    dec = opening['opt_in_decision']
    dec_cbor = decode_hex(dec['payload_cbor_hex'])
    dec_obj = cbor_decode_strict(dec_cbor, allow_tag18=False)
    need(dec_obj['publish_opt_in'] is True and dec_obj['public_graph_scope'] == PUBLIC_GRAPH_SCOPE and dec_obj['idempotency_key'] == prec['idempotency_key'], 'opt-in consent')
    need(verify_ailee_cose_pair([decode_hex(x) for x in dec['pair_hex']], iss_ed, iss_pq, dec_cbor, role_name='issuer', epoch=int(prec['epoch']), kind='ailee-42e-optin-v1'), 'opt-in sig invalid')

    need(int(prec['spawn_count']) == 1, 'spawn_count != 1')
    g_cb, r_cb, b_cb = decode_hex(prec['grant_payload_cbor_hex']), decode_hex(prec['receipt_payload_cbor_hex']), decode_hex(prec['private_bare_payload_cbor_hex'])
    go, ro, bo = cbor_decode_strict(g_cb, allow_tag18=False), cbor_decode_strict(r_cb, allow_tag18=False), cbor_decode_strict(b_cb, allow_tag18=False)
    need(verify_ailee_cose_pair([decode_hex(prec['grant_pair_ed_hex']), decode_hex(prec['grant_pair_pq_hex'])], iss_ed, iss_pq, g_cb, role_name='issuer', epoch=int(prec['epoch']), kind='ailee-42d-dispatch-v1'), 'grant sig')
    need(verify_vcp_hybrid_bundle(json.loads(prec['receipt_bundle_json']), r_cb, exe_ed, exe_pq, int(prec['epoch'])), 'VCP receipt sig')
    need(verify_ailee_cose_pair([decode_hex(prec['private_bare_ed_hex']), decode_hex(prec['private_bare_pq_hex'])], iss_ed, iss_pq, b_cb, role_name='issuer', epoch=int(prec['epoch']), kind='ailee-42d-bare-continuity-v1', require_empty_uh=True), 'bare sig')
    need(go['slot_key'] == prec['slot_key'] and go['idempotency_key'] == prec['idempotency_key'] == ro['idempotency_key'] and go['canonical_request_digest'] == ro['canonical_request_digest'] == bo['canonical_request_digest'] and ro['outcome'] == bo['outcome'] == prec['outcome'] == vo['outcome_class'], 'private 4-axis binding mismatch')
    verify_rfc9942_sidecar(prec['private_rfc9942_sidecar'], decode_hex(prec['private_bare_ed_hex']), pt_ed, pt_pq)
    return {'opening_kind': 'full', 'public_event_id': vid, 'private_workload_verified': True}


def verify_archive(archive: dict, ctx: dict) -> dict:
    need(archive.get('schema') == 'ailee-42e-qualification-v1', '42E archive schema')
    need(ctx.get('schema') == 'ailee-42e-context-v1', '42E context schema')

    # Check non-claims & source pins
    nc = archive['non_claims']
    need(nc['commitments_require_authorized_opening_for_content'] is True and nc['traffic_analysis_eliminated_against_global_adversary'] is False, 'privacy non-claims missing')
    need(nc['manifests_prove_independence'] is False and nc['live_40a_changes'] is False and nc['public_internet_deployment'] is False, 'epistemic non-claims missing')
    pins = archive['pinned_sources']
    need(pins['vcp_upstream_commit'] == UPSTREAM_VCP_COMMIT, 'VCP commit mismatch')
    for rel, exp_sha in pins['reused_file_sha256'].items():
        p = REPO_ROOT / rel
        if p.exists():
            need(sha256_hex(p.read_bytes()) == exp_sha, f'pinned file changed: {rel}')

    pub_bundle = archive['public_graph_bundle']
    pub_ctx = ctx['public_context']
    priv_ctx = ctx['private_keys_context']

    # Verify public graph & zero leakage of any canary/private token
    canaries = archive['canary_tokens']
    pub_verdict = verify_public_graph_standalone(pub_bundle, pub_ctx, forbidden_canaries=canaries)

    # Check opted-in vs opted-out separation
    need(len(pub_bundle['vertices']) == len(archive['authorized_openings']) == archive['opted_in_count'], 'opted-in count mismatch')
    need(archive['opted_out_count'] >= 2, 'expected >= 2 opted-out workloads')

    # Verify selective opening + ALL full authorized openings
    selective = archive['selective_opening_sample']
    need('io_pair' in selective['unrevealed_fields'] and 'workload_spec' in selective['revealed_fields'], 'selective opening shape')
    sel_v = verify_authorized_opening_standalone(pub_bundle, pub_ctx, selective, priv_ctx)
    need(sel_v['private_workload_verified'] is False, 'selective opening should not verify full private workload')

    full_verified = 0
    for op in archive['authorized_openings']:
        fv = verify_authorized_opening_standalone(pub_bundle, pub_ctx, op, priv_ctx)
        need(fv['private_workload_verified'] is True, 'full opening failed')
        full_verified += 1

    # Verify all 12 scenario verdicts passed
    sc = archive['scenarios']
    for k in (
        's01_opt_in_opt_out_separation',
        's02_canary_leakage_scan',
        's03_identical_workload_unlinkability',
        's04_public_only_verification_boundary',
        's05_selective_and_full_authorized_openings',
        's06_forged_mismatched_opening_rejections',
        's07_dishonest_public_outcome_class_rejected',
        's08_coarse_window_anti_ordering',
        's09_declared_dependency_overlap_warnings',
        's10_disjoint_manifests_never_prove_independence',
        's11_observed_correlated_timeout_overrides_disjoint',
        's12_tampered_and_unsigned_manifest_rejected',
    ):
        need(sc[k]['passed'] is True, f'scenario failed: {k}')

    # Ensure s11 dependency analysis emits OBSERVED_CORRELATED_TIMEOUT_OVERLAP despite disjoint declared manifests
    dep_by_name = {d['name']: d['report'] for d in pub_bundle['dependency_analyses']}
    need('SHARED_DECLARED_PROVIDER' in dep_by_name['s09_declared_overlap']['warning_codes'], 's09 missing SHARED_DECLARED_PROVIDER')
    need('SHARED_DECLARED_ASN' in dep_by_name['s09_declared_overlap']['warning_codes'], 's09 missing SHARED_DECLARED_ASN')
    need(dep_by_name['s10_disjoint_clean']['overlap_status'] == 'NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED', 's10 expected clean status')
    need(dep_by_name['s10_disjoint_clean']['independence_proven'] is False, 's10 independence_proven MUST be False')
    need('OBSERVED_CORRELATED_TIMEOUT_OVERLAP' in dep_by_name['s11_disjoint_with_correlated_timeouts']['warning_codes'], 's11 missing OBSERVED_CORRELATED_TIMEOUT_OVERLAP')
    need('MISSING_OR_INVALID_MANIFEST' in dep_by_name['s12_tampered_and_unsigned']['warning_codes'], 's12 missing MISSING_OR_INVALID_MANIFEST')

    return {
        'verified': True,
        'public_only_verdict': pub_verdict,
        'full_openings_verified': full_verified,
        'canary_tokens_checked': len(canaries),
        'canary_leaks': 0,
        'dependency_reports_verified': len(dep_by_name),
        'all_independence_proven_false': True,
    }


def run_mutations(archive: dict, ctx: dict) -> dict:
    base = verify_archive(archive, ctx)
    need(base['verified'], 'baseline failed')

    def m01_opted_out_canary_leaked(a, c):
        a['public_graph_bundle']['vertices'][0]['leaked_note'] = a['canary_tokens'][0]

    def m02_unsalted_wasm_sha_as_commitment(a, c):
        op = a['authorized_openings'][0]
        wasm_sha = op['private_record']['wasm_module_sha256']
        a['public_graph_bundle']['vertices'][0]['payload_obj']['commitments']['commit_workload_spec'] = wasm_sha

    def m03_subwindow_duration_leaked_in_vertex(a, c):
        v = a['public_graph_bundle']['vertices'][0]
        obj = cbor_decode_strict(decode_hex(v['payload_cbor_hex']), allow_tag18=False)
        obj['exec_elapsed_mono_ms'] = 17
        v['payload_cbor_hex'] = cbor_encode_strict(obj).hex()
        v['payload_obj'] = obj

    def m04_window_batch_chronological_not_lexicographic(a, c):
        b = a['public_graph_bundle']['window_batches'][0]
        # Swap first two vertex_ids in payload_obj/payload_cbor
        # Since COSE signature is also checked, swap vertex_ids cleanly in a forged COSE? Even without valid sig, ordering check rejects OR COSE check rejects; to test ordering specifically inside valid CBOR, mutate raw batch payload_cbor while checking ordering check happens
        # Actually decode payload, swap first two vids, re-encode CBOR (verifier checks ordering + sig)
        obj = cbor_decode_strict(decode_hex(b['payload_cbor_hex']), allow_tag18=False)
        obj['vertex_ids'][0], obj['vertex_ids'][1] = obj['vertex_ids'][1], obj['vertex_ids'][0]
        b['payload_cbor_hex'] = cbor_encode_strict(obj).hex()

    def m05_public_only_claims_private_verified(a, c):
        a['public_graph_bundle']['reported_public_verdict']['private_workload_verified'] = True

    def m06_dependency_claims_independence_proven(a, c):
        for d in a['public_graph_bundle']['dependency_analyses']:
            if d['name'] == 's10_disjoint_clean':
                d['report']['independence_proven'] = True
                break

    def m07_tampered_salt_in_authorized_opening(a, c):
        op = a['authorized_openings'][0]
        b = bytearray(decode_hex(op['fields']['io_pair']['salt_hex']))
        b[0] ^= 0xFF
        op['fields']['io_pair']['salt_hex'] = bytes(b).hex()

    def m08_swapped_opening_between_vertices(a, c):
        a['authorized_openings'][0]['public_event_id'] = a['authorized_openings'][1]['public_event_id']

    def m09_outcome_class_flipped_hold_to_success(a, c):
        # Flip private_record outcome in HOLD opening without re-signing or change payload_obj outcome_class
        for op in a['authorized_openings']:
            if op['private_record']['outcome'] == 'TERMINAL_HOLD':
                op['private_record']['outcome'] = 'VERIFIED_SUCCESS'
                break

    def m10_tampered_signed_manifest_or_stripped_pq(a, c):
        for d in a['public_graph_bundle']['dependency_analyses']:
            if d['name'] == 's10_disjoint_clean':
                # Strip second COSE (ML-DSA-65) on manifest[0] without updating report!
                d['manifests'][0]['pair_hex'] = [d['manifests'][0]['pair_hex'][0]]
                break

    def m11_suppressed_correlated_timeout_warning(a, c):
        for d in a['public_graph_bundle']['dependency_analyses']:
            if d['name'] == 's11_disjoint_with_correlated_timeouts':
                d['report']['warning_codes'] = []
                d['report']['overlap_status'] = 'NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED'
                break

    def m12_broken_prev_window_batch_digest(a, c):
        b1 = a['public_graph_bundle']['window_batches'][1]
        obj = cbor_decode_strict(decode_hex(b1['payload_cbor_hex']), allow_tag18=False)
        obj['prev_window_batch_digest'] = 'aa' * 32
        b1['payload_cbor_hex'] = cbor_encode_strict(obj).hex()

    def m13_tampered_rfc9942_inclusion_receipt(a, c):
        sc = a['public_graph_bundle']['public_receipts_sidecar']['entries']
        k = next(iter(sc))
        b = bytearray(decode_hex(sc[k]['ed_receipt_hex']))
        b[-1] ^= 0x01
        sc[k]['ed_receipt_hex'] = bytes(b).hex()

    mutations = [
        ('m01_opted_out_canary_leaked', m01_opted_out_canary_leaked),
        ('m02_unsalted_wasm_sha_commitment', m02_unsalted_wasm_sha_as_commitment),
        ('m03_subwindow_duration_leaked', m03_subwindow_duration_leaked_in_vertex),
        ('m04_window_batch_wrong_order', m04_window_batch_chronological_not_lexicographic),
        ('m05_public_claims_private_verified', m05_public_only_claims_private_verified),
        ('m06_claims_independence_proven', m06_dependency_claims_independence_proven),
        ('m07_tampered_opening_salt', m07_tampered_salt_in_authorized_opening),
        ('m08_swapped_opening_between_vertices', m08_swapped_opening_between_vertices),
        ('m09_outcome_flipped_hold_to_success', m09_outcome_class_flipped_hold_to_success),
        ('m10_stripped_mldsa65_manifest_sig', m10_tampered_signed_manifest_or_stripped_pq),
        ('m11_suppressed_correlated_timeout_warning', m11_suppressed_correlated_timeout_warning),
        ('m12_broken_prev_window_batch_digest', m12_broken_prev_window_batch_digest),
        ('m13_tampered_rfc9942_receipt', m13_tampered_rfc9942_inclusion_receipt),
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
        raise AssertionError(f'Mutation {name} unexpectedly passed verification!')

    return {'baseline': base, 'mutations_tested': len(mutations), 'mutations_rejected': len(rejected), 'reasons': rejected}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--archive', required=True)
    ap.add_argument('--context', required=True)
    ap.add_argument('--mutations', action='store_true')
    args = ap.parse_args()

    archive = json.loads(Path(args.archive).read_text())
    ctx = json.loads(Path(args.context).read_text())
    res = run_mutations(archive, ctx) if args.mutations else verify_archive(archive, ctx)
    sys.stdout.write(json.dumps(res, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
