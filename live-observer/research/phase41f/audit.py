"""Independent Python/OpenSSL/cryptography auditor for Phase 41F.

Never imports campaign.py, store.py, contract.py, or any Node/Rust runtime.
Verifies backward prev_event bare-COSE walks from independently retained
(head_digest, expected_count), raw Ed25519 + ML-DSA-65 signatures, raw key-role
distinctness, native VCP binding/receipts, 1-to-1 RFC 9942 receipt coverage,
RFC 9162 consistency, Merkle-omission negative controls, and live disk truth.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

HERE = Path(__file__).resolve().parent


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_41D = _load('independent_41d_ref', 'phase41d/audit.py')
_41B = _41D.b
_40J = _41D.j
_40H = _40J.reference

encode, decode, need = _40H.encode, _40H.decode, _40H.need
root_from_nodes, expected_path, expected_consistency = _40H.root_from_nodes, _40H.expected_path, _40H.expected_consistency
raw, H, exact = _40J.raw, _40J.H, _40J.exact
ED, PQ = _40J.ED, _40J.PQ

VCP_COMMIT = '3a194bb34ab5f3aa2e2a36e6d30b1ff919594047'
SOURCE_PIN = '4950452707d6fba51f1f0c91bd5e427d5dda2b52c59ecd01cbd1b1c6047acc34'
SUB = 'urn:ailee:41f:combined-continuity-lab'
TARGET = 'urn:ambient-vcp:41f:loopback-fixture'
SCOPE = 'OFFLINE_COMBINED_41A_41D_CONTINUITY_QUALIFICATION_ONLY'
BOUNDARY = {
    'external_execution_authorized': False,
    'public_service': False,
    'bitcoin_settlement': False,
    'production_identity_provisioned': False,
    'physical_execution_attested': False,
    'production_vcp_authorized': False,
}
VCP_CTX = b'ambient-vcp-v4-hybrid-auth'
MODULES = _41D.MODULES
AILEE_ROLES = ('epoch1-producer', 'recovery-authority', 'replacement-producer', 'transparency-service')
ALL_ROLES = AILEE_ROLES + ('vcp-operator', 'vcp-executor')
HEX64 = re.compile(r'^[0-9a-f]{64}$')
HEX32 = re.compile(r'^[0-9a-f]{32}$')


def sha(b):
    return H(b).hex()


def decode_hex(s, limit=524288):
    need(type(s) is str and len(s) <= limit and re.fullmatch(r'(?:[0-9a-f]{2})*', s) is not None, 'invalid hex')
    return bytes.fromhex(s)


def canon_json(b):
    obj = json.loads(b)
    need(raw(obj) == b, 'noncanonical signed JSON')
    return obj


def gd(blob):
    return sha(b'ailee-vcp-grant-v1\0' + blob)


def pd(pair_hex):
    need(type(pair_hex) is list and len(pair_hex) == 2, 'ordered COSE pair required')
    a, b = map(decode_hex, pair_hex)
    return sha(b'ailee-vcp-cose-pair-v1\0' + len(a).to_bytes(4, 'big') + a + len(b).to_bytes(4, 'big') + b)


def verify_keys_and_distinctness(ctx, *, check_fixture=False):
    """Independently decode raw Ed25519 and ML-DSA-65 public keys and check pairwise distinctness."""
    keys = ctx['keys']
    need(type(keys) is dict and set(keys) == set(ALL_ROLES), 'trusted key role set mismatch')
    out = {}
    eds, pqs = [], []
    for role in AILEE_ROLES:
        km = keys[role]
        need(set(km) == {'ed', 'pq', 'ed_raw_hex', 'pq_raw_sha256', 'ed_kid', 'pq_kid', 'thumbprint'}, f'key fields for {role}')
        ed_raw = decode_hex(km['ed'], 512)
        pq_raw = decode_hex(km['pq'], 8192)
        ed_pub, ed_kid = _40J.key(ed_raw, ED)
        pq_pub, pq_kid = _40J.key(pq_raw, PQ)
        need(ed_pub.hex() == km['ed_raw_hex'] and sha(pq_pub) == km['pq_raw_sha256'], 'raw key digest mismatch')
        need(ed_kid.hex() == km['ed_kid'] and pq_kid.hex() == km['pq_kid'], 'key id mismatch')
        need(sha(encode([ed_kid, pq_kid])) == km['thumbprint'], 'combined thumbprint mismatch')
        if check_fixture:
            exp_ed = ed25519.Ed25519PrivateKey.from_private_bytes(H(('AILEE-40H-PUBLIC-TEST-KEY:41F-' + role).encode())).public_key().public_bytes_raw()
            exp_pq = mldsa.MLDSA65PrivateKey.from_seed_bytes(H(('AILEE-41F-PUBLIC-FIXTURE-PQ:' + role).encode())).public_key().public_bytes_raw()
            need(ed_pub == exp_ed and pq_pub == exp_pq, f'fixture key derivation mismatch for {role}')
        eds.append(ed_pub)
        pqs.append(pq_pub)
        out[role] = {'ed': ed_raw, 'pq': pq_raw, 'ed_raw': ed_pub, 'pq_raw': pq_pub, 'thumbprint': km['thumbprint']}
    for role, a, c in [('vcp-operator', 0x31, 0x32), ('vcp-executor', 0x41, 0x42)]:
        vm = keys[role]
        need(set(vm) == {'ed25519_public_key', 'mldsa65_public_key'}, f'VCP key fields for {role}')
        ed_pub = decode_hex(vm['ed25519_public_key'], 128)
        pq_pub = decode_hex(vm['mldsa65_public_key'], 8192)
        need(len(ed_pub) == 32 and len(pq_pub) == 1952, 'VCP raw key length mismatch')
        need(ed_pub == ed25519.Ed25519PrivateKey.from_private_bytes(bytes([a]) * 32).public_key().public_bytes_raw(), 'VCP Ed fixture')
        need(pq_pub == mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes([c]) * 32).public_key().public_bytes_raw(), 'VCP PQ fixture')
        eds.append(ed_pub)
        pqs.append(pq_pub)
        out[role] = {'ed': ed_pub, 'pq': pq_pub}
    need(len(set(eds)) == len(ALL_ROLES), 'raw Ed25519 key collision across roles')
    need(len(set(pqs)) == len(ALL_ROLES), 'raw ML-DSA-65 key collision across roles')
    return out


def role_name_for(role):
    return 'producer' if role in ('epoch1-producer', 'replacement-producer', 'competing-producer') else role


def verify_cose_pair(pair_hex, role_keys, role_label, payload_bytes, epoch, kind):
    res = _40J.pair_check(list(map(decode_hex, pair_hex)), {'ed': role_keys['ed'], 'pq': role_keys['pq']}, role_name_for(role_label), payload_bytes, epoch, kind)
    return bool(res['hybrid_admitted'] and not res['authorization_granted'])


def native_valid(v, payload_bytes, pub, role_name, epoch):
    try:
        need(
            type(v) is dict
            and set(v) == {'algorithm', 'signer_key_id', 'epoch', 'nonce', 'expires_at', 'ed25519_sig', 'mldsa65_sig'}
            and v['algorithm'] == 'hybrid_ed25519_ml_dsa65'
            and v['signer_key_id'] == role_name
            and v['epoch'] == epoch
            and type(v['expires_at']) is int
            and v['expires_at'] > 0
            and type(v['nonce']) is str
            and v['nonce'],
            'native envelope metadata',
        )
        edsig, pqsig = bytes(v['ed25519_sig']), bytes(v['mldsa65_sig'])
        need(len(edsig) == 64 and len(pqsig) == 3309, 'native sig lengths')
        msg = _41D.native_preimage(v, payload_bytes)
        ed25519.Ed25519PublicKey.from_public_bytes(pub['ed']).verify(edsig, msg)
        mldsa.MLDSA65PublicKey.from_public_bytes(pub['pq']).verify(pqsig, msg, context=VCP_CTX)
        return True
    except (ValueError, TypeError, KeyError, OverflowError, InvalidSignature):
        return False


def verify_grant(env, ks, expected_epoch, producer_role, now=None):
    need(type(env) is dict and set(env) == {'grant_bytes', 'ailee_pair', 'vcp_grant_bundle'}, 'grant envelope shape')
    blob = decode_hex(env['grant_bytes'], 16384)
    g = canon_json(blob)
    src_map, _ = _41D.src()
    need(g['schema'] == 'ailee-vcp-grant-v1' and g['scope'] == SCOPE and g['subject'] == SUB and g['target'] == TARGET, 'grant scope')
    need(g['epoch'] == expected_epoch and g['source_bundle_sha256'] == SOURCE_PIN, 'grant epoch/source')
    need(HEX32.fullmatch(g['grant_id']) is not None and g['source_sequence'] in src_map and g['function'] in MODULES, 'grant ids')
    row = src_map[g['source_sequence']]
    need(row['verdict'] == 'LOCAL_EVIDENCE_PUBLICATION_ELIGIBLE', 'source not eligible')
    inp = bytes.fromhex('1100000019000000') if g['function'] == 'add' else b''
    expected = {
        'schema': 'ailee-vcp-grant-v1',
        'scope': SCOPE,
        'grant_id': g['grant_id'],
        'subject': SUB,
        'target': TARGET,
        'epoch': expected_epoch,
        'source_bundle_sha256': SOURCE_PIN,
        'source_sequence': g['source_sequence'],
        'source_checkpoint_sha256': row['checkpoint_sha256'],
        'source_entry_sha256': row['entry_sha256'],
        'operation': 'EXECUTE_PINNED_LOCAL_FIXTURE_ONLY',
        'function': g['function'],
        'module_sha256': sha(bytes.fromhex(MODULES[g['function']])),
        'input_hex': inp.hex(),
        'input_sha256': sha(inp),
        'instruction_limit': 1000000000 if g['function'] == 'spin' else 500,
        'memory_limit_bytes': 1048576,
        'timeout_ms': 1400 if g['function'] == 'spin' else 4000,
        'expires_at': g['expires_at'],
        'boundary': BOUNDARY,
    }
    need(blob == raw(expected), 'grant fields mismatch')
    need(verify_cose_pair(env['ailee_pair'], ks[producer_role], producer_role, blob, expected_epoch, 'ailee-vcp-grant-v1'), 'AILEE grant COSE invalid')
    # Explicit retired-key exclusion on Epoch 2
    if expected_epoch == 2:
        need(not verify_cose_pair(env['ailee_pair'], ks['epoch1-producer'], 'epoch1-producer', blob, 2, 'ailee-vcp-grant-v1'), 'retired key verified ep2 grant')
    nb = raw({
        'schema': 'ailee-vcp-native-grant-binding-v1',
        'grant_digest': gd(blob),
        'ailee_grant_pair_digest': pd(env['ailee_pair']),
        'subject': SUB,
        'target': TARGET,
        'epoch': expected_epoch,
    })
    v = env['vcp_grant_bundle']
    need(v['nonce'] == g['grant_id'] and v['expires_at'] == g['expires_at'], 'native grant nonce/expiry')
    need(native_valid(v, nb, ks['vcp-operator'], 'vcp-operator', expected_epoch), 'native grant bundle invalid')
    if now is not None:
        need(now < g['expires_at'] <= now + 300, 'grant expired/window invalid')
    return g, gd(blob), pd(env['ailee_pair'])


def verify_exec_receipt(env, rcpt, ks, expected_epoch, producer_role, expected_outcome):
    need(type(rcpt) is dict and set(rcpt) == {'body_bytes', 'bundle'}, 'receipt shape')
    b = decode_hex(rcpt['body_bytes'])
    x = canon_json(b)
    g, gid, pidd = verify_grant(env, ks, expected_epoch, producer_role, x['checked_at'])
    need(rcpt['bundle']['nonce'] == gid and rcpt['bundle']['expires_at'] == x['observed_at'] + 3600, 'receipt metadata')
    need(native_valid(rcpt['bundle'], b, ks['vcp-executor'], 'vcp-executor', expected_epoch), 'native executor sig invalid')
    need(x['grant_digest'] == gid and x['ailee_grant_pair_digest'] == pidd and x['grant_id'] == g['grant_id'], 'receipt binding mismatch')
    need(x['outcome'] == expected_outcome and x['boundary'] == BOUNDARY, f'expected {expected_outcome}, got {x["outcome"]}')
    p = x['process']
    if expected_outcome == 'verified_success':
        need(x['output_hex'] == '2a000000' and x['gas_used'] == 4 and p['exit_status'] == 0 and p['reaped'] and p['group_absent'] and not p['watchdog_kill'], 'verified_success fields wrong')
    else:
        need(x['output_hex'] is None and x['output_digest'] is None and x['gas_used'] is None and p['reaped'] is False, 'indeterminate fields wrong')
    return x


def verify_rfc9162_consistency(m, n, old_root, new_root, path):
    """Independent RFC 9162 Section 2.1.2 consistency proof verification."""
    need(1 <= m < n and len(path) >= 1, 'RFC 9162 consistency shape')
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
    for c in path[j:]:
        need(sn != 0, 'extra RFC 9162 consistency hash')
        if (fn & 1) == 1 or fn == sn:
            fr = H(b'\x01' + c + fr)
            sr = H(b'\x01' + c + sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = H(b'\x01' + sr + c)
        fn >>= 1
        sn >>= 1
    need(sn == 0 and fr == old_root and sr == new_root, 'RFC 9162 consistency root mismatch')


def verify_consistency_only(log_entries, consistency_blobs, old_size, ts_keys, epoch):
    """Verify RFC 9162 Merkle consistency proof and TS signatures in isolation."""
    n = len(log_entries)
    need(1 <= old_size < n, 'invalid consistency tree sizes')
    old_root = root_from_nodes(log_entries[:old_size])
    new_root = root_from_nodes(log_entries)
    exp_proof = expected_consistency(log_entries, old_size)
    verify_rfc9162_consistency(old_size, n, old_root, new_root, exp_proof)
    uh_expected = {396: {-2: [encode([old_size, n, exp_proof])]}}
    ctx_payload = raw({
        'kind': 'RFC9162_CONSISTENCY',
        'old_size': old_size,
        'new_size': n,
        'old_root': old_root.hex(),
        'new_root': new_root.hex(),
    })
    blobs = list(map(decode_hex, consistency_blobs))
    need(len(blobs) == 2, 'paired consistency receipt required')
    for blob, alg in zip(blobs, (ED, PQ)):
        ph, _, uh, body, sig = _40J.parse(blob)
        need(uh == uh_expected and body is None, 'consistency VDP mismatch')
        hh = _40J.headers('transparency', {'ed': ts_keys['ed'], 'pq': ts_keys['pq']}, alg, ctx_payload, epoch, 'consistency',
                          {395: 1, 'ailee-old-size': old_size, 'ailee-tree-size': n})
        need(ph == encode(hh), 'consistency protected header mismatch')
        _40J.verify_crypto(alg, ts_keys['ed_raw'] if alg == ED else ts_keys['pq_raw'], sig, encode(['Signature1', ph, b'', new_root]))
    return old_root, new_root


def verify_inclusion_set(log_entries, receipt_pairs, wrapped_hex, ts_keys, epoch):
    """Verify 1-to-1 inclusion receipts and non-mutating bare COSE wrappers for log_entries."""
    n = len(log_entries)
    r = root_from_nodes(log_entries)
    need(len(receipt_pairs) == len(wrapped_hex) == n, 'inclusion/wrapper count mismatch')
    covered_digests = []
    for i, (entry, rpair, whex) in enumerate(zip(log_entries, receipt_pairs, wrapped_hex)):
        rblobs = list(map(decode_hex, rpair))
        res = _40J.receipt_check(rblobs, {'ed': ts_keys['ed'], 'pq': ts_keys['pq']}, entry, log_entries, r, n, i, epoch)
        need(res['hybrid_admitted'] and not res['authorization_granted'], f'inclusion receipt invalid at leaf {i}')
        wblob = decode_hex(whex)
        ph, _, uh, payload, sig = _40J.parse(wblob)
        need(uh == {394: rblobs} and encode((18, [ph, {}, payload, sig])) == entry, 'wrapper altered bare COSE bytes')
        covered_digests.append(sha(entry))
    return covered_digests


def walk_bare_chain_backward(events_list, head_digest, expected_count, ks):
    """Strictly walk backward via prev_event from retained head_digest to genesis."""
    need(type(expected_count) is int and expected_count >= 1, 'invalid expected_count')
    need(type(events_list) is list, 'events list required')
    by_digest = {}
    for item in events_list:
        pair_hex = item['pair']
        ev_digest = pd(pair_hex)
        need(ev_digest not in by_digest, 'duplicate event digest')
        by_digest[ev_digest] = pair_hex

    walked = []
    seen = set()
    cur = head_digest
    while cur is not None:
        need(cur in by_digest, f'broken prev_event link or dropped entry: {cur}')
        need(cur not in seen, 'cycle detected in continuity chain')
        seen.add(cur)
        pair_hex = by_digest[cur]
        ed_blob, pq_blob = map(decode_hex, pair_hex)
        _, _, ed_uh, ed_payload, _ = _40J.parse(ed_blob)
        _, _, pq_uh, pq_payload, _ = _40J.parse(pq_blob)
        need(ed_uh == {} and pq_uh == {}, 'bare continuity COSE entry has unexpected unprotected header')
        need(type(ed_payload) is bytes and pq_payload == ed_payload, 'paired bare payload mismatch')
        body = canon_json(ed_payload)
        epoch = body['key_epoch']
        role = 'epoch1-producer' if epoch == 1 else 'replacement-producer'
        need(verify_cose_pair(pair_hex, ks[role], role, ed_payload, epoch, 'ailee-41f-continuity-v1'),
             f'bare COSE signature failed at seq {body.get("sequence")}')
        if epoch == 2:
            need(not verify_cose_pair(pair_hex, ks['epoch1-producer'], 'epoch1-producer', ed_payload, 2, 'ailee-41f-continuity-v1'),
                 'retired epoch1 key verified epoch2 event')
        walked.append({'event_digest': cur, 'pair': pair_hex, 'ed_raw': ed_blob, 'pq_raw': pq_blob, 'body': body})
        cur = body['prev_event']

    walked.reverse()
    need(len(walked) == expected_count, f'walked chain length {len(walked)} != expected_count {expected_count}')
    need(len(walked) == len(by_digest), 'unlinked or forked continuity entries exist')
    for idx, ev in enumerate(walked, 1):
        need(ev['body']['sequence'] == idx, 'sequence numbering mismatch during backward walk')
        need(ev['body']['scitt_transparency_status'] == 'unregistered' and ev['body']['boundary'] == BOUNDARY, 'continuity assurance/boundary drift')
    return walked


def verify_backfill_completeness(walked_events, backfill, retained_head, retained_count, ts_keys, old_size):
    """Verify full 1-to-1 bare-entry receipt coverage + RFC 9162 consistency against walked chain."""
    bare_leaves = []
    expected_digests = []
    for ev in walked_events:
        bare_leaves.extend([ev['ed_raw'], ev['pq_raw']])
        expected_digests.extend([sha(ev['ed_raw']), sha(ev['pq_raw'])])
    need(len(walked_events) == retained_count and pd(walked_events[-1]['pair']) == retained_head, 'retained head/count mismatch')
    need(backfill['old_size'] == old_size and backfill['new_size'] == len(bare_leaves), 'backfill size mismatch')
    old_root, new_root = verify_consistency_only(bare_leaves, backfill['consistency'], old_size, ts_keys, 2)
    need(backfill['old_root'] == old_root.hex() and backfill['new_root'] == new_root.hex(), 'backfill Merkle root mismatch')
    # Verify prior tree inclusion receipts
    for i, rpair in enumerate(backfill['old_inclusions']):
        res = _40J.receipt_check(list(map(decode_hex, rpair)), {'ed': ts_keys['ed'], 'pq': ts_keys['pq']},
                                bare_leaves[i], bare_leaves[:old_size], old_root, old_size, i, 1)
        need(res['hybrid_admitted'], 'old prefix inclusion receipt invalid')
    covered = verify_inclusion_set(bare_leaves, backfill['receipts'], backfill['wrapped'], ts_keys, 2)
    if covered != expected_digests or len(set(covered)) != len(bare_leaves):
        raise ValueError('INCOMPLETE_BACKFILL_MISSING_CHAIN_COVERAGE')
    return len(bare_leaves)


def verify_omitted_backfill_fails_completeness(walked_events, omitted_ctrl, retained_head, retained_count, ts_keys, old_size):
    """Prove Merkle consistency passes in isolation while 41F completeness rejects omitted event."""
    omitted_seq = omitted_ctrl['omitted_sequence']
    log_obj = omitted_ctrl['log']
    omitted_leaves = []
    for ev in walked_events:
        if ev['body']['sequence'] != omitted_seq:
            omitted_leaves.extend([ev['ed_raw'], ev['pq_raw']])
    # Step 1: Isolated Merkle consistency + inclusion over the omitted log PASSES
    old_root, new_root = verify_consistency_only(omitted_leaves, log_obj['consistency'], old_size, ts_keys, 2)
    need(log_obj['old_root'] == old_root.hex() and log_obj['new_root'] == new_root.hex(), 'omitted control root mismatch')
    covered = verify_inclusion_set(omitted_leaves, log_obj['receipts'], log_obj['wrapped'], ts_keys, 2)
    need(len(covered) == len(omitted_leaves), 'omitted log internal receipts failed')
    # Step 2: 41F Completeness auditor checks 1-to-1 coverage against full walked chain -> MUST REJECT
    expected_digests = [sha(leaf) for ev in walked_events for leaf in (ev['ed_raw'], ev['pq_raw'])]
    if len(covered) == len(expected_digests) and set(covered) == set(expected_digests):
        raise AssertionError('41F completeness auditor failed to reject omitted event')
    missing = [d for d in expected_digests if d not in set(covered)]
    need(missing == omitted_ctrl['omitted_bare_digests'], 'missing bare digests mismatch omitted event')
    return {'isolated_merkle_consistency': True, 'completeness_rejected': True, 'missing_leaf_count': len(missing)}


def verify_report(q, ctx, root=None):
    need(q.get('schema') == 'ailee-41f-qualification-v1' and q.get('scope') == SCOPE and q.get('vcp_commit') == VCP_COMMIT, 'report scope')
    need(ctx.get('schema') == 'ailee-41f-retained-context-v1' and ctx.get('scope') == SCOPE and ctx.get('vcp_commit') == VCP_COMMIT, 'context scope')
    exact(q['boundary'], BOUNDARY, 'false external authority boundary')
    ks = verify_keys_and_distinctness(ctx, check_fixture=(ctx['campaign'] == 'fixture'))

    # 1. Backward bare-COSE walk from independently retained (head_digest, expected_count)
    walked = walk_bare_chain_backward(q['continuity_events'], ctx['head_digest'], ctx['expected_count'], ks)
    need(len(walked) == 7, 'expected 7 continuity events')

    # 2. Verify Epoch-1 & Epoch-2 VCP executions and permanent grant/hold finality across chain
    g1, g2, g3, g4 = (q['grants'][k] for k in ('g1', 'g2', 'g3', 'g4'))
    x1 = verify_exec_receipt(g1, q['executions']['g1']['receipt'], ks, 1, 'epoch1-producer', 'verified_success')
    x2 = verify_exec_receipt(g2, q['executions']['g2']['receipt'], ks, 1, 'epoch1-producer', 'indeterminate_termination')
    x3 = verify_exec_receipt(g3, q['executions']['g3']['receipt'], ks, 1, 'epoch1-producer', 'indeterminate_termination')
    x4 = verify_exec_receipt(g4, q['executions']['g4']['receipt'], ks, 2, 'replacement-producer', 'verified_success')
    need(x2['reason'] == 'supervisor_crash_unreaped' and q['executions']['g2']['supervisor_exit'] == -9 and q['executions']['g2']['observed_probe'] == 'CONFIRMED_GONE', 'g2 SIGKILL fields')
    need(x3['reason'] == 'supervisor_crash_containment_unestablished' and x3['process']['recovery_probe'] == 'MATCHING_PROCESS', 'g3 matching-process fields')
    need(x1['epoch'] == 1 and x4['epoch'] == 2 and x1['output_digest'] == x4['output_digest']
         and x1['process']['identity']['pid'] != x4['process']['identity']['pid'], 'epoch1 vs epoch2 native execution checks')
    need(q['executions']['g3']['blocked_response']['status'] == 423, 'quarantine failed to freeze live dispatch')
    need(q['corrupt_journal_control']['response']['status'] == 423 and q['corrupt_journal_control']['quarantine']['reason'] == 'journal_integrity_or_recovery_unestablished', 'corrupt journal quarantine')

    # Verify monotonicity of spent_grants & terminal_hold_grants across all 7 walked events
    gid1, gid2, gid3, gid4 = x1['grant_digest'], x2['grant_digest'], x3['grant_digest'], x4['grant_digest']
    expected_chain_specs = [
        (1, 'vcp_execution', 'verified_success', gid1, [gid1], []),
        (1, 'vcp_execution', 'indeterminate_termination', gid2, [gid1, gid2], [gid2]),
        (1, 'vcp_execution', 'indeterminate_termination', gid3, [gid1, gid2, gid3], [gid2, gid3]),
        (1, 'quarantine_escalation', 'quarantined', None, [gid1, gid2, gid3], [gid2, gid3]),
        (2, 'quarantine_exit', 'quarantine_exit', None, [gid1, gid2, gid3], [gid2, gid3]),
        (2, 'vcp_execution', 'verified_success', gid4, [gid1, gid2, gid3, gid4], [gid2, gid3]),
        (2, 'active_checkpoint', 'active_checkpoint', None, [gid1, gid2, gid3, gid4], [gid2, gid3]),
    ]
    for ev, (ep, kind, outcome, gdig, exp_spent, exp_holds) in zip(walked, expected_chain_specs):
        b = ev['body']
        need(
            b['key_epoch'] == ep
            and b['event_kind'] == kind
            and b['outcome'] == outcome
            and b['grant_digest'] == gdig
            and b['spent_grants'] == sorted(exp_spent)
            and b['terminal_hold_grants'] == sorted(exp_holds),
            f'continuity semantics mismatch at seq {b["sequence"]}',
        )
    need(walked[3]['event_digest'] == ctx['quarantine_head'] and ctx['quarantine_count'] == 4, 'quarantine head/count mismatch')

    # 3. Verify governed 41A quarantine_exit_auth -> PoP -> active (epoch 2)
    rec = q['recovery']
    auth = rec['exit_auth']
    pop = rec['pop']
    req = auth['request']
    need(verify_cose_pair(auth['authority_pair'], ks['recovery-authority'], 'recovery-authority', raw(req), 1, 'quarantine-exit-auth'),
         'invalid quarantine_exit_auth signature')
    need(req['quarantine_event_digest'] == walked[3]['event_digest'] and req['retained_count'] == 4 and req['old_epoch'] == 1 and req['new_epoch'] == 2,
         'exit_auth context mismatch')
    need(req['old_producer_thumbprint'] == ks['epoch1-producer']['thumbprint'] and req['candidate_producer_thumbprint'] == ks['replacement-producer']['thumbprint'],
         'exit_auth producer thumbprints mismatch')
    need(req['spent_grants_snapshot'] == sorted([gid1, gid2, gid3]) and req['terminal_hold_grants'] == sorted([gid2, gid3]),
         'exit_auth failed to preserve prior spent/hold finality')
    pop_body = pop['payload']
    need(pop_body['exit_auth_sha256'] == sha(raw(auth)) and pop_body['raw_key_distinctness_verified'] is True, 'PoP auth binding mismatch')
    need(verify_cose_pair(pop['possession_pair'], ks['replacement-producer'], 'replacement-producer', raw(pop_body), 2, 'proof-of-possession'),
         'invalid replacement PoP signature')
    need(walked[4]['body']['exit_auth_sha256'] == sha(raw(auth)) and walked[4]['body']['pop_sha256'] == sha(raw(pop))
         and walked[4]['body']['prior_key_thumbprint'] == ks['epoch1-producer']['thumbprint'], 'exit continuity linkage mismatch')
    need(rec['epoch_state']['epoch'] == 2 and rec['epoch_state']['mode'] == 'active'
         and rec['epoch_state']['retired_producer_thumbprints'] == [ks['epoch1-producer']['thumbprint']], 'epoch_state post-recovery mismatch')
    need(rec['superseding_auth_control_passed'] is True, 'superseding auth control missing')

    # 4. Verify 4-seam SIGKILL crash matrix inventory
    crashes = rec['crash_seams']
    expected_seam_names = [
        'SEAM_1_AFTER_EXIT_AUTH',
        'SEAM_2_SUCCESSIVE_RECOVERY_AND_SECOND_SIGKILL',
        'SEAM_3_AFTER_POP_BEFORE_ACTIVE_SWITCH',
        'SEAM_4_AFTER_QUARANTINE_CLEAR_BEFORE_PENDING_CLEAR',
    ]
    need([c['seam'] for c in crashes] == expected_seam_names, 'crash seam inventory mismatch')
    total_recovery_sigkills = sum(c['sigkill_count'] for c in crashes)
    need(total_recovery_sigkills == 5 and all(all(rc == -9 for rc in c['child_returncodes']) for c in crashes), 'expected 5 authentic -9 crashes across 4 seams')
    need(all(c['blocked_http_status_while_pending'] == 423 and c['idempotent_reopen'] == 'NO_PENDING' for c in crashes), 'crash barrier/idempotence failed')
    need(crashes[1]['deterministic_resumption_attempt_count'] == 2 and crashes[1]['competing_pop_rejected_while_open'] is True, 'seam2 resumption failed')
    need(crashes[1]['candidate_key_preserved_across_attempts'] is True
         and crashes[1]['candidate_producer_thumbprint'] == ks['replacement-producer']['thumbprint'],
         'seam2 changed candidate replacement key across successive recovery attempts')
    need(crashes[3]['bare_exit_preserved_byte_for_byte'] is True and crashes[3]['post_recovery_epoch2_execution_verified'] is True, 'seam4 checks failed')

    # 5. Verify post-recovery authority finality controls + retired key cryptographic controls
    expected_controls = [
        'replay_pre_quarantine_spent_grant',
        'reuse_spent_grant_id_epoch2',
        'revive_terminal_hold_sigkill_grant',
        'revive_terminal_hold_quarantine_grant',
        'redispatch_terminal_hold_grant_id_epoch2',
        'promote_terminal_hold_in_ledger',
        'retired_key_epoch2_grant',
        'retired_key_epoch2_continuity_checkpoint',
        'competing_replacement_pop_without_supersession',
    ]
    need([c['name'] for c in q['authority_finality_controls']] == expected_controls, 'authority finality controls mismatch')
    rca = q['retired_control_artifacts']
    ret_grant = rca['retired_ep2_grant']
    ret_g_body = decode_hex(ret_grant['grant_bytes'])
    # Retired epoch-1 producer signature MUST be cryptographically valid under retired key yet rejected under epoch-2 key
    need(verify_cose_pair(ret_grant['ailee_pair'], ks['epoch1-producer'], 'epoch1-producer', ret_g_body, 2, 'ailee-vcp-grant-v1'), 'retired grant control not signed by retired key')
    need(not verify_cose_pair(ret_grant['ailee_pair'], ks['replacement-producer'], 'replacement-producer', ret_g_body, 2, 'ailee-vcp-grant-v1'), 'retired key accepted as epoch2 grant signer')
    ret_cp_raw = raw(rca['retired_ep2_continuity_body'])
    need(verify_cose_pair(rca['retired_ep2_continuity_pair'], ks['epoch1-producer'], 'epoch1-producer', ret_cp_raw, 2, 'ailee-41f-continuity-v1'), 'retired continuity control invalid')
    need(not verify_cose_pair(rca['retired_ep2_continuity_pair'], ks['replacement-producer'], 'replacement-producer', ret_cp_raw, 2, 'ailee-41f-continuity-v1'), 'retired key accepted as epoch2 continuity signer')

    # 6. Verify 1-to-1 RFC 9942 backfill completeness & RFC 9162 consistency
    bare_covered = verify_backfill_completeness(walked, q['backfill'], ctx['head_digest'], ctx['expected_count'], ks['transparency-service'], ctx['old_merkle_size'])

    # 7. Verify Merkle-omission negative controls (Merkle consistency passes in isolation, 41F completeness rejects)
    om_q = verify_omitted_backfill_fails_completeness(walked, q['merkle_omission_controls']['omitted_quarantined'], ctx['head_digest'], ctx['expected_count'], ks['transparency-service'], ctx['old_merkle_size'])
    om_h = verify_omitted_backfill_fails_completeness(walked, q['merkle_omission_controls']['omitted_terminal_hold'], ctx['head_digest'], ctx['expected_count'], ks['transparency-service'], ctx['old_merkle_size'])

    # 8. Independent actual on-disk verification when --root is supplied
    if root is not None:
        root = Path(root)
        need(not (root / 'quarantine.json').exists() and not (root / 'quarantine.json').is_symlink(), 'quarantine.json still present')
        need(not (root / 'recovery' / 'exit_pending_pop.json').exists(), 'exit_pending_pop.json still present')
        need((root / 'epoch_state.json').read_bytes() == raw(rec['epoch_state']), 'epoch_state.json mismatch')
        need((root / 'recovery' / 'quarantine_exit_auth.json').read_bytes() == raw(auth), 'auth on disk mismatch')
        need((root / 'recovery' / 'pop.json').read_bytes() == raw(pop), 'pop on disk mismatch')
        # Check bare continuity files match walked chain byte-for-byte
        cdir = root / 'continuity'
        cfiles = sorted(p.name for p in cdir.iterdir() if p.is_file() and not p.is_symlink())
        expected_cfiles = [f'{ev["body"]["sequence"]:04d}-{alg}.cbor' for ev in walked for alg in ('ed', 'pq')]
        need(cfiles == expected_cfiles, 'continuity directory inventory mismatch')
        for ev in walked:
            seq = ev['body']['sequence']
            need((cdir / f'{seq:04d}-ed.cbor').read_bytes() == ev['ed_raw'], f'bare ed mismatch at {seq}')
            need((cdir / f'{seq:04d}-pq.cbor').read_bytes() == ev['pq_raw'], f'bare pq mismatch at {seq}')
        # Check receipts sidecar directory
        sdir = root / 'receipts'
        expected_sfiles = sorted(
            [f'{i:04d}-{alg}-wrapped.cbor' for i in range(1, len(walked) + 1) for alg in ('ed', 'pq')]
            + [f'old-leaf{leaf_idx}-{alg}-inclusion.cbor' for leaf_idx in range(ctx['old_merkle_size']) for alg in ('ed', 'pq')]
            + ['consistency-ed.cbor', 'consistency-pq.cbor']
        )
        need(sorted(p.name for p in sdir.iterdir() if p.is_file() and not p.is_symlink()) == expected_sfiles, 'receipts sidecar inventory mismatch')
        for idx, whex in enumerate(q['backfill']['wrapped'], 1):
            seq = (idx + 1) // 2
            alg = 'ed' if idx % 2 == 1 else 'pq'
            need((sdir / f'{seq:04d}-{alg}-wrapped.cbor').read_bytes() == decode_hex(whex), 'sidecar wrapped bytes mismatch')
        for leaf_idx, opair in enumerate(q['backfill']['old_inclusions']):
            for alg, rhex in zip(('ed', 'pq'), opair):
                need((sdir / f'old-leaf{leaf_idx}-{alg}-inclusion.cbor').read_bytes() == decode_hex(rhex), 'sidecar old inclusion mismatch')
        need((sdir / 'consistency-ed.cbor').read_bytes() == decode_hex(q['backfill']['consistency'][0]), 'sidecar consistency ed mismatch')
        need((sdir / 'consistency-pq.cbor').read_bytes() == decode_hex(q['backfill']['consistency'][1]), 'sidecar consistency pq mismatch')
        # Check grant store receipts and permanent terminal_hold immutability on disk
        for gname, env, rcpt in [('g1', g1, q['executions']['g1']['receipt']), ('g2', g2, q['executions']['g2']['receipt']),
                                 ('g3', g3, q['executions']['g3']['receipt']), ('g4', g4, q['executions']['g4']['receipt'])]:
            gdir = root / 'grants' / gd(decode_hex(env['grant_bytes']))
            need((gdir / 'receipt.json').read_bytes() == raw(rcpt), f'disk receipt mismatch for {gname}')
            if gname in ('g1', 'g4'):
                wres = json.loads((gdir / 'scratch' / 'worker-result.json').read_bytes())
                need(wres['active_native_executions'] == 0 and wres['result']['success'] is True
                     and wres['result']['output'] == [42, 0, 0, 0] and wres['result']['gas_used'] == 4,
                     f'native worker-result mismatch for {gname}')

    expected_disk_muts = [
        'disk_tampered_receipt',
        'disk_dropped_bare_entry',
        'disk_altered_terminal_hold_status',
        'disk_altered_retained_head',
        'disk_altered_retained_count',
        'disk_bare_cose_mutated_with_receipt',
    ]
    recorded_disk_muts = q.get('live_disk_mutations_rejected')
    need(recorded_disk_muts in ([], expected_disk_muts), 'unexpected live disk mutation inventory')

    return {
        'schema': 'ailee-41f-independent-replay-v1',
        'scope': SCOPE,
        'vcp_commit': VCP_COMMIT,
        'raw_key_roles_distinct': True,
        'walked_chain_count': len(walked),
        'bare_entries_covered': bare_covered,
        'epoch1_verified_successes': 1,
        'epoch1_terminal_holds': 2,
        'epoch2_verified_successes': 1,
        'recovery_transitions': 3,
        'crash_seams_count': len(crashes),
        'recovery_sigkill_count': total_recovery_sigkills,
        'authority_finality_controls_count': len(expected_controls),
        'live_disk_mutations_rejected_count': len(recorded_disk_muts),
        'merkle_omission_quarantined': om_q,
        'merkle_omission_terminal_hold': om_h,
        'actual_disk_verified': root is not None,
        'external_execution_authorized': False,
    }


def run_mutations(q, ctx):
    """Run archived report and retained context mutation controls."""
    def flip_first_hex(s):
        return ('00' if s[:2] != '00' else 'ff') + s[2:]

    def alter_terminal_hold(x):
        # Mutate g2 receipt outcome in archive from indeterminate_termination to verified_success
        r = x['executions']['g2']['receipt']
        b = json.loads(bytes.fromhex(r['body_bytes']))
        b['outcome'] = 'verified_success'
        r['body_bytes'] = raw(b).hex()

    mutations = {
        'tampered_receipt': (lambda x, c: x['backfill']['receipts'][0].__setitem__(0, flip_first_hex(x['backfill']['receipts'][0][0]))),
        'dropped_entry': (lambda x, c: x['continuity_events'].pop(3)),
        'altered_terminal_hold_status': (lambda x, c: alter_terminal_hold(x)),
        'altered_retained_head': (lambda x, c: c.update(head_digest='0' * 64)),
        'altered_retained_count': (lambda x, c: c.update(expected_count=6)),
        'retired_key_epoch2_checkpoint': (lambda x, c: x['continuity_events'].__setitem__(6, {'sequence': 7, 'pair': x['retired_control_artifacts']['retired_ep2_continuity_pair'], 'event_digest': pd(x['retired_control_artifacts']['retired_ep2_continuity_pair'])})),
        'receipt_wrapper_mutates_bare_cose': (lambda x, c: x['backfill']['wrapped'].__setitem__(0, x['backfill']['wrapped'][2])),
        'wrong_consistency_root': (lambda x, c: x['backfill'].update(new_root='0' * 64)),
        'raw_key_role_collision': (lambda x, c: c['keys'].update({'replacement-producer': c['keys']['epoch1-producer']})),
        'forged_external_authority': (lambda x, c: x['boundary'].update(external_execution_authorized=True)),
        'omitted_receipt_coverage': (lambda x, c: x['backfill']['receipts'].pop()),
        'fake_crash_seam_status': (lambda x, c: x['recovery']['crash_seams'][1].update(competing_pop_rejected_while_open=False)),
        'competing_candidate_in_pop': (lambda x, c: x['recovery']['pop']['payload'].update(candidate_producer_thumbprint=x['retired_control_artifacts']['competing_meta']['thumbprint'])),
        'altered_consistency_receipt': (lambda x, c: x['backfill']['consistency'].__setitem__(0, flip_first_hex(x['backfill']['consistency'][0]))),
    }
    rejected = []
    for name, fn in mutations.items():
        xq = copy.deepcopy(q)
        xc = copy.deepcopy(ctx)
        fn(xq, xc)
        try:
            verify_report(xq, xc, root=None)
        except (ValueError, TypeError, KeyError, IndexError, AttributeError, InvalidSignature):
            rejected.append(name)
        else:
            raise AssertionError(f'archive mutation unexpectedly accepted: {name}')
    return rejected


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--report', default=str(HERE / 'qualification.json'))
    ap.add_argument('--context', default=str(HERE / 'fixture-trust.json'))
    ap.add_argument('--root')
    ap.add_argument('--mutations', action='store_true')
    args = ap.parse_args()

    q = json.loads(Path(args.report).read_bytes())
    ctx = json.loads(Path(args.context).read_bytes())
    verdict = verify_report(q, ctx, root=args.root)
    if args.mutations:
        need(len(q.get('live_disk_mutations_rejected', [])) == 6, 'live disk mutation controls incomplete')
        verdict['archive_mutations_rejected'] = run_mutations(q, ctx)
    print(raw(verdict).decode(), end='')
