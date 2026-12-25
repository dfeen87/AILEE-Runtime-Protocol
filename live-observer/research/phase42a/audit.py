"""Independent Python/OpenSSL/cryptography offline verifier for Phase 42A.

Never imports cbor42a.py, transport.py, node_executor.py, node_issuer.py, or campaign.py.
Replays all archived wire frames, enforces strict RFC 8949 §4.2 deterministic CBOR,
raw Ed25519 + ML-DSA-65 distinctness, dual-profile signatures, 4-axis binding verdicts,
pre-auth zero-crypto counter invariants, and 12 archived transcript mutations.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import struct
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

HERE = Path(__file__).resolve().parent

MAX_FRAME_BYTES = 65536
MAX_CBOR_DEPTH = 16
MAX_MAP_ENTRIES = 64
MAX_ARRAY_ITEMS = 64

WIRE_SCHEMA = 'ailee-42a-wire-frame-v1'
PROTOCOL_VERSION = 'ailee-vcp-wire/42a-v1'
PROFILE_AILEE_COSE = 'ailee-hybrid-ed25519-mldsa65-v1'
PROFILE_VCP_NATIVE = 'ambient-vcp-v4-hybrid-auth'
AILEE_HYBRID_PROFILE = 'AILEE_ED25519_AND_MLDSA65_V1'
ISSUER_NODE_ID = 'urn:ailee:42a:node:issuer'
EXECUTOR_NODE_ID = 'urn:ailee:42a:node:executor'
VCP_CTX = b'ambient-vcp-v4-hybrid-auth'
ED_ALG, PQ_ALG = -19, -49
EXPECTED_BOUNDARY = {
    'dispatch_executed': False,
    'execution_authorized': False,
    'external_authority': False,
    'settlement': False,
    'zero_rtt_allowed': False,
}


def need(cond, msg):
    if not cond:
        raise ValueError(msg)


def raw_json(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def sha256(b):
    return hashlib.sha256(b).digest()


def sha256_hex(b):
    return sha256(b).hex()


def decode_hex(s, limit=524288):
    need(type(s) is str and len(s) <= limit and re.fullmatch(r'(?:[0-9a-f]{2})*', s) is not None, 'invalid hex')
    return bytes.fromhex(s)


# --- Independent strict RFC 8949 §4.2 deterministic CBOR parser ---

def _cbor_head(major, n):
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


def cbor_encode_strict(v, depth=0):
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


def cbor_decode_strict(data):
    need(type(data) is bytes and 0 < len(data) <= MAX_FRAME_BYTES, 'CBOR frame bound')
    pos = 0

    def take(n):
        nonlocal pos
        need(pos + n <= len(data), 'CBOR truncation')
        out = data[pos:pos + n]
        pos += n
        return out

    def read_uint(ai):
        if ai < 24:
            return ai
        need(ai != 31 and ai <= 27, 'indefinite or unsupported CBOR ai')
        width = 1 << (ai - 24)
        val = int.from_bytes(take(width), 'big')
        min_v = {24: 24, 25: 256, 26: 65536, 27: 4294967296}[ai]
        need(val >= min_v, 'non-canonical CBOR integer')
        return val

    def item(depth):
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


def parse_wire_frame(hex_wire):
    raw_wire = decode_hex(hex_wire, 2 * (MAX_FRAME_BYTES + 4))
    need(len(raw_wire) >= 5, 'wire frame too short')
    length = struct.unpack('>I', raw_wire[:4])[0]
    need(0 < length <= MAX_FRAME_BYTES and len(raw_wire) == 4 + length, 'wire frame length mismatch')
    return cbor_decode_strict(raw_wire[4:])


# --- Independent cryptographic verifiers ---

def cose_thumb(alg, pub_raw):
    return sha256(cbor_encode_strict({1: 1, -1: 6, -2: pub_raw} if alg == ED_ALG else {1: 7, 3: PQ_ALG, -1: pub_raw}))


def verify_allowlist(ctx):
    allow = ctx['allowlist']
    need(allow.get('schema') == 'ailee-42a-allowlist-v1', 'allowlist schema')
    peers = allow.get('peers')
    need(type(peers) is dict and set(peers) == {ISSUER_NODE_ID, EXECUTOR_NODE_ID}, 'allowlist peer set')
    iss = peers[ISSUER_NODE_ID]
    exe = peers[EXECUTOR_NODE_ID]
    for nid, p in peers.items():
        need(p.get('node_id') == nid and p.get('protocol_version') == PROTOCOL_VERSION, 'allowlist node/version')
        need(len(decode_hex(p['tls_spki_sha256'], 128)) == 32 and len(decode_hex(p['tls_cert_sha256'], 128)) == 32, 'SPKI/cert sha shape')
    iss_ed = decode_hex(iss['ed25519_pub_hex'], 128)
    iss_pq = decode_hex(iss['mldsa65_pub_hex'], 8192)
    exe_ed = decode_hex(exe['ed25519_pub_hex'], 128)
    exe_pq = decode_hex(exe['mldsa65_pub_hex'], 8192)
    need(len(iss_ed) == 32 and len(exe_ed) == 32 and len(iss_pq) == 1952 and len(exe_pq) == 1952, 'raw key lengths')
    need(iss_ed != exe_ed and iss_pq != exe_pq, 'raw key collision between issuer and executor')
    need(iss['tls_spki_sha256'] != exe['tls_spki_sha256'], 'TLS SPKI collision')

    # Check CBOR COSE_Key representations match decoded raw keys
    ed_k = cbor_decode_strict(decode_hex(iss['ed_cose_key_hex'], 512))
    pq_k = cbor_decode_strict(decode_hex(iss['pq_cose_key_hex'], 8192))
    need(ed_k == {1: 1, 2: cose_thumb(ED_ALG, iss_ed), 3: ED_ALG, -1: 6, -2: iss_ed}, 'issuer Ed COSE_Key mismatch')
    need(pq_k == {1: 7, 2: cose_thumb(PQ_ALG, iss_pq), 3: PQ_ALG, -1: iss_pq}, 'issuer PQ COSE_Key mismatch')
    return {
        'issuer': {'ed': iss_ed, 'pq': iss_pq, 'ed_kid': ed_k[2], 'pq_kid': pq_k[2], 'spki': iss['tls_spki_sha256']},
        'executor': {'ed': exe_ed, 'pq': exe_pq, 'spki': exe['tls_spki_sha256']},
    }


def verify_ailee_cose_pair(pair, iss_keys, payload_cbor, epoch, kind, *, pq_context=b''):
    try:
        need(type(pair) is list and len(pair) == 2 and all(type(x) is bytes for x in pair), 'COSE pair shape')
        pair_id = sha256_hex(raw_json({
            'epoch': epoch,
            'ed_kid': iss_keys['ed_kid'].hex(),
            'kind': kind,
            'payload_sha256': sha256_hex(payload_cbor),
            'pq_kid': iss_keys['pq_kid'].hex(),
            'profile': AILEE_HYBRID_PROFILE,
        }))
        for env_bytes, alg, pub, kid, comp_kid in [
            (pair[0], ED_ALG, iss_keys['ed'], iss_keys['ed_kid'], iss_keys['pq_kid']),
            (pair[1], PQ_ALG, iss_keys['pq'], iss_keys['pq_kid'], iss_keys['ed_kid']),
        ]:
            t = cbor_decode_strict(env_bytes)
            need(type(t) is tuple and t[0] == 18 and type(t[1]) is list and len(t[1]) == 4, 'COSE_Sign1 structure')
            ph, uh, body, sig = t[1]
            need(uh == {} and body == payload_cbor, 'COSE unprotected header or payload mismatch')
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
                need(len(sig) == 64, 'Ed25519 sig len')
                ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, preimage)
            else:
                need(len(sig) == 3309, 'ML-DSA-65 sig len')
                mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig, preimage, context=pq_context)
        return True
    except (ValueError, TypeError, KeyError, InvalidSignature):
        return False


def _lp(b):
    return len(b).to_bytes(4, 'little') + b


def verify_vcp_native_bundle(bundle, payload_cbor, exe_keys, epoch, *, pq_context=VCP_CTX):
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
            'native bundle metadata',
        )
        ed_sig = bundle['ed25519_sig']
        pq_sig = bundle['mldsa65_sig']
        need(type(ed_sig) is bytes and type(pq_sig) is bytes and len(ed_sig) == 64 and len(pq_sig) == 3309, 'native sig lengths/type')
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


def pair_digest_hex(pair_bytes):
    a, b = pair_bytes
    return sha256_hex(b'ailee-vcp-cose-pair-v1\0' + struct.pack('>I', len(a)) + a + struct.pack('>I', len(b)) + b)


def preview_ack_axes(preview_outer, ack_outer, keys):
    """Return 4-axis verdict [ailee_cose_valid, vcp_native_valid, raw_keys_distinct, shared_context_binding_valid]."""
    p_cbor = preview_outer['payload_cbor']
    a_cbor = ack_outer['payload_cbor']
    p_body = cbor_decode_strict(p_cbor)
    a_body = cbor_decode_strict(a_cbor)
    ax_ailee = verify_ailee_cose_pair(preview_outer['auth']['pair'], keys['issuer'], p_cbor, p_body['epoch'], 'ailee-42a-preview-v1')
    ax_vcp = verify_vcp_native_bundle(ack_outer['auth']['bundle'], a_cbor, keys['executor'], a_body['epoch'])
    ax_distinct = keys['issuer']['ed'] != keys['executor']['ed'] and keys['issuer']['pq'] != keys['executor']['pq']
    ax_binding = (
        p_body.get('protocol_version') == a_body.get('protocol_version') == PROTOCOL_VERSION
        and p_body.get('profile_id') == PROFILE_AILEE_COSE
        and a_body.get('profile_id') == PROFILE_VCP_NATIVE
        and p_body.get('sender_node_id') == a_body.get('receiver_node_id') == ISSUER_NODE_ID
        and p_body.get('receiver_node_id') == a_body.get('sender_node_id') == EXECUTOR_NODE_ID
        and p_body.get('sender_tls_spki_sha256') == keys['issuer']['spki']
        and a_body.get('sender_tls_spki_sha256') == keys['executor']['spki']
        and a_body.get('idempotency_key') == p_body.get('idempotency_key')
        and a_body.get('preview_digest') == sha256_hex(p_cbor)
        and a_body.get('cose_pair_digest') == pair_digest_hex(preview_outer['auth']['pair'])
        and a_body.get('status') == 'WIRE_CONTRACT_VALIDATED_NO_EXECUTION'
    )
    return [ax_ailee, ax_vcp, ax_distinct, ax_binding]


def check_transport_policy(pol):
    need(
        pol.get('tls_min_version') == 'TLSv1_3'
        and pol.get('tls_max_version') == 'TLSv1_3'
        and pol.get('verify_mode') == 'CERT_REQUIRED'
        and pol.get('no_ticket_option') is True
        and pol.get('num_tickets') == 0
        and pol.get('max_early_data_size') == 0,
        f'unsafe TLS/0-RTT policy: {pol}',
    )


def verify_report(q, ctx):
    need(q.get('schema') == 'ailee-42a-qualification-v1' and q.get('protocol_version') == PROTOCOL_VERSION, 'report schema/version')
    need(ctx.get('schema') == 'ailee-42a-context-v1' and ctx.get('protocol_version') == PROTOCOL_VERSION, 'context schema/version')
    need(q.get('boundary') == EXPECTED_BOUNDARY, 'report authority boundary violated')
    keys = verify_allowlist(ctx)

    pos = q['positive_exchange']
    need(pos['tls_version'] == 'TLSv1.3' and pos['session_reused'] is False and pos['issuer_pid'] != q['executor_pid'], 'positive transport checks failed')
    need(pos['peer_spki_sha256'] == keys['executor']['spki'], 'positive peer SPKI mismatch')
    check_transport_policy(pos['client_transport_policy'])

    frames = pos['frames']
    hello_out = parse_wire_frame(frames['node_hello_hex'])
    hello_ack_out = parse_wire_frame(frames['node_hello_ack_hex'])
    prev_out = parse_wire_frame(frames['grant_envelope_preview_hex'])
    prev_ack_out = parse_wire_frame(frames['envelope_ack_hex'])

    for frame, exp_type, exp_prof, exp_kind in [
        (hello_out, 'NodeHello', PROFILE_AILEE_COSE, 'cose_pair_v1'),
        (hello_ack_out, 'NodeHelloAck', PROFILE_VCP_NATIVE, 'vcp_hybrid_v1'),
        (prev_out, 'GrantEnvelopePreview', PROFILE_AILEE_COSE, 'cose_pair_v1'),
        (prev_ack_out, 'EnvelopeAck', PROFILE_VCP_NATIVE, 'vcp_hybrid_v1'),
    ]:
        need(
            type(frame) is dict
            and set(frame) == {'auth', 'msg_type', 'payload_cbor', 'profile_id', 'protocol_version', 'wire_schema'}
            and frame['wire_schema'] == WIRE_SCHEMA
            and frame['protocol_version'] == PROTOCOL_VERSION
            and frame['profile_id'] == exp_prof
            and frame['msg_type'] == exp_type
            and type(frame['auth']) is dict
            and frame['auth'].get('kind') == exp_kind,
            f'outer frame envelope fields invalid for {exp_type}',
        )

    hello_body = cbor_decode_strict(hello_out['payload_cbor'])
    hello_ack_body = cbor_decode_strict(hello_ack_out['payload_cbor'])
    prev_body = cbor_decode_strict(prev_out['payload_cbor'])
    prev_ack_body = cbor_decode_strict(prev_ack_out['payload_cbor'])

    # Verify NodeHello / NodeHelloAck
    need(verify_ailee_cose_pair(hello_out['auth']['pair'], keys['issuer'], hello_out['payload_cbor'], hello_body['epoch'], 'ailee-42a-hello-v1'), 'NodeHello sig invalid')
    need(verify_vcp_native_bundle(hello_ack_out['auth']['bundle'], hello_ack_out['payload_cbor'], keys['executor'], hello_ack_body['epoch']), 'NodeHelloAck sig invalid')
    need(
        hello_body['sender_node_id'] == ISSUER_NODE_ID
        and hello_body['receiver_node_id'] == EXECUTOR_NODE_ID
        and hello_body['sender_tls_spki_sha256'] == keys['issuer']['spki']
        and hello_ack_body['hello_digest'] == sha256_hex(hello_out['payload_cbor'])
        and hello_ack_body['hello_nonce'] == hello_body['nonce'],
        'NodeHello/Ack binding mismatch',
    )

    # Verify GrantEnvelopePreview / EnvelopeAck 4-axis verdict
    axes = preview_ack_axes(prev_out, prev_ack_out, keys)
    need(axes == [True, True, True, True], f'positive preview/ack axes failed: {axes}')
    req_obj = cbor_decode_strict(prev_body['preview_request_cbor'])
    need(req_obj.get('execute') is False and prev_body['hello_digest'] == sha256_hex(hello_out['payload_cbor']), 'preview session/no-exec violated')

    # Cross-context FIPS 204 failure verification
    need(not verify_ailee_cose_pair(hello_out['auth']['pair'], keys['issuer'], hello_out['payload_cbor'], hello_body['epoch'], 'ailee-42a-hello-v1', pq_context=VCP_CTX),
         'AILEE COSE accepted VCP FIPS204 context')
    need(not verify_vcp_native_bundle(prev_ack_out['auth']['bundle'], prev_ack_out['payload_cbor'], keys['executor'], prev_ack_body['epoch'], pq_context=b''),
         'VCP native bundle accepted empty FIPS204 context')

    # Verify all negative controls
    neg = q['negative_controls']
    expected_neg_keys = {
        'non_allowlisted_client_cert',
        'tls12_downgrade_rejected',
        'impersonate_sender_node_id',
        'mismatched_tls_spki_in_payload',
        'pre_handshake_and_zero_rtt_disabled',
        'oversized_frame_pre_auth',
        'over_deep_cbor_pre_auth',
        'indefinite_map_pre_auth',
        'indefinite_bytes_pre_auth',
        'noncanonical_int_pre_auth',
        'duplicate_map_key_pre_auth',
        'unsorted_map_keys_pre_auth',
        'trailing_garbage_pre_auth',
        'outer_version_downgrade',
        'signed_payload_downgrade',
        'stripped_mldsa65_rejected',
        'wrong_fips204_context_rejected',
        'broken_shared_context_binding',
        'raw_key_role_collision',
    }
    need(set(neg) == expected_neg_keys, 'negative controls inventory mismatch')
    need(neg['non_allowlisted_client_cert']['untrusted_ca_rejected'] and neg['non_allowlisted_client_cert']['ca_signed_unlisted_spki_rejected'], 'test1 failed')
    need(neg['tls12_downgrade_rejected']['rejected'] is True, 'test2 failed')

    pre_auth_cbor_cases = [
        'oversized_frame_pre_auth',
        'over_deep_cbor_pre_auth',
        'indefinite_map_pre_auth',
        'indefinite_bytes_pre_auth',
        'noncanonical_int_pre_auth',
        'duplicate_map_key_pre_auth',
        'unsorted_map_keys_pre_auth',
        'trailing_garbage_pre_auth',
    ]
    pre_auth_cases = pre_auth_cbor_cases + [
        'impersonate_sender_node_id',
        'mismatched_tls_spki_in_payload',
        'outer_version_downgrade',
        'signed_payload_downgrade',
        'stripped_mldsa65_rejected',
    ]
    for name in pre_auth_cases:
        item = neg[name]
        need(item['pre_auth_rejected'] is True, f'{name} not marked pre_auth')
        need(item['crypto_verifications_after'] == item['crypto_verifications_before'], f'{name} incremented crypto_verifications!')
        rej = parse_wire_frame(item['response_wire_hex'])
        need(rej['msg_type'] == 'WireReject' and rej['authority_granted'] is False and rej['error_code'] == item['error_code'], f'{name} WireReject invalid')
        if name in pre_auth_cbor_cases:
            # Confirm independent parser also rejects the malformed sent wire bytes
            try:
                parse_wire_frame(item['sent_wire_hex'])
            except ValueError:
                pass
            else:
                raise AssertionError(f'independent CBOR parser accepted {name}')

    p4 = neg['pre_handshake_and_zero_rtt_disabled']
    need(p4['raw_pre_handshake_rejected'] and p4['crypto_verifications_unchanged'], 'test4 failed')
    check_transport_policy(p4['server_policy'])
    check_transport_policy(p4['client_policy'])

    # Test 12 wrong FIPS 204 context
    wctx = neg['wrong_fips204_context_rejected']
    need(not wctx['pre_auth_rejected'] and wctx['error_code'] == 'ERR_SIGNATURE_INVALID', 'test12 failed')
    wctx_sent = parse_wire_frame(wctx['sent_wire_hex'])
    wctx_sent_body = cbor_decode_strict(wctx_sent['payload_cbor'])
    need(not verify_ailee_cose_pair(wctx_sent['auth']['pair'], keys['issuer'], wctx_sent['payload_cbor'], wctx_sent_body['epoch'], 'ailee-42a-hello-v1'),
         'wrong FIPS204 context wire unexpectedly verified')
    need(verify_ailee_cose_pair(wctx_sent['auth']['pair'], keys['issuer'], wctx_sent['payload_cbor'], wctx_sent_body['epoch'], 'ailee-42a-hello-v1', pq_context=VCP_CTX),
         'wrong FIPS204 context control invalid')

    # Test 13 broken shared-context binding [True, True, True, False]
    brk = neg['broken_shared_context_binding']
    for kname in ('mismatched_receiver_ack_wire_hex', 'mismatched_digest_ack_wire_hex'):
        bad_ack = parse_wire_frame(brk[kname])
        axes_bad = preview_ack_axes(prev_out, bad_ack, keys)
        need(axes_bad == [True, True, True, False], f'expected [True, True, True, False] for {kname}, got {axes_bad}')

    need(neg['raw_key_role_collision']['rejected'] is True, 'test14 failed')

    return {
        'schema': 'ailee-42a-independent-replay-v1',
        'scope': 'FEDERATED_TWO_NODE_MTLS13_WIRE_CONTRACT_ONLY',
        'protocol_version': PROTOCOL_VERSION,
        'tls_13_only_verified': True,
        'zero_rtt_disabled_verified': True,
        'raw_key_roles_distinct': True,
        'positive_axes': axes,
        'pre_auth_controls_count': len(pre_auth_cases),
        'negative_controls_count': len(expected_neg_keys),
        'broken_binding_axes': [True, True, True, False],
        'fips204_context_isolation_verified': True,
        'authority_granted': False,
    }


def mutate_archive(q, ctx):
    """Run 12 archived transcript and context mutation controls; all must reject."""
    def flip_wire_byte(hex_str, offset_from_end=4):
        b = bytearray(bytes.fromhex(hex_str))
        b[-offset_from_end] ^= 1
        return b.hex()

    def inject_false_boundary(x):
        x['boundary']['execution_authorized'] = True

    def swap_hello_ack_with_envelope_ack(x):
        x['positive_exchange']['frames']['node_hello_ack_hex'] = x['positive_exchange']['frames']['envelope_ack_hex']

    def downgrade_tls_policy(x):
        x['positive_exchange']['client_transport_policy']['num_tickets'] = 1

    def collide_keys(x, c):
        c['allowlist']['peers'][EXECUTOR_NODE_ID]['ed25519_pub_hex'] = c['allowlist']['peers'][ISSUER_NODE_ID]['ed25519_pub_hex']

    def weaken_pre_auth_counter(x):
        x['negative_controls']['oversized_frame_pre_auth']['crypto_verifications_after'] += 1

    def tamper_spki_pin(x, c):
        c['allowlist']['peers'][ISSUER_NODE_ID]['tls_spki_sha256'] = '0' * 64

    def inject_session_reuse(x):
        x['positive_exchange']['session_reused'] = True

    def alter_hello_sig(x):
        # Flip a byte inside the auth signature field (near start of CBOR map)
        b = bytearray(bytes.fromhex(x['positive_exchange']['frames']['node_hello_hex']))
        b[64] ^= 1
        x['positive_exchange']['frames']['node_hello_hex'] = b.hex()

    def alter_ack_sig(x):
        b = bytearray(bytes.fromhex(x['positive_exchange']['frames']['envelope_ack_hex']))
        b[128] ^= 1
        x['positive_exchange']['frames']['envelope_ack_hex'] = b.hex()

    def break_broken_binding_axes(x):
        x['negative_controls']['broken_shared_context_binding']['mismatched_receiver_ack_wire_hex'] = x['positive_exchange']['frames']['envelope_ack_hex']

    def forge_protocol_version(x):
        x['protocol_version'] = 'ailee-vcp-wire/41d-legacy'

    def remove_negative_control(x):
        x['negative_controls'].pop('tls12_downgrade_rejected')

    mutations = {
        'false_execution_authority': lambda x, c: inject_false_boundary(x),
        'hello_ack_spliced_with_envelope_ack': lambda x, c: swap_hello_ack_with_envelope_ack(x),
        'tls_tickets_enabled_policy_downgrade': lambda x, c: downgrade_tls_policy(x),
        'raw_key_role_collision': collide_keys,
        'pre_auth_crypto_counter_leak': lambda x, c: weaken_pre_auth_counter(x),
        'tampered_allowlist_spki_pin': tamper_spki_pin,
        'unexpected_tls_session_reuse': lambda x, c: inject_session_reuse(x),
        'corrupted_node_hello_wire_bytes': lambda x, c: alter_hello_sig(x),
        'corrupted_envelope_ack_wire_bytes': lambda x, c: alter_ack_sig(x),
        'broken_binding_control_missing': lambda x, c: break_broken_binding_axes(x),
        'protocol_version_downgrade': lambda x, c: forge_protocol_version(x),
        'missing_negative_control': lambda x, c: remove_negative_control(x),
    }

    rejected = []
    for name, fn in mutations.items():
        xq = copy.deepcopy(q)
        xc = copy.deepcopy(ctx)
        fn(xq, xc)
        try:
            verify_report(xq, xc)
        except (ValueError, TypeError, KeyError, IndexError, AssertionError, InvalidSignature):
            rejected.append(name)
        else:
            raise AssertionError(f'archive mutation accepted: {name}')
    return rejected


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--report', default=str(HERE / 'qualification.json'))
    ap.add_argument('--context', default=str(HERE / 'fixture-context.json'))
    ap.add_argument('--mutations', action='store_true')
    args = ap.parse_args()

    q = json.loads(Path(args.report).read_bytes())
    ctx = json.loads(Path(args.context).read_bytes())
    verdict = verify_report(q, ctx)
    if args.mutations:
        verdict['archive_mutations_rejected'] = mutate_archive(q, ctx)
    print(raw_json(verdict).decode(), end='')
