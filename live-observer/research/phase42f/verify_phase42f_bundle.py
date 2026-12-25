"""Zero-import standalone offline auditor & 12-mutation verifier for Phase 42F pilot_bundle."""
from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

REPO_ROOT = Path(__file__).resolve().parents[3]
UPSTREAM_VCP_COMMIT = '3a194bb34ab5f3aa2e2a36e6d30b1ff919594047'
WITNESS_IDS = ('w0', 'w1', 'w2', 'w3', 'w4', 'w5', 'w6')
ED_ALG = -19
PQ_ALG = -49
VCP_CTX = b'ambient-vcp-v4-hybrid-auth'
AILEE_HYBRID_PROFILE = 'AILEE_ED25519_AND_MLDSA65_V1'
COMMIT_DOMAIN = b'ailee-42e-commit-v1\x00'
VERTEX_DOMAIN = b'ailee-42e-vertex-v1\x00'


def need(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def raw_json(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')


def decode_hex(s: str) -> bytes:
    need(type(s) is str and len(s) % 2 == 0, 'invalid hex')
    return bytes.fromhex(s)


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
    raise TypeError(type(val))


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
        need(ai != 31, 'indefinite CBOR')
        if ai < 24:
            return ai
        if ai == 24:
            return take(1)[0]
        if ai == 25:
            return int.from_bytes(take(2), 'big')
        if ai == 26:
            return int.from_bytes(take(4), 'big')
        if ai == 27:
            return int.from_bytes(take(8), 'big')
        raise ValueError('bad ai')

    def item(depth: int) -> object:
        need(depth <= 16, 'depth')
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
            return [item(depth + 1) for _ in range(ruint(ai))]
        if maj == 5:
            n = ruint(ai)
            d = {}
            prev_k = None
            for _ in range(n):
                ks = pos
                k = item(depth + 1)
                kb = raw[ks:pos]
                if prev_k is not None:
                    need(prev_k < kb, 'unsorted CBOR key')
                prev_k = kb
                d[k] = item(depth + 1)
            return d
        if maj == 6:
            tag = ruint(ai)
            need(allow_tag18 and tag == 18, 'tag')
            return (18, item(depth + 1))
        if maj == 7:
            if ai == 20:
                return False
            if ai == 21:
                return True
            if ai == 22:
                return None
        raise ValueError('bad major')

    v = item(0)
    need(pos == len(raw), 'trailing bytes')
    return v


def _lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, 'little') + b


def verify_vcp_bundle(bundle: dict, payload_cbor: bytes, exe_ed: bytes, exe_pq: bytes, epoch: int) -> bool:
    try:
        ed_sig, pq_sig = decode_hex(bundle['ed25519_sig_hex']), decode_hex(bundle['mldsa65_sig_hex'])
        pre = b''.join([
            _lp(b'AMBIENT-VCP-V4-SIG-ENVELOPE-V1'), _lp(b'hybrid_ed25519_mldsa65'),
            _lp(bundle['signer_key_id'].encode('utf-8')), int(bundle['epoch']).to_bytes(8, 'little'),
            _lp(bundle['nonce'].encode('utf-8')), int(bundle['expires_at']).to_bytes(8, 'little'),
            _lp(payload_cbor),
        ])
        ed25519.Ed25519PublicKey.from_public_bytes(exe_ed).verify(ed_sig, pre)
        mldsa.MLDSA65PublicKey.from_public_bytes(exe_pq).verify(pq_sig, pre, context=VCP_CTX)
        return int(bundle['epoch']) == int(epoch)
    except Exception:
        return False


def verify_bundle_data(manifest: dict, go_no_go: dict, pub_bundle: dict, pub_ctx: dict, priv_audit: dict) -> dict:
    need(manifest.get('schema') == 'ailee-42f-pilot-manifest-v1', 'manifest schema')
    need(go_no_go.get('schema') == 'ailee-42f-go-no-go-phase43-v1', 'go_no_go schema')
    need(pub_bundle.get('schema') == 'ailee-42e-public-graph-v1', 'public bundle schema')
    need(priv_audit.get('schema') == 'ailee-42f-private-audit-v1', 'private audit schema')

    # 1. File SHA-256 index integrity
    fsha = manifest['file_sha256']
    need(fsha['GO_NO_GO_PHASE43.json'] == sha256_hex(raw_json(go_no_go)), 'GO_NO_GO_PHASE43 sha256 mismatch')
    need(fsha['public_evidence_bundle/public_graph.json'] == sha256_hex(raw_json(pub_bundle)), 'public_graph sha256 mismatch')
    need(fsha['public_evidence_bundle/public_context.json'] == sha256_hex(raw_json(pub_ctx)), 'public_context sha256 mismatch')
    need(fsha['private_audit_bundle/private_audit.json'] == sha256_hex(raw_json(priv_audit)), 'private_audit sha256 mismatch')

    # 2. Entry gates & topology honesty
    eg = manifest['entry_gates']
    need(eg['status'] == 'ALL_GATES_GREEN', 'entry_gates not green')
    for req_p in ('phase41f', 'phase42a', 'phase42b', 'phase42c', 'phase42d', 'phase42e'):
        need(eg['gates'].get(req_p, {}).get('status') == 'PASS', f'entry gate {req_p} not PASS')

    tm = manifest['topology_manifest']
    mode = tm['topology_mode']
    need(mode in ('local_unprivileged_wire_proxy', 'ci_isolated_netns', 'two_actual_hosts'), 'invalid topology_mode')
    need(not ipaddress.ip_address(tm['host_a_ip']).is_loopback, 'host_a_ip loopback')
    if mode in ('ci_isolated_netns', 'two_actual_hosts'):
        need(tm['host_a_ip'] != tm['host_b_ip'] and not ipaddress.ip_address(tm['host_b_ip']).is_loopback, 'non-loopback distinct IPs required')

    # 3. Hard resource & cost ceilings vs actuals & ledger
    cc, ca = manifest['ceiling_config'], manifest['ceiling_actuals']
    need(float(ca['declared_hosting_cost_usd']) <= float(cc['declared_hosting_cost_ceiling_usd']), 'cost ceiling exceeded')
    need(int(ca['grants_admitted']) <= int(cc['max_total_grants']), 'max_total_grants exceeded')
    need(int(ca['active_workers_peak']) <= int(cc['max_concurrent_workers']), 'max_concurrent_workers exceeded')
    need(int(ca['cumulative_fuel']) <= int(cc['max_total_wasm_fuel']), 'max_total_wasm_fuel exceeded')
    need(int(ca['cumulative_disk_bytes']) <= int(cc['max_total_disk_bytes']), 'max_total_disk_bytes exceeded')
    need(int(ca['cumulative_wire_bytes']) <= int(cc['max_total_wire_bytes']), 'max_total_wire_bytes exceeded')
    need(float(ca['monotonic_elapsed_ms']) <= float(cc['max_campaign_monotonic_ms']), 'max_campaign_monotonic_ms exceeded')
    need(len(priv_audit['ceiling_denied_controls']) >= 2, 'missing PILOT_CEILING_EXCEEDED controls')
    live_denials = [c for c in priv_audit['ceiling_denied_controls'] if c.get('admission_code') == 'PILOT_CEILING_EXCEEDED']
    need(len(live_denials) == 1 and live_denials[0].get('spawn_count') == 0
         and live_denials[0].get('state') == 'WIRE_REJECTED'
         and live_denials[0].get('reject_sig_valid') is True,
         'live executor ceiling denial evidence missing or invalid')

    # 4. Public graph: zero canary leaks, 3 chained lexicographic batches, independence_proven=False
    serialized_public_bytes = raw_json(pub_bundle).lower() + raw_json(pub_ctx).lower()
    for tok in priv_audit['canary_tokens']:
        need(tok.lower().encode('utf-8') not in serialized_public_bytes, f'canary leaked into raw public bytes: {tok[:20]}')

    rv = pub_bundle['reported_public_verdict']
    need(rv['public_relationships_valid'] is True and rv['private_workload_verified'] is False and rv['independence_proven'] is False, 'public verdict epistemic violation')
    batches = pub_bundle['window_batches']
    need(len(batches) == 3, f'expected 3 window batches, got {len(batches)}')
    prev_d = '0' * 64
    for b in batches:
        bo = cbor_decode_strict(decode_hex(b['payload_cbor_hex']), allow_tag18=False)
        need(bo['prev_window_batch_digest'] == prev_d, 'broken prev_window_batch_digest')
        vids = bo['vertex_ids']
        need(vids == sorted(vids, key=lambda x: bytes.fromhex(x)), 'batch not sorted lexicographically')
        prev_d = sha256_hex(decode_hex(b['payload_cbor_hex']))

    for dep in pub_bundle['dependency_analyses']:
        need(dep['report']['independence_proven'] is False, 'independence_proven MUST be False')

    # 5. Private audit: authorized openings, spawn_count <= 1, epoch=2, AUTHORITY_FENCED, STALE_EPOCH
    need(int(priv_audit['executor_min_accepted_epoch']) == 2, 'min_accepted_epoch != 2')
    inv_counts: dict[str, int] = {}
    denied_invocations = []
    for inv in priv_audit['executor_worker_invocations']:
        sk = inv['slot_key']
        inv_counts[sk] = inv_counts.get(sk, 0) + 1
        need(inv_counts[sk] <= 1, f'spawn_count > 1 on {sk}')
        if int(inv.get('spawn_count', 1)) == 0:
            denied_invocations.append(inv)
            need(inv.get('admission_code') == 'PILOT_CEILING_EXCEEDED', 'unclassified non-spawn executor invocation')
            need(inv.get('pid') == 0 and inv.get('pgid') == 0, 'ceiling-denied grant has a worker process identity')
    need(len(denied_invocations) == 1, 'expected one executor-ledger ceiling denial with spawn_count == 0')
    need(denied_invocations[0].get('proc_identity_json') == '{"admission_code": "PILOT_CEILING_EXCEEDED", "spawned": false}', 'ceiling denial process identity is not a no-spawn record')
    need(any(a['code'] == 'AUTHORITY_FENCED' for a in priv_audit['executor_anomalies']), 'missing AUTHORITY_FENCED')
    need(any(a['code'] == 'STALE_EPOCH' for a in priv_audit['executor_anomalies']), 'missing STALE_EPOCH')

    pk = priv_audit['private_keys_ctx']
    exe_ed, exe_pq = decode_hex(pk['executor']['ed_raw_hex']), decode_hex(pk['executor']['pq_raw_hex'])
    verts_by_id = {v['public_event_id']: v['payload_obj'] for v in pub_bundle['vertices']}
    for op in priv_audit['authorized_openings']:
        vid = op['public_event_id']
        vo = verts_by_id[vid]
        prec = op['private_record']
        need(prec['outcome'] == vo['outcome_class'], 'outcome mismatch')
        for fk, (ck, ft) in (('grant_ref', ('commit_grant_ref', 'grant_ref')), ('workload_spec', ('commit_workload_spec', 'workload_spec')), ('io_pair', ('commit_io_pair', 'io_pair')), ('continuity_ref', ('commit_private_continuity_ref', 'continuity_ref'))):
            rec = op['fields'][fk]
            c_rec = sha256_hex(COMMIT_DOMAIN + ft.encode('utf-8') + decode_hex(rec['salt_hex']) + cbor_encode_strict(rec['value']))
            need(c_rec == vo['commitments'][ck], f'commitment mismatch {fk}')
        need(verify_vcp_bundle(json.loads(prec['receipt_bundle_json']), decode_hex(prec['receipt_payload_cbor_hex']), exe_ed, exe_pq, int(prec['epoch'])), 'VCP receipt sig invalid')

    need(go_no_go['go_for_phase43_external_adoption_kit'] is True, 'GO_NO_GO_PHASE43 not True')
    gate_neg = manifest.get('entry_gate_negative_controls', {})
    need(gate_neg.get('missing_artifact_blocked') is True and gate_neg.get('failed_verdict_blocked') is True, 'entry-gate negative controls missing')
    need(gate_neg.get('processes_launched_before_block') == 0 and gate_neg.get('grants_launched_before_block') == 0, 'entry-gate negative control launched work before blocking')
    return {
        'verified': True,
        'topology_mode': mode,
        'windows_verified': len(batches),
        'grants_admitted': ca['grants_admitted'],
        'openings_verified': len(priv_audit['authorized_openings']),
        'canary_leaks': 0,
        'live_ceiling_denials': len(denied_invocations),
        'independence_proven': False,
    }


def run_mutations(manifest: dict, go_no_go: dict, pub_bundle: dict, pub_ctx: dict, priv_audit: dict) -> dict:
    base = verify_bundle_data(manifest, go_no_go, pub_bundle, pub_ctx, priv_audit)

    def m01_missing_entry_gate(m, g, pb, pc, pa):
        m['entry_gates']['gates']['phase42d']['status'] = 'FAIL'

    def m02_forged_two_actual_hosts_loopback(m, g, pb, pc, pa):
        m['topology_manifest']['topology_mode'] = 'two_actual_hosts'
        m['topology_manifest']['host_a_ip'] = '127.0.0.1'

    def m03_ceiling_exceeded_grants(m, g, pb, pc, pa):
        m['ceiling_actuals']['grants_admitted'] = int(m['ceiling_config']['max_total_grants']) + 1

    def m04_manifest_file_hash_mismatch(m, g, pb, pc, pa):
        m['file_sha256']['GO_NO_GO_PHASE43.json'] = '00' * 32

    def m05_canary_leaked_public(m, g, pb, pc, pa):
        pb['vertices'][0]['leak'] = pa['canary_tokens'][0]
        m['file_sha256']['public_evidence_bundle/public_graph.json'] = sha256_hex(raw_json(pb))

    def m06_batch_not_lexicographic(m, g, pb, pc, pa):
        bo = cbor_decode_strict(decode_hex(pb['window_batches'][0]['payload_cbor_hex']), allow_tag18=False)
        bo['vertex_ids'][0], bo['vertex_ids'][1] = bo['vertex_ids'][1], bo['vertex_ids'][0]
        pb['window_batches'][0]['payload_cbor_hex'] = cbor_encode_strict(bo).hex()
        m['file_sha256']['public_evidence_bundle/public_graph.json'] = sha256_hex(raw_json(pb))

    def m07_independence_proven_true(m, g, pb, pc, pa):
        pb['dependency_analyses'][0]['report']['independence_proven'] = True
        m['file_sha256']['public_evidence_bundle/public_graph.json'] = sha256_hex(raw_json(pb))

    def m08_spawn_count_2(m, g, pb, pc, pa):
        pa['executor_worker_invocations'].append(copy.deepcopy(pa['executor_worker_invocations'][0]))
        m['file_sha256']['private_audit_bundle/private_audit.json'] = sha256_hex(raw_json(pa))

    def m09_min_epoch_downgraded(m, g, pb, pc, pa):
        pa['executor_min_accepted_epoch'] = 1
        m['file_sha256']['private_audit_bundle/private_audit.json'] = sha256_hex(raw_json(pa))

    def m10_tampered_opening_salt(m, g, pb, pc, pa):
        b = bytearray(decode_hex(pa['authorized_openings'][0]['fields']['io_pair']['salt_hex']))
        b[0] ^= 0xFF
        pa['authorized_openings'][0]['fields']['io_pair']['salt_hex'] = bytes(b).hex()
        m['file_sha256']['private_audit_bundle/private_audit.json'] = sha256_hex(raw_json(pa))

    def m11_outcome_flipped_hold_to_success(m, g, pb, pc, pa):
        for op in pa['authorized_openings']:
            if op['private_record']['outcome'] == 'TERMINAL_HOLD':
                op['private_record']['outcome'] = 'VERIFIED_SUCCESS'
                break
        m['file_sha256']['private_audit_bundle/private_audit.json'] = sha256_hex(raw_json(pa))

    def m12_public_claims_private_verified(m, g, pb, pc, pa):
        pb['reported_public_verdict']['private_workload_verified'] = True
        m['file_sha256']['public_evidence_bundle/public_graph.json'] = sha256_hex(raw_json(pb))

    mutations = [
        ('m01_missing_entry_gate', m01_missing_entry_gate),
        ('m02_forged_two_actual_hosts_loopback', m02_forged_two_actual_hosts_loopback),
        ('m03_ceiling_exceeded_grants', m03_ceiling_exceeded_grants),
        ('m04_manifest_file_hash_mismatch', m04_manifest_file_hash_mismatch),
        ('m05_canary_leaked_public', m05_canary_leaked_public),
        ('m06_batch_not_lexicographic', m06_batch_not_lexicographic),
        ('m07_independence_proven_true', m07_independence_proven_true),
        ('m08_spawn_count_2', m08_spawn_count_2),
        ('m09_min_epoch_downgraded', m09_min_epoch_downgraded),
        ('m10_tampered_opening_salt', m10_tampered_opening_salt),
        ('m11_outcome_flipped_hold_to_success', m11_outcome_flipped_hold_to_success),
        ('m12_public_claims_private_verified', m12_public_claims_private_verified),
    ]

    rejected = {}
    for name, fn in mutations:
        mm, mg, mpb, mpc, mpa = copy.deepcopy(manifest), copy.deepcopy(go_no_go), copy.deepcopy(pub_bundle), copy.deepcopy(pub_ctx), copy.deepcopy(priv_audit)
        fn(mm, mg, mpb, mpc, mpa)
        try:
            verify_bundle_data(mm, mg, mpb, mpc, mpa)
        except Exception as exc:
            rejected[name] = str(exc)
            continue
        raise AssertionError(f'Mutation {name} unexpectedly passed!')
    return {'baseline': base, 'mutations_tested': len(mutations), 'mutations_rejected': len(rejected), 'reasons': rejected}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--bundle-dir', required=True)
    ap.add_argument('--mutations', action='store_true')
    args = ap.parse_args()

    bd = Path(args.bundle_dir)
    manifest = json.loads((bd / 'PILOT_MANIFEST.json').read_text())
    go_no_go = json.loads((bd / 'GO_NO_GO_PHASE43.json').read_text())
    pub_bundle = json.loads((bd / 'public_evidence_bundle' / 'public_graph.json').read_text())
    pub_ctx = json.loads((bd / 'public_evidence_bundle' / 'public_context.json').read_text())
    priv_audit = json.loads((bd / 'private_audit_bundle' / 'private_audit.json').read_text())

    res = run_mutations(manifest, go_no_go, pub_bundle, pub_ctx, priv_audit) if args.mutations else verify_bundle_data(manifest, go_no_go, pub_bundle, pub_ctx, priv_audit)
    sys.stdout.write(json.dumps(res, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
