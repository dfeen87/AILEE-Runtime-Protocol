"""Phase 42E Public Evidence Graph protocol primitives.

Implements:
  - Default-closed opt-in publication boundary (PRIVATE_UNPUBLISHED by default)
  - Salted domain-separated SHA-256 commitments over RFC 8949 s4.2 CBOR
  - Selective & full authorized opening schemas
  - Coarse time windows (coarse_window_seconds) + lexicographic vertex ordering
  - COSE-signed dependency manifests & asymmetric warning-only overlap analyzer
    (independence_proven MUST ALWAYS be False)

Reuses prior Phase 40-42D primitives without altering any prior-phase code.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import struct
import subprocess
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
RESEARCH_DIR = HERE.parent
REPO_ROOT = RESEARCH_DIR.parent.parent
for _p in (
    str(RESEARCH_DIR / 'phase41d'),
    str(RESEARCH_DIR / 'phase42a'),
    str(RESEARCH_DIR / 'phase42b'),
    str(RESEARCH_DIR / 'phase42c'),
    str(RESEARCH_DIR / 'phase42d'),
    str(HERE),
):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import protocol42b  # noqa: E402
import protocol42d  # noqa: E402
from cbor42a import WireParseError, decode_cbor, encode_cbor  # noqa: E402

PUBLIC_GRAPH_SCOPE = 'ailee-42e-public-graph-v1'
COMMIT_DOMAIN = b'ailee-42e-commit-v1\x00'
VERTEX_DOMAIN = b'ailee-42e-vertex-v1\x00'
DEFAULT_COARSE_WINDOW_SECONDS = 900

EP_NOTICE = (
    'Signed dependency manifests are self-declared and observable operational signals '
    'are inherently incomplete; absence of warnings NEVER proves physical, '
    'administrative, or failure-mode independence.'
)


def sha256_bytes(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def merkle_leaf(entry: bytes) -> bytes:
    return sha256_bytes(b'\x00' + entry)


def merkle_parent(left: bytes, right: bytes) -> bytes:
    return sha256_bytes(b'\x01' + left + right)


def _split(n: int) -> int:
    k = 1
    while k < n:
        k <<= 1
    return k >> 1


def merkle_root_bytes(entries: list[bytes]) -> bytes:
    if not entries:
        return sha256_bytes(b'')
    if len(entries) == 1:
        return merkle_leaf(entries[0])
    k = _split(len(entries))
    return merkle_parent(merkle_root_bytes(entries[:k]), merkle_root_bytes(entries[k:]))


def merkle_root_hex(entries: list[bytes]) -> str:
    return merkle_root_bytes(entries).hex()


def gen_salt_32b(*, campaign: str, label: str) -> bytes:
    if campaign == 'fixture':
        return hashlib.sha256(f'ailee-42e-fixture-salt-v1\0{label}'.encode('utf-8')).digest()
    return os.urandom(32)


def compute_field_commitment(field_tag: str, salt_32b: bytes, value_obj: object) -> str:
    """C_field = SHA-256('ailee-42e-commit-v1\\0' || field_tag || salt_32B || canonical_cbor(value))."""
    if type(salt_32b) is not bytes or len(salt_32b) != 32:
        raise ValueError('commitment salt must be 32 bytes')
    preimage = COMMIT_DOMAIN + field_tag.encode('utf-8') + salt_32b + encode_cbor(value_obj)
    return sha256_hex(preimage)


def compute_public_event_id(
    salt_vertex_32b: bytes,
    commit_grant_ref: str,
    commit_workload_spec: str,
    commit_io_pair: str,
) -> str:
    """public_event_id = SHA-256('ailee-42e-vertex-v1\\0' || salt_vertex_32B || canonical_cbor([commit_grant_ref, commit_workload_spec, commit_io_pair]))."""
    if type(salt_vertex_32b) is not bytes or len(salt_vertex_32b) != 32:
        raise ValueError('vertex salt must be 32 bytes')
    tuple_cbor = encode_cbor([commit_grant_ref, commit_workload_spec, commit_io_pair])
    return sha256_hex(VERTEX_DOMAIN + salt_vertex_32b + tuple_cbor)


def coarse_window_id(advisory_utc_s: int, coarse_window_seconds: int = DEFAULT_COARSE_WINDOW_SECONDS) -> int:
    if coarse_window_seconds <= 0:
        raise ValueError('coarse_window_seconds must be > 0')
    return int(math.floor(advisory_utc_s / coarse_window_seconds))


def make_opt_in_decision(
    *,
    issuer_keydir: str | Path,
    idempotency_key: str,
    epoch: int,
    publish_opt_in: bool,
    coarse_window_seconds: int = DEFAULT_COARSE_WINDOW_SECONDS,
) -> dict:
    """Construct signed issuer publication opt-in decision (defaults false)."""
    payload_obj = {
        'coarse_window_seconds': int(coarse_window_seconds),
        'epoch': int(epoch),
        'idempotency_key': idempotency_key,
        'public_graph_scope': PUBLIC_GRAPH_SCOPE if publish_opt_in else 'PRIVATE_UNPUBLISHED',
        'publish_opt_in': bool(publish_opt_in),
        'schema': 'ailee-42e-opt-in-decision-v1',
    }
    payload_cbor = encode_cbor(payload_obj)
    pair = protocol42b.sign_ailee_cose(issuer_keydir, payload_cbor, epoch, 'ailee-42e-optin-v1')
    return {
        'payload_obj': payload_obj,
        'payload_cbor_hex': payload_cbor.hex(),
        'pair_hex': [pair[0].hex(), pair[1].hex()],
    }


def export_opted_in_event(
    *,
    publisher_keydir: str | Path,
    issuer_peer_entry: dict,
    private_record: dict,
    opt_in_decision: dict,
    declared_manifest_digests: list[str],
    campaign: str,
    coarse_window_seconds: int = DEFAULT_COARSE_WINDOW_SECONDS,
) -> tuple[dict | None, dict]:
    """Export one public vertex + private opening bundle ONLY if signed opt_in is strictly true.

    Returns (None, {'status': 'PRIVATE_UNPUBLISHED'}) when opted out.
    """
    decision_cbor = bytes.fromhex(opt_in_decision['payload_cbor_hex'])
    decision_obj = decode_cbor(decision_cbor, allow_tag18=False)
    decision_pair = [bytes.fromhex(h) for h in opt_in_decision['pair_hex']]
    epoch = int(private_record['epoch'])
    if not protocol42b.verify_ailee_cose(decision_pair, issuer_peer_entry, decision_cbor, epoch, 'ailee-42e-optin-v1'):
        raise ValueError('ERR_OPT_IN_SIGNATURE_INVALID')
    if decision_obj.get('idempotency_key') != private_record['idempotency_key']:
        raise ValueError('ERR_OPT_IN_KEY_MISMATCH')
    if decision_obj.get('publish_opt_in') is not True or decision_obj.get('public_graph_scope') != PUBLIC_GRAPH_SCOPE:
        return None, {'status': 'PRIVATE_UNPUBLISHED', 'idempotency_key': private_record['idempotency_key']}

    tag_base = private_record['nonce']
    s_grant = gen_salt_32b(campaign=campaign, label=f'{tag_base}:grant_ref')
    s_spec = gen_salt_32b(campaign=campaign, label=f'{tag_base}:workload_spec')
    s_io = gen_salt_32b(campaign=campaign, label=f'{tag_base}:io_pair')
    s_cont = gen_salt_32b(campaign=campaign, label=f'{tag_base}:continuity_ref')
    s_vtx = gen_salt_32b(campaign=campaign, label=f'{tag_base}:vertex')

    grant_val = [private_record['idempotency_key'], private_record['ailee_grant_pair_digest']]
    spec_val = [
        private_record['wasm_module_sha256'],
        int(private_record['fuel_limit']),
        int(private_record['memory_limit_bytes']),
    ]
    out_or_trap = private_record['output_digest'] if private_record['outcome'] == 'VERIFIED_SUCCESS' else str(private_record['reason'])
    io_val = [private_record['input_digest'], out_or_trap]
    cont_val = private_record['private_bare_pair_digest']

    c_grant = compute_field_commitment('grant_ref', s_grant, grant_val)
    c_spec = compute_field_commitment('workload_spec', s_spec, spec_val)
    c_io = compute_field_commitment('io_pair', s_io, io_val)
    c_cont = compute_field_commitment('continuity_ref', s_cont, cont_val)
    pub_event_id = compute_public_event_id(s_vtx, c_grant, c_spec, c_io)

    win_id = coarse_window_id(int(private_record['advisory_utc_s']), coarse_window_seconds)
    vertex_payload = {
        'coarse_window_id': win_id,
        'coarse_window_seconds': int(coarse_window_seconds),
        'commitments': {
            'commit_grant_ref': c_grant,
            'commit_io_pair': c_io,
            'commit_private_continuity_ref': c_cont,
            'commit_workload_spec': c_spec,
        },
        'declared_manifest_digests': sorted(set(declared_manifest_digests)),
        'epoch': epoch,
        'outcome_class': str(private_record['outcome']),
        'public_event_id': pub_event_id,
        'schema': 'ailee-42e-public-vertex-v1',
    }
    vertex_cbor = encode_cbor(vertex_payload)
    pub_pair = protocol42b.sign_ailee_cose(publisher_keydir, vertex_cbor, epoch, 'ailee-42e-public-vertex-v1')
    pub_pair_digest = protocol42b.cose_pair_digest_hex(pub_pair)

    public_vertex = {
        'public_event_id': pub_event_id,
        'coarse_window_id': win_id,
        'epoch': epoch,
        'outcome_class': str(private_record['outcome']),
        'payload_obj': vertex_payload,
        'payload_cbor_hex': vertex_cbor.hex(),
        'bare_ed_hex': pub_pair[0].hex(),
        'bare_pq_hex': pub_pair[1].hex(),
        'pair_digest': pub_pair_digest,
        'entry_id': sha256_hex(pub_pair[0]),
    }

    opening_bundle = {
        'schema': 'ailee-42e-authorized-opening-v1',
        'public_event_id': pub_event_id,
        'vertex_salt_hex': s_vtx.hex(),
        'outcome_class': str(private_record['outcome']),
        'fields': {
            'grant_ref': {'salt_hex': s_grant.hex(), 'value': grant_val, 'commitment': c_grant},
            'workload_spec': {'salt_hex': s_spec.hex(), 'value': spec_val, 'commitment': c_spec},
            'io_pair': {'salt_hex': s_io.hex(), 'value': io_val, 'commitment': c_io},
            'continuity_ref': {'salt_hex': s_cont.hex(), 'value': cont_val, 'commitment': c_cont},
        },
        'private_record': private_record,
        'opt_in_decision': opt_in_decision,
    }
    return public_vertex, opening_bundle


def make_selective_opening(opening_bundle: dict, revealed_fields: list[str]) -> dict:
    """Create a selective opening revealing only specified committed attributes."""
    allowed = {'grant_ref', 'workload_spec', 'io_pair', 'continuity_ref'}
    req = sorted(set(revealed_fields))
    if not set(req).issubset(allowed) or not req:
        raise ValueError(f'invalid selective opening field subset: {req}')
    key_map = {
        'grant_ref': 'commit_grant_ref',
        'workload_spec': 'commit_workload_spec',
        'io_pair': 'commit_io_pair',
        'continuity_ref': 'commit_private_continuity_ref',
    }
    commitments = {key_map[k]: v['commitment'] for k, v in opening_bundle['fields'].items()}
    return {
        'schema': 'ailee-42e-selective-opening-v1',
        'public_event_id': opening_bundle['public_event_id'],
        'vertex_salt_hex': opening_bundle['vertex_salt_hex'],
        'all_commitments': commitments,
        'revealed_fields': {f: opening_bundle['fields'][f] for f in req},
        'unrevealed_fields': sorted(allowed - set(req)),
    }


def build_public_window_batch(
    *,
    publisher_keydir: str | Path,
    window_id: int,
    coarse_window_seconds: int,
    epoch: int,
    vertices_in_window: list[dict],
    prev_window_batch_digest: str,
    witness_admission_verdict: str,
    round_id: str,
    anchored_checkpoint_body_sha256: str,
    anchored_ts_tree_size: int,
    anchored_ts_root: str,
    declared_manifest_digests: list[str],
) -> dict:
    """Aggregate opted-in vertices for a closed window strictly sorted lexicographically by public_event_id."""
    ordered = sorted(vertices_in_window, key=lambda v: bytes.fromhex(v['public_event_id']))
    vertex_ids = [v['public_event_id'] for v in ordered]
    counts = {'TERMINAL_HOLD': 0, 'VERIFIED_EXECUTION_FAILURE': 0, 'VERIFIED_SUCCESS': 0}
    for v in ordered:
        oc = v['outcome_class']
        counts[oc] = counts.get(oc, 0) + 1
    win_root = merkle_root_hex([bytes.fromhex(vid) for vid in vertex_ids])

    batch_payload = {
        'anchored_ts_root': anchored_ts_root,
        'anchored_ts_tree_size': int(anchored_ts_tree_size),
        'coarse_window_id': int(window_id),
        'coarse_window_seconds': int(coarse_window_seconds),
        'declared_manifest_digests': sorted(set(declared_manifest_digests)),
        'epoch': int(epoch),
        'outcome_counts': counts,
        'prev_window_batch_digest': prev_window_batch_digest,
        'round_id': round_id,
        'schema': 'ailee-42e-window-batch-v1',
        'vertex_ids': vertex_ids,
        'window_batch_root': win_root,
        'witness_admission_verdict': witness_admission_verdict,
    }
    batch_cbor = encode_cbor(batch_payload)
    batch_pair = protocol42b.sign_ailee_cose(publisher_keydir, batch_cbor, epoch, 'ailee-42e-window-batch-v1')
    batch_digest = sha256_hex(batch_cbor)

    # Signed structural graph edges
    edges = [
        {'edge_type': 'ANCHORED_BY_CHECKPOINT', 'from': vid, 'to': anchored_checkpoint_body_sha256}
        for vid in vertex_ids
    ]
    edges.append({'edge_type': 'WITNESSED_BY_ADMISSION', 'from': batch_digest, 'round_id': round_id, 'verdict': witness_admission_verdict})
    for m_dig in sorted(set(declared_manifest_digests)):
        edges.append({'edge_type': 'DECLARES_MANIFEST_DIGEST', 'from': batch_digest, 'to': m_dig})
    if prev_window_batch_digest != '0' * 64:
        edges.append({'edge_type': 'SUCCEEDS_PUBLIC_WINDOW', 'from': batch_digest, 'to': prev_window_batch_digest})
    edges_payload = {'batch_digest': batch_digest, 'edges': edges, 'schema': 'ailee-42e-graph-edges-v1'}
    edges_cbor = encode_cbor(edges_payload)
    edges_pair = protocol42b.sign_ailee_cose(publisher_keydir, edges_cbor, epoch, 'ailee-42e-graph-edges-v1')

    return {
        'window_id': int(window_id),
        'batch_digest': batch_digest,
        'payload_obj': batch_payload,
        'payload_cbor_hex': batch_cbor.hex(),
        'bare_ed_hex': batch_pair[0].hex(),
        'bare_pq_hex': batch_pair[1].hex(),
        'pair_digest': protocol42b.cose_pair_digest_hex(batch_pair),
        'entry_id': sha256_hex(batch_pair[0]),
        'edges_obj': edges_payload,
        'edges_cbor_hex': edges_cbor.hex(),
        'edges_pair_hex': [edges_pair[0].hex(), edges_pair[1].hex()],
    }


def sign_cose_from_raw_role(role_secret: dict, payload_cbor: bytes, epoch: int, kind: str) -> list[bytes]:
    """Sign canonical CBOR payload via phase42a/roles.mjs in a temp dir using exact key material."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        (p / 'issuer.json').write_bytes(
            json.dumps({
                'ed_pkcs8_hex': role_secret['ed_pkcs8_hex'],
                'pq_seed_hex': role_secret['pq_seed_hex'],
                'fixed': bool(role_secret.get('fixed', False)),
            }).encode('utf-8')
        )
        return protocol42b.sign_ailee_cose(p, payload_cbor, epoch, kind)


def build_manifest_signed(
    *,
    role_id: str,
    role_kind: str,
    role_secret: dict,
    epoch: int,
    coarse_window_id_val: int,
    declared_operator_id: str,
    declared_provider: str,
    declared_asn: int,
    declared_region: str,
    declared_pki_ca: str,
    declared_trust_root: str,
    declared_runtime_lineage: str,
    use_vcp_bundle: bool = False,
) -> dict:
    payload_obj = {
        'coarse_window_id': int(coarse_window_id_val),
        'declared_asn': int(declared_asn),
        'declared_operator_id': declared_operator_id,
        'declared_pki_ca': declared_pki_ca,
        'declared_provider': declared_provider,
        'declared_region': declared_region,
        'declared_runtime_lineage': declared_runtime_lineage,
        'declared_trust_root': declared_trust_root,
        'ed25519_pub_hex': role_secret['ed_raw_hex'],
        'epoch': int(epoch),
        'mldsa65_pub_hex': role_secret['pq_raw_hex'],
        'role_id': role_id,
        'role_kind': role_kind,
        'schema': 'ailee-42e-dependency-manifest-v1',
    }
    payload_cbor = encode_cbor(payload_obj)
    if use_vcp_bundle:
        bundle = protocol42b.sign_vcp_bundle(payload_cbor, epoch, f'manifest-{role_id}-w{coarse_window_id_val}')
        bundle_ser = {
            **{k: v for k, v in bundle.items() if k not in ('ed25519_sig', 'mldsa65_sig')},
            'ed25519_sig_hex': bundle['ed25519_sig'].hex(),
            'mldsa65_sig_hex': bundle['mldsa65_sig'].hex(),
        }
        return {
            'role_id': role_id,
            'sig_format': 'vcp_hybrid_bundle',
            'manifest_digest': sha256_hex(payload_cbor),
            'payload_obj': payload_obj,
            'payload_cbor_hex': payload_cbor.hex(),
            'vcp_bundle': bundle_ser,
        }
    pair = sign_cose_from_raw_role(role_secret, payload_cbor, epoch, 'ailee-42e-manifest-v1')
    return {
        'role_id': role_id,
        'sig_format': 'ailee_cose',
        'manifest_digest': sha256_hex(payload_cbor),
        'payload_obj': payload_obj,
        'payload_cbor_hex': payload_cbor.hex(),
        'pair_hex': [pair[0].hex(), pair[1].hex()],
    }


def analyze_dependencies_warning_only(
    *,
    expected_roles: dict[str, dict],  # role_id -> {'ed_cose_key_hex','pq_cose_key_hex','ed_raw_hex','pq_raw_hex','sig_format'}
    manifests: list[dict],
    observed_rounds: list[dict],
    expected_epoch: int,
    observed_endpoint_prefixes: dict[str, str] | None = None,
) -> dict:
    """Verify signed manifests and derive warning-only overlap report. NEVER proves independence."""
    warnings: list[dict] = []
    verified_manifests: dict[str, dict] = {}
    seen_roles: set[str] = set()

    for m in manifests:
        rid = m.get('role_id')
        if rid not in expected_roles or rid in seen_roles:
            warnings.append({'code': 'MISSING_OR_INVALID_MANIFEST', 'role_id': rid, 'detail': 'unknown or duplicate role manifest'})
            continue
        seen_roles.add(rid)
        role_entry = expected_roles[rid]
        sig_fmt = m.get('sig_format', 'ailee_cose')
        try:
            cbor_b = bytes.fromhex(m['payload_cbor_hex'])
            obj = decode_cbor(cbor_b, allow_tag18=False)
            if sig_fmt == 'vcp_hybrid_bundle':
                vb = m.get('vcp_bundle') or {}
                b_raw = dict(vb, ed25519_sig=bytes.fromhex(vb['ed25519_sig_hex']), mldsa65_sig=bytes.fromhex(vb['mldsa65_sig_hex']))
                ok = role_entry.get('sig_format') == 'vcp_hybrid_bundle' and protocol42b.verify_vcp_bundle(b_raw, cbor_b, int(expected_epoch))
            else:
                if not isinstance(m.get('pair_hex'), list) or len(m['pair_hex']) != 2:
                    ok = False
                else:
                    pair = [bytes.fromhex(h) for h in m['pair_hex']]
                    ok = role_entry.get('sig_format', 'ailee_cose') == 'ailee_cose' and protocol42b.verify_ailee_cose(pair, role_entry, cbor_b, int(expected_epoch), 'ailee-42e-manifest-v1')
        except Exception:
            ok = False
            obj = {}
        if not ok or obj.get('role_id') != rid or obj.get('epoch') != int(expected_epoch) or obj.get('ed25519_pub_hex') != role_entry['ed_raw_hex'] or obj.get('mldsa65_pub_hex') != role_entry['pq_raw_hex']:
            warnings.append({'code': 'MISSING_OR_INVALID_MANIFEST', 'role_id': rid, 'detail': 'invalid manifest signature or raw key binding'})
            continue
        verified_manifests[rid] = obj

    for rid in sorted(expected_roles):
        if rid not in seen_roles:
            warnings.append({'code': 'MISSING_OR_INVALID_MANIFEST', 'role_id': rid, 'detail': 'no signed dependency manifest submitted'})

    # Check shared declared infrastructure across all verified manifests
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
        for rid, obj in sorted(verified_manifests.items()):
            buckets.setdefault(obj[field], []).append(rid)
        for val, rids in sorted(buckets.items(), key=lambda x: str(x[0])):
            if len(rids) > 1:
                warnings.append({'code': wcode, 'attribute': field, 'value': val, 'roles': sorted(rids)})

    # Check witness collective cascade risk if >=2 witnesses share any declared provider/ASN/trust root
    w_rids = [rid for rid in verified_manifests if rid.startswith('w')]
    cascade_groups = set()
    for field in ('declared_provider', 'declared_asn', 'declared_operator_id', 'declared_trust_root'):
        vals: dict[object, list[str]] = {}
        for wid in w_rids:
            vals.setdefault(verified_manifests[wid][field], []).append(wid)
        for val, grp in vals.items():
            if len(grp) >= 2:
                cascade_groups.add((field, str(val), tuple(sorted(grp))))
    for field, val_s, grp in sorted(cascade_groups):
        warnings.append({
            'code': 'CORC_POTENTIAL_COLLECTIVE_CASCADE_WARNING',
            'attribute': field,
            'value': val_s,
            'witnesses': list(grp),
        })

    # Independent observable signal: correlated timeout/late non-response across >= 2 rounds
    timeout_pairs: dict[tuple[str, str], int] = {}
    for rnd in observed_rounds:
        late_or_err = sorted({
            a['witness_id']
            for a in rnd.get('late_archive', {}).get('arrivals_telemetry', [])
            if (not a.get('timely')) or a.get('status', 200) != 200
        })
        for i in range(len(late_or_err)):
            for j in range(i + 1, len(late_or_err)):
                pair = (late_or_err[i], late_or_err[j])
                timeout_pairs[pair] = timeout_pairs.get(pair, 0) + 1
    for pair, cnt in sorted(timeout_pairs.items()):
        if cnt >= 2:
            warnings.append({
                'code': 'OBSERVED_CORRELATED_TIMEOUT_OVERLAP',
                'witnesses': list(pair),
                'correlated_timeout_rounds': cnt,
                'detail': 'repeated simultaneous timeout/non-response observed across rounds regardless of self-declared manifests',
            })

    if observed_endpoint_prefixes:
        pfx_buckets: dict[str, list[str]] = {}
        for rid, pfx in sorted(observed_endpoint_prefixes.items()):
            pfx_buckets.setdefault(str(pfx), []).append(rid)
        for pfx, rids in sorted(pfx_buckets.items()):
            if len(rids) > 1:
                warnings.append({
                    'code': 'OBSERVED_SHARED_ENDPOINT_PREFIX',
                    'prefix': pfx,
                    'roles': sorted(rids),
                    'detail': 'multiple roles share observable network routing prefix',
                })

    overlap_status = 'OVERLAP_WARNINGS_PRESENT' if warnings else 'NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED'
    return {
        'schema': 'ailee-42e-dependency-report-v1',
        'verified_manifest_count': len(verified_manifests),
        'total_expected_roles': len(expected_roles),
        'warnings': warnings,
        'warning_codes': sorted({w['code'] for w in warnings}),
        'overlap_status': overlap_status,
        'independence_proven': False,  # Hard invariant: never True
        'epistemic_notice': EP_NOTICE,
    }


def verify_reused_source_pins_42e() -> dict:
    pins = protocol42d.verify_reused_source_pins_42d()
    for extra in (
        'live-observer/research/phase42d/protocol42d.py',
        'live-observer/research/phase42d/node_exec_42d.py',
        'live-observer/research/phase42d/node_issuer_42d.py',
        'live-observer/research/phase42d/ts_service_42d.mjs',
        'live-observer/research/phase42d/witness_42d.mjs',
    ):
        p = REPO_ROOT / extra
        pins['reused_file_sha256'][extra] = sha256_hex(p.read_bytes())
    return pins
