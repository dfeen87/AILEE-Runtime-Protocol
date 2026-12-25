"""Phase 42D Multi-Host Failure Laboratory wire contract, epoch fencing, and lab PKI helpers.

Reuses Phase 42A (mTLS 1.3 zero 0-RTT, RFC 8949 s4.2 deterministic CBOR),
Phase 42B (idempotency tuples, SQLite WAL helpers, 41D worker supervision),
and Phase 42C (SCRAPI, C2SP, CORC D02/D14, 5-axis verification) without modifying
any prior phase sources or tracked Ambient-AI-VCP-System files.
"""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
RESEARCH_DIR = HERE.parent
REPO_ROOT = RESEARCH_DIR.parent.parent
PHASE42C_DIR = RESEARCH_DIR / 'phase42c'
PHASE42B_DIR = RESEARCH_DIR / 'phase42b'
PHASE42A_DIR = RESEARCH_DIR / 'phase42a'
PHASE41D_DIR = RESEARCH_DIR / 'phase41d'

for _p in (str(PHASE41D_DIR), str(PHASE42A_DIR), str(PHASE42B_DIR), str(PHASE42C_DIR), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import protocol42b  # noqa: E402
from cbor42a import WireParseError, decode_cbor, encode_cbor, frame_encode  # noqa: E402
from transport import (  # noqa: E402
    PRE_AUTH_TIMEOUT_S,
    PROFILE_AILEE_COSE,
    PROFILE_VCP_NATIVE,
    WIRE_SCHEMA,
    build_tls_context,
    cert_spki_sha256,
    read_wire_frame,
    transport_policy_snapshot,
    write_wire_frame,
)
import supervisor  # noqa: E402

PROTOCOL_VERSION_42D = 'ailee-vcp-wire/42d-v1'
PROTOCOL_VERSION_42A = protocol42b.PROTOCOL_VERSION_42A
ISSUER_NODE_ID_42D = 'urn:ailee:42d:host-a:issuer'
EXECUTOR_NODE_ID_42D = 'urn:ailee:42d:host-b:executor'
STANDBY_NODE_ID_42D = 'urn:ailee:42d:standby:issuer'
UPSTREAM_VCP_COMMIT = protocol42b.UPSTREAM_VCP_COMMIT

WITNESS_IDS = ('w0', 'w1', 'w2', 'w3', 'w4', 'w5', 'w6')
HOST_A_WITNESSES = ('w0', 'w1', 'w2')
HOST_B_WITNESSES = ('w3', 'w4', 'w5', 'w6')

# 25M-iteration countdown loop calling i32.add (~900ms deterministic native WasmEdge execution)
SLOW_ADD_900_WASM_HEX = (
    '0061736d0100000001070160027f7f017f03020100070701036164640000'
    '0a1e011c01017f41c0f0f50b21020340200241016b22020d000b200020016a0b'
)

WASM_CATALOG_42D: dict[str, dict] = {
    **protocol42b.WASM_CATALOG,
    'slow_add_900': {'function': 'add', 'wasm': bytes.fromhex(SLOW_ADD_900_WASM_HEX)},
}

WASM_BY_SHA256_42D: dict[str, dict] = {
    hashlib.sha256(spec['wasm']).hexdigest(): {
        'name': name,
        'function': spec['function'],
        'wasm': spec['wasm'],
        'sha256': hashlib.sha256(spec['wasm']).hexdigest(),
    }
    for name, spec in WASM_CATALOG_42D.items()
}


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def build_canonical_request_42d(
    wasm_name: str,
    input_bytes: bytes,
    *,
    fuel_limit: int,
    execution_timeout_ms: int,
    memory_limit_bytes: int = 65536,
    max_output_bytes: int = 64,
) -> tuple[dict, bytes, str]:
    if wasm_name not in WASM_CATALOG_42D:
        raise ValueError(f'unknown pinned 42D wasm module {wasm_name}')
    if len(input_bytes) > 8:
        raise ValueError('input_bytes exceeds 8 bytes')
    spec = WASM_CATALOG_42D[wasm_name]
    obj = {
        'execution_timeout_ms': int(execution_timeout_ms),
        'fuel_limit': int(fuel_limit),
        'input_digest': sha256_hex(input_bytes),
        'max_output_bytes': int(max_output_bytes),
        'memory_limit_bytes': int(memory_limit_bytes),
        'profile_id': PROFILE_AILEE_COSE,
        'protocol_version': PROTOCOL_VERSION_42D,
        'wasm_module_sha256': sha256_hex(spec['wasm']),
    }
    raw = encode_cbor(obj)
    return obj, raw, protocol42b.canonical_request_digest_hex(raw)


def validate_canonical_request_42d(canonical_request_bytes: bytes, input_bytes: bytes) -> tuple[dict, str, dict]:
    if type(canonical_request_bytes) is not bytes or type(input_bytes) is not bytes:
        raise WireParseError('ERR_REQUEST_BYTES_TYPE', 'canonical_request_bytes and input_bytes must be bytes')
    if len(input_bytes) > 8:
        raise WireParseError('ERR_INPUT_TOO_LARGE', 'input_bytes exceeds 8 bytes')
    obj = decode_cbor(canonical_request_bytes, allow_tag18=False)
    if type(obj) is not dict or tuple(sorted(obj.keys())) != protocol42b.CANONICAL_REQUEST_KEYS:
        raise WireParseError('ERR_CANONICAL_REQUEST_SHAPE', 'canonical_request keys mismatch')
    if encode_cbor(obj) != canonical_request_bytes:
        raise WireParseError('ERR_CANONICAL_REQUEST_NONCANONICAL', 'non-deterministic canonical_request CBOR')
    if obj['protocol_version'] != PROTOCOL_VERSION_42D:
        raise WireParseError('ERR_VERSION_MISMATCH', 'canonical_request protocol_version mismatch')
    if obj['profile_id'] != PROFILE_AILEE_COSE:
        raise WireParseError('ERR_PROFILE_MISMATCH', 'canonical_request profile_id mismatch')
    if not (isinstance(obj['execution_timeout_ms'], int) and 1 <= obj['execution_timeout_ms'] <= 30_000):
        raise WireParseError('ERR_REQUEST_TIMEOUT_BOUNDS', 'execution_timeout_ms out of bounds')
    if not (isinstance(obj['fuel_limit'], int) and 1 <= obj['fuel_limit'] <= 1_000_000_000):
        raise WireParseError('ERR_REQUEST_FUEL_BOUNDS', 'fuel_limit out of bounds')
    mod_sha = obj['wasm_module_sha256']
    if mod_sha not in WASM_BY_SHA256_42D:
        raise WireParseError('ERR_UNKNOWN_WASM_MODULE', 'wasm_module_sha256 not pinned')
    if obj['input_digest'] != sha256_hex(input_bytes):
        raise WireParseError('ERR_INPUT_DIGEST_MISMATCH', 'input_bytes digest mismatch')
    return obj, protocol42b.canonical_request_digest_hex(canonical_request_bytes), WASM_BY_SHA256_42D[mod_sha]


def _det_ec_key(label: bytes, campaign: str):
    from cryptography.hazmat.primitives.asymmetric import ec

    if campaign == 'fresh':
        return ec.generate_private_key(ec.SECP256R1())
    p256_n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    secret = (int.from_bytes(hashlib.sha256(b'ailee-42d-ec-' + label).digest(), 'big') % (p256_n - 1)) + 1
    return ec.derive_private_key(secret, ec.SECP256R1())


def _issue_leaf_cert(
    cert_dir: Path,
    *,
    name: str,
    cn: str,
    san_ips: list[str],
    ca_cert,
    ca_key,
    ca_name,
    serial: int,
    campaign: str,
    is_client: bool = True,
    is_server: bool = True,
) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    priv = _det_ec_key(name.encode('utf-8'), campaign)
    usages = []
    if is_client:
        usages.append(ExtendedKeyUsageOID.CLIENT_AUTH)
    if is_server:
        usages.append(ExtendedKeyUsageOID.SERVER_AUTH)
    san_entries: list[x509.GeneralName] = [x509.DNSName('localhost')]
    for ip_s in san_ips:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_s)))
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(ca_name)
        .public_key(priv.public_key())
        .serial_number(serial if campaign == 'fixture' else int.from_bytes(os.urandom(8), 'big'))
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage(usages), critical=False)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    crt_p = cert_dir / f'{name}.crt.pem'
    key_p = cert_dir / f'{name}.key.pem'
    crt_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(
        priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    spki_der = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return {
        'cert': str(crt_p),
        'key': str(key_p),
        'cert_sha256': sha256_hex(cert_der),
        'spki_sha256': sha256_hex(spki_der),
    }


def _gen_cose_role(work_dir: Path, label: str, campaign: str) -> tuple[Path, dict]:
    kdir = work_dir / f'keys-{label}'
    kdir.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ['node', str(PHASE42B_DIR / 'roles42b.mjs')],
        input=json.dumps({'campaign': campaign, 'label': f'42D-{label}', 'keydir': str(kdir)}).encode(),
        capture_output=True,
        timeout=20,
        check=True,
    )
    return kdir, json.loads(res.stdout)


def build_phase42d_lab(
    work_dir: Path,
    *,
    host_a_ip: str,
    host_b_ip: str,
    campaign: str = 'fixture',
) -> dict:
    """Create multi-host mTLS PKI, pairwise-disjoint role keys, and per-host allowlist/bundles."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    cert_dir = work_dir / 'certs'
    cert_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)

    ca_key = _det_ec_key(b'42d-root-ca', campaign)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ailee-42d-lab-ca')])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(8001 if campaign == 'fixture' else int.from_bytes(os.urandom(8), 'big'))
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = cert_dir / 'ca.crt.pem'
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    san_a = sorted({host_a_ip, '127.0.0.1'})
    san_b = sorted({host_b_ip, '127.0.0.1'})
    pki = {
        'ca_cert': str(ca_path),
        'issuer_ep1': _issue_leaf_cert(cert_dir, name='issuer_ep1', cn=ISSUER_NODE_ID_42D, san_ips=san_a, ca_cert=ca_cert, ca_key=ca_key, ca_name=ca_name, serial=8010, campaign=campaign, is_server=False),
        'issuer_ep2': _issue_leaf_cert(cert_dir, name='issuer_ep2', cn=ISSUER_NODE_ID_42D, san_ips=san_a, ca_cert=ca_cert, ca_key=ca_key, ca_name=ca_name, serial=8011, campaign=campaign, is_server=False),
        'standby': _issue_leaf_cert(cert_dir, name='standby', cn=STANDBY_NODE_ID_42D, san_ips=san_a, ca_cert=ca_cert, ca_key=ca_key, ca_name=ca_name, serial=8012, campaign=campaign, is_server=False),
        'executor': _issue_leaf_cert(cert_dir, name='executor', cn=EXECUTOR_NODE_ID_42D, san_ips=san_b, ca_cert=ca_cert, ca_key=ca_key, ca_name=ca_name, serial=8020, campaign=campaign, is_client=False),
    }

    # Generate distinct COSE roles for issuer epoch 1, replacement epoch 2, recovery authority, standby.
    iss1_dir, iss1_meta = _gen_cose_role(work_dir, 'issuer-ep1', campaign)
    iss2_dir, iss2_meta = _gen_cose_role(work_dir, 'issuer-ep2', campaign)
    rec_dir, rec_meta = _gen_cose_role(work_dir, 'recovery-auth', campaign)
    stby_dir, stby_meta = _gen_cose_role(work_dir, 'standby-issuer', campaign)
    ret_dummy_dir, ret_dummy_meta = _gen_cose_role(work_dir, 'retired-control', campaign)

    vkeys = protocol42b.query_vcp_executor_keys()
    exe_ed_hex = bytes(vkeys['ed25519_public_key']).hex()
    exe_pq_hex = bytes(vkeys['mldsa65_public_key']).hex()

    # Reuse 42C tp_wire keygen for receipt-service + log_key + 7 witnesses
    tp_bundle = json.loads(
        subprocess.run(
            ['node', str(PHASE42C_DIR / 'tp_wire.mjs')],
            input=json.dumps({
                'mode': 'keygen',
                'campaign': campaign,
                'issuer_json_path': str(iss1_dir / 'issuer.json'),
                'retired_issuer_json_path': str(ret_dummy_dir / 'issuer.json'),
                'executor_keys': {
                    'ed25519_pub_hex': exe_ed_hex,
                    'mldsa65_pub_hex': exe_pq_hex,
                    'tls_spki_sha256': pki['executor']['spki_sha256'],
                },
            }).encode(),
            capture_output=True,
            timeout=25,
            check=True,
        ).stdout
    )

    # Assert global raw public key distinctness across ALL 14 Ed25519 and 13 ML-DSA-65 roles!
    all_ed = [
        iss1_meta['ed_raw_hex'],
        iss2_meta['ed_raw_hex'],
        rec_meta['ed_raw_hex'],
        stby_meta['ed_raw_hex'],
        ret_dummy_meta['ed_raw_hex'],
        exe_ed_hex,
        tp_bundle['ts_role']['ed_raw_hex'],
        tp_bundle['log_key']['ed_raw_hex'],
        *[tp_bundle['witnesses'][w]['ed_raw_hex'] for w in WITNESS_IDS],
    ]
    all_pq = [
        iss1_meta['pq_raw_hex'],
        iss2_meta['pq_raw_hex'],
        rec_meta['pq_raw_hex'],
        stby_meta['pq_raw_hex'],
        ret_dummy_meta['pq_raw_hex'],
        exe_pq_hex,
        tp_bundle['ts_role']['pq_raw_hex'],
        *[tp_bundle['witnesses'][w]['pq_raw_hex'] for w in WITNESS_IDS],
    ]
    assert len(set(all_ed)) == 15, f'Ed25519 collision ({len(set(all_ed))} != 15)'
    assert len(set(all_pq)) == 14, f'ML-DSA-65 collision ({len(set(all_pq))} != 14)'

    allowlist = {
        'schema': 'ailee-42d-allowlist-v1',
        'protocol_version': PROTOCOL_VERSION_42D,
        'endpoints': {'host_a_ip': host_a_ip, 'host_b_ip': host_b_ip},
        'epoch_keys': {
            '1': {
                'node_id': ISSUER_NODE_ID_42D,
                'tls_cert_sha256': pki['issuer_ep1']['cert_sha256'],
                'tls_spki_sha256': pki['issuer_ep1']['spki_sha256'],
                'ed25519_pub_hex': iss1_meta['ed_raw_hex'],
                'mldsa65_pub_hex': iss1_meta['pq_raw_hex'],
                'ed_cose_key_hex': iss1_meta['ed'],
                'pq_cose_key_hex': iss1_meta['pq'],
                'endpoint_ip': host_a_ip,
            },
            '2': {
                'node_id': ISSUER_NODE_ID_42D,
                'tls_cert_sha256': pki['issuer_ep2']['cert_sha256'],
                'tls_spki_sha256': pki['issuer_ep2']['spki_sha256'],
                'ed25519_pub_hex': iss2_meta['ed_raw_hex'],
                'mldsa65_pub_hex': iss2_meta['pq_raw_hex'],
                'ed_cose_key_hex': iss2_meta['ed'],
                'pq_cose_key_hex': iss2_meta['pq'],
                'endpoint_ip': host_a_ip,
            },
        },
        'executor': {
            'node_id': EXECUTOR_NODE_ID_42D,
            'tls_cert_sha256': pki['executor']['cert_sha256'],
            'tls_spki_sha256': pki['executor']['spki_sha256'],
            'ed25519_pub_hex': exe_ed_hex,
            'mldsa65_pub_hex': exe_pq_hex,
            'endpoint_ip': host_b_ip,
        },
        'recovery_authority': {
            'ed25519_pub_hex': rec_meta['ed_raw_hex'],
            'mldsa65_pub_hex': rec_meta['pq_raw_hex'],
            'ed_cose_key_hex': rec_meta['ed'],
            'pq_cose_key_hex': rec_meta['pq'],
        },
        'fenced_standby': {
            'node_id': STANDBY_NODE_ID_42D,
            'tls_cert_sha256': pki['standby']['cert_sha256'],
            'tls_spki_sha256': pki['standby']['spki_sha256'],
            'ed25519_pub_hex': stby_meta['ed_raw_hex'],
            'mldsa65_pub_hex': stby_meta['pq_raw_hex'],
            'ed_cose_key_hex': stby_meta['ed'],
            'pq_cose_key_hex': stby_meta['pq'],
            'endpoint_ip': host_a_ip,
        },
    }
    allowlist_path = work_dir / 'allowlist_42d.json'
    allowlist_path.write_bytes((json.dumps(allowlist, indent=2, sort_keys=True) + '\n').encode())

    return {
        'pki': pki,
        'allowlist': allowlist,
        'allowlist_path': str(allowlist_path),
        'tp_bundle': tp_bundle,
        'keydirs': {
            'issuer_ep1': str(iss1_dir),
            'issuer_ep2': str(iss2_dir),
            'recovery_authority': str(rec_dir),
            'standby': str(stby_dir),
        },
    }


def verify_reused_source_pins_42d() -> dict:
    pins = protocol42b.verify_reused_source_pins()
    for extra in (
        'live-observer/research/phase40k/quorum.mjs',
        'live-observer/research/phase42b/protocol42b.py',
        'live-observer/research/phase42c/tp_wire.mjs',
        'live-observer/research/phase42c/ts_service.mjs',
        'live-observer/research/phase42c/witness_node.mjs',
    ):
        p = REPO_ROOT / extra
        pins['reused_file_sha256'][extra] = sha256_hex(p.read_bytes())
    pins['wasm_catalog_42d_sha256'] = {k: sha256_hex(v['wasm']) for k, v in WASM_CATALOG_42D.items()}
    return pins
