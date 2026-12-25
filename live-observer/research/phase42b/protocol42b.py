"""Shared Phase 42B wire contract, idempotency digests, WASM catalog, and crypto helpers.

Builds directly on Phase 42A (strict RFC 8949 s4.2 CBOR, mTLS 1.3 allowlist/SPKI pinning)
and Phase 41D/40J (dual-profile Ed25519 + pure ML-DSA-65 verification) without altering
prior phases.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
RESEARCH_DIR = HERE.parent
REPO_ROOT = RESEARCH_DIR.parent.parent
PHASE42A_DIR = RESEARCH_DIR / 'phase42a'
PHASE41D_DIR = RESEARCH_DIR / 'phase41d'

for _p in (str(PHASE42A_DIR), str(PHASE41D_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cbor42a import (  # noqa: E402
    MAX_ARRAY_ITEMS,
    MAX_CBOR_DEPTH,
    MAX_FRAME_BYTES,
    MAX_MAP_ENTRIES,
    WireParseError,
    decode_cbor,
    encode_cbor,
)
import supervisor  # noqa: E402
from transport import (  # noqa: E402
    EXECUTOR_NODE_ID,
    ISSUER_NODE_ID,
    MAX_CONCURRENT_CONNECTIONS,
    MAX_INFLIGHT_FRAMES,
    PRE_AUTH_TIMEOUT_S,
    PROFILE_AILEE_COSE,
    PROFILE_VCP_NATIVE,
    WIRE_SCHEMA,
    build_tls_context,
    create_lab_pki,
    read_wire_frame,
    transport_policy_snapshot,
    validate_allowlist_and_raw_keys,
    verify_peer_cert_pin,
    write_wire_frame,
)
from transport import PROTOCOL_VERSION as PROTOCOL_VERSION_42A  # noqa: E402

PROTOCOL_VERSION_42B = 'ailee-vcp-wire/42b-v1'
PEER_OBSERVER_NODE_ID = 'urn:ailee:42b:node:peer-b'
UPSTREAM_VCP_COMMIT = '3a194bb34ab5f3aa2e2a36e6d30b1ff919594047'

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

VALID_MSG_TYPES = (
    'NodeHello',
    'NodeHelloAck',
    'DispatchGrant',
    'StatusQuery',
    'DispatchStatus',
    'ExecutionReceipt',
    'WireReject',
)

TERMINAL_OUTCOMES = (
    'VERIFIED_SUCCESS',
    'VERIFIED_EXECUTION_FAILURE',
    'TERMINAL_HOLD',
)

EXECUTOR_ACTIVE_STATES = (
    'ADMITTED_PRE_SPAWN',
    'WORKER_ARMED',
    'EXECUTING',
)

# Deterministic 10M-iteration countdown loop calling i32.add:
# returns u32le(a + b) after ~358ms native WasmEdge execution (gas=60,000,007).
SLOW_ADD_WASM_HEX = (
    '0061736d0100000001070160027f7f017f03020100070701036164640000'
    '0a1e011c01017f4180ade20421020340200241016b22020d000b200020016a0b'
)

WASM_CATALOG: dict[str, dict] = {
    'add': {'function': 'add', 'wasm': supervisor.FIXTURES['add']},
    'slow_add': {'function': 'add', 'wasm': bytes.fromhex(SLOW_ADD_WASM_HEX)},
    'trap': {'function': 'trap', 'wasm': supervisor.FIXTURES['trap']},
    'spin': {'function': 'spin', 'wasm': supervisor.FIXTURES['spin']},
}

WASM_BY_SHA256: dict[str, dict] = {
    hashlib.sha256(spec['wasm']).hexdigest(): {
        'name': name,
        'function': spec['function'],
        'wasm': spec['wasm'],
        'sha256': hashlib.sha256(spec['wasm']).hexdigest(),
    }
    for name, spec in WASM_CATALOG.items()
}


def sha256_hex(data: bytes) -> str:
    """Return lowercase SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical_request_digest_hex(canonical_request_bytes: bytes) -> str:
    """Compute domain-separated digest over raw canonical request CBOR bytes."""
    return sha256_hex(b'ailee-42b-req-v1\0' + canonical_request_bytes)


def slot_key_hex(issuer_node_id: str, executor_node_id: str, epoch: int, nonce: str) -> str:
    """Compute slot key binding (issuer, executor, epoch, nonce)."""
    return sha256_hex(b'ailee-42b-slot-v1\0' + encode_cbor([issuer_node_id, executor_node_id, epoch, nonce]))


def idempotency_key_hex(
    issuer_node_id: str,
    executor_node_id: str,
    req_digest_hex: str,
    epoch: int,
    nonce: str,
) -> str:
    """Compute full 5-tuple idempotency key binding canonical_request_digest."""
    return sha256_hex(
        b'ailee-42b-idem-v1\0'
        + encode_cbor([issuer_node_id, executor_node_id, req_digest_hex, epoch, nonce])
    )


def cose_pair_digest_hex(pair_bytes: list[bytes]) -> str:
    """Compute length-prefixed pair digest matching Phase 41D/42A."""
    if len(pair_bytes) != 2:
        raise ValueError('expected 2-element COSE pair')
    ed_bytes, pq_bytes = pair_bytes
    return sha256_hex(
        b'ailee-vcp-cose-pair-v1\0'
        + struct.pack('>I', len(ed_bytes))
        + ed_bytes
        + struct.pack('>I', len(pq_bytes))
        + pq_bytes
    )


def build_canonical_request(
    wasm_name: str,
    input_bytes: bytes,
    *,
    fuel_limit: int,
    execution_timeout_ms: int,
    memory_limit_bytes: int = 65536,
    max_output_bytes: int = 64,
    profile_id: str = PROFILE_AILEE_COSE,
    protocol_version: str = PROTOCOL_VERSION_42B,
) -> tuple[dict, bytes, str]:
    """Build deterministic CBOR request object, exact canonical wire bytes, and request digest."""
    if wasm_name not in WASM_CATALOG:
        raise ValueError(f'unknown pinned wasm module {wasm_name}')
    if len(input_bytes) > 8:
        raise ValueError('input_bytes exceeds 8-byte bounded worker ceiling')
    spec = WASM_CATALOG[wasm_name]
    obj = {
        'execution_timeout_ms': int(execution_timeout_ms),
        'fuel_limit': int(fuel_limit),
        'input_digest': sha256_hex(input_bytes),
        'max_output_bytes': int(max_output_bytes),
        'memory_limit_bytes': int(memory_limit_bytes),
        'profile_id': profile_id,
        'protocol_version': protocol_version,
        'wasm_module_sha256': sha256_hex(spec['wasm']),
    }
    raw = encode_cbor(obj)
    return obj, raw, canonical_request_digest_hex(raw)


def validate_canonical_request_bytes(canonical_request_bytes: bytes, input_bytes: bytes) -> tuple[dict, str, dict]:
    """Strictly validate canonical request CBOR, module pin, resource ceilings, and input digest."""
    if type(canonical_request_bytes) is not bytes or type(input_bytes) is not bytes:
        raise WireParseError('ERR_REQUEST_BYTES_TYPE', 'canonical_request_bytes and input_bytes must be bytes')
    if len(input_bytes) > 8:
        raise WireParseError('ERR_INPUT_TOO_LARGE', 'input_bytes exceeds 8 bytes')
    obj = decode_cbor(canonical_request_bytes, allow_tag18=False)
    if type(obj) is not dict or tuple(sorted(obj.keys())) != CANONICAL_REQUEST_KEYS:
        raise WireParseError('ERR_CANONICAL_REQUEST_SHAPE', 'canonical_request keys mismatch')
    if encode_cbor(obj) != canonical_request_bytes:
        raise WireParseError('ERR_CANONICAL_REQUEST_NONCANONICAL', 'canonical_request not deterministic CBOR')
    if obj['protocol_version'] != PROTOCOL_VERSION_42B:
        raise WireParseError('ERR_VERSION_MISMATCH', 'canonical_request protocol_version mismatch')
    if obj['profile_id'] != PROFILE_AILEE_COSE:
        raise WireParseError('ERR_PROFILE_MISMATCH', 'canonical_request profile_id mismatch')
    timeout_ms = obj['execution_timeout_ms']
    fuel_limit = obj['fuel_limit']
    mem_bytes = obj['memory_limit_bytes']
    max_out = obj['max_output_bytes']
    if not (isinstance(timeout_ms, int) and 1 <= timeout_ms <= 30_000):
        raise WireParseError('ERR_REQUEST_TIMEOUT_BOUNDS', 'execution_timeout_ms out of bounds')
    if not (isinstance(fuel_limit, int) and 1 <= fuel_limit <= 1_000_000_000):
        raise WireParseError('ERR_REQUEST_FUEL_BOUNDS', 'fuel_limit out of bounds')
    if not (isinstance(mem_bytes, int) and 4096 <= mem_bytes <= 16 * 1024 * 1024):
        raise WireParseError('ERR_REQUEST_MEMORY_BOUNDS', 'memory_limit_bytes out of bounds')
    if not (isinstance(max_out, int) and 1 <= max_out <= 4096):
        raise WireParseError('ERR_REQUEST_OUTPUT_BOUNDS', 'max_output_bytes out of bounds')
    mod_sha = obj['wasm_module_sha256']
    if mod_sha not in WASM_BY_SHA256:
        raise WireParseError('ERR_UNKNOWN_WASM_MODULE', 'wasm_module_sha256 not in pinned catalog')
    if obj['input_digest'] != sha256_hex(input_bytes):
        raise WireParseError('ERR_INPUT_DIGEST_MISMATCH', 'input_bytes SHA-256 != input_digest')
    return obj, canonical_request_digest_hex(canonical_request_bytes), WASM_BY_SHA256[mod_sha]


def open_wal_db(db_path: str | Path, *, check_same_thread: bool = True) -> sqlite3.Connection:
    """Open SQLite WAL database configured for crash-safe durability."""
    conn = sqlite3.connect(str(db_path), timeout=15.0, isolation_level=None, check_same_thread=check_same_thread)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA journal_mode=WAL;')
    conn.execute('PRAGMA synchronous=FULL;')
    conn.execute('PRAGMA busy_timeout=15000;')
    conn.execute('PRAGMA foreign_keys=ON;')
    return conn


def append_jsonl_fsync(path: Path, entry: dict) -> None:
    """Append one compact JSON line and flush directory+file durability."""
    line = (json.dumps(entry, sort_keys=True, separators=(',', ':')) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)
    supervisor.syncdir(path.parent)


def sign_ailee_cose(
    keydir: str | Path,
    payload_cbor: bytes,
    epoch: int,
    kind: str,
    *,
    role: str = 'issuer',
    wrong_context: bytes | None = None,
) -> list[bytes]:
    """Sign payload_cbor using Phase 42A/40J dual COSE_Sign1 (Ed25519 + ML-DSA-65)."""
    cmd_in = {
        'mode': 'sign',
        'keydir': str(keydir),
        'role': role,
        'payload_hex': payload_cbor.hex(),
        'epoch': epoch,
        'kind': kind,
    }
    if wrong_context is not None:
        cmd_in['wrong_context_hex'] = wrong_context.hex()
    res = subprocess.run(
        ['node', str(PHASE42A_DIR / 'roles.mjs')],
        input=json.dumps(cmd_in).encode(),
        capture_output=True,
        timeout=20,
        check=True,
    )
    return [bytes.fromhex(h) for h in json.loads(res.stdout)]


def verify_ailee_cose(
    pair_bytes: list[bytes],
    peer_entry: dict,
    payload_cbor: bytes,
    epoch: int,
    kind: str,
) -> bool:
    """Verify Phase 42A/40J dual COSE_Sign1 pair against pinned raw key entry."""
    if len(pair_bytes) != 2 or not all(type(x) is bytes and len(x) > 0 for x in pair_bytes):
        return False
    res = subprocess.run(
        ['node', str(PHASE42A_DIR / 'roles.mjs')],
        input=json.dumps({
            'mode': 'verify',
            'public_key': {'ed': peer_entry['ed_cose_key_hex'], 'pq': peer_entry['pq_cose_key_hex']},
            'pair': [b.hex() for b in pair_bytes],
            'payload_hex': payload_cbor.hex(),
            'epoch': epoch,
            'kind': kind,
        }).encode(),
        capture_output=True,
        timeout=20,
    )
    if res.returncode != 0:
        return False
    out = json.loads(res.stdout)
    return bool(out.get('hybrid_admitted') and not out.get('authorization_granted'))


def query_vcp_executor_keys() -> dict:
    """Return pinned public keys for native VCP executor binary."""
    res = subprocess.run(
        [os.environ['AILEE_41D_AUTH']],
        input=json.dumps({'mode': 'keys', 'role': 'vcp-executor'}).encode(),
        capture_output=True,
        timeout=15,
        check=True,
    )
    return json.loads(res.stdout)


def sign_vcp_bundle(payload_cbor: bytes, epoch: int, nonce: str, expires_at: int = 4102444800) -> dict:
    """Sign payload_cbor with VCP native HybridSignatureBundle (ctx=ambient-vcp-v4-hybrid-auth)."""
    res = subprocess.run(
        [os.environ['AILEE_41D_AUTH']],
        input=json.dumps({
            'mode': 'sign',
            'role': 'vcp-executor',
            'payload': list(payload_cbor),
            'epoch': epoch,
            'nonce': nonce,
            'expires_at': expires_at,
        }).encode(),
        capture_output=True,
        timeout=20,
        check=True,
    )
    b = json.loads(res.stdout)
    b['ed25519_sig'] = bytes(b['ed25519_sig'])
    b['mldsa65_sig'] = bytes(b['mldsa65_sig'])
    return b


def verify_vcp_bundle(bundle: dict, payload_cbor: bytes, epoch: int, *, now: int | None = None) -> bool:
    """Verify VCP native HybridSignatureBundle with raw bytes converted for worker CLI."""
    if type(bundle) is not dict:
        return False
    ed_sig = bundle.get('ed25519_sig')
    pq_sig = bundle.get('mldsa65_sig')
    if type(ed_sig) is not bytes or type(pq_sig) is not bytes:
        return False
    if now is None:
        now = int(time.time())
    native_bundle = dict(
        bundle,
        ed25519_sig=list(ed_sig),
        mldsa65_sig=list(pq_sig),
    )
    res = subprocess.run(
        [os.environ['AILEE_41D_AUTH']],
        input=json.dumps({
            'mode': 'verify',
            'role': 'vcp-executor',
            'payload': list(payload_cbor),
            'bundle': native_bundle,
            'epoch': epoch,
            'now': now,
        }).encode(),
        capture_output=True,
        timeout=20,
    )
    if res.returncode != 0:
        return False
    return bool(json.loads(res.stdout).get('valid'))


def raw_keys_distinct(allowlist: dict) -> bool:
    """Confirm no two distinct peer roles share an Ed25519 or ML-DSA-65 raw public key."""
    try:
        validate_allowlist_and_raw_keys(allowlist)
        return True
    except ValueError:
        return False


def verify_four_axes(
    *,
    grant_pair_bytes: list[bytes],
    grant_payload_cbor: bytes,
    grant_epoch: int,
    receipt_bundle: dict,
    receipt_payload_cbor: bytes,
    receipt_epoch: int,
    allowlist: dict,
    expected_binding: dict,
    issuer_node_id: str = ISSUER_NODE_ID,
    executor_node_id: str = EXECUTOR_NODE_ID,
) -> dict:
    """Evaluate all 4 independent trust axes and return explicit per-axis booleans."""
    issuer_entry = allowlist['peers'][issuer_node_id]
    ex_entry = allowlist['peers'][executor_node_id]

    ailee_valid = verify_ailee_cose(
        grant_pair_bytes,
        issuer_entry,
        grant_payload_cbor,
        grant_epoch,
        'ailee-42b-dispatch-v1',
    )

    try:
        receipt_obj = decode_cbor(receipt_payload_cbor, allow_tag18=False)
    except WireParseError:
        receipt_obj = {}

    vcp_valid = (
        isinstance(receipt_obj, dict)
        and receipt_obj.get('sender_ed25519_pub_hex', ex_entry['ed25519_pub_hex']) == ex_entry['ed25519_pub_hex']
        and verify_vcp_bundle(receipt_bundle, receipt_payload_cbor, receipt_epoch)
    )

    keys_distinct = raw_keys_distinct(allowlist)

    shared_binding = (
        isinstance(receipt_obj, dict)
        and receipt_obj.get('protocol_version') == PROTOCOL_VERSION_42B
        and receipt_obj.get('profile_id') == PROFILE_VCP_NATIVE
        and receipt_obj.get('msg_type') == 'ExecutionReceipt'
        and receipt_obj.get('sender_node_id') == executor_node_id
        and receipt_obj.get('receiver_node_id') == issuer_node_id
        and receipt_obj.get('sender_tls_spki_sha256') == ex_entry['tls_spki_sha256']
        and receipt_obj.get('slot_key') == expected_binding['slot_key']
        and receipt_obj.get('idempotency_key') == expected_binding['idempotency_key']
        and receipt_obj.get('canonical_request_digest') == expected_binding['canonical_request_digest']
        and receipt_obj.get('ailee_grant_pair_digest') == expected_binding['ailee_grant_pair_digest']
        and receipt_obj.get('epoch') == expected_binding['epoch']
        and receipt_obj.get('nonce') == expected_binding['nonce']
    )

    vector = [bool(ailee_valid), bool(vcp_valid), bool(keys_distinct), bool(shared_binding)]
    return {
        'ailee_native_cose_valid': bool(ailee_valid),
        'vcp_native_bundle_valid': bool(vcp_valid),
        'raw_key_roles_distinct': bool(keys_distinct),
        'shared_context_binding_valid': bool(shared_binding),
        'verdict_vector': vector,
        'admitted': all(vector),
    }


def make_outer_frame(
    msg_type: str,
    payload_cbor: bytes,
    profile_id: str,
    auth: dict,
    *,
    protocol_version: str = PROTOCOL_VERSION_42B,
) -> dict:
    """Construct strict outer wire envelope compatible with Phase 42A framing."""
    return {
        'auth': auth,
        'msg_type': msg_type,
        'payload_cbor': payload_cbor,
        'profile_id': profile_id,
        'protocol_version': protocol_version,
        'wire_schema': WIRE_SCHEMA,
    }


def _det_ec_key(label: bytes, campaign: str):
    """Generate deterministic P-256 EC key for fixture mode or CSPRNG key for fresh mode."""
    from cryptography.hazmat.primitives.asymmetric import ec

    if campaign == 'fresh':
        return ec.generate_private_key(ec.SECP256R1())
    # P-256 group order n
    p256_n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    secret = (int.from_bytes(hashlib.sha256(b'ailee-42b-ec-' + label).digest(), 'big') % (p256_n - 1)) + 1
    return ec.derive_private_key(secret, ec.SECP256R1())


def build_phase42b_lab(work_dir: Path, *, campaign: str = 'fixture', include_observer: bool = True) -> dict:
    """Create PKI, dual-profile keys, and allowlist reusing Phase 42A transport primitives."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    import datetime

    cert_dir = work_dir / 'certs'
    cert_dir.mkdir(parents=True, exist_ok=True)
    issuer_keydir = work_dir / 'keys-issuer'
    issuer_keydir.mkdir(parents=True, exist_ok=True)

    pki = create_lab_pki(cert_dir, campaign=campaign)
    issuer_meta = json.loads(
        subprocess.run(
            ['node', str(PHASE42A_DIR / 'roles.mjs')],
            input=json.dumps({'mode': 'keygen', 'keydir': str(issuer_keydir), 'campaign': campaign}).encode(),
            capture_output=True,
            timeout=20,
            check=True,
        ).stdout
    )
    vkeys = query_vcp_executor_keys()

    allowlist = {
        'schema': 'ailee-42a-allowlist-v1',
        'protocol_version_42b': PROTOCOL_VERSION_42B,
        'peers': {
            ISSUER_NODE_ID: {
                'node_id': ISSUER_NODE_ID,
                'protocol_version': PROTOCOL_VERSION_42A,
                'profile_id': PROFILE_AILEE_COSE,
                'tls_cert_sha256': pki['issuer']['cert_sha256'],
                'tls_spki_sha256': pki['issuer']['spki_sha256'],
                'ed25519_pub_hex': issuer_meta['ed_raw_hex'],
                'mldsa65_pub_hex': issuer_meta['pq_raw_hex'],
                'ed_cose_key_hex': issuer_meta['ed'],
                'pq_cose_key_hex': issuer_meta['pq'],
            },
            EXECUTOR_NODE_ID: {
                'node_id': EXECUTOR_NODE_ID,
                'protocol_version': PROTOCOL_VERSION_42A,
                'profile_id': PROFILE_VCP_NATIVE,
                'tls_cert_sha256': pki['executor']['cert_sha256'],
                'tls_spki_sha256': pki['executor']['spki_sha256'],
                'ed25519_pub_hex': bytes(vkeys['ed25519_public_key']).hex(),
                'mldsa65_pub_hex': bytes(vkeys['mldsa65_public_key']).hex(),
            },
        },
    }

    ca_bundle_path = Path(pki['ca_cert'])
    extras: dict = {'issuer_keydir': str(issuer_keydir), 'ca_bundle': str(ca_bundle_path)}

    # Deterministic (in fixture mode) retired epoch-1 issuer keypair for Scenario 11.
    retired_keydir = work_dir / 'keys-retired-epoch1'
    retired_keydir.mkdir(parents=True, exist_ok=True)
    retired_meta = json.loads(
        subprocess.run(
            ['node', str(HERE / 'roles42b.mjs')],
            input=json.dumps({'campaign': campaign, 'label': 'retired-epoch1', 'keydir': str(retired_keydir)}).encode(),
            capture_output=True,
            timeout=20,
            check=True,
        ).stdout
    )
    extras['retired_issuer'] = {
        'keydir': str(retired_keydir),
        'ed25519_pub_hex': retired_meta['ed_raw_hex'],
        'mldsa65_pub_hex': retired_meta['pq_raw_hex'],
        'ed_cose_key_hex': retired_meta['ed'],
        'pq_cose_key_hex': retired_meta['pq'],
    }

    if include_observer:
        obs_keydir = work_dir / 'keys-peer-b'
        obs_keydir.mkdir(parents=True, exist_ok=True)
        obs_meta = json.loads(
            subprocess.run(
                ['node', str(HERE / 'roles42b.mjs')],
                input=json.dumps({'campaign': campaign, 'label': 'peer-b', 'keydir': str(obs_keydir)}).encode(),
                capture_output=True,
                timeout=20,
                check=True,
            ).stdout
        )
        obs_ca_key = _det_ec_key(b'peer-b-ca', campaign)
        now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        obs_ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ailee-42b-peer-b-ca')])
        obs_ca_cert = (
            x509.CertificateBuilder()
            .subject_name(obs_ca_name)
            .issuer_name(obs_ca_name)
            .public_key(obs_ca_key.public_key())
            .serial_number(9001 if campaign == 'fixture' else int.from_bytes(os.urandom(8), 'big'))
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(obs_ca_key, hashes.SHA256())
        )
        obs_key = _det_ec_key(b'peer-b-leaf', campaign)
        obs_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, PEER_OBSERVER_NODE_ID)]))
            .issuer_name(obs_ca_name)
            .public_key(obs_key.public_key())
            .serial_number(9002 if campaign == 'fixture' else int.from_bytes(os.urandom(8), 'big'))
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .sign(obs_ca_key, hashes.SHA256())
        )
        obs_crt_path = cert_dir / 'peer-b.crt.pem'
        obs_key_path = cert_dir / 'peer-b.key.pem'
        obs_crt_path.write_bytes(obs_cert.public_bytes(serialization.Encoding.PEM))
        obs_key_path.write_bytes(
            obs_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        ca_bundle_file = cert_dir / 'ca-bundle.crt.pem'
        ca_bundle_file.write_bytes(
            Path(pki['ca_cert']).read_bytes() + b'\n' + obs_ca_cert.public_bytes(serialization.Encoding.PEM)
        )
        spki_der = obs_cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        cert_der = obs_cert.public_bytes(serialization.Encoding.DER)
        observer_entry = {
            'node_id': PEER_OBSERVER_NODE_ID,
            'protocol_version': PROTOCOL_VERSION_42A,
            'profile_id': PROFILE_AILEE_COSE,
            'tls_cert_sha256': sha256_hex(cert_der),
            'tls_spki_sha256': sha256_hex(spki_der),
            'ed25519_pub_hex': obs_meta['ed_raw_hex'],
            'mldsa65_pub_hex': obs_meta['pq_raw_hex'],
            'ed_cose_key_hex': obs_meta['ed'],
            'pq_cose_key_hex': obs_meta['pq'],
        }
        allowlist['secondary_peers'] = {PEER_OBSERVER_NODE_ID: observer_entry}
        extras['peer_b'] = {
            'cert': str(obs_crt_path),
            'key': str(obs_key_path),
            'spki_sha256': sha256_hex(spki_der),
            'cert_sha256': sha256_hex(cert_der),
            'keydir': str(obs_keydir),
        }
        extras['ca_bundle'] = str(ca_bundle_file)

    # Validate core 2-peer allowlist via 42A helper, then enforce pairwise key distinctness across all peers.
    core_allowlist = {'schema': allowlist['schema'], 'peers': allowlist['peers']}
    validate_allowlist_and_raw_keys(core_allowlist)
    all_peers = list(allowlist['peers'].values()) + list(allowlist.get('secondary_peers', {}).values())
    if len({p['ed25519_pub_hex'] for p in all_peers}) != len(all_peers):
        raise ValueError('ERR_RAW_KEY_ROLE_COLLISION')
    if len({p['mldsa65_pub_hex'] for p in all_peers}) != len(all_peers):
        raise ValueError('ERR_RAW_KEY_ROLE_COLLISION')
    if len({p['tls_spki_sha256'] for p in all_peers}) != len(all_peers):
        raise ValueError('ERR_TLS_SPKI_COLLISION')

    allowlist_path = work_dir / 'allowlist.json'
    allowlist_path.write_bytes((json.dumps(allowlist, indent=2, sort_keys=True) + '\n').encode())
    extras['pki'] = pki
    extras['allowlist'] = allowlist
    extras['allowlist_path'] = str(allowlist_path)
    return extras


def verify_reused_source_pins() -> dict:
    """Hash reused prior-phase components and verify pinned upstream VCP commit/lockfile."""
    pinned_files = [
        'live-observer/research/phase40h/scitt.mjs',
        'live-observer/research/phase40j/hybrid.mjs',
        'live-observer/research/phase41d/build_native.sh',
        'live-observer/research/phase41d/supervisor.py',
        'live-observer/research/phase41d/vcp_native_auth.rs',
        'live-observer/research/phase41d/vcp_worker_exec.rs',
        'live-observer/research/phase42a/cbor42a.py',
        'live-observer/research/phase42a/roles.mjs',
        'live-observer/research/phase42a/transport.py',
    ]
    file_hashes = {}
    for rel in pinned_files:
        p = REPO_ROOT / rel
        file_hashes[rel] = sha256_hex(p.read_bytes())

    vcp_dir = Path(os.environ.get('AILEE_VCP_UPSTREAM_DIR', ''))
    vcp_commit = None
    vcp_lock_sha256 = None
    if vcp_dir and (vcp_dir / '.git').exists():
        vcp_commit = subprocess.check_output(['git', '-C', str(vcp_dir), 'rev-parse', 'HEAD'], text=True).strip()
        if vcp_commit != UPSTREAM_VCP_COMMIT:
            raise RuntimeError(f'upstream VCP commit mismatch: {vcp_commit} != {UPSTREAM_VCP_COMMIT}')
        status = subprocess.check_output(['git', '-C', str(vcp_dir), 'status', '--porcelain', '-uno'], text=True).strip()
        if status:
            raise RuntimeError(f'upstream VCP tracked checkout dirty:\n{status}')
        lock = vcp_dir / 'Cargo.lock'
        if lock.exists():
            vcp_lock_sha256 = sha256_hex(lock.read_bytes())
    return {
        'reused_file_sha256': file_hashes,
        'vcp_upstream_commit': vcp_commit or UPSTREAM_VCP_COMMIT,
        'vcp_cargo_lock_sha256': vcp_lock_sha256,
        'wasm_catalog_sha256': {k: sha256_hex(v['wasm']) for k, v in WASM_CATALOG.items()},
    }
