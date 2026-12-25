"""Separate allowlisted node-issuer mTLS 1.3 client process for Phase 42A."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cbor42a import decode_cbor, encode_cbor  # noqa: E402
from transport import (  # noqa: E402
    EXECUTOR_NODE_ID,
    ISSUER_NODE_ID,
    PRE_AUTH_TIMEOUT_S,
    PROFILE_AILEE_COSE,
    PROFILE_VCP_NATIVE,
    PROTOCOL_VERSION,
    WIRE_SCHEMA,
    build_tls_context,
    read_wire_frame,
    transport_policy_snapshot,
    validate_allowlist_and_raw_keys,
    verify_peer_cert_pin,
    write_wire_frame,
)

EXPECTED_BOUNDARY = {
    'dispatch_executed': False,
    'execution_authorized': False,
    'external_authority': False,
    'settlement': False,
    'zero_rtt_allowed': False,
}


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def pair_digest_hex(pair_bytes):
    a, b = pair_bytes
    return sha256_hex(b'ailee-vcp-cose-pair-v1\0' + struct.pack('>I', len(a)) + a + struct.pack('>I', len(b)) + b)


def sign_ailee_cose(keydir, payload_cbor, epoch, kind):
    res = subprocess.run(
        ['node', str(HERE / 'roles.mjs')],
        input=json.dumps({
            'mode': 'sign',
            'keydir': str(keydir),
            'role': 'issuer',
            'payload_hex': payload_cbor.hex(),
            'epoch': epoch,
            'kind': kind,
        }).encode(),
        capture_output=True,
        timeout=20,
        check=True,
    )
    return [bytes.fromhex(x) for x in json.loads(res.stdout)]


def verify_vcp_bundle(bundle, payload_cbor, epoch, now=None):
    if now is None:
        import time
        now = int(time.time())
    native_bundle = dict(
        bundle,
        ed25519_sig=list(bundle['ed25519_sig']),
        mldsa65_sig=list(bundle['mldsa65_sig']),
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
        check=True,
    )
    return bool(json.loads(res.stdout)['valid'])


def run_handshake_and_preview(port, allowlist_path, keydir, cert_file, key_file, ca_file, *, epoch=1):
    allowlist = json.loads(Path(allowlist_path).read_bytes())
    validate_allowlist_and_raw_keys(allowlist)
    iss_entry = allowlist['peers'][ISSUER_NODE_ID]
    ex_entry = allowlist['peers'][EXECUTOR_NODE_ID]

    ctx = build_tls_context(server=False, cert_file=cert_file, key_file=key_file, ca_file=ca_file)
    raw_sock = socket.create_connection(('127.0.0.1', port), timeout=PRE_AUTH_TIMEOUT_S)
    tls_sock = ctx.wrap_socket(raw_sock, server_hostname='localhost', do_handshake_on_connect=False)
    try:
        tls_sock.do_handshake()
        peer_id, peer_spki_sha, _ = verify_peer_cert_pin(tls_sock, allowlist, expected_node_id=EXECUTOR_NODE_ID)
        if tls_sock.session_reused:
            raise ValueError('ERR_UNEXPECTED_TLS_SESSION_REUSE')

        hello_nonce = sha256_hex(f'hello-nonce-{epoch}'.encode())[:32]
        hello_payload = {
            'announced_epoch': epoch,
            'boundary': EXPECTED_BOUNDARY,
            'capabilities': ['mTLS-1.3-no-0rtt', 'cbor-rfc8949-4.2', 'ed25519+mldsa65-cose-pair', 'ambient-vcp-v4-hybrid-auth'],
            'epoch': epoch,
            'msg_type': 'NodeHello',
            'nonce': hello_nonce,
            'profile_id': PROFILE_AILEE_COSE,
            'protocol_version': PROTOCOL_VERSION,
            'receiver_node_id': EXECUTOR_NODE_ID,
            'sender_ed25519_pub_hex': iss_entry['ed25519_pub_hex'],
            'sender_mldsa65_pub_sha256': sha256_hex(bytes.fromhex(iss_entry['mldsa65_pub_hex'])),
            'sender_node_id': ISSUER_NODE_ID,
            'sender_tls_spki_sha256': iss_entry['tls_spki_sha256'],
        }
        hello_cbor = encode_cbor(hello_payload)
        hello_pair = sign_ailee_cose(keydir, hello_cbor, epoch, 'ailee-42a-hello-v1')
        hello_wire = write_wire_frame(
            tls_sock,
            {
                'auth': {'kind': 'cose_pair_v1', 'pair': hello_pair},
                'msg_type': 'NodeHello',
                'payload_cbor': hello_cbor,
                'profile_id': PROFILE_AILEE_COSE,
                'protocol_version': PROTOCOL_VERSION,
                'wire_schema': WIRE_SCHEMA,
            },
        )
        hello_ack_wire, hello_ack_outer = read_wire_frame(tls_sock)
        if hello_ack_outer.get('msg_type') != 'NodeHelloAck':
            raise ValueError(f'ERR_UNEXPECTED_RESPONSE: {hello_ack_outer}')
        ack1 = decode_cbor(hello_ack_outer['payload_cbor'], allow_tag18=False)
        if not verify_vcp_bundle(hello_ack_outer['auth']['bundle'], hello_ack_outer['payload_cbor'], epoch):
            raise ValueError('ERR_INVALID_HELLO_ACK_SIGNATURE')
        if (
            ack1.get('protocol_version') != PROTOCOL_VERSION
            or ack1.get('sender_node_id') != peer_id
            or ack1.get('receiver_node_id') != ISSUER_NODE_ID
            or ack1.get('sender_tls_spki_sha256') != peer_spki_sha
            or ack1.get('hello_digest') != sha256_hex(hello_cbor)
            or ack1.get('hello_nonce') != hello_nonce
        ):
            raise ValueError('ERR_HELLO_ACK_BINDING_MISMATCH')

        preview_nonce = sha256_hex(f'preview-nonce-{epoch}'.encode())[:32]
        preview_req_cbor = encode_cbor({
            'action': 'WIRE_CONTRACT_PREVIEW_ONLY',
            'execute': False,
            'function': 'add',
            'source_sequence': 10,
        })
        idem_key = {
            'canonical_request_digest': sha256_hex(preview_req_cbor),
            'epoch': epoch,
            'executor': EXECUTOR_NODE_ID,
            'issuer': ISSUER_NODE_ID,
            'nonce': preview_nonce,
        }
        preview_payload = {
            'boundary': EXPECTED_BOUNDARY,
            'epoch': epoch,
            'hello_digest': sha256_hex(hello_cbor),
            'idempotency_key': idem_key,
            'msg_type': 'GrantEnvelopePreview',
            'nonce': preview_nonce,
            'preview_request_cbor': preview_req_cbor,
            'profile_id': PROFILE_AILEE_COSE,
            'protocol_version': PROTOCOL_VERSION,
            'receiver_node_id': EXECUTOR_NODE_ID,
            'sender_node_id': ISSUER_NODE_ID,
            'sender_tls_spki_sha256': iss_entry['tls_spki_sha256'],
        }
        preview_cbor = encode_cbor(preview_payload)
        preview_pair = sign_ailee_cose(keydir, preview_cbor, epoch, 'ailee-42a-preview-v1')
        preview_wire = write_wire_frame(
            tls_sock,
            {
                'auth': {'kind': 'cose_pair_v1', 'pair': preview_pair},
                'msg_type': 'GrantEnvelopePreview',
                'payload_cbor': preview_cbor,
                'profile_id': PROFILE_AILEE_COSE,
                'protocol_version': PROTOCOL_VERSION,
                'wire_schema': WIRE_SCHEMA,
            },
        )
        env_ack_wire, env_ack_outer = read_wire_frame(tls_sock)
        if env_ack_outer.get('msg_type') != 'EnvelopeAck':
            raise ValueError(f'ERR_UNEXPECTED_ACK: {env_ack_outer}')
        ack2 = decode_cbor(env_ack_outer['payload_cbor'], allow_tag18=False)
        if not verify_vcp_bundle(env_ack_outer['auth']['bundle'], env_ack_outer['payload_cbor'], epoch):
            raise ValueError('ERR_INVALID_ENV_ACK_SIGNATURE')
        if (
            ack2.get('protocol_version') != PROTOCOL_VERSION
            or ack2.get('profile_id') != PROFILE_VCP_NATIVE
            or ack2.get('sender_node_id') != EXECUTOR_NODE_ID
            or ack2.get('receiver_node_id') != ISSUER_NODE_ID
            or ack2.get('sender_tls_spki_sha256') != ex_entry['tls_spki_sha256']
            or ack2.get('idempotency_key') != idem_key
            or ack2.get('preview_digest') != sha256_hex(preview_cbor)
            or ack2.get('cose_pair_digest') != pair_digest_hex(preview_pair)
            or ack2.get('status') != 'WIRE_CONTRACT_VALIDATED_NO_EXECUTION'
        ):
            raise ValueError('ERR_ENV_ACK_BINDING_MISMATCH')

        return {
            'issuer_pid': os.getpid(),
            'tls_version': tls_sock.version(),
            'cipher': tls_sock.cipher()[0],
            'session_reused': tls_sock.session_reused,
            'client_transport_policy': transport_policy_snapshot(ctx),
            'peer_spki_sha256': peer_spki_sha,
            'frames': {
                'node_hello_hex': hello_wire.hex(),
                'node_hello_ack_hex': hello_ack_wire.hex(),
                'grant_envelope_preview_hex': preview_wire.hex(),
                'envelope_ack_hex': env_ack_wire.hex(),
            },
        }
    finally:
        tls_sock.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('port', type=int)
    ap.add_argument('allowlist_json')
    ap.add_argument('keydir')
    ap.add_argument('cert_file')
    ap.add_argument('key_file')
    ap.add_argument('ca_file')
    ap.add_argument('--epoch', type=int, default=1)
    args = ap.parse_args()
    out = run_handshake_and_preview(args.port, args.allowlist_json, args.keydir, args.cert_file, args.key_file, args.ca_file, epoch=args.epoch)
    print(json.dumps(out), flush=True)


if __name__ == '__main__':
    main()
