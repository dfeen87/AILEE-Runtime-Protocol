"""Separate allowlisted node-executor mTLS 1.3 daemon for Phase 42A."""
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
import threading

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cbor42a import WireParseError, decode_cbor, encode_cbor  # noqa: E402
from transport import (  # noqa: E402
    EXECUTOR_NODE_ID,
    ISSUER_NODE_ID,
    MAX_CONCURRENT_CONNECTIONS,
    MAX_INFLIGHT_FRAMES,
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


def verify_ailee_cose(pair_bytes, issuer_entry, payload_cbor, epoch, kind):
    res = subprocess.run(
        ['node', str(HERE / 'roles.mjs')],
        input=json.dumps({
            'mode': 'verify',
            'public_key': {'ed': issuer_entry['ed_cose_key_hex'], 'pq': issuer_entry['pq_cose_key_hex']},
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


def sign_vcp_bundle(payload_cbor, epoch, nonce, expires_at):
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
    )
    if res.returncode != 0:
        raise RuntimeError('AILEE_41D_AUTH sign failed: ' + res.stderr.decode())
    b = json.loads(res.stdout)
    # Encode raw signature bytes as CBOR major-2 byte strings instead of 3309-element integer arrays.
    b['ed25519_sig'] = bytes(b['ed25519_sig'])
    b['mldsa65_sig'] = bytes(b['mldsa65_sig'])
    return b


class ExecutorServer:
    def __init__(self, allowlist_path, cert_file, key_file, ca_file, metrics_path):
        self.allowlist = json.loads(Path(allowlist_path).read_bytes())
        validate_allowlist_and_raw_keys(self.allowlist)
        # Confirm native VCP executor key matches allowlist entry.
        vkeys = json.loads(
            subprocess.run(
                [os.environ['AILEE_41D_AUTH']],
                input=json.dumps({'mode': 'keys', 'role': 'vcp-executor'}).encode(),
                capture_output=True,
                timeout=15,
                check=True,
            ).stdout
        )
        ex_entry = self.allowlist['peers'][EXECUTOR_NODE_ID]
        if (
            bytes(vkeys['ed25519_public_key']).hex() != ex_entry['ed25519_pub_hex']
            or bytes(vkeys['mldsa65_public_key']).hex() != ex_entry['mldsa65_pub_hex']
        ):
            raise ValueError('ERR_EXECUTOR_ALLOWLIST_KEY_MISMATCH')

        self.self_spki_sha = ex_entry['tls_spki_sha256']
        self.ssl_ctx = build_tls_context(server=True, cert_file=cert_file, key_file=key_file, ca_file=ca_file)
        self.metrics_path = Path(metrics_path)
        self.lock = threading.Lock()
        self.sem = threading.BoundedSemaphore(MAX_CONCURRENT_CONNECTIONS)
        self.metrics = {
            'tls_handshake_rejections': 0,
            'allowlist_rejections': 0,
            'pre_auth_rejections': 0,
            'crypto_verifications': 0,
            'crypto_rejections': 0,
            'accepted_hellos': 0,
            'accepted_previews': 0,
            'last_error_code': None,
        }
        self._flush_metrics()

    def _flush_metrics(self):
        tmp = self.metrics_path.with_name(f'.tmp-{self.metrics_path.name}.{os.getpid()}')
        tmp.write_bytes((json.dumps(self.metrics, sort_keys=True) + '\n').encode())
        os.replace(tmp, self.metrics_path)

    def _bump(self, field, *, error_code=None):
        with self.lock:
            self.metrics[field] += 1
            if error_code is not None:
                self.metrics['last_error_code'] = error_code
            self._flush_metrics()

    def _send_reject(self, sock, error_code, detail, *, pre_auth):
        msg = {
            'authority_granted': False,
            'detail': detail,
            'error_code': error_code,
            'msg_type': 'WireReject',
            'pre_auth': pre_auth,
            'protocol_version': PROTOCOL_VERSION,
            'wire_schema': WIRE_SCHEMA,
        }
        try:
            write_wire_frame(sock, msg)
        except OSError:
            pass

    def _validate_outer_and_payload(self, outer, peer_node_id, peer_spki_sha, min_epoch):
        expected_outer = {'auth', 'msg_type', 'payload_cbor', 'profile_id', 'protocol_version', 'wire_schema'}
        if type(outer) is not dict or set(outer) != expected_outer:
            raise WireParseError('ERR_ENVELOPE_SHAPE', 'invalid outer envelope keys')
        if outer['wire_schema'] != WIRE_SCHEMA:
            raise WireParseError('ERR_WIRE_SCHEMA', 'unexpected wire schema')
        if outer['protocol_version'] != PROTOCOL_VERSION:
            raise WireParseError('ERR_VERSION_MISMATCH', f'unsupported version {outer["protocol_version"]}')
        if outer['profile_id'] != PROFILE_AILEE_COSE:
            raise WireParseError('ERR_PROFILE_MISMATCH', f'unsupported profile {outer["profile_id"]}')
        if outer['msg_type'] not in ('NodeHello', 'GrantEnvelopePreview'):
            raise WireParseError('ERR_MSG_TYPE', f'unexpected msg_type {outer["msg_type"]}')
        if type(outer['payload_cbor']) is not bytes:
            raise WireParseError('ERR_PAYLOAD_TYPE', 'payload_cbor must be raw CBOR bytes')

        payload = decode_cbor(outer['payload_cbor'], allow_tag18=False)
        if type(payload) is not dict:
            raise WireParseError('ERR_PAYLOAD_SHAPE', 'payload must be CBOR map')
        # Never trust outer framing alone: re-verify pinned identity & anti-downgrade inside signed payload.
        if payload.get('protocol_version') != PROTOCOL_VERSION or payload.get('profile_id') != PROFILE_AILEE_COSE:
            raise WireParseError('ERR_DOWNGRADE_OR_PROFILE_MISMATCH', 'signed payload version/profile mismatch')
        if payload.get('msg_type') != outer['msg_type']:
            raise WireParseError('ERR_MSG_TYPE_SPLICE', 'signed msg_type differs from outer')
        if payload.get('sender_node_id') != peer_node_id:
            raise WireParseError('ERR_SENDER_NODE_ID_MISMATCH', 'sender_node_id does not match mTLS peer')
        if payload.get('receiver_node_id') != EXECUTOR_NODE_ID:
            raise WireParseError('ERR_RECEIVER_NODE_ID_MISMATCH', 'receiver_node_id does not match executor')
        if payload.get('sender_tls_spki_sha256') != peer_spki_sha:
            raise WireParseError('ERR_TLS_SPKI_BINDING_MISMATCH', 'sender_tls_spki_sha256 != verified mTLS cert SPKI')
        epoch = payload.get('epoch')
        if type(epoch) is not int or epoch < min_epoch:
            raise WireParseError('ERR_EPOCH_MONOTONICITY', 'invalid or regressive epoch')
        nonce = payload.get('nonce')
        if type(nonce) is not str or len(nonce) != 32:
            raise WireParseError('ERR_NONCE_SHAPE', 'invalid nonce')
        if payload.get('boundary') != EXPECTED_BOUNDARY:
            raise WireParseError('ERR_AUTHORITY_BOUNDARY', 'unexpected authority boundary flag')

        auth = outer['auth']
        if type(auth) is not dict or set(auth) != {'kind', 'pair'} or auth['kind'] != 'cose_pair_v1':
            raise WireParseError('ERR_AUTH_SHAPE', 'invalid auth container')
        pair = auth['pair']
        if type(pair) is not list or len(pair) != 2 or not all(type(x) is bytes for x in pair):
            raise WireParseError('ERR_HYBRID_PAIR_INCOMPLETE', 'both Ed25519 and ML-DSA-65 envelopes required')
        return payload, pair

    def handle_conn(self, raw_sock):
        try:
            raw_sock.settimeout(PRE_AUTH_TIMEOUT_S)
            tls_sock = self.ssl_ctx.wrap_socket(raw_sock, server_side=True, do_handshake_on_connect=False)
            try:
                tls_sock.do_handshake()
            except (ssl.SSLError, OSError, TimeoutError) as exc:
                self._bump('tls_handshake_rejections', error_code='ERR_TLS_HANDSHAKE')
                return

            try:
                peer_node_id, peer_spki_sha, _ = verify_peer_cert_pin(tls_sock, self.allowlist, expected_node_id=ISSUER_NODE_ID)
            except ValueError as exc:
                self._bump('allowlist_rejections', error_code=str(exc))
                return

            issuer_entry = self.allowlist['peers'][peer_node_id]
            session_hello_digest = None
            session_epoch = 1

            for _ in range(MAX_INFLIGHT_FRAMES):
                try:
                    _, outer = read_wire_frame(tls_sock)
                except EOFError:
                    break
                except (WireParseError, TimeoutError, ssl.SSLError, OSError) as exc:
                    code = exc.code if isinstance(exc, WireParseError) else 'ERR_FRAME_READ'
                    self._bump('pre_auth_rejections', error_code=code)
                    self._send_reject(tls_sock, code, str(exc), pre_auth=True)
                    break

                try:
                    payload, pair_bytes = self._validate_outer_and_payload(outer, peer_node_id, peer_spki_sha, session_epoch)
                except WireParseError as exc:
                    self._bump('pre_auth_rejections', error_code=exc.code)
                    self._send_reject(tls_sock, exc.code, exc.detail, pre_auth=True)
                    break

                # Crypto verification starts ONLY after all pre-auth frame/CBOR/downgrade/shape checks pass.
                self._bump('crypto_verifications')
                kind = 'ailee-42a-hello-v1' if outer['msg_type'] == 'NodeHello' else 'ailee-42a-preview-v1'
                if not verify_ailee_cose(pair_bytes, issuer_entry, outer['payload_cbor'], payload['epoch'], kind):
                    self._bump('crypto_rejections', error_code='ERR_SIGNATURE_INVALID')
                    self._send_reject(tls_sock, 'ERR_SIGNATURE_INVALID', 'dual-profile signature verification failed', pre_auth=False)
                    break

                if outer['msg_type'] == 'NodeHello':
                    if (
                        payload.get('sender_ed25519_pub_hex') != issuer_entry['ed25519_pub_hex']
                        or payload.get('sender_mldsa65_pub_sha256') != hashlib.sha256(bytes.fromhex(issuer_entry['mldsa65_pub_hex'])).hexdigest()
                        or payload.get('announced_epoch') != payload['epoch']
                    ):
                        self._bump('pre_auth_rejections', error_code='ERR_HELLO_KEY_BINDING')
                        self._send_reject(tls_sock, 'ERR_HELLO_KEY_BINDING', 'hello key binding mismatch', pre_auth=False)
                        break
                    session_hello_digest = sha256_hex(outer['payload_cbor'])
                    session_epoch = payload['epoch']
                    self._bump('accepted_hellos')
                    ex_entry = self.allowlist['peers'][EXECUTOR_NODE_ID]
                    ack_nonce = sha256_hex(b'42a-ack-hello:' + outer['payload_cbor'])[:32]
                    ack_payload = {
                        'accepted_profiles': [PROFILE_AILEE_COSE, PROFILE_VCP_NATIVE],
                        'accepted_protocol_version': PROTOCOL_VERSION,
                        'boundary': EXPECTED_BOUNDARY,
                        'epoch': session_epoch,
                        'executor_epoch': session_epoch,
                        'hello_digest': session_hello_digest,
                        'hello_nonce': payload['nonce'],
                        'msg_type': 'NodeHelloAck',
                        'nonce': ack_nonce,
                        'profile_id': PROFILE_VCP_NATIVE,
                        'protocol_version': PROTOCOL_VERSION,
                        'receiver_node_id': peer_node_id,
                        'sender_ed25519_pub_hex': ex_entry['ed25519_pub_hex'],
                        'sender_mldsa65_pub_sha256': sha256_hex(bytes.fromhex(ex_entry['mldsa65_pub_hex'])),
                        'sender_node_id': EXECUTOR_NODE_ID,
                        'sender_tls_spki_sha256': self.self_spki_sha,
                    }
                    ack_cbor = encode_cbor(ack_payload)
                    bundle = sign_vcp_bundle(ack_cbor, session_epoch, ack_nonce, 4102444800)
                    write_wire_frame(
                        tls_sock,
                        {
                            'auth': {'bundle': bundle, 'kind': 'vcp_hybrid_v1'},
                            'msg_type': 'NodeHelloAck',
                            'payload_cbor': ack_cbor,
                            'profile_id': PROFILE_VCP_NATIVE,
                            'protocol_version': PROTOCOL_VERSION,
                            'wire_schema': WIRE_SCHEMA,
                        },
                    )
                else:
                    if session_hello_digest is None or payload.get('hello_digest') != session_hello_digest:
                        self._bump('pre_auth_rejections', error_code='ERR_SESSION_UNBOUND_PREVIEW')
                        self._send_reject(tls_sock, 'ERR_SESSION_UNBOUND_PREVIEW', 'GrantEnvelopePreview lacks active NodeHello binding', pre_auth=False)
                        break
                    req_cbor = payload.get('preview_request_cbor')
                    if type(req_cbor) is not bytes:
                        self._bump('pre_auth_rejections', error_code='ERR_PREVIEW_REQUEST_TYPE')
                        self._send_reject(tls_sock, 'ERR_PREVIEW_REQUEST_TYPE', 'preview_request_cbor must be bytes', pre_auth=False)
                        break
                    req_obj = decode_cbor(req_cbor, allow_tag18=False)
                    if req_obj.get('execute') is not False:
                        self._bump('pre_auth_rejections', error_code='ERR_42A_NO_EXECUTION')
                        self._send_reject(tls_sock, 'ERR_42A_NO_EXECUTION', '42A preview cannot authorize workload execution', pre_auth=False)
                        break
                    idem = payload.get('idempotency_key')
                    expected_idem = {
                        'canonical_request_digest': sha256_hex(req_cbor),
                        'epoch': payload['epoch'],
                        'executor': EXECUTOR_NODE_ID,
                        'issuer': peer_node_id,
                        'nonce': payload['nonce'],
                    }
                    if idem != expected_idem:
                        self._bump('pre_auth_rejections', error_code='ERR_IDEMPOTENCY_TUPLE_MISMATCH')
                        self._send_reject(tls_sock, 'ERR_IDEMPOTENCY_TUPLE_MISMATCH', '42B idempotency tuple mismatch', pre_auth=False)
                        break
                    self._bump('accepted_previews')
                    ack_nonce = sha256_hex(b'42a-ack-preview:' + outer['payload_cbor'])[:32]
                    ack_payload = {
                        'boundary': EXPECTED_BOUNDARY,
                        'cose_pair_digest': pair_digest_hex(pair_bytes),
                        'epoch': payload['epoch'],
                        'idempotency_key': expected_idem,
                        'msg_type': 'EnvelopeAck',
                        'nonce': ack_nonce,
                        'preview_digest': sha256_hex(outer['payload_cbor']),
                        'profile_id': PROFILE_VCP_NATIVE,
                        'protocol_version': PROTOCOL_VERSION,
                        'receiver_node_id': peer_node_id,
                        'sender_node_id': EXECUTOR_NODE_ID,
                        'sender_tls_spki_sha256': self.self_spki_sha,
                        'status': 'WIRE_CONTRACT_VALIDATED_NO_EXECUTION',
                    }
                    ack_cbor = encode_cbor(ack_payload)
                    bundle = sign_vcp_bundle(ack_cbor, payload['epoch'], ack_nonce, 4102444800)
                    write_wire_frame(
                        tls_sock,
                        {
                            'auth': {'bundle': bundle, 'kind': 'vcp_hybrid_v1'},
                            'msg_type': 'EnvelopeAck',
                            'payload_cbor': ack_cbor,
                            'profile_id': PROFILE_VCP_NATIVE,
                            'protocol_version': PROTOCOL_VERSION,
                            'wire_schema': WIRE_SCHEMA,
                        },
                    )
        finally:
            try:
                raw_sock.close()
            except OSError:
                pass
            self.sem.release()

    def serve(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0))
        srv.listen(16)
        port = srv.getsockname()[1]
        print(json.dumps({'pid': os.getpid(), 'port': port, 'transport_policy': transport_policy_snapshot(self.ssl_ctx)}), flush=True)
        while True:
            conn, _ = srv.accept()
            if not self.sem.acquire(timeout=1.0):
                conn.close()
                continue
            threading.Thread(target=self.handle_conn, args=(conn,), daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('allowlist_json')
    ap.add_argument('cert_file')
    ap.add_argument('key_file')
    ap.add_argument('ca_file')
    ap.add_argument('metrics_file')
    args = ap.parse_args()
    ExecutorServer(args.allowlist_json, args.cert_file, args.key_file, args.ca_file, args.metrics_file).serve()


if __name__ == '__main__':
    main()
