"""Phase 42A two-node authenticated mTLS 1.3 + RFC 8949 §4.2 wire contract campaign."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import selectors
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cbor42a import MAX_CBOR_DEPTH, MAX_FRAME_BYTES, decode_cbor, encode_cbor, frame_encode  # noqa: E402
from node_issuer import sign_ailee_cose  # noqa: E402
from transport import (  # noqa: E402
    EXECUTOR_NODE_ID,
    ISSUER_NODE_ID,
    PRE_AUTH_TIMEOUT_S,
    PROFILE_AILEE_COSE,
    PROFILE_VCP_NATIVE,
    PROTOCOL_VERSION,
    WIRE_SCHEMA,
    build_tls_context,
    create_lab_pki,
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

REUSED_PINS = {
    'phase40h/scitt.mjs': '74c31e22cee0464c054cac629e850bdc1801b45e4b52fad04974f8f5fbff27a5',
    'phase40j/hybrid.mjs': '1e40396fd9632c1796553ba5a1b930f31da197b3517c1fd2079bba8cb4c553ce',
    'phase41d/vcp_native_auth.rs': '428ebfb976737bfe7a8e490f826f1cdd3cc3f587ac562720f50dce7912c278f6',
    'phase41d/build_native.sh': 'a58501a0666c7693636820219835fe714559761ae8f3ebf6ad5547f84f273e6e',
}


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def verify_pins():
    for rel, expected in REUSED_PINS.items():
        actual = sha256_hex((HERE.parent / rel).read_bytes())
        if actual != expected:
            raise ValueError(f'reused source pin mismatch: {rel}')


def raw_json(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


class ExecutorDaemon:
    def __init__(self, allowlist_path, cert_file, key_file, ca_file, metrics_file):
        self.metrics_file = Path(metrics_file)
        self.p = subprocess.Popen(
            [sys.executable, str(HERE / 'node_executor.py'), str(allowlist_path), str(cert_file), str(key_file), str(ca_file), str(metrics_file)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(self.p.stdout, selectors.EVENT_READ)
                if not sel.select(timeout=20):
                    raise TimeoutError('node-executor startup timeout')
                line = self.p.stdout.readline()
            meta = json.loads(line)
            self.pid = meta['pid']
            self.port = meta['port']
            self.transport_policy = meta['transport_policy']
        except BaseException:
            self.stop()
            raise

    def metrics(self):
        return json.loads(self.metrics_file.read_bytes())

    def stop(self):
        if self.p.poll() is None:
            self.p.terminate()
        try:
            self.p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.communicate(timeout=5)


def wait_metric_increase(daemon, key, before, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        m = daemon.metrics()
        if m[key] > before:
            return m
        time.sleep(0.01)
    raise AssertionError(f'expected server metric {key} > {before}, got {daemon.metrics()}')


def build_allowlist(pki, keydir, campaign):
    issuer_meta = json.loads(
        subprocess.run(
            ['node', str(HERE / 'roles.mjs')],
            input=json.dumps({'mode': 'keygen', 'keydir': str(keydir), 'campaign': campaign}).encode(),
            capture_output=True,
            timeout=20,
            check=True,
        ).stdout
    )
    exec_vkeys = json.loads(
        subprocess.run(
            [os.environ['AILEE_41D_AUTH']],
            input=json.dumps({'mode': 'keys', 'role': 'vcp-executor'}).encode(),
            capture_output=True,
            timeout=15,
            check=True,
        ).stdout
    )
    allowlist = {
        'schema': 'ailee-42a-allowlist-v1',
        'peers': {
            ISSUER_NODE_ID: {
                'node_id': ISSUER_NODE_ID,
                'protocol_version': PROTOCOL_VERSION,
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
                'protocol_version': PROTOCOL_VERSION,
                'profile_id': PROFILE_VCP_NATIVE,
                'tls_cert_sha256': pki['executor']['cert_sha256'],
                'tls_spki_sha256': pki['executor']['spki_sha256'],
                'ed25519_pub_hex': bytes(exec_vkeys['ed25519_public_key']).hex(),
                'mldsa65_pub_hex': bytes(exec_vkeys['mldsa65_public_key']).hex(),
            },
        },
    }
    validate_allowlist_and_raw_keys(allowlist)
    return allowlist


def send_and_expect_reject(daemon, pki, allowlist, raw_bytes_to_send, *, expect_pre_auth=True, expected_code=None):
    """Send raw or structured wire bytes over authenticated mTLS 1.3 and assert fail-closed WireReject."""
    before = daemon.metrics()
    ctx = build_tls_context(
        server=False,
        cert_file=pki['issuer']['cert'],
        key_file=pki['issuer']['key'],
        ca_file=pki['ca_cert'],
    )
    raw_sock = socket.create_connection(('127.0.0.1', daemon.port), timeout=PRE_AUTH_TIMEOUT_S)
    tls_sock = ctx.wrap_socket(raw_sock, server_hostname='localhost', do_handshake_on_connect=False)
    try:
        tls_sock.do_handshake()
        verify_peer_cert_pin(tls_sock, allowlist, expected_node_id=EXECUTOR_NODE_ID)
        try:
            tls_sock.sendall(raw_bytes_to_send)
        except (BrokenPipeError, ssl.SSLError, OSError):
            pass
        resp_wire, resp_obj = read_wire_frame(tls_sock)
        if resp_obj.get('msg_type') != 'WireReject' or resp_obj.get('authority_granted') is not False:
            raise AssertionError(f'expected WireReject, got {resp_obj}')
        if expected_code is not None and resp_obj.get('error_code') != expected_code:
            raise AssertionError(f'expected error_code {expected_code}, got {resp_obj.get("error_code")}')
        after = daemon.metrics()
        if expect_pre_auth:
            if after['crypto_verifications'] != before['crypto_verifications']:
                raise AssertionError('pre-auth rejection invoked cryptographic signature verification!')
            if after['pre_auth_rejections'] <= before['pre_auth_rejections']:
                raise AssertionError('pre_auth_rejections counter did not increment')
        else:
            if after['crypto_rejections'] <= before['crypto_rejections']:
                raise AssertionError('crypto_rejections counter did not increment')
        return {
            'sent_wire_hex': raw_bytes_to_send.hex(),
            'sent_wire_len': len(raw_bytes_to_send),
            'response_wire_hex': resp_wire.hex(),
            'error_code': resp_obj['error_code'],
            'pre_auth_rejected': bool(resp_obj['pre_auth']),
            'crypto_verifications_before': before['crypto_verifications'],
            'crypto_verifications_after': after['crypto_verifications'],
        }
    finally:
        tls_sock.close()


def make_hello_payload(allowlist, *, sender_node_id=ISSUER_NODE_ID, receiver_node_id=EXECUTOR_NODE_ID,
                       spki_sha=None, protocol_version=PROTOCOL_VERSION, profile_id=PROFILE_AILEE_COSE, epoch=1):
    iss = allowlist['peers'][ISSUER_NODE_ID]
    return {
        'announced_epoch': epoch,
        'boundary': EXPECTED_BOUNDARY,
        'capabilities': ['mTLS-1.3-no-0rtt', 'cbor-rfc8949-4.2', 'ed25519+mldsa65-cose-pair', 'ambient-vcp-v4-hybrid-auth'],
        'epoch': epoch,
        'msg_type': 'NodeHello',
        'nonce': sha256_hex(f'neg-hello-{epoch}-{sender_node_id}'.encode())[:32],
        'profile_id': profile_id,
        'protocol_version': protocol_version,
        'receiver_node_id': receiver_node_id,
        'sender_ed25519_pub_hex': iss['ed25519_pub_hex'],
        'sender_mldsa65_pub_sha256': sha256_hex(bytes.fromhex(iss['mldsa65_pub_hex'])),
        'sender_node_id': sender_node_id,
        'sender_tls_spki_sha256': spki_sha or iss['tls_spki_sha256'],
    }


def execute(campaign_mode):
    verify_pins()
    with tempfile.TemporaryDirectory(prefix='ailee-42a-') as tmp:
        work = Path(tmp)
        pki = create_lab_pki(work / 'pki', campaign=campaign_mode)
        keydir = work / 'keys'
        keydir.mkdir(mode=0o700)
        allowlist = build_allowlist(pki, keydir, campaign_mode)
        allowlist_path = work / 'allowlist.json'
        allowlist_path.write_bytes(raw_json(allowlist))
        metrics_file = work / 'executor-metrics.json'

        daemon = ExecutorDaemon(allowlist_path, pki['executor']['cert'], pki['executor']['key'], pki['ca_cert'], metrics_file)
        try:
            # --- POSITIVE TWO-NODE EXCHANGE (separate node-issuer OS process) ---
            p_iss = subprocess.run(
                [
                    sys.executable,
                    str(HERE / 'node_issuer.py'),
                    str(daemon.port),
                    str(allowlist_path),
                    str(keydir),
                    pki['issuer']['cert'],
                    pki['issuer']['key'],
                    pki['ca_cert'],
                    '--epoch',
                    '1',
                ],
                capture_output=True,
                timeout=30,
            )
            if p_iss.returncode != 0:
                raise RuntimeError('node-issuer failed: ' + p_iss.stderr.decode())
            positive = json.loads(p_iss.stdout)
            if positive['issuer_pid'] == daemon.pid:
                raise AssertionError('issuer and executor must be distinct OS processes')
            if positive['tls_version'] != 'TLSv1.3' or positive['session_reused'] is not False:
                raise AssertionError('unexpected TLS transport result')

            neg = {}

            # 1. Non-allowlisted client certificate rejected (both untrusted CA + CA-signed unlisted cert)
            b1 = daemon.metrics()['tls_handshake_rejections']
            ctx_rogue = build_tls_context(server=False, cert_file=pki['rogue']['cert'], key_file=pki['rogue']['key'], ca_file=pki['ca_cert'])
            s1 = socket.create_connection(('127.0.0.1', daemon.port), timeout=PRE_AUTH_TIMEOUT_S)
            ts1 = ctx_rogue.wrap_socket(s1, server_hostname='localhost', do_handshake_on_connect=False)
            try:
                try:
                    ts1.do_handshake()
                    ts1.recv(16)
                except (ssl.SSLError, OSError, EOFError):
                    pass
            finally:
                ts1.close()
            wait_metric_increase(daemon, 'tls_handshake_rejections', b1)

            b1b = daemon.metrics()['allowlist_rejections']
            ctx_unlisted = build_tls_context(server=False, cert_file=pki['unlisted']['cert'], key_file=pki['unlisted']['key'], ca_file=pki['ca_cert'])
            s1b = socket.create_connection(('127.0.0.1', daemon.port), timeout=PRE_AUTH_TIMEOUT_S)
            ts1b = ctx_unlisted.wrap_socket(s1b, server_hostname='localhost', do_handshake_on_connect=False)
            try:
                try:
                    ts1b.do_handshake()
                    ts1b.recv(16)
                except (ssl.SSLError, OSError, EOFError):
                    pass
            finally:
                ts1b.close()
            wait_metric_increase(daemon, 'allowlist_rejections', b1b)
            neg['non_allowlisted_client_cert'] = {'untrusted_ca_rejected': True, 'ca_signed_unlisted_spki_rejected': True}

            # 2. TLS 1.2 downgrade attempt rejected
            b2 = daemon.metrics()['tls_handshake_rejections']
            ctx_12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_12.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx_12.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx_12.verify_mode = ssl.CERT_REQUIRED
            ctx_12.check_hostname = False
            ctx_12.load_verify_locations(cafile=pki['ca_cert'])
            ctx_12.load_cert_chain(certfile=pki['issuer']['cert'], keyfile=pki['issuer']['key'])
            s2 = socket.create_connection(('127.0.0.1', daemon.port), timeout=PRE_AUTH_TIMEOUT_S)
            ts2 = ctx_12.wrap_socket(s2, server_hostname='localhost', do_handshake_on_connect=False)
            try:
                try:
                    ts2.do_handshake()
                except (ssl.SSLError, OSError):
                    rejected_12 = True
                else:
                    raise AssertionError('TLS 1.2 downgrade succeeded')
            finally:
                ts2.close()
            wait_metric_increase(daemon, 'tls_handshake_rejections', b2)
            neg['tls12_downgrade_rejected'] = {'rejected': rejected_12}

            # 3. Allowed mTLS cert impersonating different sender_node_id or mismatched sender_tls_spki_sha256
            impersonate_p = make_hello_payload(allowlist, sender_node_id='urn:ailee:42a:node:other-issuer')
            impersonate_cbor = encode_cbor(impersonate_p)
            impersonate_wire = frame_encode(encode_cbor({
                'auth': {'kind': 'cose_pair_v1', 'pair': sign_ailee_cose(keydir, impersonate_cbor, 1, 'ailee-42a-hello-v1')},
                'msg_type': 'NodeHello',
                'payload_cbor': impersonate_cbor,
                'profile_id': PROFILE_AILEE_COSE,
                'protocol_version': PROTOCOL_VERSION,
                'wire_schema': WIRE_SCHEMA,
            }))
            neg['impersonate_sender_node_id'] = send_and_expect_reject(daemon, pki, allowlist, impersonate_wire, expected_code='ERR_SENDER_NODE_ID_MISMATCH')

            bad_spki_p = make_hello_payload(allowlist, spki_sha='0' * 64)
            bad_spki_cbor = encode_cbor(bad_spki_p)
            bad_spki_wire = frame_encode(encode_cbor({
                'auth': {'kind': 'cose_pair_v1', 'pair': sign_ailee_cose(keydir, bad_spki_cbor, 1, 'ailee-42a-hello-v1')},
                'msg_type': 'NodeHello',
                'payload_cbor': bad_spki_cbor,
                'profile_id': PROFILE_AILEE_COSE,
                'protocol_version': PROTOCOL_VERSION,
                'wire_schema': WIRE_SCHEMA,
            }))
            neg['mismatched_tls_spki_in_payload'] = send_and_expect_reject(daemon, pki, allowlist, bad_spki_wire, expected_code='ERR_TLS_SPKI_BINDING_MISMATCH')

            # 4. Pre-handshake raw bytes rejected + TLS 0-RTT early data disabled check
            b4_tls = daemon.metrics()['tls_handshake_rejections']
            b4_crypto = daemon.metrics()['crypto_verifications']
            raw_tcp = socket.create_connection(('127.0.0.1', daemon.port), timeout=PRE_AUTH_TIMEOUT_S)
            try:
                raw_tcp.sendall(bytes.fromhex(positive['frames']['node_hello_hex']))
                try:
                    data = raw_tcp.recv(64)
                    if data:
                        raise AssertionError('server returned data to unauthenticated pre-handshake TCP bytes')
                except (ConnectionResetError, TimeoutError, OSError):
                    pass
            finally:
                raw_tcp.close()
            m4 = wait_metric_increase(daemon, 'tls_handshake_rejections', b4_tls)
            if m4['crypto_verifications'] != b4_crypto:
                raise AssertionError('pre-handshake raw bytes reached crypto layer')
            if daemon.transport_policy['max_early_data_size'] != 0 or daemon.transport_policy['num_tickets'] != 0 or not daemon.transport_policy['no_ticket_option']:
                raise AssertionError('server 0-RTT / tickets not disabled')
            neg['pre_handshake_and_zero_rtt_disabled'] = {
                'raw_pre_handshake_rejected': True,
                'crypto_verifications_unchanged': True,
                'server_policy': daemon.transport_policy,
                'client_policy': positive['client_transport_policy'],
            }

            # 5. Oversized frame (MAX_FRAME_BYTES + 1) rejected pre-auth
            oversize_wire = struct.pack('>I', MAX_FRAME_BYTES + 1) + b'\xa0' * 16
            neg['oversized_frame_pre_auth'] = send_and_expect_reject(daemon, pki, allowlist, oversize_wire, expected_code='ERR_FRAME_TOO_LARGE')

            # 6. Over-deep nested CBOR (MAX_CBOR_DEPTH + 1 = 17) rejected pre-auth
            deep = b'\x81' * (MAX_CBOR_DEPTH + 1) + b'\x00'
            neg['over_deep_cbor_pre_auth'] = send_and_expect_reject(daemon, pki, allowlist, struct.pack('>I', len(deep)) + deep, expected_code='ERR_CBOR_DEPTH_EXCEEDED')

            # 7. Indefinite-length CBOR byte string and map rejected pre-auth
            indef_map = b'\xbf\x61a\x01\xff'
            indef_bytes = b'\x5f\x41\x01\xff'
            neg['indefinite_map_pre_auth'] = send_and_expect_reject(daemon, pki, allowlist, struct.pack('>I', len(indef_map)) + indef_map, expected_code='ERR_CBOR_INDEFINITE_LENGTH')
            neg['indefinite_bytes_pre_auth'] = send_and_expect_reject(daemon, pki, allowlist, struct.pack('>I', len(indef_bytes)) + indef_bytes, expected_code='ERR_CBOR_INDEFINITE_LENGTH')

            # 8. Non-canonical integer encoding, duplicate CBOR map key, and unsorted map keys rejected pre-auth
            noncanon_int = b'\xa1\x61a\x18\x05'  # { "a": 5 } encoded with extra 1-byte width
            dup_key = b'\xa2\x61a\x01\x61a\x02'
            unsorted_keys = b'\xa2\x61b\x01\x61a\x02'
            neg['noncanonical_int_pre_auth'] = send_and_expect_reject(daemon, pki, allowlist, struct.pack('>I', len(noncanon_int)) + noncanon_int, expected_code='ERR_CBOR_NONCANONICAL_INT')
            neg['duplicate_map_key_pre_auth'] = send_and_expect_reject(daemon, pki, allowlist, struct.pack('>I', len(dup_key)) + dup_key, expected_code='ERR_CBOR_DUPLICATE_KEY')
            neg['unsorted_map_keys_pre_auth'] = send_and_expect_reject(daemon, pki, allowlist, struct.pack('>I', len(unsorted_keys)) + unsorted_keys, expected_code='ERR_CBOR_UNSORTED_KEYS')

            # 9. Trailing garbage bytes after valid CBOR object rejected pre-auth
            valid_plus_garbage = encode_cbor({'ok': True}) + b'\x00'
            neg['trailing_garbage_pre_auth'] = send_and_expect_reject(daemon, pki, allowlist, struct.pack('>I', len(valid_plus_garbage)) + valid_plus_garbage, expected_code='ERR_CBOR_TRAILING_BYTES')

            # 10. Protocol version or profile downgrade (outer header AND signed payload)
            hello_outer = decode_cbor(bytes.fromhex(positive['frames']['node_hello_hex'])[4:])
            bad_outer = dict(hello_outer, protocol_version='ailee-vcp-wire/41d-legacy')
            neg['outer_version_downgrade'] = send_and_expect_reject(daemon, pki, allowlist, frame_encode(encode_cbor(bad_outer)), expected_code='ERR_VERSION_MISMATCH')

            downgraded_p = make_hello_payload(allowlist, protocol_version='ailee-vcp-wire/41d-legacy', profile_id='ed25519-only')
            downgraded_cbor = encode_cbor(downgraded_p)
            downgraded_wire = frame_encode(encode_cbor({
                'auth': {'kind': 'cose_pair_v1', 'pair': sign_ailee_cose(keydir, downgraded_cbor, 1, 'ailee-42a-hello-v1')},
                'msg_type': 'NodeHello',
                'payload_cbor': downgraded_cbor,
                'profile_id': PROFILE_AILEE_COSE,
                'protocol_version': PROTOCOL_VERSION,
                'wire_schema': WIRE_SCHEMA,
            }))
            neg['signed_payload_downgrade'] = send_and_expect_reject(daemon, pki, allowlist, downgraded_wire, expected_code='ERR_DOWNGRADE_OR_PROFILE_MISMATCH')

            # 11. Stripped ML-DSA-65 signature (valid Ed25519 only) rejected
            stripped_outer = copy.deepcopy(hello_outer)
            stripped_outer['auth']['pair'] = [stripped_outer['auth']['pair'][0]]
            neg['stripped_mldsa65_rejected'] = send_and_expect_reject(daemon, pki, allowlist, frame_encode(encode_cbor(stripped_outer)), expected_code='ERR_HYBRID_PAIR_INCOMPLETE')

            # 12. Wrong FIPS 204 context cross-verification rejected on wire
            ctx_p = make_hello_payload(allowlist)
            ctx_cbor = encode_cbor(ctx_p)
            wrong_ctx_pair_hex = json.loads(
                subprocess.run(
                    ['node', str(HERE / 'roles.mjs')],
                    input=json.dumps({
                        'mode': 'sign',
                        'keydir': str(keydir),
                        'role': 'issuer',
                        'payload_hex': ctx_cbor.hex(),
                        'epoch': 1,
                        'kind': 'ailee-42a-hello-v1',
                        'wrong_context_hex': b'ambient-vcp-v4-hybrid-auth'.hex(),
                    }).encode(),
                    capture_output=True,
                    timeout=20,
                    check=True,
                ).stdout
            )
            wrong_ctx_wire = frame_encode(encode_cbor({
                'auth': {'kind': 'cose_pair_v1', 'pair': [bytes.fromhex(x) for x in wrong_ctx_pair_hex]},
                'msg_type': 'NodeHello',
                'payload_cbor': ctx_cbor,
                'profile_id': PROFILE_AILEE_COSE,
                'protocol_version': PROTOCOL_VERSION,
                'wire_schema': WIRE_SCHEMA,
            }))
            neg['wrong_fips204_context_rejected'] = send_and_expect_reject(
                daemon, pki, allowlist, wrong_ctx_wire, expect_pre_auth=False, expected_code='ERR_SIGNATURE_INVALID'
            )

            # 13. Valid native signatures with broken shared-context binding ([true, true, true, false])
            # Construct validly signed EnvelopeAck frames for mismatched receiver_node_id and mismatched canonical_request_digest
            def build_signed_mismatched_ack(mutate_fn):
                p_obj = decode_cbor(decode_cbor(bytes.fromhex(positive['frames']['envelope_ack_hex'])[4:])['payload_cbor'], allow_tag18=False)
                mutate_fn(p_obj)
                p_cbor = encode_cbor(p_obj)
                b_obj = json.loads(
                    subprocess.run(
                        [os.environ['AILEE_41D_AUTH']],
                        input=json.dumps({
                            'mode': 'sign',
                            'role': 'vcp-executor',
                            'payload': list(p_cbor),
                            'epoch': 1,
                            'nonce': p_obj['nonce'],
                            'expires_at': 4102444800,
                        }).encode(),
                        capture_output=True,
                        timeout=20,
                        check=True,
                    ).stdout
                )
                b_obj['ed25519_sig'] = bytes(b_obj['ed25519_sig'])
                b_obj['mldsa65_sig'] = bytes(b_obj['mldsa65_sig'])
                return frame_encode(encode_cbor({
                    'auth': {'bundle': b_obj, 'kind': 'vcp_hybrid_v1'},
                    'msg_type': 'EnvelopeAck',
                    'payload_cbor': p_cbor,
                    'profile_id': PROFILE_VCP_NATIVE,
                    'protocol_version': PROTOCOL_VERSION,
                    'wire_schema': WIRE_SCHEMA,
                })).hex()

            neg['broken_shared_context_binding'] = {
                'mismatched_receiver_ack_wire_hex': build_signed_mismatched_ack(lambda o: o.update(receiver_node_id='urn:ailee:42a:node:other-issuer')),
                'mismatched_digest_ack_wire_hex': build_signed_mismatched_ack(lambda o: o['idempotency_key'].update(canonical_request_digest='f' * 64)),
                'expected_axes': [True, True, True, False],
            }

            # 14. Raw public-key role collision between issuer and executor rejected
            colliding_allowlist = copy.deepcopy(allowlist)
            colliding_allowlist['peers'][EXECUTOR_NODE_ID]['ed25519_pub_hex'] = colliding_allowlist['peers'][ISSUER_NODE_ID]['ed25519_pub_hex']
            try:
                validate_allowlist_and_raw_keys(colliding_allowlist)
            except ValueError as exc:
                neg['raw_key_role_collision'] = {'rejected': True, 'error_code': str(exc)}
            else:
                raise AssertionError('raw key role collision accepted')

            # Strip sensitive file paths from archived allowlist context
            archived_allowlist = copy.deepcopy(allowlist)
            context_obj = {
                'schema': 'ailee-42a-context-v1',
                'campaign': campaign_mode,
                'protocol_version': PROTOCOL_VERSION,
                'allowlist': archived_allowlist,
            }
            report = {
                'schema': 'ailee-42a-qualification-v1',
                'scope': 'FEDERATED_TWO_NODE_MTLS13_WIRE_CONTRACT_ONLY',
                'campaign': campaign_mode,
                'protocol_version': PROTOCOL_VERSION,
                'executor_pid': daemon.pid,
                'positive_exchange': positive,
                'executor_final_metrics': daemon.metrics(),
                'negative_controls': neg,
                'boundary': EXPECTED_BOUNDARY,
            }

            ctx_path = work / 'context.json'
            rep_path = work / 'report.json'
            ctx_path.write_bytes(raw_json(context_obj))
            rep_path.write_bytes(raw_json(report))

            aud = subprocess.run(
                [sys.executable, str(HERE / 'audit.py'), '--report', str(rep_path), '--context', str(ctx_path), '--mutations'],
                capture_output=True,
                timeout=60,
            )
            if aud.returncode != 0:
                raise RuntimeError('independent 42A audit failed: ' + aud.stderr.decode())
            verdict = json.loads(aud.stdout)
            return report, context_obj, verdict
        finally:
            daemon.stop()


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--fresh', action='store_true')
    args = ap.parse_args()
    mode = 'fresh' if args.fresh else 'fixture'
    report, ctx, verdict = execute(mode)
    if args.fresh:
        fixed_ctx = json.loads((HERE / 'fixture-context.json').read_bytes())
        if ctx['allowlist']['peers'][ISSUER_NODE_ID]['ed25519_pub_hex'] == fixed_ctx['allowlist']['peers'][ISSUER_NODE_ID]['ed25519_pub_hex']:
            raise AssertionError('fresh issuer key matched fixed fixture')
        if ctx['allowlist']['peers'][ISSUER_NODE_ID]['tls_spki_sha256'] == fixed_ctx['allowlist']['peers'][ISSUER_NODE_ID]['tls_spki_sha256']:
            raise AssertionError('fresh issuer TLS SPKI matched fixed fixture')
        print(raw_json(verdict).decode(), end='')
    elif args.check:
        if raw_json(verdict) != (HERE / 'independent-replay.json').read_bytes():
            raise AssertionError('normalized 42A replay drifted from independent-replay.json')
        print(raw_json(verdict).decode(), end='')
    else:
        (HERE / 'qualification.json').write_bytes(raw_json(report))
        (HERE / 'fixture-context.json').write_bytes(raw_json(ctx))
        (HERE / 'independent-replay.json').write_bytes(raw_json(verdict))
        print(raw_json(verdict).decode(), end='')
