"""Phase 42B 13-scenario distributed dispatch, crash-recovery & idempotency qualification campaign."""
from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import protocol42b  # noqa: E402, F401
from cbor42a import decode_cbor, encode_cbor, frame_encode  # noqa: E402
from issuer_node import IssuerClient  # noqa: E402
from protocol42b import (  # noqa: E402
    EXECUTOR_NODE_ID,
    ISSUER_NODE_ID,
    PEER_OBSERVER_NODE_ID,
    PRE_AUTH_TIMEOUT_S,
    PROFILE_AILEE_COSE,
    PROTOCOL_VERSION_42B,
    build_canonical_request,
    build_phase42b_lab,
    build_tls_context,
    cose_pair_digest_hex,
    idempotency_key_hex,
    make_outer_frame,
    open_wal_db,
    read_wire_frame,
    sha256_hex,
    sign_ailee_cose,
    slot_key_hex,
    verify_peer_cert_pin,
    verify_reused_source_pins,
    verify_vcp_bundle,
    write_wire_frame,
)
import supervisor  # noqa: E402


NON_CLAIMS = {
    'external_witnesses_42c': False,
    'live_40a_changes': False,
    'public_evidence_graph_42e': False,
    'single_executor_at_most_once_qualified': True,
    'universal_exactly_once_claimed': False,
    'wan_fault_lab_42d': False,
    'zero_rtt_allowed': False,
}


def raw_json(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def deterministic_nonce(campaign: str, label: str) -> str:
    if campaign == 'fresh':
        return os.urandom(16).hex()
    return sha256_hex(b'ailee-42b-nonce-' + label.encode())[:32]


class ExecutorProc:
    """Managed child OS process running executor_node.py."""

    def __init__(
        self,
        *,
        allowlist_path: str,
        cert_file: str,
        key_file: str,
        ca_file: str,
        state_dir: Path,
        min_epoch: int = 1,
        fault_config_path: Path | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        cmd = [
            sys.executable,
            str(HERE / 'executor_node.py'),
            '--allowlist', allowlist_path,
            '--cert', cert_file,
            '--key', key_file,
            '--ca', ca_file,
            '--state-dir', str(self.state_dir),
            '--min-epoch', str(min_epoch),
        ]
        if fault_config_path is not None:
            cmd.extend(['--fault-config', str(fault_config_path)])
        self.p = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(self.p.stdout, selectors.EVENT_READ)
                if not sel.select(timeout=20):
                    err = self.p.stderr.read().decode() if self.p.stderr else ''
                    raise TimeoutError(f'executor_node startup timeout: {err}')
                line = self.p.stdout.readline()
            meta = json.loads(line)
            self.pid = meta['pid']
            self.port = meta['port']
            self.quarantined = meta['quarantined']
            self.quarantine_reason = meta['quarantine_reason']
            self.min_epoch = meta['min_epoch']
            self.transport_policy = meta['transport_policy']
        except BaseException:
            self.stop()
            raise

    def metrics(self) -> dict:
        return json.loads((self.state_dir / 'executor_metrics.json').read_bytes())

    def stop(self) -> None:
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.communicate(timeout=5)
        else:
            try:
                self.p.communicate(timeout=1)
            except OSError:
                pass


def wait_file(path: Path, timeout_s: float = 10.0) -> bytes:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.exists() and path.stat().st_size > 0:
            return path.read_bytes()
        time.sleep(0.01)
    raise TimeoutError(f'timeout waiting for {path}')


def send_status_query_direct(
    *,
    allowlist: dict,
    sender_node_id: str,
    cert_file: str,
    key_file: str,
    ca_file: str,
    keydir: str,
    port: int,
    epoch: int,
    slot_key: str,
    idempotency_key: str,
    grant_pair_digest: str,
    grant_nonce: str,
    query_nonce: str,
) -> dict:
    """Open an authenticated mTLS 1.3 connection and issue a signed StatusQuery."""
    peer_entry = allowlist['peers'].get(sender_node_id) or allowlist['secondary_peers'][sender_node_id]
    ex_entry = allowlist['peers'][EXECUTOR_NODE_ID]
    ctx = build_tls_context(server=False, cert_file=cert_file, key_file=key_file, ca_file=ca_file)
    raw_sock = socket.create_connection(('127.0.0.1', port), timeout=PRE_AUTH_TIMEOUT_S)
    tls_sock = ctx.wrap_socket(raw_sock, server_hostname='localhost', do_handshake_on_connect=False)
    try:
        tls_sock.do_handshake()
        verify_peer_cert_pin(
            tls_sock,
            {'schema': allowlist['schema'], 'peers': allowlist['peers']},
            expected_node_id=EXECUTOR_NODE_ID,
        )
        hello_payload = {
            'announced_epoch': epoch,
            'epoch': epoch,
            'msg_type': 'NodeHello',
            'nonce': sha256_hex(b'sq-hello:' + query_nonce.encode())[:32],
            'profile_id': PROFILE_AILEE_COSE,
            'protocol_version': PROTOCOL_VERSION_42B,
            'receiver_node_id': EXECUTOR_NODE_ID,
            'sender_ed25519_pub_hex': peer_entry['ed25519_pub_hex'],
            'sender_mldsa65_pub_sha256': sha256_hex(bytes.fromhex(peer_entry['mldsa65_pub_hex'])),
            'sender_node_id': sender_node_id,
            'sender_tls_spki_sha256': peer_entry['tls_spki_sha256'],
        }
        h_cbor = encode_cbor(hello_payload)
        h_pair = sign_ailee_cose(keydir, h_cbor, epoch, 'ailee-42b-hello-v1')
        write_wire_frame(tls_sock, make_outer_frame('NodeHello', h_cbor, PROFILE_AILEE_COSE, {'kind': 'cose_pair_v1', 'pair': h_pair}))
        _, ack_outer = read_wire_frame(tls_sock)
        if ack_outer.get('msg_type') != 'NodeHelloAck':
            raise RuntimeError(f"unexpected ack: {ack_outer.get('msg_type')}")

        sq_payload = {
            'ailee_grant_pair_digest': grant_pair_digest,
            'epoch': epoch,
            'grant_epoch': epoch,
            'grant_nonce': grant_nonce,
            'idempotency_key': idempotency_key,
            'msg_type': 'StatusQuery',
            'nonce': query_nonce,
            'profile_id': PROFILE_AILEE_COSE,
            'protocol_version': PROTOCOL_VERSION_42B,
            'receiver_node_id': EXECUTOR_NODE_ID,
            'sender_node_id': sender_node_id,
            'sender_tls_spki_sha256': peer_entry['tls_spki_sha256'],
            'slot_key': slot_key,
        }
        sq_cbor = encode_cbor(sq_payload)
        sq_pair = sign_ailee_cose(keydir, sq_cbor, epoch, 'ailee-42b-status-query-v1')
        tx_frame = frame_encode(encode_cbor(make_outer_frame('StatusQuery', sq_cbor, PROFILE_AILEE_COSE, {'kind': 'cose_pair_v1', 'pair': sq_pair})))
        tls_sock.sendall(tx_frame)
        rx_frame, rx_outer = read_wire_frame(tls_sock)
        rx_payload = decode_cbor(rx_outer['payload_cbor'], allow_tag18=False)
        sig_valid = False
        if not rx_payload.get('pre_auth', False):
            sig_valid = verify_vcp_bundle(rx_outer['auth']['bundle'], rx_outer['payload_cbor'], int(rx_payload['epoch']))
        return {
            'tx_frame_hex': tx_frame.hex(),
            'rx_frame_hex': rx_frame.hex(),
            'rx_frame_sha256': sha256_hex(rx_frame),
            'msg_type': rx_outer['msg_type'],
            'payload': rx_payload,
            'sig_valid': sig_valid,
            'executor_pub_ed': ex_entry['ed25519_pub_hex'],
        }
    finally:
        tls_sock.close()


def send_signed_grant_once(
    *,
    allowlist: dict,
    sender_node_id: str,
    cert_file: str,
    key_file: str,
    ca_file: str,
    keydir: str,
    port: int,
    epoch: int,
    grant_frame_bytes: bytes,
    hello_label: str,
) -> tuple[bytes, dict, dict, bool]:
    """Connect, authenticate NodeHello, send grant_frame_bytes once, and decode response."""
    peer_entry = allowlist['peers'][sender_node_id]
    ctx = build_tls_context(server=False, cert_file=cert_file, key_file=key_file, ca_file=ca_file)
    raw_sock = socket.create_connection(('127.0.0.1', port), timeout=10.0)
    tls_sock = ctx.wrap_socket(raw_sock, server_hostname='localhost', do_handshake_on_connect=False)
    try:
        tls_sock.do_handshake()
        verify_peer_cert_pin(
            tls_sock,
            {'schema': allowlist['schema'], 'peers': allowlist['peers']},
            expected_node_id=EXECUTOR_NODE_ID,
        )
        hello_payload = {
            'announced_epoch': epoch,
            'epoch': epoch,
            'msg_type': 'NodeHello',
            'nonce': sha256_hex(hello_label.encode())[:32],
            'profile_id': PROFILE_AILEE_COSE,
            'protocol_version': PROTOCOL_VERSION_42B,
            'receiver_node_id': EXECUTOR_NODE_ID,
            'sender_ed25519_pub_hex': peer_entry['ed25519_pub_hex'],
            'sender_mldsa65_pub_sha256': sha256_hex(bytes.fromhex(peer_entry['mldsa65_pub_hex'])),
            'sender_node_id': sender_node_id,
            'sender_tls_spki_sha256': peer_entry['tls_spki_sha256'],
        }
        h_cbor = encode_cbor(hello_payload)
        h_pair = sign_ailee_cose(keydir, h_cbor, epoch, 'ailee-42b-hello-v1')
        write_wire_frame(tls_sock, make_outer_frame('NodeHello', h_cbor, PROFILE_AILEE_COSE, {'kind': 'cose_pair_v1', 'pair': h_pair}))
        _, _ = read_wire_frame(tls_sock)
        tls_sock.sendall(grant_frame_bytes)
        rx_frame, rx_outer = read_wire_frame(tls_sock)
        rx_payload = decode_cbor(rx_outer['payload_cbor'], allow_tag18=False)
        sig_valid = False
        if not rx_payload.get('pre_auth', False):
            sig_valid = verify_vcp_bundle(rx_outer['auth']['bundle'], rx_outer['payload_cbor'], int(rx_payload['epoch']))
        return rx_frame, rx_outer, rx_payload, sig_valid
    finally:
        tls_sock.close()


def export_issuer_db(db_path: Path, source_tag: str) -> list[dict]:
    conn = open_wal_db(db_path)
    try:
        rows = conn.execute('SELECT * FROM dispatches ORDER BY rowid ASC;').fetchall()
        out = []
        for r in rows:
            out.append({
                'source': source_tag,
                'slot_key': r['slot_key'],
                'idempotency_key': r['idempotency_key'],
                'epoch': r['epoch'],
                'nonce': r['nonce'],
                'wasm_name': r['wasm_name'],
                'canonical_request_digest': r['canonical_request_digest'],
                'ailee_grant_pair_digest': r['ailee_grant_pair_digest'],
                'canonical_request_bytes_hex': bytes(r['canonical_request_bytes']).hex(),
                'input_bytes_hex': bytes(r['input_bytes']).hex(),
                'grant_payload_cbor_hex': bytes(r['grant_payload_cbor']).hex(),
                'grant_pair_ed_hex': bytes(r['grant_pair_ed']).hex(),
                'grant_pair_pq_hex': bytes(r['grant_pair_pq']).hex(),
                'grant_frame_bytes_hex': bytes(r['grant_frame_bytes']).hex(),
                'state': r['state'],
                'attempt_count': r['attempt_count'],
                'retry_nonces': json.loads(r['retry_nonces_json']),
                'in_progress_observations': r['in_progress_observations'],
                'outcome': r['outcome'],
                'reason': r['reason'],
                'output_hex': r['output_hex'],
                'output_digest': r['output_digest'],
                'gas_used': r['gas_used'],
                'promotion_allowed': bool(r['promotion_allowed']),
                'receipt_payload_cbor_hex': bytes(r['receipt_payload_cbor']).hex() if r['receipt_payload_cbor'] else None,
                'receipt_frame_bytes_hex': bytes(r['receipt_frame_bytes']).hex() if r['receipt_frame_bytes'] else None,
                'receipt_frame_sha256': r['receipt_frame_sha256'],
                'last_verdict_vector': json.loads(r['last_verdict_vector_json']) if r['last_verdict_vector_json'] else None,
                'last_error_code': r['last_error_code'],
            })
        return out
    finally:
        conn.close()


def export_executor_db(state_dir: Path) -> tuple[list[dict], list[dict], dict]:
    conn = open_wal_db(state_dir / 'executor.db')
    try:
        rows = conn.execute('SELECT * FROM dispatches ORDER BY updated_seq ASC;').fetchall()
        dispatches = []
        for r in rows:
            dispatches.append({
                'slot_key': r['slot_key'],
                'idempotency_key': r['idempotency_key'],
                'issuer_node_id': r['issuer_node_id'],
                'executor_node_id': r['executor_node_id'],
                'epoch': r['epoch'],
                'nonce': r['nonce'],
                'canonical_request_digest': r['canonical_request_digest'],
                'ailee_grant_pair_digest': r['ailee_grant_pair_digest'],
                'canonical_request_bytes_hex': bytes(r['canonical_request_bytes']).hex(),
                'input_bytes_hex': bytes(r['input_bytes']).hex(),
                'grant_frame_sha256': r['grant_frame_sha256'],
                'state': r['state'],
                'spawn_count': r['spawn_count'],
                'outcome': r['outcome'],
                'reason': r['reason'],
                'output_hex': r['output_hex'],
                'output_digest': r['output_digest'],
                'gas_used': r['gas_used'],
                'promotion_allowed': bool(r['promotion_allowed']),
                'receipt_payload_cbor_hex': bytes(r['receipt_payload_cbor']).hex() if r['receipt_payload_cbor'] else None,
                'receipt_frame_bytes_hex': bytes(r['receipt_frame_bytes']).hex() if r['receipt_frame_bytes'] else None,
                'receipt_frame_sha256': sha256_hex(bytes(r['receipt_frame_bytes'])) if r['receipt_frame_bytes'] else None,
                'conflict_count': r['conflict_count'],
                'updated_seq': r['updated_seq'],
            })
        anomalies = [
            {
                'seq': a['seq'],
                'slot_key': a['slot_key'],
                'kind': a['kind'],
                'detail': json.loads(a['detail_json']),
            }
            for a in conn.execute('SELECT * FROM anomalies ORDER BY seq ASC;').fetchall()
        ]
        meta = {r['k']: r['v'] for r in conn.execute('SELECT k, v FROM meta;').fetchall()}
        return dispatches, anomalies, meta
    finally:
        conn.close()


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_bytes().splitlines() if line.strip()]


def snapshot_terminal_slots(db_path: Path) -> dict[str, tuple[str, str | None, int, str | None]]:
    conn = open_wal_db(db_path)
    try:
        rows = conn.execute('SELECT slot_key, state, outcome, spawn_count, receipt_frame_bytes FROM dispatches ORDER BY slot_key ASC;').fetchall()
        return {
            r['slot_key']: (
                r['state'],
                r['outcome'],
                int(r['spawn_count']),
                sha256_hex(bytes(r['receipt_frame_bytes'])) if r['receipt_frame_bytes'] else None,
            )
            for r in rows
        }
    finally:
        conn.close()


def execute(campaign_mode: str = 'fixture') -> tuple[dict, dict, dict]:
    pins = verify_reused_source_pins()
    with tempfile.TemporaryDirectory(prefix=f'ailee-42b-{campaign_mode}-') as td:
        work = Path(td)
        lab = build_phase42b_lab(work, campaign=campaign_mode, include_observer=True)
        pki = lab['pki']
        allowlist = lab['allowlist']
        allowlist_path = lab['allowlist_path']
        ca_bundle = lab['ca_bundle']
        issuer_keydir = lab['issuer_keydir']
        retired_key = lab['retired_issuer']
        peer_b = lab['peer_b']

        exec_state = work / 'executor-state'
        iss_main_dir = work / 'issuer-main'
        iss_s6_dir = work / 'issuer-s6-crash'
        armed_dir = work / 'armed-markers'
        armed_dir.mkdir()

        def mk_issuer(state_dir: Path) -> IssuerClient:
            return IssuerClient(
                allowlist_path=allowlist_path,
                cert_file=pki['issuer']['cert'],
                key_file=pki['issuer']['key'],
                ca_file=ca_bundle,
                keydir=issuer_keydir,
                state_dir=state_dir,
            )

        iss_main = mk_issuer(iss_main_dir)
        scenario_evidence: dict[str, dict] = {}
        adversarial_frames: list[dict] = []

        add_input = struct.pack('<II', 17, 25)
        n01a = deterministic_nonce(campaign_mode, '01a')
        n01b = deterministic_nonce(campaign_mode, '01b')
        n01_trap = deterministic_nonce(campaign_mode, '01trap')
        n02 = deterministic_nonce(campaign_mode, '02')
        n03 = deterministic_nonce(campaign_mode, '03')
        n04 = deterministic_nonce(campaign_mode, '04')
        n05 = deterministic_nonce(campaign_mode, '05')
        n06 = deterministic_nonce(campaign_mode, '06')
        n07_hold = deterministic_nonce(campaign_mode, '07hold')
        n07_fresh = deterministic_nonce(campaign_mode, '07fresh')
        n08 = deterministic_nonce(campaign_mode, '08')
        n12_b = deterministic_nonce(campaign_mode, '12b')

        slot_04 = slot_key_hex(ISSUER_NODE_ID, EXECUTOR_NODE_ID, 1, n04)
        fault_cfg_path = work / 'fault-cfg-a.json'
        fault_cfg_path.write_bytes(
            raw_json({
                'armed_marker_dir': str(armed_dir),
                'drop_ack_after_armed_nonces': [n03],
                'drop_ack_after_receipt_nonces': [n02],
                'drop_before_persist_nonces': [n05],
                'pre_commit_barrier_slots': [slot_04],
                'splice_receipt_by_nonce': {n12_b: n01a},
            })
        )

        # --- Phase A: Main Executor Daemon ---
        exec1 = ExecutorProc(
            allowlist_path=allowlist_path,
            cert_file=pki['executor']['cert'],
            key_file=pki['executor']['key'],
            ca_file=ca_bundle,
            state_dir=exec_state,
            min_epoch=1,
            fault_config_path=fault_cfg_path,
        )
        try:
            transport_policy = exec1.transport_policy
            assert transport_policy['tls_min_version'] == 'TLSv1_3'
            assert transport_policy['tls_max_version'] == 'TLSv1_3'
            assert transport_policy['max_early_data_size'] == 0
            assert transport_policy['no_ticket_option'] is True

            # Scenario 1: Happy path + deterministic replay + verified_execution_failure promotion block
            g01a = iss_main.persist_grant(wasm_name='add', input_bytes=add_input, epoch=1, nonce=n01a, fuel_limit=100_000, execution_timeout_ms=3000)
            r01a = iss_main.send_and_reconcile(g01a['slot_key'], port=exec1.port)
            g01b = iss_main.persist_grant(wasm_name='add', input_bytes=add_input, epoch=1, nonce=n01b, fuel_limit=100_000, execution_timeout_ms=3000)
            r01b = iss_main.send_and_reconcile(g01b['slot_key'], port=exec1.port)
            g01trap = iss_main.persist_grant(wasm_name='trap', input_bytes=b'', epoch=1, nonce=n01_trap, fuel_limit=100_000, execution_timeout_ms=3000)
            r01trap = iss_main.send_and_reconcile(g01trap['slot_key'], port=exec1.port)
            assert r01a['outcome'] == 'VERIFIED_SUCCESS' and r01b['outcome'] == 'VERIFIED_SUCCESS'
            assert r01a['output_digest'] == r01b['output_digest'] and r01a['gas_used'] == r01b['gas_used']
            assert r01a['promotion_allowed'] and r01b['promotion_allowed']
            assert r01trap['outcome'] == 'VERIFIED_EXECUTION_FAILURE' and not r01trap['promotion_allowed']
            scenario_evidence['s01_happy_and_deterministic_replay'] = {
                'passed': True,
                'slot_a': g01a['slot_key'],
                'slot_b': g01b['slot_key'],
                'trap_slot': g01trap['slot_key'],
                'output_digest': r01a['output_digest'],
                'gas_used': r01a['gas_used'],
                'trap_promotion_allowed': r01trap['promotion_allowed'],
            }

            # Scenario 2: Lost ACK after durable receipt commit
            g02 = iss_main.persist_grant(wasm_name='add', input_bytes=add_input, epoch=1, nonce=n02, fuel_limit=100_000, execution_timeout_ms=3000)
            r02 = iss_main.send_and_reconcile(g02['slot_key'], port=exec1.port)
            assert r02['outcome'] == 'VERIFIED_SUCCESS' and r02['attempt_count'] == 2
            assert r02['retry_nonces'] == [n02, n02]
            scenario_evidence['s02_lost_ack_after_receipt'] = {
                'passed': True,
                'slot_key': g02['slot_key'],
                'attempt_count': r02['attempt_count'],
                'receipt_frame_sha256': r02['receipt_frame_sha256'],
                'nonce_preserved': len(set(r02['retry_nonces'])) == 1,
            }

            # Scenario 3: Lost ACK + concurrent retry while slow_add worker is in-flight
            g03 = iss_main.persist_grant(wasm_name='slow_add', input_bytes=add_input, epoch=1, nonce=n03, fuel_limit=200_000_000, execution_timeout_ms=5000)
            s3_probe_out: dict = {}

            def _concurrent_inflight_probe() -> None:
                wait_file(armed_dir / f'armed-{n03}.json', timeout_s=8.0)
                s3_probe_out['res'] = send_status_query_direct(
                    allowlist=allowlist,
                    sender_node_id=ISSUER_NODE_ID,
                    cert_file=pki['issuer']['cert'],
                    key_file=pki['issuer']['key'],
                    ca_file=ca_bundle,
                    keydir=issuer_keydir,
                    port=exec1.port,
                    epoch=1,
                    slot_key=g03['slot_key'],
                    idempotency_key=g03['idempotency_key'],
                    grant_pair_digest=g03['ailee_grant_pair_digest'],
                    grant_nonce=n03,
                    query_nonce=deterministic_nonce(campaign_mode, '03-sq'),
                )

            pt = threading.Thread(target=_concurrent_inflight_probe)
            pt.start()
            r03 = iss_main.send_and_reconcile(g03['slot_key'], port=exec1.port, retry_sleep_s=0.03, max_attempts=80)
            pt.join(timeout=10.0)
            assert r03['outcome'] == 'VERIFIED_SUCCESS'
            assert r03['in_progress_observations'] >= 1 or s3_probe_out.get('res', {}).get('msg_type') == 'DispatchStatus'
            assert s3_probe_out['res']['sig_valid']
            assert r03['output_digest'] == r01a['output_digest']
            scenario_evidence['s03_inflight_lost_ack_concurrent_retry'] = {
                'passed': True,
                'slot_key': g03['slot_key'],
                'attempt_count': r03['attempt_count'],
                'issuer_in_progress_observations': r03['in_progress_observations'],
                'concurrent_probe_msg_type': s3_probe_out['res']['msg_type'],
                'concurrent_probe_executor_state': s3_probe_out['res']['payload'].get('executor_state') or s3_probe_out['res']['payload'].get('outcome'),
            }

            # Scenario 4: Barrier-synchronized simultaneous duplicate dispatch race
            g04 = iss_main.persist_grant(wasm_name='add', input_bytes=add_input, epoch=1, nonce=n04, fuel_limit=100_000, execution_timeout_ms=3000)
            raw_row4 = iss_main.conn.execute('SELECT grant_frame_bytes FROM dispatches WHERE slot_key = ?;', (g04['slot_key'],)).fetchone()
            grant4_frame = bytes(raw_row4['grant_frame_bytes'])
            race_results: list[dict] = []
            race_lock = threading.Lock()

            def _race_worker(tag: str) -> None:
                _, rx_outer, rx_payload, sig_ok = send_signed_grant_once(
                    allowlist=allowlist,
                    sender_node_id=ISSUER_NODE_ID,
                    cert_file=pki['issuer']['cert'],
                    key_file=pki['issuer']['key'],
                    ca_file=ca_bundle,
                    keydir=issuer_keydir,
                    port=exec1.port,
                    epoch=1,
                    grant_frame_bytes=grant4_frame,
                    hello_label=f'race-{tag}-{n04}',
                )
                assert sig_ok
                with race_lock:
                    race_results.append({'tag': tag, 'msg_type': rx_outer['msg_type'], 'spawn_count': rx_payload.get('spawn_count')})

            t_a = threading.Thread(target=_race_worker, args=('A',))
            t_b = threading.Thread(target=_race_worker, args=('B',))
            t_a.start(); t_b.start()
            t_a.join(timeout=10.0); t_b.join(timeout=10.0)
            assert len(race_results) == 2
            assert sorted(x['msg_type'] for x in race_results) in (
                ['DispatchStatus', 'ExecutionReceipt'],
                ['ExecutionReceipt', 'ExecutionReceipt'],
            )
            r04 = iss_main.send_and_reconcile(g04['slot_key'], port=exec1.port)
            assert r04['outcome'] == 'VERIFIED_SUCCESS'
            scenario_evidence['s04_simultaneous_duplicate_race'] = {
                'passed': True,
                'slot_key': g04['slot_key'],
                'racer_responses': sorted(race_results, key=lambda x: x['tag']),
                'final_outcome': r04['outcome'],
            }

            # Scenario 5: Lost request before executor persistence
            g05 = iss_main.persist_grant(wasm_name='add', input_bytes=add_input, epoch=1, nonce=n05, fuel_limit=100_000, execution_timeout_ms=3000)
            r05 = iss_main.send_and_reconcile(g05['slot_key'], port=exec1.port)
            assert r05['outcome'] == 'VERIFIED_SUCCESS' and r05['attempt_count'] == 2
            scenario_evidence['s05_lost_request_before_persist'] = {
                'passed': True,
                'slot_key': g05['slot_key'],
                'attempt_count': r05['attempt_count'],
                'outcome': r05['outcome'],
            }

            # Scenario 6: Issuer SIGKILL (-9) after durable DISPATCH_PERSISTED & transmit (real OS child processes)
            marker6 = work / 's06-sent.json'
            iss6_proc = subprocess.Popen(
                [
                    sys.executable, str(HERE / 'issuer_node.py'), 'dispatch',
                    '--allowlist', allowlist_path,
                    '--cert', pki['issuer']['cert'],
                    '--key', pki['issuer']['key'],
                    '--ca', ca_bundle,
                    '--keydir', issuer_keydir,
                    '--state-dir', str(iss_s6_dir),
                    '--port', str(exec1.port),
                    '--wasm', 'add',
                    '--input-hex', add_input.hex(),
                    '--epoch', '1',
                    '--nonce', n06,
                    '--fuel', '100000',
                    '--timeout-ms', '3000',
                    '--hold-after-send-marker', str(marker6),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            m6 = json.loads(wait_file(marker6, timeout_s=10.0))
            os.kill(iss6_proc.pid, signal.SIGKILL)
            rc6 = iss6_proc.wait(timeout=5.0)
            assert rc6 == -signal.SIGKILL
            # Ensure executor finishes n06 in background before fresh resume queries it.
            s6_slot = m6['slot_key']
            exec_done_deadline = time.monotonic() + 5.0
            while time.monotonic() < exec_done_deadline:
                c_tmp = open_wal_db(exec_state / 'executor.db')
                erow = c_tmp.execute('SELECT state FROM dispatches WHERE slot_key = ?;', (s6_slot,)).fetchone()
                c_tmp.close()
                if erow and erow['state'] == 'VERIFIED_SUCCESS':
                    break
                time.sleep(0.02)
            # Confirm crashed issuer DB remained in DISPATCH_PENDING_OUTCOME prior to resume.
            c_i6 = open_wal_db(iss_s6_dir / 'issuer.db')
            pre_resume = c_i6.execute('SELECT state, nonce, attempt_count FROM dispatches WHERE slot_key = ?;', (s6_slot,)).fetchone()
            c_i6.close()
            assert pre_resume['state'] == 'DISPATCH_PENDING_OUTCOME' and pre_resume['nonce'] == n06

            resumed6 = json.loads(
                subprocess.check_output(
                    [
                        sys.executable, str(HERE / 'issuer_node.py'), 'resume',
                        '--allowlist', allowlist_path,
                        '--cert', pki['issuer']['cert'],
                        '--key', pki['issuer']['key'],
                        '--ca', ca_bundle,
                        '--keydir', issuer_keydir,
                        '--state-dir', str(iss_s6_dir),
                        '--port', str(exec1.port),
                    ],
                    timeout=15.0,
                )
            )
            assert len(resumed6) == 1 and resumed6[0]['outcome'] == 'VERIFIED_SUCCESS'
            assert resumed6[0]['nonce'] == n06 and resumed6[0]['attempt_count'] == 2
            assert resumed6[0]['retry_nonces'] == [n06, n06]
            scenario_evidence['s06_issuer_sigkill_recovery'] = {
                'passed': True,
                'sigkill_return_code': rc6,
                'slot_key': s6_slot,
                'pre_resume_state': pre_resume['state'],
                'post_resume_outcome': resumed6[0]['outcome'],
                'attempt_count': resumed6[0]['attempt_count'],
                'nonce_preserved': True,
            }

            # Scenario 9: Idempotency-slot payload collision (validly signed different payload, same nonce n01a)
            mut_input = struct.pack('<II', 99, 1)
            _, mut_req_bytes, mut_req_dig = build_canonical_request('add', mut_input, fuel_limit=100_000, execution_timeout_ms=3000)
            mut_idem = idempotency_key_hex(ISSUER_NODE_ID, EXECUTOR_NODE_ID, mut_req_dig, 1, n01a)
            mut_payload = {
                'canonical_request_bytes': mut_req_bytes,
                'canonical_request_digest': mut_req_dig,
                'epoch': 1,
                'idempotency_key': mut_idem,
                'input_bytes': mut_input,
                'msg_type': 'DispatchGrant',
                'nonce': n01a,
                'profile_id': PROFILE_AILEE_COSE,
                'protocol_version': PROTOCOL_VERSION_42B,
                'receiver_node_id': EXECUTOR_NODE_ID,
                'sender_node_id': ISSUER_NODE_ID,
                'sender_tls_spki_sha256': allowlist['peers'][ISSUER_NODE_ID]['tls_spki_sha256'],
                'slot_key': g01a['slot_key'],
            }
            mut_cbor = encode_cbor(mut_payload)
            mut_pair = sign_ailee_cose(issuer_keydir, mut_cbor, 1, 'ailee-42b-dispatch-v1')
            mut_frame = frame_encode(encode_cbor(make_outer_frame('DispatchGrant', mut_cbor, PROFILE_AILEE_COSE, {'kind': 'cose_pair_v1', 'pair': mut_pair})))
            s9_rx_frame, s9_outer, s9_pay, s9_sig_ok = send_signed_grant_once(
                allowlist=allowlist,
                sender_node_id=ISSUER_NODE_ID,
                cert_file=pki['issuer']['cert'],
                key_file=pki['issuer']['key'],
                ca_file=ca_bundle,
                keydir=issuer_keydir,
                port=exec1.port,
                epoch=1,
                grant_frame_bytes=mut_frame,
                hello_label='s09-conflict',
            )
            assert s9_outer['msg_type'] == 'WireReject' and s9_pay['error_code'] == 'IDEMPOTENCY_CONFLICT'
            assert s9_sig_ok and not s9_pay['authority_granted']
            assert set(s9_pay) == {
                'authority_granted', 'detail', 'epoch', 'error_code', 'idempotency_key',
                'msg_type', 'nonce', 'pre_auth', 'profile_id', 'protocol_version',
                'receiver_node_id', 'sender_node_id', 'sender_tls_spki_sha256', 'slot_key',
            }, 'slot collision reject leaked receipt or carried unrecognized fields'
            adversarial_frames.append({'kind': 's09_conflict_reject', 'tx_hex': mut_frame.hex(), 'rx_hex': s9_rx_frame.hex()})
            scenario_evidence['s09_idempotency_slot_collision'] = {
                'passed': True,
                'slot_key': g01a['slot_key'],
                'error_code': s9_pay['error_code'],
                'reject_sig_valid': s9_sig_ok,
                'leaked_original_receipt': False,
            }

            # Scenario 10: Unauthorized retrieval & non-allowlisted cert rejections
            # 10a-1: Untrusted CA cert (rogue) rejected at TLS handshake
            before_m = exec1.metrics()
            ctx_rogue = build_tls_context(server=False, cert_file=pki['rogue']['cert'], key_file=pki['rogue']['key'], ca_file=ca_bundle)
            rs = socket.create_connection(('127.0.0.1', exec1.port), timeout=2.0)
            ts = ctx_rogue.wrap_socket(rs, server_hostname='localhost', do_handshake_on_connect=False)
            tls_rogue_rejected = False
            try:
                ts.do_handshake()
                read_wire_frame(ts)
            except (ssl.SSLError, OSError, EOFError):
                tls_rogue_rejected = True
            finally:
                ts.close()
            assert tls_rogue_rejected

            # 10a-2: CA-signed unlisted cert rejected at allowlist pin
            ctx_unlisted = build_tls_context(server=False, cert_file=pki['unlisted']['cert'], key_file=pki['unlisted']['key'], ca_file=ca_bundle)
            rs2 = socket.create_connection(('127.0.0.1', exec1.port), timeout=2.0)
            ts2 = ctx_unlisted.wrap_socket(rs2, server_hostname='localhost', do_handshake_on_connect=False)
            allowlist_rejected = False
            try:
                ts2.do_handshake()
                read_wire_frame(ts2)
            except (EOFError, OSError, ssl.SSLError):
                allowlist_rejected = True
            finally:
                ts2.close()
            time.sleep(0.05)
            after_m = exec1.metrics()
            assert after_m['tls_handshake_rejections'] > before_m['tls_handshake_rejections']
            assert after_m['allowlist_rejections'] > before_m['allowlist_rejections']

            # 10b: Allowlisted secondary peer-b attempts signed StatusQuery for g01a -> UNAUTHORIZED_REQUESTER
            s10b = send_status_query_direct(
                allowlist=allowlist,
                sender_node_id=PEER_OBSERVER_NODE_ID,
                cert_file=peer_b['cert'],
                key_file=peer_b['key'],
                ca_file=ca_bundle,
                keydir=peer_b['keydir'],
                port=exec1.port,
                epoch=1,
                slot_key=g01a['slot_key'],
                idempotency_key=g01a['idempotency_key'],
                grant_pair_digest=g01a['ailee_grant_pair_digest'],
                grant_nonce=n01a,
                query_nonce=deterministic_nonce(campaign_mode, '10b-sq'),
            )
            assert s10b['msg_type'] == 'WireReject' and s10b['payload']['error_code'] == 'UNAUTHORIZED_REQUESTER' and s10b['sig_valid']
            adversarial_frames.append({'kind': 's10b_unauth_reject', 'tx_hex': s10b['tx_frame_hex'], 'rx_hex': s10b['rx_frame_hex']})
            scenario_evidence['s10_unauthorized_retrieval_and_impersonation'] = {
                'passed': True,
                'rogue_tls_rejected': tls_rogue_rejected,
                'unlisted_allowlist_rejected': allowlist_rejected,
                'peer_b_error_code': s10b['payload']['error_code'],
                'peer_b_reject_sig_valid': s10b['sig_valid'],
            }

            # Scenario 11a: Stripped ML-DSA-65 signature + wrong FIPS-204 context rejected before DB mutation
            n11_bad = deterministic_nonce(campaign_mode, '11bad')
            bad_req_obj, bad_req_bytes, bad_req_dig = build_canonical_request('add', add_input, fuel_limit=100_000, execution_timeout_ms=3000)
            bad_slot = slot_key_hex(ISSUER_NODE_ID, EXECUTOR_NODE_ID, 1, n11_bad)
            bad_idem = idempotency_key_hex(ISSUER_NODE_ID, EXECUTOR_NODE_ID, bad_req_dig, 1, n11_bad)
            bad_pay = {
                'canonical_request_bytes': bad_req_bytes,
                'canonical_request_digest': bad_req_dig,
                'epoch': 1,
                'idempotency_key': bad_idem,
                'input_bytes': add_input,
                'msg_type': 'DispatchGrant',
                'nonce': n11_bad,
                'profile_id': PROFILE_AILEE_COSE,
                'protocol_version': PROTOCOL_VERSION_42B,
                'receiver_node_id': EXECUTOR_NODE_ID,
                'sender_node_id': ISSUER_NODE_ID,
                'sender_tls_spki_sha256': allowlist['peers'][ISSUER_NODE_ID]['tls_spki_sha256'],
                'slot_key': bad_slot,
            }
            bad_cbor = encode_cbor(bad_pay)
            good_pair = sign_ailee_cose(issuer_keydir, bad_cbor, 1, 'ailee-42b-dispatch-v1')
            stripped_frame = frame_encode(encode_cbor(make_outer_frame('DispatchGrant', bad_cbor, PROFILE_AILEE_COSE, {'kind': 'cose_pair_v1', 'pair': [good_pair[0], b'']})))
            _, s11_strip_outer, s11_strip_pay, _ = send_signed_grant_once(
                allowlist=allowlist,
                sender_node_id=ISSUER_NODE_ID,
                cert_file=pki['issuer']['cert'],
                key_file=pki['issuer']['key'],
                ca_file=ca_bundle,
                keydir=issuer_keydir,
                port=exec1.port,
                epoch=1,
                grant_frame_bytes=stripped_frame,
                hello_label='s11-stripped',
            )
            assert s11_strip_outer['msg_type'] == 'WireReject' and s11_strip_pay['error_code'] == 'ERR_HYBRID_PAIR_INCOMPLETE'
            wrong_ctx_pair = sign_ailee_cose(issuer_keydir, bad_cbor, 1, 'ailee-42b-dispatch-v1', wrong_context=b'ambient-vcp-v4-hybrid-auth')
            wctx_frame = frame_encode(encode_cbor(make_outer_frame('DispatchGrant', bad_cbor, PROFILE_AILEE_COSE, {'kind': 'cose_pair_v1', 'pair': wrong_ctx_pair})))
            _, s11_wctx_outer, s11_wctx_pay, _ = send_signed_grant_once(
                allowlist=allowlist,
                sender_node_id=ISSUER_NODE_ID,
                cert_file=pki['issuer']['cert'],
                key_file=pki['issuer']['key'],
                ca_file=ca_bundle,
                keydir=issuer_keydir,
                port=exec1.port,
                epoch=1,
                grant_frame_bytes=wctx_frame,
                hello_label='s11-wrongctx',
            )
            assert s11_wctx_outer['msg_type'] == 'WireReject' and s11_wctx_pay['error_code'] == 'ERR_SIGNATURE_INVALID'
            # Capture exact g01a payload signed under wrong FIPS-204 context for standalone auditor negative & mutation control.
            g01a_row_raw = iss_main.conn.execute('SELECT grant_payload_cbor FROM dispatches WHERE slot_key = ?;', (g01a['slot_key'],)).fetchone()
            g01a_wctx_pair = sign_ailee_cose(
                issuer_keydir,
                bytes(g01a_row_raw['grant_payload_cbor']),
                1,
                'ailee-42b-dispatch-v1',
                wrong_context=b'ambient-vcp-v4-hybrid-auth',
            )
            adversarial_frames.append({
                'kind': 's11_stripped_mldsa65',
                'tx_hex': stripped_frame.hex(),
            })
            adversarial_frames.append({
                'kind': 's11_wrong_fips204_ctx',
                'tx_hex': wctx_frame.hex(),
                'slot_key': g01a['slot_key'],
                'g01a_wrong_ctx_pq_cose_hex': g01a_wctx_pair[1].hex(),
            })

            # Scenario 12: Return-path receipt splice -> [True, True, True, False] 4-axis fail-closed rejection
            g12b = iss_main.persist_grant(wasm_name='add', input_bytes=add_input, epoch=1, nonce=n12_b, fuel_limit=100_000, execution_timeout_ms=3000)
            r12b = iss_main.send_and_reconcile(g12b['slot_key'], port=exec1.port)
            assert r12b['rejected'] and r12b['error_code'] == 'ERR_FOUR_AXIS_REJECTED'
            assert r12b['axes']['verdict_vector'] == [True, True, True, False]
            assert not r12b['promotion_allowed']
            # Also save spliced raw pair (Grant 12b grant + Grant 01a receipt) directly from wire_transcript for offline audit.
            s12_tx_row = iss_main.conn.execute('SELECT grant_frame_bytes, slot_key FROM dispatches WHERE slot_key = ?;', (g12b['slot_key'],)).fetchone()
            s01a_rx_row = iss_main.conn.execute('SELECT receipt_frame_bytes FROM dispatches WHERE slot_key = ?;', (g01a['slot_key'],)).fetchone()
            adversarial_frames.append({
                'kind': 's12_spliced_pair',
                'grant_frame_hex': bytes(s12_tx_row['grant_frame_bytes']).hex(),
                'spliced_receipt_frame_hex': bytes(s01a_rx_row['receipt_frame_bytes']).hex(),
                'expected_axes': [True, True, True, False],
            })
            scenario_evidence['s12_return_path_receipt_splice'] = {
                'passed': True,
                'target_slot_key': g12b['slot_key'],
                'spliced_source_slot_key': g01a['slot_key'],
                'verdict_vector': r12b['axes']['verdict_vector'],
                'promotion_allowed': r12b['promotion_allowed'],
            }
        finally:
            exec1.stop()

        # --- Phase B1: Scenario 7 Executor SIGKILL (-9) during active WASM spin -> TERMINAL_HOLD + fresh liveness ---
        iss_main.close()
        fault_cfg_b = work / 'fault-cfg-b.json'
        fault_cfg_b.write_bytes(raw_json({'armed_marker_dir': str(armed_dir)}))
        exec2 = ExecutorProc(
            allowlist_path=allowlist_path,
            cert_file=pki['executor']['cert'],
            key_file=pki['executor']['key'],
            ca_file=ca_bundle,
            state_dir=exec_state,
            min_epoch=1,
            fault_config_path=fault_cfg_b,
        )
        try:
            iss7_proc = subprocess.Popen(
                [
                    sys.executable, str(HERE / 'issuer_node.py'), 'dispatch',
                    '--allowlist', allowlist_path,
                    '--cert', pki['issuer']['cert'],
                    '--key', pki['issuer']['key'],
                    '--ca', ca_bundle,
                    '--keydir', issuer_keydir,
                    '--state-dir', str(iss_main_dir),
                    '--port', str(exec2.port),
                    '--wasm', 'spin',
                    '--input-hex', '',
                    '--epoch', '1',
                    '--nonce', n07_hold,
                    '--fuel', '500000000',
                    '--timeout-ms', '8000',
                    '--single-attempt',
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            armed7 = json.loads(wait_file(armed_dir / f'armed-{n07_hold}.json', timeout_s=10.0))
            worker7_ident = armed7['identity']
            assert supervisor.group_gone(armed7['pgid']) is False
            os.kill(exec2.pid, signal.SIGKILL)
            rc_exec2 = exec2.p.wait(timeout=5.0)
            assert rc_exec2 == -signal.SIGKILL
            assert supervisor.wait_gone(worker7_ident, seconds=3.0)
            iss7_out, _ = iss7_proc.communicate(timeout=10.0)
            assert iss7_proc.returncode == 0
            s7_pre = json.loads(iss7_out)
            assert s7_pre['state'] == 'DISPATCH_PENDING_OUTCOME'
        finally:
            exec2.stop()

        # Restart executor -> startup recovery probes worker -> CONFIRMED_GONE -> TERMINAL_HOLD
        exec3 = ExecutorProc(
            allowlist_path=allowlist_path,
            cert_file=pki['executor']['cert'],
            key_file=pki['executor']['key'],
            ca_file=ca_bundle,
            state_dir=exec_state,
            min_epoch=1,
        )
        iss_main = mk_issuer(iss_main_dir)
        try:
            res7 = iss_main.send_and_reconcile(armed7['slot_key'], port=exec3.port)
            assert res7['outcome'] == 'TERMINAL_HOLD' and not res7['promotion_allowed']
            # Fresh grant recovers liveness cleanly after recovery while prior HOLD stays immutable
            g07f = iss_main.persist_grant(wasm_name='add', input_bytes=add_input, epoch=1, nonce=n07_fresh, fuel_limit=100_000, execution_timeout_ms=3000)
            r07f = iss_main.send_and_reconcile(g07f['slot_key'], port=exec3.port)
            assert r07f['outcome'] == 'VERIFIED_SUCCESS' and r07f['output_digest'] == r01a['output_digest']
            hold_row = iss_main.get_dispatch(armed7['slot_key'])
            assert hold_row['outcome'] == 'TERMINAL_HOLD' and not hold_row['promotion_allowed']
            scenario_evidence['s07_executor_sigkill_hold_finality'] = {
                'passed': True,
                'exec_sigkill_return_code': rc_exec2,
                'hold_slot_key': armed7['slot_key'],
                'hold_outcome': hold_row['outcome'],
                'hold_promotion_allowed': hold_row['promotion_allowed'],
                'fresh_slot_key': g07f['slot_key'],
                'fresh_outcome': r07f['outcome'],
            }
        finally:
            exec3.stop()

        # --- Phase B2: Scenario 8 Persistent outage -> DISPATCH_UNKNOWN_HOLD ---
        fault_cfg_s8 = work / 'fault-cfg-s8.json'
        fault_cfg_s8.write_bytes(raw_json({'timeout_all_frames': True}))
        exec4 = ExecutorProc(
            allowlist_path=allowlist_path,
            cert_file=pki['executor']['cert'],
            key_file=pki['executor']['key'],
            ca_file=ca_bundle,
            state_dir=exec_state,
            min_epoch=1,
            fault_config_path=fault_cfg_s8,
        )
        try:
            g08 = iss_main.persist_grant(wasm_name='add', input_bytes=add_input, epoch=1, nonce=n08, fuel_limit=100_000, execution_timeout_ms=3000, deadline_budget_ms=180)
            r08 = iss_main.send_and_reconcile(g08['slot_key'], port=exec4.port, retry_sleep_s=0.05, max_attempts=20)
            assert r08['outcome'] == 'TERMINAL_HOLD' and r08['reason'] == 'DISPATCH_UNKNOWN_HOLD'
            assert not r08['promotion_allowed']
            scenario_evidence['s08_persistent_outage_unknown_hold'] = {
                'passed': True,
                'slot_key': g08['slot_key'],
                'outcome': r08['outcome'],
                'reason': r08['reason'],
                'promotion_allowed': r08['promotion_allowed'],
            }
        finally:
            exec4.stop()

        # --- Phase B3: Scenario 11b/c Stale epoch (< min_epoch=2) & retired epoch-1 key rejected ---
        exec5 = ExecutorProc(
            allowlist_path=allowlist_path,
            cert_file=pki['executor']['cert'],
            key_file=pki['executor']['key'],
            ca_file=ca_bundle,
            state_dir=exec_state,
            min_epoch=2,
        )
        try:
            before_m5 = exec5.metrics()
            # Send stale epoch=1 DispatchGrant inside authenticated epoch=2 mTLS session
            n11_stale = deterministic_nonce(campaign_mode, '11stale')
            _, s_req_bytes, s_req_dig = build_canonical_request('add', add_input, fuel_limit=100_000, execution_timeout_ms=3000)
            stale_pay = {
                'canonical_request_bytes': s_req_bytes,
                'canonical_request_digest': s_req_dig,
                'epoch': 1,
                'idempotency_key': idempotency_key_hex(ISSUER_NODE_ID, EXECUTOR_NODE_ID, s_req_dig, 1, n11_stale),
                'input_bytes': add_input,
                'msg_type': 'DispatchGrant',
                'nonce': n11_stale,
                'profile_id': PROFILE_AILEE_COSE,
                'protocol_version': PROTOCOL_VERSION_42B,
                'receiver_node_id': EXECUTOR_NODE_ID,
                'sender_node_id': ISSUER_NODE_ID,
                'sender_tls_spki_sha256': allowlist['peers'][ISSUER_NODE_ID]['tls_spki_sha256'],
                'slot_key': slot_key_hex(ISSUER_NODE_ID, EXECUTOR_NODE_ID, 1, n11_stale),
            }
            stale_cbor = encode_cbor(stale_pay)
            stale_pair = sign_ailee_cose(issuer_keydir, stale_cbor, 1, 'ailee-42b-dispatch-v1')
            stale_frame = frame_encode(encode_cbor(make_outer_frame('DispatchGrant', stale_cbor, PROFILE_AILEE_COSE, {'kind': 'cose_pair_v1', 'pair': stale_pair})))
            _, s11_stale_outer, s11_stale_pay, _ = send_signed_grant_once(
                allowlist=allowlist,
                sender_node_id=ISSUER_NODE_ID,
                cert_file=pki['issuer']['cert'],
                key_file=pki['issuer']['key'],
                ca_file=ca_bundle,
                keydir=issuer_keydir,
                port=exec5.port,
                epoch=2,
                grant_frame_bytes=stale_frame,
                hello_label='s11-stale-ep1',
            )
            assert s11_stale_outer['msg_type'] == 'WireReject' and s11_stale_pay['error_code'] == 'ERR_STALE_EPOCH'

            # Send epoch=2 DispatchGrant signed by retired epoch-1 key
            n11_ret = deterministic_nonce(campaign_mode, '11ret')
            ret_pay = {
                'canonical_request_bytes': s_req_bytes,
                'canonical_request_digest': s_req_dig,
                'epoch': 2,
                'idempotency_key': idempotency_key_hex(ISSUER_NODE_ID, EXECUTOR_NODE_ID, s_req_dig, 2, n11_ret),
                'input_bytes': add_input,
                'msg_type': 'DispatchGrant',
                'nonce': n11_ret,
                'profile_id': PROFILE_AILEE_COSE,
                'protocol_version': PROTOCOL_VERSION_42B,
                'receiver_node_id': EXECUTOR_NODE_ID,
                'sender_node_id': ISSUER_NODE_ID,
                'sender_tls_spki_sha256': allowlist['peers'][ISSUER_NODE_ID]['tls_spki_sha256'],
                'slot_key': slot_key_hex(ISSUER_NODE_ID, EXECUTOR_NODE_ID, 2, n11_ret),
            }
            ret_cbor = encode_cbor(ret_pay)
            ret_pair = sign_ailee_cose(retired_key['keydir'], ret_cbor, 2, 'ailee-42b-dispatch-v1')
            ret_frame = frame_encode(encode_cbor(make_outer_frame('DispatchGrant', ret_cbor, PROFILE_AILEE_COSE, {'kind': 'cose_pair_v1', 'pair': ret_pair})))
            _, s11_ret_outer, s11_ret_pay, _ = send_signed_grant_once(
                allowlist=allowlist,
                sender_node_id=ISSUER_NODE_ID,
                cert_file=pki['issuer']['cert'],
                key_file=pki['issuer']['key'],
                ca_file=ca_bundle,
                keydir=issuer_keydir,
                port=exec5.port,
                epoch=2,
                grant_frame_bytes=ret_frame,
                hello_label='s11-retired-key',
            )
            assert s11_ret_outer['msg_type'] == 'WireReject' and s11_ret_pay['error_code'] == 'ERR_SIGNATURE_INVALID'
            after_m5 = exec5.metrics()
            assert after_m5['stale_epoch_rejections'] > before_m5['stale_epoch_rejections']
            assert after_m5['crypto_rejections'] > before_m5['crypto_rejections']
            scenario_evidence['s11_stale_epoch_and_retired_key'] = {
                'passed': True,
                'stripped_pq_error': s11_strip_pay['error_code'],
                'wrong_ctx_error': s11_wctx_pay['error_code'],
                'stale_epoch_error': s11_stale_pay['error_code'],
                'retired_key_error': s11_ret_pay['error_code'],
            }
        finally:
            exec5.stop()

        # Snapshot pre-Scenario-13 terminal & slot state for immutability comparison
        pre_s13_slots = snapshot_terminal_slots(exec_state / 'executor.db')

        # --- Phase C: Scenario 13 Crash Containment (matching orphan + corrupt journal -> QUARANTINED) ---
        # 13a: Live matching orphan PID in cloned state_dir -> refused to kill PID, enters quarantine, rejects new grants
        state_13a = work / 'exec-state-13a'
        shutil.copytree(exec_state, state_13a)
        orphan = subprocess.Popen(
            [sys.executable, '-c', 'import time; time.sleep(20)'],
            start_new_session=True,
        )
        try:
            orphan_ident = supervisor.identity(orphan.pid)
            n13_orphan = deterministic_nonce(campaign_mode, '13orphan')
            _, req13_bytes, req13_dig = build_canonical_request('add', add_input, fuel_limit=100_000, execution_timeout_ms=3000)
            s13_slot = slot_key_hex(ISSUER_NODE_ID, EXECUTOR_NODE_ID, 2, n13_orphan)
            s13_idem = idempotency_key_hex(ISSUER_NODE_ID, EXECUTOR_NODE_ID, req13_dig, 2, n13_orphan)
            c13a = open_wal_db(state_13a / 'executor.db')
            c13a.execute('BEGIN IMMEDIATE;')
            c13a.execute(
                """
                INSERT INTO dispatches (
                    slot_key, idempotency_key, issuer_node_id, executor_node_id,
                    epoch, nonce, canonical_request_digest, ailee_grant_pair_digest,
                    canonical_request_bytes, input_bytes, grant_frame_sha256,
                    state, spawn_count, worker_identity_json, updated_seq
                ) VALUES (?, ?, ?, ?, 2, ?, ?, ?, ?, ?, ?, 'EXECUTING', 1, ?, 9999);
                """,
                (
                    s13_slot, s13_idem, ISSUER_NODE_ID, EXECUTOR_NODE_ID,
                    n13_orphan, req13_dig, 'a' * 64,
                    req13_bytes, add_input, 'b' * 64,
                    json.dumps(orphan_ident, sort_keys=True),
                ),
            )
            c13a.execute('COMMIT;')
            c13a.close()

            exec_13a = ExecutorProc(
                allowlist_path=allowlist_path,
                cert_file=pki['executor']['cert'],
                key_file=pki['executor']['key'],
                ca_file=ca_bundle,
                state_dir=state_13a,
                min_epoch=2,
            )
            try:
                assert exec_13a.quarantined and exec_13a.quarantine_reason == 'orphan_worker_MATCHING_PROCESS'
                # Verify live orphan PID was NOT killed/signaled by executor
                assert supervisor.probe(orphan_ident) == 'MATCHING_PROCESS'
                # Verify new dispatches rejected under EXECUTOR_QUARANTINED
                n13_new = deterministic_nonce(campaign_mode, '13new')
                q_pay = {
                    'canonical_request_bytes': req13_bytes,
                    'canonical_request_digest': req13_dig,
                    'epoch': 2,
                    'idempotency_key': idempotency_key_hex(ISSUER_NODE_ID, EXECUTOR_NODE_ID, req13_dig, 2, n13_new),
                    'input_bytes': add_input,
                    'msg_type': 'DispatchGrant',
                    'nonce': n13_new,
                    'profile_id': PROFILE_AILEE_COSE,
                    'protocol_version': PROTOCOL_VERSION_42B,
                    'receiver_node_id': EXECUTOR_NODE_ID,
                    'sender_node_id': ISSUER_NODE_ID,
                    'sender_tls_spki_sha256': allowlist['peers'][ISSUER_NODE_ID]['tls_spki_sha256'],
                    'slot_key': slot_key_hex(ISSUER_NODE_ID, EXECUTOR_NODE_ID, 2, n13_new),
                }
                q_cbor = encode_cbor(q_pay)
                q_pair = sign_ailee_cose(issuer_keydir, q_cbor, 2, 'ailee-42b-dispatch-v1')
                q_frame = frame_encode(encode_cbor(make_outer_frame('DispatchGrant', q_cbor, PROFILE_AILEE_COSE, {'kind': 'cose_pair_v1', 'pair': q_pair})))
                _, q_outer, q_rx_pay, q_sig = send_signed_grant_once(
                    allowlist=allowlist,
                    sender_node_id=ISSUER_NODE_ID,
                    cert_file=pki['issuer']['cert'],
                    key_file=pki['issuer']['key'],
                    ca_file=ca_bundle,
                    keydir=issuer_keydir,
                    port=exec_13a.port,
                    epoch=2,
                    grant_frame_bytes=q_frame,
                    hello_label='s13a-quarantine',
                )
                assert q_outer['msg_type'] == 'WireReject' and q_rx_pay['error_code'] == 'EXECUTOR_QUARANTINED' and q_sig
                post_13a_slots = snapshot_terminal_slots(state_13a / 'executor.db')
                assert all(post_13a_slots[k] == v for k, v in pre_s13_slots.items())
            finally:
                exec_13a.stop()
        finally:
            if orphan.poll() is None:
                orphan.kill()
                orphan.wait(timeout=3.0)

        # 13b: Corrupt journal frame on cloned state_dir -> QUARANTINED + historical records preserved
        state_13b = work / 'exec-state-13b'
        shutil.copytree(exec_state, state_13b)
        with open(state_13b / 'executor_journal.jsonl', 'ab') as jf:
            jf.write(b'{"corrupt_partial_frame": \n')
        exec_13b = ExecutorProc(
            allowlist_path=allowlist_path,
            cert_file=pki['executor']['cert'],
            key_file=pki['executor']['key'],
            ca_file=ca_bundle,
            state_dir=state_13b,
            min_epoch=2,
        )
        try:
            assert exec_13b.quarantined and exec_13b.quarantine_reason.startswith('corrupt_journal_')
            _, q2_outer, q2_rx_pay, q2_sig = send_signed_grant_once(
                allowlist=allowlist,
                sender_node_id=ISSUER_NODE_ID,
                cert_file=pki['issuer']['cert'],
                key_file=pki['issuer']['key'],
                ca_file=ca_bundle,
                keydir=issuer_keydir,
                port=exec_13b.port,
                epoch=2,
                grant_frame_bytes=q_frame,
                hello_label='s13b-quarantine',
            )
            assert q2_outer['msg_type'] == 'WireReject' and q2_rx_pay['error_code'] == 'EXECUTOR_QUARANTINED' and q2_sig
            post_13b_slots = snapshot_terminal_slots(state_13b / 'executor.db')
            assert post_13b_slots == pre_s13_slots
            scenario_evidence['s13_crash_containment_and_corrupt_journal'] = {
                'passed': True,
                'live_orphan_quarantined': True,
                'live_orphan_untouched': True,
                'live_orphan_preserved_slots': len(pre_s13_slots),
                'corrupt_journal_quarantined': True,
                'corrupt_journal_reason': exec_13b.quarantine_reason,
                'corrupt_journal_preserved_slots': len(pre_s13_slots),
            }
        finally:
            exec_13b.stop()

        # --- Build Portable Verification Archive & Context ---
        iss_main_rows = export_issuer_db(iss_main_dir / 'issuer.db', 'iss_main')
        iss_s6_rows = export_issuer_db(iss_s6_dir / 'issuer.db', 'iss_s6_crash')
        exec_rows, exec_anomalies, exec_meta = export_executor_db(exec_state)
        iss_main.close()

        # Keep clean portable context (strip local temp directory paths).
        context_obj = {
            'schema': 'ailee-42b-context-v1',
            'campaign': campaign_mode,
            'protocol_version': PROTOCOL_VERSION_42B,
            'allowlist': copy.deepcopy(allowlist),
            'retired_issuer': {k: v for k, v in retired_key.items() if k != 'keydir'},
        }
        report_obj = {
            'schema': 'ailee-42b-qualification-v1',
            'scope': 'SINGLE_EXECUTOR_DURABLE_AT_MOST_ONCE_LOOPBACK_MTLS13_ONLY',
            'campaign': campaign_mode,
            'protocol_version': PROTOCOL_VERSION_42B,
            'non_claims': NON_CLAIMS,
            'pinned_sources': pins,
            'transport_policy': transport_policy,
            'executor_meta': exec_meta,
            'executor_dispatches': exec_rows,
            'executor_journal': read_jsonl(exec_state / 'executor_journal.jsonl'),
            'worker_invocations': read_jsonl(exec_state / 'worker_invocations.jsonl'),
            'executor_anomalies': exec_anomalies,
            'issuer_dispatches': iss_main_rows + iss_s6_rows,
            'issuer_continuity_main': read_jsonl(iss_main_dir / 'issuer_continuity.jsonl'),
            'issuer_continuity_crash': read_jsonl(iss_s6_dir / 'issuer_continuity.jsonl'),
            'wire_transcript_main': read_jsonl(iss_main_dir / 'wire_transcript.jsonl'),
            'wire_transcript_crash': read_jsonl(iss_s6_dir / 'wire_transcript.jsonl'),
            'adversarial_frames': adversarial_frames,
            'scenario_evidence': scenario_evidence,
        }

        ctx_path = work / 'context.json'
        rep_path = work / 'archive.json'
        ctx_path.write_bytes(raw_json(context_obj))
        rep_path.write_bytes(raw_json(report_obj))

        aud = subprocess.run(
            [sys.executable, str(HERE / 'verify_phase42b_archive.py'), '--archive', str(rep_path), '--context', str(ctx_path), '--mutations'],
            capture_output=True,
            timeout=60,
        )
        if aud.returncode != 0:
            raise RuntimeError('independent 42B archive verifier failed:\n' + aud.stderr.decode() + '\n' + aud.stdout.decode())
        verdict = json.loads(aud.stdout)
        return report_obj, context_obj, verdict


def main() -> None:
    ap = argparse.ArgumentParser(description='Phase 42B campaign runner')
    ap.add_argument('--check', action='store_true', help='Verify deterministic replay matches independent-replay.json')
    ap.add_argument('--fresh', action='store_true', help='Run with freshly generated keys, certs, and nonces')
    args = ap.parse_args()

    mode = 'fresh' if args.fresh else 'fixture'
    report, ctx, verdict = execute(mode)

    if args.fresh:
        fixed_ctx = json.loads((HERE / 'fixture-context.json').read_bytes())
        if ctx['allowlist']['peers'][ISSUER_NODE_ID]['ed25519_pub_hex'] == fixed_ctx['allowlist']['peers'][ISSUER_NODE_ID]['ed25519_pub_hex']:
            raise AssertionError('fresh issuer Ed25519 key matched fixed fixture')
        if ctx['allowlist']['peers'][ISSUER_NODE_ID]['tls_spki_sha256'] == fixed_ctx['allowlist']['peers'][ISSUER_NODE_ID]['tls_spki_sha256']:
            raise AssertionError('fresh issuer TLS SPKI matched fixed fixture')
        sys.stdout.write(raw_json(verdict).decode())
    elif args.check:
        expected = (HERE / 'independent-replay.json').read_bytes()
        if raw_json(verdict) != expected:
            raise AssertionError('normalized 42B replay drifted from independent-replay.json')
        sys.stdout.write(raw_json(verdict).decode())
    else:
        (HERE / 'qualification.json').write_bytes(raw_json(report))
        (HERE / 'fixture-context.json').write_bytes(raw_json(ctx))
        (HERE / 'independent-replay.json').write_bytes(raw_json(verdict))
        sys.stdout.write(raw_json(verdict).decode())


if __name__ == '__main__':
    main()
