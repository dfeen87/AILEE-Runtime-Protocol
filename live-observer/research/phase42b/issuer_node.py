"""Separate allowlisted node-issuer mTLS 1.3 client with durable SQLite WAL + 4-axis verifier."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import time

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import protocol42b as _protocol42b_path_init  # noqa: E402, F401
from cbor42a import WireParseError, decode_cbor, encode_cbor, frame_encode  # noqa: E402
from protocol42b import (  # noqa: E402
    EXECUTOR_NODE_ID,
    ISSUER_NODE_ID,
    PRE_AUTH_TIMEOUT_S,
    PROFILE_AILEE_COSE,
    PROFILE_VCP_NATIVE,
    PROTOCOL_VERSION_42B,
    TERMINAL_OUTCOMES,
    WIRE_SCHEMA,
    append_jsonl_fsync,
    build_canonical_request,
    build_tls_context,
    cose_pair_digest_hex,
    idempotency_key_hex,
    make_outer_frame,
    open_wal_db,
    read_wire_frame,
    sha256_hex,
    sign_ailee_cose,
    slot_key_hex,
    validate_allowlist_and_raw_keys,
    verify_four_axes,
    verify_peer_cert_pin,
    verify_vcp_bundle,
)
import supervisor  # noqa: E402


class IssuerClient:
    """Durable crash-recoverable dispatch client enforcing 4-axis verification & HOLD promotion gate."""

    def __init__(
        self,
        *,
        allowlist_path: str | Path,
        cert_file: str | Path,
        key_file: str | Path,
        ca_file: str | Path,
        keydir: str | Path,
        state_dir: str | Path,
        node_id: str = ISSUER_NODE_ID,
    ) -> None:
        self.allowlist = json.loads(Path(allowlist_path).read_bytes())
        validate_allowlist_and_raw_keys({'schema': self.allowlist['schema'], 'peers': self.allowlist['peers']})
        self.node_id = node_id
        if node_id in self.allowlist['peers']:
            self.self_entry = self.allowlist['peers'][node_id]
        else:
            self.self_entry = self.allowlist['secondary_peers'][node_id]
        self.ex_entry = self.allowlist['peers'][EXECUTOR_NODE_ID]
        self.cert_file = str(cert_file)
        self.key_file = str(key_file)
        self.ca_file = str(ca_file)
        self.keydir = Path(keydir)

        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / 'issuer.db'
        self.continuity_path = self.state_dir / 'issuer_continuity.jsonl'
        self.transcript_path = self.state_dir / 'wire_transcript.jsonl'
        self.conn = open_wal_db(self.db_path)
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS dispatches (
                slot_key TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                epoch INTEGER NOT NULL,
                nonce TEXT NOT NULL,
                wasm_name TEXT NOT NULL,
                canonical_request_digest TEXT NOT NULL,
                ailee_grant_pair_digest TEXT NOT NULL,
                canonical_request_bytes BLOB NOT NULL,
                input_bytes BLOB NOT NULL,
                grant_payload_cbor BLOB NOT NULL,
                grant_pair_ed BLOB NOT NULL,
                grant_pair_pq BLOB NOT NULL,
                grant_frame_bytes BLOB NOT NULL,
                local_monotonic_deadline_ms INTEGER NOT NULL,
                state TEXT NOT NULL,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                retry_nonces_json TEXT NOT NULL,
                in_progress_observations INTEGER NOT NULL DEFAULT 0,
                outcome TEXT,
                reason TEXT,
                output_hex TEXT,
                output_digest TEXT,
                gas_used INTEGER,
                execution_time_ms INTEGER,
                promotion_allowed INTEGER NOT NULL DEFAULT 0,
                receipt_payload_cbor BLOB,
                receipt_frame_bytes BLOB,
                receipt_frame_sha256 TEXT,
                last_verdict_vector_json TEXT,
                last_error_code TEXT
            );
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS continuity_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                prev_hash TEXT NOT NULL,
                event TEXT NOT NULL,
                slot_key TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                outcome TEXT NOT NULL,
                promotion_allowed INTEGER NOT NULL,
                receipt_frame_sha256 TEXT,
                entry_hash TEXT NOT NULL
            );
            """
        )

    def _record_wire(self, *, direction: str, slot_key: str, msg_type: str, frame_bytes: bytes) -> None:
        append_jsonl_fsync(
            self.transcript_path,
            {
                'direction': direction,
                'frame_hex': frame_bytes.hex(),
                'frame_sha256': sha256_hex(frame_bytes),
                'msg_type': msg_type,
                'slot_key': slot_key,
            },
        )

    def _append_continuity_tx(
        self,
        *,
        event: str,
        slot_key: str,
        idempotency_key: str,
        outcome: str,
        promotion_allowed: bool,
        receipt_frame_sha256: str | None,
    ) -> dict:
        row = self.conn.execute('SELECT seq, entry_hash FROM continuity_log ORDER BY seq DESC LIMIT 1;').fetchone()
        prev_hash = row['entry_hash'] if row else '0' * 64
        next_seq = (int(row['seq']) + 1) if row else 1
        body = {
            'seq': next_seq,
            'prev_hash': prev_hash,
            'event': event,
            'slot_key': slot_key,
            'idempotency_key': idempotency_key,
            'outcome': outcome,
            'promotion_allowed': bool(promotion_allowed),
            'receipt_frame_sha256': receipt_frame_sha256,
        }
        entry_hash = sha256_hex(json.dumps(body, sort_keys=True, separators=(',', ':')).encode())
        body['entry_hash'] = entry_hash
        self.conn.execute(
            """
            INSERT INTO continuity_log (
                prev_hash, event, slot_key, idempotency_key, outcome,
                promotion_allowed, receipt_frame_sha256, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                prev_hash,
                event,
                slot_key,
                idempotency_key,
                outcome,
                1 if promotion_allowed else 0,
                receipt_frame_sha256,
                entry_hash,
            ),
        )
        append_jsonl_fsync(self.continuity_path, body)
        return body

    def persist_grant(
        self,
        *,
        wasm_name: str,
        input_bytes: bytes,
        epoch: int,
        nonce: str,
        fuel_limit: int,
        execution_timeout_ms: int,
        deadline_budget_ms: int = 8000,
    ) -> dict:
        """Build signed DispatchGrant and durably commit DISPATCH_PERSISTED before sending any byte."""
        _, req_bytes, req_digest = build_canonical_request(
            wasm_name,
            input_bytes,
            fuel_limit=fuel_limit,
            execution_timeout_ms=execution_timeout_ms,
        )
        slot_key = slot_key_hex(self.node_id, EXECUTOR_NODE_ID, epoch, nonce)
        idem_key = idempotency_key_hex(self.node_id, EXECUTOR_NODE_ID, req_digest, epoch, nonce)
        payload = {
            'canonical_request_bytes': req_bytes,
            'canonical_request_digest': req_digest,
            'epoch': epoch,
            'idempotency_key': idem_key,
            'input_bytes': input_bytes,
            'msg_type': 'DispatchGrant',
            'nonce': nonce,
            'profile_id': PROFILE_AILEE_COSE,
            'protocol_version': PROTOCOL_VERSION_42B,
            'receiver_node_id': EXECUTOR_NODE_ID,
            'sender_node_id': self.node_id,
            'sender_tls_spki_sha256': self.self_entry['tls_spki_sha256'],
            'slot_key': slot_key,
        }
        payload_cbor = encode_cbor(payload)
        pair_bytes = sign_ailee_cose(self.keydir, payload_cbor, epoch, 'ailee-42b-dispatch-v1')
        pair_digest = cose_pair_digest_hex(pair_bytes)
        outer = make_outer_frame('DispatchGrant', payload_cbor, PROFILE_AILEE_COSE, {'kind': 'cose_pair_v1', 'pair': pair_bytes})
        frame_bytes = frame_encode(encode_cbor(outer))
        deadline_ms = int(time.monotonic() * 1000) + int(deadline_budget_ms)

        self.conn.execute('BEGIN IMMEDIATE;')
        existing = self.conn.execute('SELECT slot_key, idempotency_key FROM dispatches WHERE slot_key = ?;', (slot_key,)).fetchone()
        if existing is not None:
            self.conn.execute('ROLLBACK;')
            raise RuntimeError(f'issuer slot {slot_key} already persisted')
        self.conn.execute(
            """
            INSERT INTO dispatches (
                slot_key, idempotency_key, epoch, nonce, wasm_name,
                canonical_request_digest, ailee_grant_pair_digest,
                canonical_request_bytes, input_bytes,
                grant_payload_cbor, grant_pair_ed, grant_pair_pq, grant_frame_bytes,
                local_monotonic_deadline_ms, state, attempt_count, retry_nonces_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'DISPATCH_PERSISTED', 0, ?);
            """,
            (
                slot_key,
                idem_key,
                epoch,
                nonce,
                wasm_name,
                req_digest,
                pair_digest,
                req_bytes,
                input_bytes,
                payload_cbor,
                pair_bytes[0],
                pair_bytes[1],
                frame_bytes,
                deadline_ms,
                json.dumps([nonce]),
            ),
        )
        self.conn.execute('COMMIT;')
        supervisor.syncdir(self.state_dir)
        return {
            'slot_key': slot_key,
            'idempotency_key': idem_key,
            'canonical_request_digest': req_digest,
            'ailee_grant_pair_digest': pair_digest,
            'epoch': epoch,
            'nonce': nonce,
        }

    def _connect_and_hello(self, port: int, *, epoch: int, hello_nonce: str, slot_key: str) -> ssl.SSLSocket:
        ctx = build_tls_context(server=False, cert_file=self.cert_file, key_file=self.key_file, ca_file=self.ca_file)
        raw_sock = socket.create_connection(('127.0.0.1', port), timeout=PRE_AUTH_TIMEOUT_S)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname='localhost', do_handshake_on_connect=False)
        tls_sock.do_handshake()
        verify_peer_cert_pin(
            tls_sock,
            {'schema': self.allowlist['schema'], 'peers': self.allowlist['peers']},
            expected_node_id=EXECUTOR_NODE_ID,
        )

        hello_payload = {
            'announced_epoch': epoch,
            'epoch': epoch,
            'msg_type': 'NodeHello',
            'nonce': hello_nonce,
            'profile_id': PROFILE_AILEE_COSE,
            'protocol_version': PROTOCOL_VERSION_42B,
            'receiver_node_id': EXECUTOR_NODE_ID,
            'sender_ed25519_pub_hex': self.self_entry['ed25519_pub_hex'],
            'sender_mldsa65_pub_sha256': sha256_hex(bytes.fromhex(self.self_entry['mldsa65_pub_hex'])),
            'sender_node_id': self.node_id,
            'sender_tls_spki_sha256': self.self_entry['tls_spki_sha256'],
        }
        hello_cbor = encode_cbor(hello_payload)
        pair_bytes = sign_ailee_cose(self.keydir, hello_cbor, epoch, 'ailee-42b-hello-v1')
        hello_frame = frame_encode(
            encode_cbor(make_outer_frame('NodeHello', hello_cbor, PROFILE_AILEE_COSE, {'kind': 'cose_pair_v1', 'pair': pair_bytes}))
        )
        tls_sock.sendall(hello_frame)
        self._record_wire(direction='tx', slot_key=slot_key, msg_type='NodeHello', frame_bytes=hello_frame)

        ack_frame, ack_outer = read_wire_frame(tls_sock)
        self._record_wire(direction='rx', slot_key=slot_key, msg_type=ack_outer.get('msg_type', '?'), frame_bytes=ack_frame)
        if ack_outer.get('msg_type') != 'NodeHelloAck':
            raise WireParseError('ERR_HELLO_ACK_EXPECTED', f"got {ack_outer.get('msg_type')}")
        ack_payload = decode_cbor(ack_outer['payload_cbor'], allow_tag18=False)
        if (
            ack_payload.get('sender_node_id') != EXECUTOR_NODE_ID
            or ack_payload.get('receiver_node_id') != self.node_id
            or ack_payload.get('sender_tls_spki_sha256') != self.ex_entry['tls_spki_sha256']
            or ack_payload.get('sender_ed25519_pub_hex') != self.ex_entry['ed25519_pub_hex']
            or not verify_vcp_bundle(ack_outer['auth']['bundle'], ack_outer['payload_cbor'], epoch)
        ):
            raise WireParseError('ERR_HELLO_ACK_AUTH_FAILED', 'NodeHelloAck verification failed')
        return tls_sock

    def _build_status_query_frame(self, row, query_nonce: str) -> bytes:
        payload = {
            'ailee_grant_pair_digest': row['ailee_grant_pair_digest'],
            'epoch': row['epoch'],
            'grant_epoch': row['epoch'],
            'grant_nonce': row['nonce'],
            'idempotency_key': row['idempotency_key'],
            'msg_type': 'StatusQuery',
            'nonce': query_nonce,
            'profile_id': PROFILE_AILEE_COSE,
            'protocol_version': PROTOCOL_VERSION_42B,
            'receiver_node_id': EXECUTOR_NODE_ID,
            'sender_node_id': self.node_id,
            'sender_tls_spki_sha256': self.self_entry['tls_spki_sha256'],
            'slot_key': row['slot_key'],
        }
        payload_cbor = encode_cbor(payload)
        pair_bytes = sign_ailee_cose(self.keydir, payload_cbor, row['epoch'], 'ailee-42b-status-query-v1')
        return frame_encode(
            encode_cbor(make_outer_frame('StatusQuery', payload_cbor, PROFILE_AILEE_COSE, {'kind': 'cose_pair_v1', 'pair': pair_bytes}))
        )

    def _commit_unknown_hold(self, slot_key: str, *, reason: str = 'DISPATCH_UNKNOWN_HOLD') -> dict:
        row = self.conn.execute('SELECT * FROM dispatches WHERE slot_key = ?;', (slot_key,)).fetchone()
        if row['state'] in TERMINAL_OUTCOMES:
            return self.get_dispatch(slot_key)
        self.conn.execute('BEGIN IMMEDIATE;')
        self.conn.execute(
            """
            UPDATE dispatches
               SET state = 'TERMINAL_HOLD',
                   outcome = 'TERMINAL_HOLD',
                   reason = ?,
                   promotion_allowed = 0,
                   last_error_code = ?
             WHERE slot_key = ? AND state NOT IN ('VERIFIED_SUCCESS', 'VERIFIED_EXECUTION_FAILURE', 'TERMINAL_HOLD');
            """,
            (reason, reason, slot_key),
        )
        cont = self._append_continuity_tx(
            event='PROMOTION_BLOCKED',
            slot_key=slot_key,
            idempotency_key=row['idempotency_key'],
            outcome='TERMINAL_HOLD',
            promotion_allowed=False,
            receipt_frame_sha256=None,
        )
        self.conn.execute('COMMIT;')
        supervisor.syncdir(self.state_dir)
        out = self.get_dispatch(slot_key)
        out['continuity_entry'] = cont
        return out

    def send_and_reconcile(
        self,
        slot_key: str,
        *,
        port: int,
        use_status_query: bool = False,
        hold_after_send_marker: str | None = None,
        single_attempt: bool = False,
        retry_sleep_s: float = 0.04,
        max_attempts: int = 40,
    ) -> dict:
        """Transmit persisted signed DispatchGrant (or StatusQuery) until terminal 4-axis outcome or local deadline HOLD."""
        row = self.conn.execute('SELECT * FROM dispatches WHERE slot_key = ?;', (slot_key,)).fetchone()
        if row is None:
            raise KeyError(f'unknown issuer slot {slot_key}')
        if row['state'] in TERMINAL_OUTCOMES:
            return self.get_dispatch(slot_key)

        for attempt_idx in range(max_attempts):
            row = self.conn.execute('SELECT * FROM dispatches WHERE slot_key = ?;', (slot_key,)).fetchone()
            if row['state'] in TERMINAL_OUTCOMES:
                return self.get_dispatch(slot_key)

            # Never transmit if local monotonic deadline has already expired.
            if attempt_idx > 0 and int(time.monotonic() * 1000) > int(row['local_monotonic_deadline_ms']):
                return self._commit_unknown_hold(slot_key, reason='DISPATCH_UNKNOWN_HOLD')

            hello_nonce = sha256_hex(f"hello:{slot_key}:{attempt_idx}:{int(row['attempt_count'])}".encode())[:32]
            tls_sock = None
            try:
                tls_sock = self._connect_and_hello(port, epoch=row['epoch'], hello_nonce=hello_nonce, slot_key=slot_key)
                if use_status_query and attempt_idx == 0:
                    q_nonce = sha256_hex(f"sq:{slot_key}:{int(row['attempt_count'])}".encode())[:32]
                    tx_frame = self._build_status_query_frame(row, q_nonce)
                    tx_msg_type = 'StatusQuery'
                elif use_status_query and attempt_idx > 0:
                    q_nonce = sha256_hex(f"sq:{slot_key}:{attempt_idx}:{int(row['attempt_count'])}".encode())[:32]
                    tx_frame = self._build_status_query_frame(row, q_nonce)
                    tx_msg_type = 'StatusQuery'
                else:
                    # Exact durably persisted DispatchGrant bytes: never mint a new nonce on retry!
                    tx_frame = bytes(row['grant_frame_bytes'])
                    tx_msg_type = 'DispatchGrant'

                # Record DISPATCH_PENDING_OUTCOME atomically before/upon transmit so SIGKILL leaves pending record.
                retry_nonces = json.loads(row['retry_nonces_json'])
                if row['attempt_count'] > 0 and tx_msg_type == 'DispatchGrant':
                    retry_nonces.append(row['nonce'])
                self.conn.execute('BEGIN IMMEDIATE;')
                self.conn.execute(
                    """
                    UPDATE dispatches
                       SET state = 'DISPATCH_PENDING_OUTCOME',
                           attempt_count = attempt_count + 1,
                           retry_nonces_json = ?
                     WHERE slot_key = ? AND state IN ('DISPATCH_PERSISTED', 'DISPATCH_PENDING_OUTCOME');
                    """,
                    (json.dumps(retry_nonces), slot_key),
                )
                self.conn.execute('COMMIT;')

                tls_sock.settimeout(max(PRE_AUTH_TIMEOUT_S, 6.0))
                tls_sock.sendall(tx_frame)
                self._record_wire(direction='tx', slot_key=slot_key, msg_type=tx_msg_type, frame_bytes=tx_frame)

                if hold_after_send_marker:
                    supervisor.jsonfile(Path(hold_after_send_marker), {'pid': os.getpid(), 'slot_key': slot_key, 'idempotency_key': row['idempotency_key']})
                    time.sleep(30.0)
                    raise RuntimeError('expected external SIGKILL during hold_after_send_marker test')

                rx_frame, rx_outer = read_wire_frame(tls_sock)
                self._record_wire(direction='rx', slot_key=slot_key, msg_type=rx_outer.get('msg_type', '?'), frame_bytes=rx_frame)
            except (EOFError, TimeoutError, ssl.SSLError, OSError, WireParseError) as exc:
                # Transport interruption never mints new authority or overwrites terminal outcome.
                if single_attempt:
                    out = self.get_dispatch(slot_key)
                    out['pending_interrupted'] = True
                    return out
                if int(time.monotonic() * 1000) > int(row['local_monotonic_deadline_ms']):
                    return self._commit_unknown_hold(slot_key, reason='DISPATCH_UNKNOWN_HOLD')
                time.sleep(retry_sleep_s)
                continue
            finally:
                if tls_sock is not None:
                    try:
                        tls_sock.close()
                    except OSError:
                        pass

            mtype = rx_outer.get('msg_type')
            if mtype == 'DispatchStatus':
                st_payload = decode_cbor(rx_outer['payload_cbor'], allow_tag18=False)
                if not verify_vcp_bundle(rx_outer['auth']['bundle'], rx_outer['payload_cbor'], row['epoch']):
                    raise RuntimeError('ERR_DISPATCH_STATUS_SIG_INVALID')
                if st_payload.get('slot_key') != slot_key or st_payload.get('idempotency_key') != row['idempotency_key']:
                    raise RuntimeError('ERR_DISPATCH_STATUS_BINDING_MISMATCH')
                self.conn.execute('BEGIN IMMEDIATE;')
                self.conn.execute(
                    'UPDATE dispatches SET in_progress_observations = in_progress_observations + 1 WHERE slot_key = ?;',
                    (slot_key,),
                )
                self.conn.execute('COMMIT;')
                time.sleep(retry_sleep_s)
                continue

            if mtype == 'WireReject':
                rej_payload = decode_cbor(rx_outer['payload_cbor'], allow_tag18=False)
                sig_valid = True
                if not rej_payload.get('pre_auth', True):
                    sig_valid = verify_vcp_bundle(rx_outer['auth']['bundle'], rx_outer['payload_cbor'], int(rej_payload['epoch']))
                err_code = rej_payload.get('error_code', 'ERR_WIRE_REJECT')
                self.conn.execute('BEGIN IMMEDIATE;')
                self.conn.execute(
                    'UPDATE dispatches SET last_error_code = ? WHERE slot_key = ?;',
                    (err_code, slot_key),
                )
                self.conn.execute('COMMIT;')
                return {
                    'slot_key': slot_key,
                    'rejected': True,
                    'error_code': err_code,
                    'pre_auth': bool(rej_payload.get('pre_auth')),
                    'reject_signature_valid': sig_valid,
                    'detail': rej_payload.get('detail', ''),
                }

            if mtype == 'ExecutionReceipt':
                rec_payload_cbor = rx_outer['payload_cbor']
                rec_obj = decode_cbor(rec_payload_cbor, allow_tag18=False)
                axes = verify_four_axes(
                    grant_pair_bytes=[bytes(row['grant_pair_ed']), bytes(row['grant_pair_pq'])],
                    grant_payload_cbor=bytes(row['grant_payload_cbor']),
                    grant_epoch=row['epoch'],
                    receipt_bundle=rx_outer['auth']['bundle'],
                    receipt_payload_cbor=rec_payload_cbor,
                    receipt_epoch=row['epoch'],
                    allowlist=self.allowlist,
                    expected_binding={
                        'slot_key': row['slot_key'],
                        'idempotency_key': row['idempotency_key'],
                        'canonical_request_digest': row['canonical_request_digest'],
                        'ailee_grant_pair_digest': row['ailee_grant_pair_digest'],
                        'epoch': row['epoch'],
                        'nonce': row['nonce'],
                    },
                    issuer_node_id=self.node_id,
                )
                if not axes['admitted']:
                    self.conn.execute('BEGIN IMMEDIATE;')
                    self.conn.execute(
                        'UPDATE dispatches SET last_verdict_vector_json = ?, last_error_code = ? WHERE slot_key = ?;',
                        (json.dumps(axes['verdict_vector']), 'ERR_FOUR_AXIS_REJECTED', slot_key),
                    )
                    self.conn.execute('COMMIT;')
                    return {
                        'slot_key': slot_key,
                        'rejected': True,
                        'error_code': 'ERR_FOUR_AXIS_REJECTED',
                        'axes': axes,
                        'promotion_allowed': False,
                    }

                outcome = rec_obj['outcome']
                if outcome not in TERMINAL_OUTCOMES:
                    raise RuntimeError(f'unexpected receipt outcome {outcome}')
                prom_ok = outcome == 'VERIFIED_SUCCESS' and bool(rec_obj.get('promotion_allowed'))
                if outcome != 'VERIFIED_SUCCESS' and rec_obj.get('promotion_allowed'):
                    raise RuntimeError('invariant violation: non-success receipt claims promotion_allowed')

                rx_sha = sha256_hex(rx_frame)
                self.conn.execute('BEGIN IMMEDIATE;')
                self.conn.execute(
                    """
                    UPDATE dispatches
                       SET state = ?,
                           outcome = ?,
                           reason = ?,
                           output_hex = ?,
                           output_digest = ?,
                           gas_used = ?,
                           execution_time_ms = ?,
                           promotion_allowed = ?,
                           receipt_payload_cbor = ?,
                           receipt_frame_bytes = ?,
                           receipt_frame_sha256 = ?,
                           last_verdict_vector_json = ?
                     WHERE slot_key = ? AND state NOT IN ('VERIFIED_SUCCESS', 'VERIFIED_EXECUTION_FAILURE', 'TERMINAL_HOLD');
                    """,
                    (
                        outcome,
                        outcome,
                        rec_obj['reason'],
                        rec_obj['output_hex'],
                        rec_obj['output_digest'],
                        int(rec_obj['gas_used']),
                        int(rec_obj['execution_time_ms']),
                        1 if prom_ok else 0,
                        rec_payload_cbor,
                        rx_frame,
                        rx_sha,
                        json.dumps(axes['verdict_vector']),
                        slot_key,
                    ),
                )
                cont = self._append_continuity_tx(
                    event='PROMOTION_GRANTED' if prom_ok else 'PROMOTION_BLOCKED',
                    slot_key=slot_key,
                    idempotency_key=row['idempotency_key'],
                    outcome=outcome,
                    promotion_allowed=prom_ok,
                    receipt_frame_sha256=rx_sha,
                )
                self.conn.execute('COMMIT;')
                supervisor.syncdir(self.state_dir)
                out = self.get_dispatch(slot_key)
                out['axes'] = axes
                out['continuity_entry'] = cont
                out['rejected'] = False
                return out

            raise RuntimeError(f'unexpected response msg_type {mtype}')

        return self._commit_unknown_hold(slot_key, reason='DISPATCH_UNKNOWN_HOLD')

    def send_raw_frame(self, port: int, *, epoch: int, frame_bytes: bytes, slot_key: str, msg_type: str = 'DispatchGrant') -> dict:
        """Open authenticated mTLS session and transmit raw/adversarial pre-built frame bytes."""
        hello_nonce = sha256_hex(b'raw-hello:' + frame_bytes[:64])[:32]
        tls_sock = self._connect_and_hello(port, epoch=epoch, hello_nonce=hello_nonce, slot_key=slot_key)
        try:
            tls_sock.settimeout(4.0)
            tls_sock.sendall(frame_bytes)
            self._record_wire(direction='tx', slot_key=slot_key, msg_type=msg_type, frame_bytes=frame_bytes)
            rx_frame, rx_outer = read_wire_frame(tls_sock)
            self._record_wire(direction='rx', slot_key=slot_key, msg_type=rx_outer.get('msg_type', '?'), frame_bytes=rx_frame)
        finally:
            try:
                tls_sock.close()
            except OSError:
                pass
        payload = decode_cbor(rx_outer['payload_cbor'], allow_tag18=False)
        sig_valid = None
        if rx_outer['msg_type'] in ('WireReject', 'ExecutionReceipt', 'DispatchStatus'):
            if not payload.get('pre_auth', False):
                sig_valid = verify_vcp_bundle(rx_outer['auth']['bundle'], rx_outer['payload_cbor'], int(payload['epoch']))
        return {
            'msg_type': rx_outer['msg_type'],
            'payload': payload,
            'frame_sha256': sha256_hex(rx_frame),
            'frame_bytes_hex': rx_frame.hex(),
            'sig_valid': sig_valid,
        }

    def get_dispatch(self, slot_key: str) -> dict:
        row = self.conn.execute('SELECT * FROM dispatches WHERE slot_key = ?;', (slot_key,)).fetchone()
        if row is None:
            raise KeyError(slot_key)
        return {
            'slot_key': row['slot_key'],
            'idempotency_key': row['idempotency_key'],
            'epoch': row['epoch'],
            'nonce': row['nonce'],
            'wasm_name': row['wasm_name'],
            'canonical_request_digest': row['canonical_request_digest'],
            'ailee_grant_pair_digest': row['ailee_grant_pair_digest'],
            'state': row['state'],
            'attempt_count': row['attempt_count'],
            'retry_nonces': json.loads(row['retry_nonces_json']),
            'in_progress_observations': row['in_progress_observations'],
            'outcome': row['outcome'],
            'reason': row['reason'],
            'output_hex': row['output_hex'],
            'output_digest': row['output_digest'],
            'gas_used': row['gas_used'],
            'execution_time_ms': row['execution_time_ms'],
            'promotion_allowed': bool(row['promotion_allowed']),
            'receipt_frame_sha256': row['receipt_frame_sha256'],
            'verdict_vector': json.loads(row['last_verdict_vector_json']) if row['last_verdict_vector_json'] else None,
            'last_error_code': row['last_error_code'],
            'rejected': False,
        }

    def resume_unresolved(self, *, port: int, use_status_query: bool = False) -> list[dict]:
        """Recover all persisted non-terminal dispatches without minting any new grant/nonce."""
        rows = self.conn.execute(
            "SELECT slot_key FROM dispatches WHERE state IN ('DISPATCH_PERSISTED', 'DISPATCH_PENDING_OUTCOME') ORDER BY rowid ASC;"
        ).fetchall()
        results = []
        for r in rows:
            results.append(self.send_and_reconcile(r['slot_key'], port=port, use_status_query=use_status_query))
        return results

    def close(self) -> None:
        self.conn.close()


def main() -> None:
    p = argparse.ArgumentParser(description='Phase 42B node-issuer CLI process')
    sub = p.add_subparsers(dest='cmd', required=True)

    for name in ('dispatch', 'resume'):
        sp = sub.add_parser(name)
        sp.add_argument('--allowlist', required=True)
        sp.add_argument('--cert', required=True)
        sp.add_argument('--key', required=True)
        sp.add_argument('--ca', required=True)
        sp.add_argument('--keydir', required=True)
        sp.add_argument('--state-dir', required=True)
        sp.add_argument('--port', type=int, required=True)
        if name == 'dispatch':
            sp.add_argument('--wasm', required=True)
            sp.add_argument('--input-hex', required=True)
            sp.add_argument('--epoch', type=int, default=1)
            sp.add_argument('--nonce', required=True)
            sp.add_argument('--fuel', type=int, default=200_000_000)
            sp.add_argument('--timeout-ms', type=int, default=5000)
            sp.add_argument('--deadline-ms', type=int, default=8000)
            sp.add_argument('--hold-after-send-marker', default=None)
            sp.add_argument('--single-attempt', action='store_true')
        else:
            sp.add_argument('--use-status-query', action='store_true')

    args = p.parse_args()
    client = IssuerClient(
        allowlist_path=args.allowlist,
        cert_file=args.cert,
        key_file=args.key,
        ca_file=args.ca,
        keydir=args.keydir,
        state_dir=args.state_dir,
    )
    try:
        if args.cmd == 'dispatch':
            info = client.persist_grant(
                wasm_name=args.wasm,
                input_bytes=bytes.fromhex(args.input_hex),
                epoch=args.epoch,
                nonce=args.nonce,
                fuel_limit=args.fuel,
                execution_timeout_ms=args.timeout_ms,
                deadline_budget_ms=args.deadline_ms,
            )
            res = client.send_and_reconcile(
                info['slot_key'],
                port=args.port,
                hold_after_send_marker=args.hold_after_send_marker,
                single_attempt=args.single_attempt,
            )
            sys.stdout.write(json.dumps(res, sort_keys=True) + '\n')
        else:
            res = client.resume_unresolved(port=args.port, use_status_query=args.use_status_query)
            sys.stdout.write(json.dumps(res, sort_keys=True) + '\n')
    finally:
        client.close()


if __name__ == '__main__':
    main()
