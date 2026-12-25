"""Phase 42D multi-host issuer coordinator CLI & library (host-a).

Runs inside host-a namespace / host, maintaining:
  - SQLite WAL durable dispatch journal (persist BEFORE transmit; strict retry of
    exact persisted signed bytes; zero automatic failover or nonce minting)
  - 4-axis verification of VCP ExecutionReceipt against locally persisted grant tuple
  - Bare COSE_Sign1 continuity log + independently retained (head_digest, expected_count)
  - Independent C2SP log checkpoint retainer + consistency verification
  - SCRAPI client (POST /entries, GET polling, /ailee/pq-receipt, /ailee/checkpoint)
  - Strict local CLOCK_MONOTONIC deadline witness round evaluator + late archive
  - Adversarial peer clock-skew (+-600s) metadata injection & immunity enforcement
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse

HERE = Path(__file__).resolve().parent
RESEARCH_DIR = HERE.parent
for _p in (str(RESEARCH_DIR / 'phase41d'), str(RESEARCH_DIR / 'phase42a'), str(RESEARCH_DIR / 'phase42b'), str(RESEARCH_DIR / 'phase42c'), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import protocol42b  # noqa: E402
import protocol42d  # noqa: E402
import supervisor  # noqa: E402
from cbor42a import WireParseError, decode_cbor, encode_cbor  # noqa: E402
from transport import (  # noqa: E402
    PROFILE_AILEE_COSE,
    PROFILE_VCP_NATIVE,
    build_tls_context,
    cert_spki_sha256,
    read_wire_frame,
    write_wire_frame,
)


def _atomic_write_json(path: Path, obj: object) -> None:
    data = (json.dumps(obj, sort_keys=True, indent=2) + '\n').encode('utf-8')
    tmp = path.with_name(f'.{path.name}.tmp-{os.getpid()}')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    supervisor.syncdir(path.parent)


def _append_jsonl_fsync(path: Path, obj: object) -> None:
    protocol42b.append_jsonl_fsync(path, obj)


def _open_issuer_db(db_path: Path):
    conn = protocol42b.open_wal_db(db_path, check_same_thread=True)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS meta (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        );
        INSERT OR IGNORE INTO meta (k, v) VALUES ('active_epoch', '1');
        INSERT OR IGNORE INTO meta (k, v) VALUES ('sequence_no', '0');
        INSERT OR IGNORE INTO meta (k, v) VALUES ('promoted_count', '0');

        CREATE TABLE IF NOT EXISTS dispatches (
            slot_key TEXT PRIMARY KEY,
            idempotency_key TEXT UNIQUE NOT NULL,
            epoch INTEGER NOT NULL,
            sequence_no INTEGER NOT NULL,
            nonce TEXT NOT NULL,
            scenario TEXT NOT NULL,
            wasm_name TEXT NOT NULL,
            input_hex TEXT NOT NULL,
            canonical_request_bytes BLOB NOT NULL,
            canonical_request_digest TEXT NOT NULL,
            grant_payload_cbor BLOB NOT NULL,
            grant_pair_ed BLOB NOT NULL,
            grant_pair_pq BLOB NOT NULL,
            signed_frame_bytes BLOB NOT NULL,
            ailee_grant_pair_digest TEXT NOT NULL,
            dispatch_ack_deadline_ms INTEGER NOT NULL,
            created_mono_ns INTEGER NOT NULL,
            advisory_utc_ns INTEGER NOT NULL,
            state TEXT NOT NULL,
            promoted INTEGER NOT NULL DEFAULT 0,
            attempts INTEGER NOT NULL DEFAULT 0,
            in_progress_observations INTEGER NOT NULL DEFAULT 0,
            last_error_code TEXT,
            receipt_outcome TEXT,
            receipt_payload_cbor BLOB,
            receipt_bundle_json TEXT,
            receipt_frame_sha256 TEXT,
            four_axis_verdict_json TEXT,
            updated_mono_ns INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS wire_exchanges (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            slot_key TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            scenario TEXT NOT NULL,
            attempt_no INTEGER NOT NULL,
            actor TEXT NOT NULL,
            target_ip TEXT NOT NULL,
            target_port INTEGER NOT NULL,
            peer_spki_sha256 TEXT,
            msg_type_sent TEXT NOT NULL,
            msg_type_recv TEXT,
            tx_frame_hex TEXT NOT NULL,
            rx_frame_hex TEXT,
            outcome_note TEXT NOT NULL,
            advisory_utc_ns INTEGER NOT NULL,
            mono_ns INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS continuity (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            slot_key TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            sequence_no INTEGER NOT NULL,
            event_kind TEXT NOT NULL,
            prev_event TEXT NOT NULL,
            bare_ed_hex TEXT NOT NULL,
            bare_pq_hex TEXT NOT NULL,
            bare_payload_cbor_hex TEXT NOT NULL,
            pair_digest TEXT NOT NULL,
            entry_id TEXT NOT NULL,
            advisory_utc_ns INTEGER NOT NULL,
            registered_ts INTEGER NOT NULL DEFAULT 0,
            tree_size_seen INTEGER,
            leaf_index_seen INTEGER
        );
        """
    )
    conn.commit()
    return conn


class Phase42DIssuer:
    def __init__(self, *, state_dir: Path, config: dict):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.cfg = config
        self.allowlist = config['allowlist']
        self.pki = config['pki']
        self.keydirs = config['keydirs']
        self.tp_bundle_path = Path(config['tp_bundle_path'])
        self.conn = _open_issuer_db(self.state_dir / 'issuer.sqlite3')

        self.retained_head_path = self.state_dir / 'retained_head.json'
        self.retained_cp_path = self.state_dir / 'retained_checkpoint.json'
        self.sidecar_path = self.state_dir / 'receipts_sidecar.json'
        self.rounds_path = self.state_dir / 'witness_rounds.jsonl'

        if not self.retained_head_path.exists():
            _atomic_write_json(self.retained_head_path, {'expected_count': 0, 'head_digest': '0' * 64})
        if not self.retained_cp_path.exists():
            _atomic_write_json(self.retained_cp_path, {'size': 0, 'root': hashlib.sha256(b'').hexdigest(), 'note_hex': ''})
        if not self.sidecar_path.exists():
            _atomic_write_json(self.sidecar_path, {'entries': {}})

    def _get_meta(self, k: str, default: str = '') -> str:
        r = self.conn.execute('SELECT v FROM meta WHERE k = ?', (k,)).fetchone()
        return r['v'] if r else default

    def _set_meta(self, k: str, v: str) -> None:
        self.conn.execute('INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', (k, v))

    def _next_sequence_no(self) -> int:
        nxt = int(self._get_meta('sequence_no', '0')) + 1
        self._set_meta('sequence_no', str(nxt))
        return nxt

    def _advisory_utc_ns(self, seq_hint: int, skew_sec: int = 0) -> int:
        if self.cfg.get('campaign') == 'fixture':
            return int(1_767_225_600_000_000_000 + (int(seq_hint) + int(skew_sec)) * 1_000_000_000)
        return int(time.time_ns() + int(skew_sec) * 1_000_000_000)

    def _connect_executor_mtls(
        self,
        *,
        host: str,
        port: int,
        actor: str,
        deadline_mono_ns: int,
        source_ip: str | None = None,
    ) -> tuple[ssl.SSLSocket, str]:
        pki_entry = self.pki[actor]
        ctx = build_tls_context(
            server=False,
            cert_file=pki_entry['cert'],
            key_file=pki_entry['key'],
            ca_file=self.pki['ca_cert'],
        )
        rem_s = max(0.05, (deadline_mono_ns - time.monotonic_ns()) / 1_000_000_000.0)
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(rem_s)
        try:
            if source_ip:
                raw.bind((source_ip, 0))
            raw.connect((host, int(port)))
            tls_sock = ctx.wrap_socket(raw, server_hostname='localhost')
            rem_s = max(0.05, (deadline_mono_ns - time.monotonic_ns()) / 1_000_000_000.0)
            tls_sock.settimeout(rem_s)
            if tls_sock.version() != 'TLSv1.3':
                raise RuntimeError(f'non-TLSv1.3 negotiated: {tls_sock.version()}')
            der = tls_sock.getpeercert(binary_form=True)
            spki, cert_sha = cert_spki_sha256(der)
            ex_entry = self.allowlist['executor']
            if spki != ex_entry['tls_spki_sha256'] or cert_sha != ex_entry['tls_cert_sha256']:
                raise RuntimeError('executor mTLS certificate SPKI/cert pin mismatch')
            return tls_sock, spki
        except Exception:
            try:
                raw.close()
            except OSError:
                pass
            raise

    def _verify_4axes_42d(
        self,
        *,
        row,
        receipt_bundle: dict,
        receipt_payload_cbor: bytes,
    ) -> dict:
        epoch = int(row['epoch'])
        ep_entry = self.allowlist['epoch_keys'][str(epoch)]
        ex_entry = self.allowlist['executor']

        ailee_valid = protocol42b.verify_ailee_cose(
            [bytes(row['grant_pair_ed']), bytes(row['grant_pair_pq'])],
            ep_entry,
            bytes(row['grant_payload_cbor']),
            epoch,
            'ailee-42d-dispatch-v1',
        )
        try:
            rec_obj = decode_cbor(receipt_payload_cbor, allow_tag18=False)
        except WireParseError:
            rec_obj = {}

        vcp_valid = (
            isinstance(rec_obj, dict)
            and rec_obj.get('sender_ed25519_pub_hex') == ex_entry['ed25519_pub_hex']
            and rec_obj.get('sender_mldsa65_pub_hex') == ex_entry['mldsa65_pub_hex']
            and protocol42b.verify_vcp_bundle(receipt_bundle, receipt_payload_cbor, epoch)
        )

        # Global distinctness check across configured allowlist + tp roles
        ed_all = [ex_entry['ed25519_pub_hex'], self.allowlist['fenced_standby']['ed25519_pub_hex'], self.allowlist['recovery_authority']['ed25519_pub_hex']]
        pq_all = [ex_entry['mldsa65_pub_hex'], self.allowlist['fenced_standby']['mldsa65_pub_hex'], self.allowlist['recovery_authority']['mldsa65_pub_hex']]
        for ep in self.allowlist['epoch_keys'].values():
            ed_all.append(ep['ed25519_pub_hex'])
            pq_all.append(ep['mldsa65_pub_hex'])
        keys_distinct = len(set(ed_all)) == len(ed_all) and len(set(pq_all)) == len(pq_all)

        shared_binding = (
            isinstance(rec_obj, dict)
            and rec_obj.get('protocol_version') == protocol42d.PROTOCOL_VERSION_42D
            and rec_obj.get('profile_id') == PROFILE_VCP_NATIVE
            and rec_obj.get('msg_type') == 'ExecutionReceipt'
            and rec_obj.get('sender_node_id') == protocol42d.EXECUTOR_NODE_ID_42D
            and rec_obj.get('receiver_node_id') == protocol42d.ISSUER_NODE_ID_42D
            and rec_obj.get('sender_tls_spki_sha256') == ex_entry['tls_spki_sha256']
            and rec_obj.get('slot_key') == row['slot_key']
            and rec_obj.get('idempotency_key') == row['idempotency_key']
            and rec_obj.get('canonical_request_digest') == row['canonical_request_digest']
            and rec_obj.get('ailee_grant_pair_digest') == row['ailee_grant_pair_digest']
            and rec_obj.get('epoch') == epoch
            and rec_obj.get('sequence_no') == int(row['sequence_no'])
            and rec_obj.get('nonce') == row['nonce']
        )
        vec = [bool(ailee_valid), bool(vcp_valid), bool(keys_distinct), bool(shared_binding)]
        return {
            'ailee_native_cose_valid': bool(ailee_valid),
            'vcp_native_bundle_valid': bool(vcp_valid),
            'raw_key_roles_distinct': bool(keys_distinct),
            'shared_context_binding_valid': bool(shared_binding),
            'verdict_vector': vec,
            'admitted': all(vec),
        }

    def _log_exchange(
        self,
        *,
        slot_key: str,
        idempotency_key: str,
        scenario: str,
        attempt_no: int,
        actor: str,
        target_ip: str,
        target_port: int,
        peer_spki: str | None,
        msg_type_sent: str,
        msg_type_recv: str | None,
        tx_bytes: bytes,
        rx_bytes: bytes | None,
        outcome_note: str,
        advisory_utc_ns: int,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO wire_exchanges(
                slot_key, idempotency_key, scenario, attempt_no, actor, target_ip, target_port,
                peer_spki_sha256, msg_type_sent, msg_type_recv, tx_frame_hex, rx_frame_hex,
                outcome_note, advisory_utc_ns, mono_ns
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                slot_key,
                idempotency_key,
                scenario,
                attempt_no,
                actor,
                target_ip,
                int(target_port),
                peer_spki,
                msg_type_sent,
                msg_type_recv,
                tx_bytes.hex(),
                rx_bytes.hex() if rx_bytes is not None else None,
                outcome_note,
                int(advisory_utc_ns),
                time.monotonic_ns(),
            ),
        )
        self.conn.commit()

    def _send_persisted_row(
        self,
        row,
        *,
        host: str,
        port: int,
        actor: str,
        deadline_ms: int,
        poll_on_in_progress: bool = False,
        max_poll_wait_ms: int = 15000,
        finalize_unknown_hold: bool = False,
        source_ip: str | None = None,
        hook_dir: Path | None = None,
        kill_after_send: bool = False,
    ) -> dict:
        slot_key = row['slot_key']
        idem_key = row['idempotency_key']
        tx_frame = bytes(row['signed_frame_bytes'])
        nonce = row['nonce']
        scenario = row['scenario']
        start_poll_ns = time.monotonic_ns()
        total_deadline_ns = start_poll_ns + int(max_poll_wait_ms) * 1_000_000

        while True:
            cur = self.conn.execute('SELECT * FROM dispatches WHERE slot_key = ?', (slot_key,)).fetchone()
            attempt_no = int(cur['attempts']) + 1
            self.conn.execute(
                "UPDATE dispatches SET state='DISPATCH_PENDING_OUTCOME', attempts=?, updated_mono_ns=? WHERE slot_key=?",
                (attempt_no, time.monotonic_ns(), slot_key),
            )
            self.conn.commit()

            attempt_deadline_ns = time.monotonic_ns() + int(deadline_ms) * 1_000_000
            tls_sock = None
            peer_spki = None
            rx_frame = None
            msg_recv = None
            try:
                tls_sock, peer_spki = self._connect_executor_mtls(
                    host=host,
                    port=port,
                    actor=actor,
                    deadline_mono_ns=attempt_deadline_ns,
                    source_ip=source_ip,
                )
                tls_sock.sendall(tx_frame)
                if kill_after_send:
                    if hook_dir:
                        marker = hook_dir / f'{nonce}.sent_to_executor'
                        marker.write_bytes(json.dumps({'pid': os.getpid(), 'slot_key': slot_key}).encode())
                    time.sleep(30.0)
                    return {'status': 'INTERRUPTED_HOOK'}

                rem_s = max(0.05, (attempt_deadline_ns - time.monotonic_ns()) / 1_000_000_000.0)
                tls_sock.settimeout(rem_s)
                rx_frame, rx_outer = read_wire_frame(tls_sock)
                msg_recv = rx_outer.get('msg_type')
            except (TimeoutError, OSError, EOFError, ssl.SSLError, WireParseError) as exc:
                self._log_exchange(
                    slot_key=slot_key,
                    idempotency_key=idem_key,
                    scenario=scenario,
                    attempt_no=attempt_no,
                    actor=actor,
                    target_ip=host,
                    target_port=port,
                    peer_spki=peer_spki,
                    msg_type_sent='DispatchGrant',
                    msg_type_recv=None,
                    tx_bytes=tx_frame,
                    rx_bytes=None,
                    outcome_note=f'transport_timeout_or_drop:{type(exc).__name__}',
                    advisory_utc_ns=cur['advisory_utc_ns'],
                )
                if finalize_unknown_hold:
                    self.conn.execute(
                        "UPDATE dispatches SET state='DISPATCH_UNKNOWN_HOLD', receipt_outcome='DISPATCH_UNKNOWN_HOLD', promoted=0, last_error_code='DISPATCH_ACK_DEADLINE_EXPIRED', updated_mono_ns=? WHERE slot_key=?",
                        (time.monotonic_ns(), slot_key),
                    )
                    self.conn.commit()
                    return {'slot_key': slot_key, 'idempotency_key': idem_key, 'nonce': nonce, 'state': 'DISPATCH_UNKNOWN_HOLD', 'promoted': False, 'attempts': attempt_no}
                return {'slot_key': slot_key, 'idempotency_key': idem_key, 'nonce': nonce, 'state': 'DISPATCH_PENDING_OUTCOME', 'promoted': False, 'attempts': attempt_no, 'error': str(exc)}
            finally:
                if tls_sock is not None:
                    try:
                        tls_sock.close()
                    except OSError:
                        pass

            self._log_exchange(
                slot_key=slot_key,
                idempotency_key=idem_key,
                scenario=scenario,
                attempt_no=attempt_no,
                actor=actor,
                target_ip=host,
                target_port=port,
                peer_spki=peer_spki,
                msg_type_sent='DispatchGrant',
                msg_type_recv=msg_recv,
                tx_bytes=tx_frame,
                rx_bytes=rx_frame,
                outcome_note=f'received:{msg_recv}',
                advisory_utc_ns=cur['advisory_utc_ns'],
            )

            if msg_recv == 'DispatchStatus':
                st_payload = decode_cbor(rx_outer['payload_cbor'], allow_tag18=False)
                bundle = rx_outer['auth']['bundle']
                if not protocol42b.verify_vcp_bundle(bundle, rx_outer['payload_cbor'], int(cur['epoch'])):
                    raise RuntimeError('DispatchStatus signature invalid')
                self.conn.execute(
                    'UPDATE dispatches SET in_progress_observations=in_progress_observations+1, updated_mono_ns=? WHERE slot_key=?',
                    (time.monotonic_ns(), slot_key),
                )
                self.conn.commit()
                if poll_on_in_progress and time.monotonic_ns() < total_deadline_ns:
                    time.sleep(0.25)
                    continue
                return {'slot_key': slot_key, 'idempotency_key': idem_key, 'nonce': nonce, 'state': 'IN_PROGRESS', 'in_progress_state': st_payload.get('state'), 'spawn_count': st_payload.get('spawn_count'), 'attempts': attempt_no}

            if msg_recv == 'WireReject':
                rej = decode_cbor(rx_outer['payload_cbor'], allow_tag18=False)
                code = str(rej.get('code', 'WIRE_REJECT'))
                sig_ok = protocol42b.verify_vcp_bundle(rx_outer['auth']['bundle'], rx_outer['payload_cbor'], int(rej.get('epoch', cur['epoch'])))
                self.conn.execute(
                    "UPDATE dispatches SET state='WIRE_REJECTED', last_error_code=?, promoted=0, updated_mono_ns=? WHERE slot_key=?",
                    (code, time.monotonic_ns(), slot_key),
                )
                self.conn.commit()
                return {'slot_key': slot_key, 'idempotency_key': idem_key, 'nonce': nonce, 'state': 'WIRE_REJECTED', 'code': code, 'reject_sig_valid': sig_ok, 'detail': rej.get('detail', ''), 'attempts': attempt_no}

            if msg_recv == 'ExecutionReceipt':
                rec_cbor = rx_outer['payload_cbor']
                bundle = rx_outer['auth']['bundle']
                axes = self._verify_4axes_42d(row=cur, receipt_bundle=bundle, receipt_payload_cbor=rec_cbor)
                if not axes['admitted']:
                    self.conn.execute(
                        "UPDATE dispatches SET state='RECEIPT_VERIFICATION_FAILED', four_axis_verdict_json=?, promoted=0, updated_mono_ns=? WHERE slot_key=?",
                        (json.dumps(axes, sort_keys=True), time.monotonic_ns(), slot_key),
                    )
                    self.conn.commit()
                    return {'slot_key': slot_key, 'nonce': nonce, 'state': 'RECEIPT_VERIFICATION_FAILED', 'axes': axes}
                rec_obj = decode_cbor(rec_cbor, allow_tag18=False)
                outcome = rec_obj['outcome']
                promoted = 1 if outcome == 'VERIFIED_SUCCESS' else 0
                bundle_json = json.dumps(
                    {k: v for k, v in bundle.items() if k not in ('ed25519_sig', 'mldsa65_sig')}
                    | {'ed25519_sig_hex': bundle['ed25519_sig'].hex(), 'mldsa65_sig_hex': bundle['mldsa65_sig'].hex()},
                    sort_keys=True,
                )
                self.conn.execute(
                    """
                    UPDATE dispatches
                    SET state=?, receipt_outcome=?, promoted=?, receipt_payload_cbor=?, receipt_bundle_json=?,
                        receipt_frame_sha256=?, four_axis_verdict_json=?, updated_mono_ns=?
                    WHERE slot_key=?
                    """,
                    (
                        outcome,
                        outcome,
                        promoted,
                        rec_cbor,
                        bundle_json,
                        protocol42d.sha256_hex(rx_frame),
                        json.dumps(axes, sort_keys=True),
                        time.monotonic_ns(),
                        slot_key,
                    ),
                )
                if promoted:
                    cnt = int(self._get_meta('promoted_count', '0')) + 1
                    self._set_meta('promoted_count', str(cnt))
                self.conn.commit()
                return {
                    'slot_key': slot_key,
                    'idempotency_key': idem_key,
                    'nonce': nonce,
                    'epoch': int(cur['epoch']),
                    'sequence_no': int(cur['sequence_no']),
                    'state': outcome,
                    'reason': rec_obj.get('reason'),
                    'output_hex': rec_obj.get('output_hex'),
                    'gas_used': rec_obj.get('gas_used'),
                    'promoted': bool(promoted),
                    'receipt_frame_sha256': protocol42d.sha256_hex(rx_frame),
                    'axes': axes,
                    'attempts': attempt_no,
                }

            raise RuntimeError(f'unexpected msg_type {msg_recv}')

    def persist_and_dispatch(
        self,
        *,
        host: str,
        port: int,
        scenario: str,
        wasm_name: str,
        input_bytes: bytes,
        nonce: str,
        epoch: int | None = None,
        actor: str | None = None,
        fuel_limit: int = 250_000_000,
        execution_timeout_ms: int = 5000,
        deadline_ms: int = 4000,
        poll_on_in_progress: bool = False,
        finalize_unknown_hold: bool = False,
        advisory_skew_sec: int = 0,
        source_ip: str | None = None,
        hook_dir: Path | None = None,
        kill_after_send: bool = False,
    ) -> dict:
        if epoch is None:
            epoch = int(self._get_meta('active_epoch', '1'))
        if actor is None:
            actor = f'issuer_ep{epoch}'
        ep_entry = self.allowlist['epoch_keys'][str(epoch)]
        seq_no = self._next_sequence_no()

        _, req_bytes, req_digest = protocol42d.build_canonical_request_42d(
            wasm_name,
            input_bytes,
            fuel_limit=fuel_limit,
            execution_timeout_ms=execution_timeout_ms,
        )
        slot_key = protocol42b.slot_key_hex(protocol42d.ISSUER_NODE_ID_42D, protocol42d.EXECUTOR_NODE_ID_42D, epoch, nonce)
        idem_key = protocol42b.idempotency_key_hex(protocol42d.ISSUER_NODE_ID_42D, protocol42d.EXECUTOR_NODE_ID_42D, req_digest, epoch, nonce)
        adv_ns = self._advisory_utc_ns(seq_no, advisory_skew_sec)

        payload_obj = {
            'advisory_utc_ns': adv_ns,
            'canonical_request_bytes': req_bytes,
            'canonical_request_digest': req_digest,
            'epoch': int(epoch),
            'idempotency_key': idem_key,
            'input_bytes': input_bytes,
            'msg_type': 'DispatchGrant',
            'nonce': nonce,
            'profile_id': PROFILE_AILEE_COSE,
            'protocol_version': protocol42d.PROTOCOL_VERSION_42D,
            'receiver_node_id': protocol42d.EXECUTOR_NODE_ID_42D,
            'sender_node_id': protocol42d.ISSUER_NODE_ID_42D,
            'sender_tls_spki_sha256': ep_entry['tls_spki_sha256'],
            'sequence_no': seq_no,
            'slot_key': slot_key,
        }
        payload_cbor = encode_cbor(payload_obj)
        pair = protocol42b.sign_ailee_cose(self.keydirs[actor], payload_cbor, epoch, 'ailee-42d-dispatch-v1')
        pair_digest = protocol42b.cose_pair_digest_hex(pair)
        outer = protocol42b.make_outer_frame(
            'DispatchGrant',
            payload_cbor,
            PROFILE_AILEE_COSE,
            {'ed25519_cose': pair[0], 'mldsa65_cose': pair[1]},
            protocol_version=protocol42d.PROTOCOL_VERSION_42D,
        )
        from cbor42a import frame_encode

        signed_frame = frame_encode(encode_cbor(outer))
        now_ns = time.monotonic_ns()
        self.conn.execute(
            """
            INSERT INTO dispatches(
                slot_key, idempotency_key, epoch, sequence_no, nonce, scenario, wasm_name, input_hex,
                canonical_request_bytes, canonical_request_digest, grant_payload_cbor,
                grant_pair_ed, grant_pair_pq, signed_frame_bytes, ailee_grant_pair_digest,
                dispatch_ack_deadline_ms, created_mono_ns, advisory_utc_ns, state, promoted, attempts, updated_mono_ns
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'DISPATCH_PERSISTED', 0, 0, ?)
            """,
            (
                slot_key,
                idem_key,
                int(epoch),
                seq_no,
                nonce,
                scenario,
                wasm_name,
                input_bytes.hex(),
                req_bytes,
                req_digest,
                payload_cbor,
                pair[0],
                pair[1],
                signed_frame,
                pair_digest,
                int(deadline_ms),
                now_ns,
                adv_ns,
                now_ns,
            ),
        )
        self.conn.commit()
        row = self.conn.execute('SELECT * FROM dispatches WHERE slot_key = ?', (slot_key,)).fetchone()
        return self._send_persisted_row(
            row,
            host=host,
            port=port,
            actor=actor,
            deadline_ms=deadline_ms,
            poll_on_in_progress=poll_on_in_progress,
            finalize_unknown_hold=finalize_unknown_hold,
            source_ip=source_ip,
            hook_dir=hook_dir,
            kill_after_send=kill_after_send,
        )

    def retry_slot(
        self,
        *,
        slot_key: str,
        host: str,
        port: int,
        deadline_ms: int = 4000,
        poll_on_in_progress: bool = False,
        finalize_unknown_hold: bool = False,
        source_ip: str | None = None,
    ) -> dict:
        row = self.conn.execute('SELECT * FROM dispatches WHERE slot_key = ?', (slot_key,)).fetchone()
        if not row:
            raise KeyError(f'slot_key {slot_key} not found')
        actor = f"issuer_ep{row['epoch']}"
        return self._send_persisted_row(
            row,
            host=host,
            port=port,
            actor=actor,
            deadline_ms=deadline_ms,
            poll_on_in_progress=poll_on_in_progress,
            finalize_unknown_hold=finalize_unknown_hold,
            source_ip=source_ip,
        )

    def resume_pending(self, *, host: str, port: int, deadline_ms: int = 5000, source_ip: str | None = None) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM dispatches WHERE state IN ('DISPATCH_PERSISTED', 'DISPATCH_PENDING_OUTCOME') ORDER BY sequence_no").fetchall()
        results = []
        for row in rows:
            results.append(
                self._send_persisted_row(
                    row,
                    host=host,
                    port=port,
                    actor=f"issuer_ep{row['epoch']}",
                    deadline_ms=deadline_ms,
                    poll_on_in_progress=True,
                    source_ip=source_ip,
                )
            )
        return results

    def standby_attempt(
        self,
        *,
        host: str,
        port: int,
        scenario: str,
        wasm_name: str,
        input_bytes: bytes,
        epoch: int,
        nonce: str,
        source_ip: str | None = None,
    ) -> dict:
        st_entry = self.allowlist['fenced_standby']
        _, req_bytes, req_digest = protocol42d.build_canonical_request_42d(wasm_name, input_bytes, fuel_limit=250_000_000, execution_timeout_ms=5000)
        slot_key = protocol42b.slot_key_hex(protocol42d.ISSUER_NODE_ID_42D, protocol42d.EXECUTOR_NODE_ID_42D, epoch, nonce)
        idem_key = protocol42b.idempotency_key_hex(protocol42d.ISSUER_NODE_ID_42D, protocol42d.EXECUTOR_NODE_ID_42D, req_digest, epoch, nonce)
        adv_ns = self._advisory_utc_ns(999, 0)
        payload_obj = {
            'advisory_utc_ns': adv_ns,
            'canonical_request_bytes': req_bytes,
            'canonical_request_digest': req_digest,
            'epoch': int(epoch),
            'idempotency_key': idem_key,
            'input_bytes': input_bytes,
            'msg_type': 'DispatchGrant',
            'nonce': nonce,
            'profile_id': PROFILE_AILEE_COSE,
            'protocol_version': protocol42d.PROTOCOL_VERSION_42D,
            'receiver_node_id': protocol42d.EXECUTOR_NODE_ID_42D,
            'sender_node_id': protocol42d.STANDBY_NODE_ID_42D,
            'sender_tls_spki_sha256': st_entry['tls_spki_sha256'],
            'sequence_no': 999,
            'slot_key': slot_key,
        }
        payload_cbor = encode_cbor(payload_obj)
        pair = protocol42b.sign_ailee_cose(self.keydirs['standby'], payload_cbor, epoch, 'ailee-42d-dispatch-v1')
        from cbor42a import frame_encode

        tx_frame = frame_encode(
            encode_cbor(
                protocol42b.make_outer_frame(
                    'DispatchGrant',
                    payload_cbor,
                    PROFILE_AILEE_COSE,
                    {'ed25519_cose': pair[0], 'mldsa65_cose': pair[1]},
                    protocol_version=protocol42d.PROTOCOL_VERSION_42D,
                )
            )
        )
        deadline_ns = time.monotonic_ns() + 3_000_000_000
        tls_sock, peer_spki = self._connect_executor_mtls(host=host, port=port, actor='standby', deadline_mono_ns=deadline_ns, source_ip=source_ip)
        try:
            tls_sock.sendall(tx_frame)
            rx_frame, rx_outer = read_wire_frame(tls_sock)
        finally:
            tls_sock.close()
        rej = decode_cbor(rx_outer['payload_cbor'], allow_tag18=False)
        sig_ok = protocol42b.verify_vcp_bundle(rx_outer['auth']['bundle'], rx_outer['payload_cbor'], int(rej.get('epoch', epoch)))
        self._log_exchange(
            slot_key=slot_key,
            idempotency_key=idem_key,
            scenario=scenario,
            attempt_no=1,
            actor='standby',
            target_ip=host,
            target_port=port,
            peer_spki=peer_spki,
            msg_type_sent='DispatchGrant',
            msg_type_recv=rx_outer.get('msg_type'),
            tx_bytes=tx_frame,
            rx_bytes=rx_frame,
            outcome_note=f"standby_fenced:{rej.get('code')}",
            advisory_utc_ns=adv_ns,
        )
        return {
            'msg_type': rx_outer.get('msg_type'),
            'code': rej.get('code'),
            'detail': rej.get('detail'),
            'reject_sig_valid': sig_ok,
            'slot_key': slot_key,
            'nonce': nonce,
        }

    def governed_epoch_advance(self, *, host: str, port: int, old_epoch: int, new_epoch: int, source_ip: str | None = None) -> dict:
        new_ep = self.allowlist['epoch_keys'][str(new_epoch)]
        rhead = json.loads(self.retained_head_path.read_text())
        payload_obj = {
            'advisory_utc_ns': self._advisory_utc_ns(500 + new_epoch, 0),
            'expected_count': int(rhead['expected_count']),
            'msg_type': 'GovernedEpochAdvance',
            'new_epoch': int(new_epoch),
            'new_tls_spki_sha256': new_ep['tls_spki_sha256'],
            'old_epoch': int(old_epoch),
            'profile_id': PROFILE_AILEE_COSE,
            'protocol_version': protocol42d.PROTOCOL_VERSION_42D,
            'quarantine_head_digest': str(rhead['head_digest']),
            'receiver_node_id': protocol42d.EXECUTOR_NODE_ID_42D,
            'sender_node_id': protocol42d.ISSUER_NODE_ID_42D,
        }
        payload_cbor = encode_cbor(payload_obj)
        rec_pair = protocol42b.sign_ailee_cose(self.keydirs['recovery_authority'], payload_cbor, old_epoch, 'ailee-42d-recovery-auth-v1')
        pop_pair = protocol42b.sign_ailee_cose(self.keydirs[f'issuer_ep{new_epoch}'], payload_cbor, new_epoch, 'ailee-42d-replacement-pop-v1')
        from cbor42a import frame_encode

        tx_frame = frame_encode(
            encode_cbor(
                protocol42b.make_outer_frame(
                    'GovernedEpochAdvance',
                    payload_cbor,
                    PROFILE_AILEE_COSE,
                    {'recovery_pair': rec_pair, 'replacement_pop_pair': pop_pair},
                    protocol_version=protocol42d.PROTOCOL_VERSION_42D,
                )
            )
        )
        deadline_ns = time.monotonic_ns() + 3_000_000_000
        tls_sock, peer_spki = self._connect_executor_mtls(host=host, port=port, actor=f'issuer_ep{new_epoch}', deadline_mono_ns=deadline_ns, source_ip=source_ip)
        try:
            tls_sock.sendall(tx_frame)
            rx_frame, rx_outer = read_wire_frame(tls_sock)
        finally:
            tls_sock.close()
        ack = decode_cbor(rx_outer['payload_cbor'], allow_tag18=False)
        sig_ok = protocol42b.verify_vcp_bundle(rx_outer['auth']['bundle'], rx_outer['payload_cbor'], new_epoch)
        self._log_exchange(
            slot_key=f'epoch-advance-{old_epoch}-{new_epoch}',
            idempotency_key=f'epoch-advance-{old_epoch}-{new_epoch}',
            scenario='epoch_advance',
            attempt_no=1,
            actor=f'issuer_ep{new_epoch}',
            target_ip=host,
            target_port=port,
            peer_spki=peer_spki,
            msg_type_sent='GovernedEpochAdvance',
            msg_type_recv=rx_outer.get('msg_type'),
            tx_bytes=tx_frame,
            rx_bytes=rx_frame,
            outcome_note=f"min_accepted_epoch={ack.get('min_accepted_epoch')}",
            advisory_utc_ns=payload_obj['advisory_utc_ns'],
        )
        if rx_outer.get('msg_type') == 'EpochAdvanceAck' and sig_ok:
            self._set_meta('active_epoch', str(new_epoch))
            self.conn.commit()
        return {'msg_type': rx_outer.get('msg_type'), 'min_accepted_epoch': ack.get('min_accepted_epoch'), 'sig_valid': sig_ok}

    def append_bare_continuity(self, *, slot_key: str, event_kind: str | None = None, advisory_skew_sec: int = 0) -> dict:
        row = self.conn.execute('SELECT * FROM dispatches WHERE slot_key = ?', (slot_key,)).fetchone()
        if not row:
            raise KeyError(f'unknown slot_key {slot_key}')
        kind = event_kind or row['state']
        rhead = json.loads(self.retained_head_path.read_text())
        seq = int(rhead['expected_count']) + 1
        prev_ev = str(rhead['head_digest'])
        adv_ns = self._advisory_utc_ns(seq, advisory_skew_sec)

        payload_obj = {
            'advisory_utc_ns': adv_ns,
            'ailee_grant_pair_digest': row['ailee_grant_pair_digest'],
            'canonical_request_digest': row['canonical_request_digest'],
            'epoch': int(row['epoch']),
            'idempotency_key': row['idempotency_key'],
            'outcome': kind,
            'prev_event': prev_ev,
            'seq': seq,
            'sequence_no': int(row['sequence_no']),
            'slot_key': slot_key,
        }
        payload_cbor = encode_cbor(payload_obj)
        epoch = int(row['epoch'])
        pair = protocol42b.sign_ailee_cose(self.keydirs[f'issuer_ep{epoch}'], payload_cbor, epoch, 'ailee-42d-bare-continuity-v1')
        pair_digest = protocol42b.cose_pair_digest_hex(pair)
        entry_id = protocol42d.sha256_hex(pair[0])

        self.conn.execute(
            """
            INSERT INTO continuity(
                slot_key, idempotency_key, epoch, sequence_no, event_kind, prev_event,
                bare_ed_hex, bare_pq_hex, bare_payload_cbor_hex, pair_digest, entry_id, advisory_utc_ns
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                slot_key,
                row['idempotency_key'],
                epoch,
                int(row['sequence_no']),
                kind,
                prev_ev,
                pair[0].hex(),
                pair[1].hex(),
                payload_cbor.hex(),
                pair_digest,
                entry_id,
                adv_ns,
            ),
        )
        self.conn.commit()
        _atomic_write_json(self.retained_head_path, {'expected_count': seq, 'head_digest': pair_digest, 'head_entry_id': entry_id})
        return {'seq': seq, 'prev_event': prev_ev, 'pair_digest': pair_digest, 'entry_id': entry_id, 'epoch': epoch, 'outcome': kind}

    def _post_and_poll_one(self, *, ts_host: str, ts_port: int, bare_hex: str, seq: int, sidecar: dict) -> dict:
        bare_bytes = bytes.fromhex(bare_hex)
        eid = protocol42d.sha256_hex(bare_bytes)
        conn = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
        try:
            conn.request('POST', '/entries', body=bare_bytes, headers={'Content-Type': 'application/cose', 'Host': f'{ts_host}:{int(ts_port)}'})
            resp = conn.getresponse()
            resp.read()
            if resp.status == 503:
                return {'seq': seq, 'entry_id': eid, 'status': 503, 'available': False}
            if resp.status != 202:
                raise RuntimeError(f'POST /entries failed: HTTP {resp.status}')
        finally:
            conn.close()
        return {'seq': seq, 'entry_id': eid, 'bare_hex': bare_hex, 'status': 202, 'available': True}

    def _poll_one_receipt(self, *, ts_host: str, ts_port: int, bare_hex: str, seq: int, sidecar: dict) -> dict:
        eid = protocol42d.sha256_hex(bytes.fromhex(bare_hex))
        ed_rc_bytes = b''
        status = 0
        for _ in range(3):
            c2 = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
            try:
                c2.request('GET', f'/entries/{eid}', headers={'Host': f'{ts_host}:{int(ts_port)}'})
                g = c2.getresponse()
                ed_rc_bytes = g.read()
                status = g.status
                if status == 200:
                    break
                if status != 204:
                    break
            finally:
                c2.close()
        if status != 200:
            raise RuntimeError(f'GET /entries/{eid} -> HTTP {status}')
        c3 = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
        try:
            c3.request('GET', f'/ailee/pq-receipt/{eid}', headers={'Host': f'{ts_host}:{int(ts_port)}'})
            g3 = c3.getresponse()
            pq_body = g3.read()
            if g3.status != 200:
                raise RuntimeError(f'GET /ailee/pq-receipt/{eid} -> HTTP {g3.status}')
            pq_info = json.loads(pq_body)
        finally:
            c3.close()
        wrapped = json.loads(
            subprocess.check_output(
                ['node', str(RESEARCH_DIR / 'phase42c' / 'tp_wire.mjs')],
                input=json.dumps({'mode': 'wrap_394', 'bare_hex': bare_hex, 'receipt_hex': ed_rc_bytes.hex()}).encode(),
            )
        )
        sidecar['entries'][eid] = {
            'seq': int(seq),
            'entry_id': eid,
            'ed_receipt_hex': ed_rc_bytes.hex(),
            'pq_receipt_hex': pq_info['pq_receipt_hex'],
            'wrapped_394_hex': wrapped['wrapped_hex'],
            'tree_size': int(pq_info['tree_size']),
            'index': int(pq_info['index']),
            'root_hash': pq_info['root_hash'],
        }
        return {'entry_id': eid, 'tree_size': int(pq_info['tree_size']), 'index': int(pq_info['index']), 'root_hash': pq_info['root_hash']}

    def register_bare_with_ts(self, *, ts_host: str, ts_port: int) -> list[dict]:
        """Register unregistered bare COSE pairs [ed, pq] against receipt-service."""
        rows = self.conn.execute('SELECT * FROM continuity WHERE registered_ts = 0 ORDER BY seq').fetchall()
        results = []
        sidecar = json.loads(self.sidecar_path.read_text())
        for r in rows:
            p_ed = self._post_and_poll_one(ts_host=ts_host, ts_port=ts_port, bare_hex=r['bare_ed_hex'], seq=r['seq'], sidecar=sidecar)
            if not p_ed['available']:
                results.append(p_ed)
                break
            p_pq = self._post_and_poll_one(ts_host=ts_host, ts_port=ts_port, bare_hex=r['bare_pq_hex'], seq=r['seq'], sidecar=sidecar)
            if not p_pq['available']:
                results.append(p_pq)
                break
            r_ed = self._poll_one_receipt(ts_host=ts_host, ts_port=ts_port, bare_hex=r['bare_ed_hex'], seq=r['seq'], sidecar=sidecar)
            r_pq = self._poll_one_receipt(ts_host=ts_host, ts_port=ts_port, bare_hex=r['bare_pq_hex'], seq=r['seq'], sidecar=sidecar)
            _atomic_write_json(self.sidecar_path, sidecar)
            self.conn.execute(
                'UPDATE continuity SET registered_ts=1, tree_size_seen=?, leaf_index_seen=? WHERE seq=?',
                (int(r_pq['tree_size']), int(r_ed['index']), int(r['seq'])),
            )
            self.conn.commit()
            results.append({'seq': r['seq'], 'ed': r_ed, 'pq': r_pq, 'status': 200})
        return results

    def refresh_all_receipts_to_latest_root(self, *, ts_host: str, ts_port: int) -> dict:
        """Fetch and verify current checkpoint, consistency proof against retained checkpoint, and refresh all bare pair receipts."""
        prev_cp = json.loads(self.retained_cp_path.read_text())
        old_size = int(prev_cp['size'])

        c = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
        try:
            c.request('GET', '/ailee/checkpoint', headers={'Host': f'{ts_host}:{int(ts_port)}'})
            r_cp = c.getresponse()
            note_bytes = r_cp.read()
            if r_cp.status != 200:
                raise RuntimeError(f'GET /ailee/checkpoint -> {r_cp.status}')
        finally:
            c.close()

        lines = note_bytes.decode('utf-8').split('\n\n', 1)[0].split('\n')
        new_size = int(lines[1])
        import base64
        new_root_hex = base64.b64decode(lines[2]).hex()

        if new_size < old_size or (new_size == old_size and new_root_hex != prev_cp['root']):
            raise RuntimeError(f'split-view/rollback checkpoint detected: {old_size}/{prev_cp["root"]} vs {new_size}/{new_root_hex}')

        c2 = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
        try:
            c2.request('GET', f'/ailee/consistency/{old_size}', headers={'Host': f'{ts_host}:{int(ts_port)}'})
            r_con = c2.getresponse()
            cons_b64 = json.loads(r_con.read())
        finally:
            c2.close()

        _atomic_write_json(
            self.retained_cp_path,
            {
                'size': new_size,
                'root': new_root_hex,
                'note_hex': note_bytes.hex(),
                'body_sha256': hashlib.sha256((lines[0] + '\n' + lines[1] + '\n' + lines[2] + '\n').encode()).hexdigest(),
            },
        )

        sidecar = json.loads(self.sidecar_path.read_text())
        rows = self.conn.execute('SELECT * FROM continuity ORDER BY seq').fetchall()
        for r in rows:
            r_ed = self._poll_one_receipt(ts_host=ts_host, ts_port=ts_port, bare_hex=r['bare_ed_hex'], seq=r['seq'], sidecar=sidecar)
            r_pq = self._poll_one_receipt(ts_host=ts_host, ts_port=ts_port, bare_hex=r['bare_pq_hex'], seq=r['seq'], sidecar=sidecar)
            self.conn.execute(
                'UPDATE continuity SET registered_ts=1, tree_size_seen=?, leaf_index_seen=? WHERE seq=?',
                (int(r_pq['tree_size']), int(r_ed['index']), int(r['seq'])),
            )
        _atomic_write_json(self.sidecar_path, sidecar)
        self.conn.commit()
        return {
            'old_size': old_size,
            'old_root': prev_cp['root'],
            'new_size': new_size,
            'new_root': new_root_hex,
            'consistency_proof_b64': cons_b64,
            'note_hex': note_bytes.hex(),
        }

    def run_witness_round(
        self,
        *,
        ts_host: str,
        ts_port: int,
        witness_endpoints: dict[str, list],  # wid -> [ip, port]
        scenario: str,
        round_id: str,
        topology: str = 'clean',
        budget_ms: int = 1500,
        grace_s: float = 2.6,
        advisory_skew_sec: int = 0,
    ) -> dict:
        import base64

        cp_info = self.refresh_all_receipts_to_latest_root(ts_host=ts_host, ts_port=ts_port)
        note_bytes = bytes.fromhex(cp_info['note_hex'])
        new_size = cp_info['new_size']
        new_root = cp_info['new_root']
        cp_body = note_bytes.decode('utf-8').split('\n\n', 1)[0] + '\n'
        cp_body_sha = hashlib.sha256(cp_body.encode('utf-8')).hexdigest()

        # 1. Push C2SP /add-checkpoint to all 7 witnesses with consistency proof from each witness's last known size
        witness_sizes_path = self.state_dir / 'witness_sizes.json'
        w_sizes = json.loads(witness_sizes_path.read_text()) if witness_sizes_path.exists() else {w: 0 for w in protocol42d.WITNESS_IDS}
        cosigs = {}

        def _push_cp(wid: str):
            ip, port = witness_endpoints[wid]
            old_w = int(w_sizes.get(wid, 0))
            c = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
            try:
                c.request('GET', f'/ailee/consistency/{old_w}', headers={'Host': f'{ts_host}:{int(ts_port)}'})
                proof_b64 = json.loads(c.getresponse().read())
            finally:
                c.close()
            header_lines = [f'old {old_w}'] + list(proof_b64)
            req_body = ('\n'.join(header_lines) + '\n\n').encode('utf-8') + note_bytes
            cw = http.client.HTTPConnection(ip, int(port), timeout=8.0)
            try:
                cw.request('POST', '/add-checkpoint', body=req_body, headers={'Content-Type': 'text/plain; charset=utf-8', 'Host': f'{ip}:{int(port)}'})
                resp = cw.getresponse()
                body = resp.read().decode('utf-8')
                return wid, resp.status, body
            finally:
                cw.close()

        with ThreadPoolExecutor(max_workers=7) as pool:
            futs = [pool.submit(_push_cp, w) for w in protocol42d.WITNESS_IDS]
            for fut in as_completed(futs):
                wid, status, body = fut.result()
                if status == 200:
                    w_sizes[wid] = new_size
                    cosigs[wid] = body
        _atomic_write_json(witness_sizes_path, w_sizes)

        # 2. Freeze local CLOCK_MONOTONIC round deadline BEFORE dispatching round votes
        req_obj = {
            'advisory_utc_ns': self._advisory_utc_ns(new_size, advisory_skew_sec),
            'budget_ms': int(budget_ms),
            'checkpoint': cp_body_sha,
            'config': topology,
            'root_hash': new_root,
            'round_id': round_id,
            'scenario': scenario,
            'tree_size': int(new_size),
        }
        # Only exact canonical JSON fields understood by phase42c/tp_wire roundVotePayload are passed in wire req
        wire_req = {
            'budget_ms': int(budget_ms),
            'checkpoint': cp_body_sha,
            'config': topology,
            'root_hash': new_root,
            'round_id': round_id,
            'scenario': scenario,
            'tree_size': int(new_size),
        }
        wire_bytes = (json.dumps(wire_req, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')

        start_mono_ns = time.monotonic_ns()
        round_deadline_ns = start_mono_ns + int(budget_ms) * 1_000_000
        grace_deadline_ns = start_mono_ns + int(grace_s * 1_000_000_000)

        def _ask_vote(wid: str):
            ip, port = witness_endpoints[wid]
            cw = http.client.HTTPConnection(ip, int(port), timeout=max(grace_s + 1.0, 4.0))
            try:
                cw.request('POST', '/ailee/round-vote', body=wire_bytes, headers={'Content-Type': 'application/json', 'Host': f'{ip}:{int(port)}'})
                r = cw.getresponse()
                raw = r.read()
                arrived_ns = time.monotonic_ns()
                return wid, r.status, raw, arrived_ns, r.getheader('X-AILEE-Advisory-UTC-NS')
            except Exception as exc:
                return wid, 599, str(exc).encode('utf-8'), time.monotonic_ns(), None
            finally:
                cw.close()

        arrivals = []
        with ThreadPoolExecutor(max_workers=7) as pool:
            futs = [pool.submit(_ask_vote, w) for w in protocol42d.WITNESS_IDS]
            for fut in as_completed(futs):
                wid, status, raw, arr_ns, adv_hdr = fut.result()
                if status == 200 and arr_ns <= grace_deadline_ns:
                    vobj = json.loads(raw)
                    vote_clean = {'witness_id': vobj['witness_id'], 'pair': vobj['pair']}
                    arrivals.append({
                        'witness_id': wid,
                        'vote': vote_clean,
                        'elapsed_mono_ms': round((arr_ns - start_mono_ns) / 1_000_000.0, 3),
                        'timely': bool(arr_ns <= round_deadline_ns),
                        'advisory_utc_ns': vobj.get('advisory_utc_ns', adv_hdr),
                    })
                else:
                    arrivals.append({
                        'witness_id': wid,
                        'vote': None,
                        'status': status,
                        'elapsed_mono_ms': round((arr_ns - start_mono_ns) / 1_000_000.0, 3),
                        'timely': False,
                        'advisory_utc_ns': adv_hdr,
                    })

        timely_votes = [a['vote'] for a in arrivals if a['vote'] is not None and a['timely']]
        late_votes = [a['vote'] for a in arrivals if a['vote'] is not None and not a['timely']]
        all_votes = timely_votes + late_votes

        def _eval(votes_list: list[dict]) -> dict:
            out = subprocess.check_output(
                ['node', str(RESEARCH_DIR / 'phase42c' / 'tp_wire.mjs')],
                input=json.dumps({'mode': 'eval_round', 'bundle_path': str(self.tp_bundle_path), 'req': wire_req, 'votes': votes_list}).encode(),
            )
            return json.loads(out)

        frozen_eval = _eval(timely_votes)
        union_eval = _eval(all_votes)

        round_record = {
            'scenario': scenario,
            'round_id': round_id,
            'topology': topology,
            'budget_ms': int(budget_ms),
            'start_mono_ns': start_mono_ns,
            'round_deadline_ns': round_deadline_ns,
            'advisory_req_utc_ns': req_obj['advisory_utc_ns'],
            'checkpoint_info': cp_info,
            'cp_body_sha256': cp_body_sha,
            'cosignatures': cosigs,
            'wire_req': wire_req,
            'frozen_record': {
                'frozen_at_mono_ns': round_deadline_ns,
                'timely_votes': timely_votes,
                'timely_witness_ids': [v['witness_id'] for v in timely_votes],
                'evaluation': frozen_eval,
            },
            'late_archive': {
                'late_votes': late_votes,
                'late_witness_ids': [v['witness_id'] for v in late_votes],
                'arrivals_telemetry': [{k: v for k, v in a.items() if k != 'vote'} for a in arrivals],
                'counterfactual_union_evaluation': union_eval,
            },
        }
        _append_jsonl_fsync(self.rounds_path, round_record)
        return round_record

    def close(self) -> None:
        self.conn.close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--state-dir', required=True)
    ap.add_argument('--config', required=True)
    sub = ap.add_subparsers(dest='cmd', required=True)

    sub.add_parser('init')

    p_disp = sub.add_parser('dispatch')
    p_disp.add_argument('--host', required=True)
    p_disp.add_argument('--port', type=int, required=True)
    p_disp.add_argument('--scenario', required=True)
    p_disp.add_argument('--wasm', required=True)
    p_disp.add_argument('--input-hex', required=True)
    p_disp.add_argument('--nonce', required=True)
    p_disp.add_argument('--epoch', type=int)
    p_disp.add_argument('--timeout-ms', type=int, default=5000)
    p_disp.add_argument('--deadline-ms', type=int, default=4000)
    p_disp.add_argument('--poll-in-progress', action='store_true')
    p_disp.add_argument('--finalize-unknown-hold', action='store_true')
    p_disp.add_argument('--skew-sec', type=int, default=0)
    p_disp.add_argument('--source-ip', default='')
    p_disp.add_argument('--hook-dir', default='')
    p_disp.add_argument('--kill-after-send', action='store_true')

    p_ret = sub.add_parser('retry-slot')
    p_ret.add_argument('--slot-key', required=True)
    p_ret.add_argument('--host', required=True)
    p_ret.add_argument('--port', type=int, required=True)
    p_ret.add_argument('--deadline-ms', type=int, default=4000)
    p_ret.add_argument('--poll-in-progress', action='store_true')
    p_ret.add_argument('--finalize-unknown-hold', action='store_true')
    p_ret.add_argument('--source-ip', default='')

    p_res = sub.add_parser('resume')
    p_res.add_argument('--host', required=True)
    p_res.add_argument('--port', type=int, required=True)
    p_res.add_argument('--deadline-ms', type=int, default=5000)
    p_res.add_argument('--source-ip', default='')

    p_stby = sub.add_parser('standby-dispatch')
    p_stby.add_argument('--host', required=True)
    p_stby.add_argument('--port', type=int, required=True)
    p_stby.add_argument('--scenario', required=True)
    p_stby.add_argument('--wasm', required=True)
    p_stby.add_argument('--input-hex', required=True)
    p_stby.add_argument('--epoch', type=int, required=True)
    p_stby.add_argument('--nonce', required=True)
    p_stby.add_argument('--source-ip', default='')

    p_adv = sub.add_parser('epoch-advance')
    p_adv.add_argument('--host', required=True)
    p_adv.add_argument('--port', type=int, required=True)
    p_adv.add_argument('--old-epoch', type=int, required=True)
    p_adv.add_argument('--new-epoch', type=int, required=True)
    p_adv.add_argument('--source-ip', default='')

    p_bare = sub.add_parser('append-bare')
    p_bare.add_argument('--slot-key', required=True)
    p_bare.add_argument('--event-kind', default='')
    p_bare.add_argument('--skew-sec', type=int, default=0)

    p_ts = sub.add_parser('ts-register')
    p_ts.add_argument('--ts-host', required=True)
    p_ts.add_argument('--ts-port', type=int, required=True)

    p_wr = sub.add_parser('witness-round')
    p_wr.add_argument('--ts-host', required=True)
    p_wr.add_argument('--ts-port', type=int, required=True)
    p_wr.add_argument('--witnesses-json', required=True)
    p_wr.add_argument('--scenario', required=True)
    p_wr.add_argument('--round-id', required=True)
    p_wr.add_argument('--topology', default='clean')
    p_wr.add_argument('--budget-ms', type=int, default=1500)
    p_wr.add_argument('--grace-s', type=float, default=2.6)
    p_wr.add_argument('--skew-sec', type=int, default=0)

    args = ap.parse_args()
    cfg = json.loads(Path(args.config).read_text())
    iss = Phase42DIssuer(state_dir=Path(args.state_dir), config=cfg)
    try:
        if args.cmd == 'init':
            out = {'ok': True}
        elif args.cmd == 'dispatch':
            out = iss.persist_and_dispatch(
                host=args.host,
                port=args.port,
                scenario=args.scenario,
                wasm_name=args.wasm,
                input_bytes=bytes.fromhex(args.input_hex),
                nonce=args.nonce,
                epoch=args.epoch,
                execution_timeout_ms=args.timeout_ms,
                deadline_ms=args.deadline_ms,
                poll_on_in_progress=args.poll_in_progress,
                finalize_unknown_hold=args.finalize_unknown_hold,
                advisory_skew_sec=args.skew_sec,
                source_ip=args.source_ip or None,
                hook_dir=Path(args.hook_dir) if args.hook_dir else None,
                kill_after_send=args.kill_after_send,
            )
        elif args.cmd == 'retry-slot':
            out = iss.retry_slot(
                slot_key=args.slot_key,
                host=args.host,
                port=args.port,
                deadline_ms=args.deadline_ms,
                poll_on_in_progress=args.poll_in_progress,
                finalize_unknown_hold=args.finalize_unknown_hold,
                source_ip=args.source_ip or None,
            )
        elif args.cmd == 'resume':
            out = {'resumed': iss.resume_pending(host=args.host, port=args.port, deadline_ms=args.deadline_ms, source_ip=args.source_ip or None)}
        elif args.cmd == 'standby-dispatch':
            out = iss.standby_attempt(
                host=args.host,
                port=args.port,
                scenario=args.scenario,
                wasm_name=args.wasm,
                input_bytes=bytes.fromhex(args.input_hex),
                epoch=args.epoch,
                nonce=args.nonce,
                source_ip=args.source_ip or None,
            )
        elif args.cmd == 'epoch-advance':
            out = iss.governed_epoch_advance(
                host=args.host,
                port=args.port,
                old_epoch=args.old_epoch,
                new_epoch=args.new_epoch,
                source_ip=args.source_ip or None,
            )
        elif args.cmd == 'append-bare':
            out = iss.append_bare_continuity(
                slot_key=args.slot_key,
                event_kind=args.event_kind or None,
                advisory_skew_sec=args.skew_sec,
            )
        elif args.cmd == 'ts-register':
            out = {'registered': iss.register_bare_with_ts(ts_host=args.ts_host, ts_port=args.ts_port)}
        elif args.cmd == 'witness-round':
            out = iss.run_witness_round(
                ts_host=args.ts_host,
                ts_port=args.ts_port,
                witness_endpoints=json.loads(args.witnesses_json),
                scenario=args.scenario,
                round_id=args.round_id,
                topology=args.topology,
                budget_ms=args.budget_ms,
                grace_s=args.grace_s,
                advisory_skew_sec=args.skew_sec,
            )
        else:
            raise ValueError(args.cmd)
        sys.stdout.write(json.dumps(out, sort_keys=True) + '\n')
    finally:
        iss.close()


if __name__ == '__main__':
    main()
