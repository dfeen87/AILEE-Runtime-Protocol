"""Phase 42D multi-host executor daemon (host-b).

Enforces 42A mTLS 1.3 (0-RTT disabled) + pinned SPKI + RFC 8949 s4.2 pre-auth bounds,
42B atomic slot admission + decoupled 41D native WasmEdge supervision, 42D anti-failover
standby coordinator fencing (AUTHORITY_FENCED), governed epoch fencing (min_accepted_epoch
+ STALE_EPOCH), and local monotonic execution deadlines immune to peer UTC clock skew.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
RESEARCH_DIR = HERE.parent
for _p in (str(RESEARCH_DIR / 'phase41d'), str(RESEARCH_DIR / 'phase42a'), str(RESEARCH_DIR / 'phase42b'), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import protocol42b  # noqa: E402
import protocol42d  # noqa: E402
import supervisor  # noqa: E402
from cbor42a import WireParseError, decode_cbor, encode_cbor  # noqa: E402
from transport import (  # noqa: E402
    PRE_AUTH_TIMEOUT_S,
    PROFILE_AILEE_COSE,
    PROFILE_VCP_NATIVE,
    build_tls_context,
    cert_spki_sha256,
    read_wire_frame,
    write_wire_frame,
)


def init_executor_db(db_path: Path):
    conn = protocol42b.open_wal_db(db_path, check_same_thread=False)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS meta (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        );
        INSERT OR IGNORE INTO meta (k, v) VALUES ('min_accepted_epoch', '1');
        INSERT OR IGNORE INTO meta (k, v) VALUES ('quarantined', '0');

        CREATE TABLE IF NOT EXISTS dispatches (
            slot_key TEXT PRIMARY KEY,
            idempotency_key TEXT NOT NULL,
            issuer_node_id TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            sequence_no INTEGER NOT NULL,
            nonce TEXT NOT NULL,
            canonical_request_digest TEXT NOT NULL,
            ailee_grant_pair_digest TEXT NOT NULL,
            wasm_name TEXT NOT NULL,
            input_hex TEXT NOT NULL,
            fuel_limit INTEGER NOT NULL,
            timeout_ms INTEGER NOT NULL,
            advisory_utc_ns INTEGER NOT NULL,
            state TEXT NOT NULL,
            spawn_count INTEGER NOT NULL,
            outcome TEXT,
            reason TEXT,
            output_hex TEXT,
            gas_used INTEGER,
            exec_elapsed_mono_ms INTEGER,
            pid INTEGER,
            pgid INTEGER,
            proc_identity_json TEXT,
            receipt_payload_cbor BLOB,
            receipt_bundle_json TEXT,
            created_mono_ns INTEGER NOT NULL,
            updated_mono_ns INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS worker_invocations (
            inv_id INTEGER PRIMARY KEY AUTOINCREMENT,
            slot_key TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            sequence_no INTEGER NOT NULL,
            nonce TEXT NOT NULL,
            pid INTEGER NOT NULL,
            pgid INTEGER NOT NULL,
            proc_identity_json TEXT NOT NULL,
            armed_mono_ns INTEGER NOT NULL,
            finished_mono_ns INTEGER,
            exit_code INTEGER,
            signal_num INTEGER,
            deadline_met INTEGER,
            spawn_count INTEGER NOT NULL DEFAULT 1,
            admission_code TEXT
        );

        CREATE TABLE IF NOT EXISTS epoch_transitions (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            old_epoch INTEGER NOT NULL,
            new_epoch INTEGER NOT NULL,
            quarantine_head_digest TEXT NOT NULL,
            expected_count INTEGER NOT NULL,
            new_tls_spki_sha256 TEXT NOT NULL,
            committed_mono_ns INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS anomalies (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT NOT NULL,
            slot_key TEXT,
            idempotency_key TEXT,
            sender_node_id TEXT,
            epoch INTEGER,
            advisory_utc_ns INTEGER,
            detail TEXT NOT NULL,
            mono_ns INTEGER NOT NULL
        );
        """
    )
    invocation_cols = {row[1] for row in conn.execute('PRAGMA table_info(worker_invocations)').fetchall()}
    if 'spawn_count' not in invocation_cols:
        conn.execute('ALTER TABLE worker_invocations ADD COLUMN spawn_count INTEGER NOT NULL DEFAULT 1')
    if 'admission_code' not in invocation_cols:
        conn.execute('ALTER TABLE worker_invocations ADD COLUMN admission_code TEXT')
    conn.commit()
    return conn


class Phase42DExecutor:
    def __init__(
        self,
        *,
        bind_ip: str,
        state_dir: Path,
        allowlist: dict,
        cert_file: str,
        key_file: str,
        ca_file: str,
        skew_sec: int = 0,
        hook_dir: Path | None = None,
        pilot_max_total_grants: int | None = None,
    ):
        self.bind_ip = bind_ip
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.runs_dir = self.state_dir / 'runs'
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.allowlist = allowlist
        self.skew_sec = int(skew_sec)
        if pilot_max_total_grants is not None and int(pilot_max_total_grants) < 1:
            raise ValueError('pilot_max_total_grants must be positive')
        self.pilot_max_total_grants = int(pilot_max_total_grants) if pilot_max_total_grants is not None else None
        self.hook_dir = Path(hook_dir) if hook_dir else None
        if self.hook_dir:
            self.hook_dir.mkdir(parents=True, exist_ok=True)

        self.db_lock = threading.RLock()
        self.conn = init_executor_db(self.state_dir / 'executor.sqlite3')
        self.events_lock = threading.Lock()
        self.inflight_events: dict[str, threading.Event] = {}
        self._stop = threading.Event()

        self.exe_entry = allowlist['executor']
        self.standby_entry = allowlist['fenced_standby']
        self.rec_entry = allowlist['recovery_authority']
        self.worker_bin = Path(os.environ['AILEE_41D_WORKER']).resolve()
        self.worker_digest = hashlib.sha256(self.worker_bin.read_bytes()).hexdigest()

        self._validate_roles_disjoint()
        self._recover_unfinished_on_startup()

        self.tls_ctx = build_tls_context(server=True, cert_file=cert_file, key_file=key_file, ca_file=ca_file)
        assert self.tls_ctx.maximum_version == ssl.TLSVersion.TLSv1_3
        assert self.tls_ctx.minimum_version == ssl.TLSVersion.TLSv1_3
        assert getattr(self.tls_ctx, 'num_tickets', 0) == 0

    def _validate_roles_disjoint(self) -> None:
        ed_keys = [self.exe_entry['ed25519_pub_hex'], self.standby_entry['ed25519_pub_hex'], self.rec_entry['ed25519_pub_hex']]
        pq_keys = [self.exe_entry['mldsa65_pub_hex'], self.standby_entry['mldsa65_pub_hex'], self.rec_entry['mldsa65_pub_hex']]
        for ep in self.allowlist['epoch_keys'].values():
            ed_keys.append(ep['ed25519_pub_hex'])
            pq_keys.append(ep['mldsa65_pub_hex'])
        if len(set(ed_keys)) != len(ed_keys) or len(set(pq_keys)) != len(pq_keys):
            raise ValueError('raw public-key role collision in 42D executor allowlist')

    def _get_meta(self, key: str) -> str:
        row = self.conn.execute('SELECT v FROM meta WHERE k = ?', (key,)).fetchone()
        return row['v'] if row else ''

    def _set_meta(self, key: str, value: str) -> None:
        self.conn.execute('INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', (key, value))

    def _record_anomaly(
        self,
        *,
        code: str,
        detail: str,
        slot_key: str | None = None,
        idempotency_key: str | None = None,
        sender_node_id: str | None = None,
        epoch: int | None = None,
        advisory_utc_ns: int | None = None,
    ) -> None:
        with self.db_lock:
            self.conn.execute(
                """
                INSERT INTO anomalies(code, slot_key, idempotency_key, sender_node_id, epoch, advisory_utc_ns, detail, mono_ns)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (code, slot_key, idempotency_key, sender_node_id, epoch, advisory_utc_ns, detail, time.monotonic_ns()),
            )
            self.conn.commit()

    def _advisory_utc_ns(self) -> int:
        return int(time.time_ns() + (self.skew_sec * 1_000_000_000))

    def _sign_response(self, msg_type: str, payload_obj: dict, epoch: int, nonce: str) -> dict:
        payload_cbor = encode_cbor(payload_obj)
        bundle = protocol42b.sign_vcp_bundle(payload_cbor, epoch, nonce)
        return protocol42b.make_outer_frame(
            msg_type,
            payload_cbor,
            PROFILE_VCP_NATIVE,
            {'bundle': bundle},
            protocol_version=protocol42d.PROTOCOL_VERSION_42D,
        )

    def _sign_reject(self, code: str, detail: str, *, epoch: int = 1, nonce: str = 'reject') -> dict:
        return self._sign_response(
            'WireReject',
            {
                'advisory_utc_ns': self._advisory_utc_ns(),
                'code': code,
                'detail': detail,
                'epoch': int(epoch),
                'msg_type': 'WireReject',
                'nonce': nonce,
                'profile_id': PROFILE_VCP_NATIVE,
                'protocol_version': protocol42d.PROTOCOL_VERSION_42D,
                'receiver_node_id': protocol42d.ISSUER_NODE_ID_42D,
                'sender_ed25519_pub_hex': self.exe_entry['ed25519_pub_hex'],
                'sender_mldsa65_pub_hex': self.exe_entry['mldsa65_pub_hex'],
                'sender_node_id': protocol42d.EXECUTOR_NODE_ID_42D,
                'sender_tls_spki_sha256': self.exe_entry['tls_spki_sha256'],
            },
            epoch,
            nonce,
        )

    def _make_receipt_payload(
        self,
        *,
        receiver_node_id: str,
        slot_key: str,
        idempotency_key: str,
        canonical_request_digest: str,
        ailee_grant_pair_digest: str,
        epoch: int,
        sequence_no: int,
        nonce: str,
        outcome: str,
        reason: str,
        output_hex: str | None,
        gas_used: int | None,
        exec_elapsed_mono_ms: int,
        exec_deadline_mono_ms: int,
    ) -> dict:
        return {
            'advisory_utc_ns': self._advisory_utc_ns(),
            'ailee_grant_pair_digest': ailee_grant_pair_digest,
            'canonical_request_digest': canonical_request_digest,
            'epoch': int(epoch),
            'exec_deadline_mono_ms': int(exec_deadline_mono_ms),
            'exec_elapsed_mono_ms': int(exec_elapsed_mono_ms),
            'gas_used': gas_used,
            'idempotency_key': idempotency_key,
            'msg_type': 'ExecutionReceipt',
            'nonce': nonce,
            'outcome': outcome,
            'output_hex': output_hex,
            'profile_id': PROFILE_VCP_NATIVE,
            'protocol_version': protocol42d.PROTOCOL_VERSION_42D,
            'reason': reason,
            'receiver_node_id': receiver_node_id,
            'sender_ed25519_pub_hex': self.exe_entry['ed25519_pub_hex'],
            'sender_mldsa65_pub_hex': self.exe_entry['mldsa65_pub_hex'],
            'sender_node_id': protocol42d.EXECUTOR_NODE_ID_42D,
            'sender_tls_spki_sha256': self.exe_entry['tls_spki_sha256'],
            'sequence_no': int(sequence_no),
            'slot_key': slot_key,
        }

    def _serialize_terminal_receipt(self, row) -> dict:
        b = json.loads(row['receipt_bundle_json'])
        bundle = dict(
            b,
            ed25519_sig=bytes.fromhex(b['ed25519_sig_hex']),
            mldsa65_sig=bytes.fromhex(b['mldsa65_sig_hex']),
        )
        bundle.pop('ed25519_sig_hex', None)
        bundle.pop('mldsa65_sig_hex', None)
        payload_cbor = bytes(row['receipt_payload_cbor'])
        return protocol42b.make_outer_frame(
            'ExecutionReceipt',
            payload_cbor,
            PROFILE_VCP_NATIVE,
            {'bundle': bundle},
            protocol_version=protocol42d.PROTOCOL_VERSION_42D,
        )

    def _recover_unfinished_on_startup(self) -> None:
        with self.db_lock:
            rows = self.conn.execute(
                "SELECT * FROM dispatches WHERE state IN ('ADMITTED_PRE_SPAWN', 'WORKER_ARMED', 'EXECUTING')"
            ).fetchall()
            for r in rows:
                gone = False
                if r['state'] == 'ADMITTED_PRE_SPAWN' or not r['proc_identity_json']:
                    gone = True
                else:
                    prior = json.loads(r['proc_identity_json'])
                    res = supervisor.wait_gone(prior, seconds=3)
                    gone = (res == 'CONFIRMED_GONE')
                if not gone:
                    self._set_meta('quarantined', '1')
                    self._record_anomaly(
                        code='CONTAINMENT_FAILURE_QUARANTINED',
                        slot_key=r['slot_key'],
                        idempotency_key=r['idempotency_key'],
                        sender_node_id=r['issuer_node_id'],
                        epoch=r['epoch'],
                        detail='matching child process still alive or probe inconclusive after crash',
                    )
                    self.conn.commit()
                    continue

                payload_obj = self._make_receipt_payload(
                    receiver_node_id=r['issuer_node_id'],
                    slot_key=r['slot_key'],
                    idempotency_key=r['idempotency_key'],
                    canonical_request_digest=r['canonical_request_digest'],
                    ailee_grant_pair_digest=r['ailee_grant_pair_digest'],
                    epoch=r['epoch'],
                    sequence_no=r['sequence_no'],
                    nonce=r['nonce'],
                    outcome='TERMINAL_HOLD',
                    reason='indeterminate_termination',
                    output_hex=None,
                    gas_used=None,
                    exec_elapsed_mono_ms=0,
                    exec_deadline_mono_ms=r['timeout_ms'],
                )
                payload_cbor = encode_cbor(payload_obj)
                bundle = protocol42b.sign_vcp_bundle(payload_cbor, r['epoch'], r['nonce'])
                bundle_json = json.dumps(
                    {
                        k: (v.hex() if isinstance(v, bytes) else v)
                        for k, v in bundle.items()
                    }
                    | {
                        'ed25519_sig_hex': bundle['ed25519_sig'].hex(),
                        'mldsa65_sig_hex': bundle['mldsa65_sig'].hex(),
                    },
                    sort_keys=True,
                )
                # Remove non-JSON raw bytes keys if present
                bundle_dict = json.loads(bundle_json)
                bundle_dict.pop('ed25519_sig', None)
                bundle_dict.pop('mldsa65_sig', None)
                bundle_json = json.dumps(bundle_dict, sort_keys=True)
                self.conn.execute(
                    """
                    UPDATE dispatches
                    SET state='TERMINAL_HOLD', outcome='TERMINAL_HOLD', reason='indeterminate_termination',
                        receipt_payload_cbor=?, receipt_bundle_json=?, updated_mono_ns=?
                    WHERE slot_key=?
                    """,
                    (payload_cbor, bundle_json, time.monotonic_ns(), r['slot_key']),
                )
            self.conn.commit()

    def _emit_hook(self, filename: str, data: dict) -> None:
        if not self.hook_dir:
            return
        p = self.hook_dir / filename
        tmp = p.with_name(p.name + '.tmp')
        tmp.write_bytes((json.dumps(data, sort_keys=True) + '\n').encode())
        os.replace(tmp, p)

    def _maybe_wait_send_hook(self, nonce: str) -> None:
        if not self.hook_dir:
            return
        hold_f = self.hook_dir / f'{nonce}.hold_before_send'
        rel_f = self.hook_dir / f'{nonce}.release'
        if not hold_f.exists():
            return
        deadline = time.monotonic() + 10.0
        while not rel_f.exists() and time.monotonic() < deadline:
            time.sleep(0.02)

    def _run_supervised_worker(self, slot_key: str, mod_spec: dict, input_bytes: bytes, req_obj: dict, meta_row: dict) -> None:
        run_dir = self.runs_dir / slot_key[:16]
        scratch = run_dir / 'scratch'
        scratch.mkdir(parents=True, mode=0o700, exist_ok=True)
        (scratch / 'module.wasm').write_bytes(mod_spec['wasm'])
        try:
            os.chmod(scratch / 'module.wasm', 0o400)
        except OSError:
            pass
        (scratch / 'worker-input.json').write_bytes(
            (json.dumps({
                'function': mod_spec['function'],
                'input': list(input_bytes),
                'gas': int(req_obj['fuel_limit']),
            }, sort_keys=True) + '\n').encode()
        )
        supervisor.syncdir(scratch)

        p = None
        ident = None
        killed = False
        exitcode = None
        start_ns = 0
        end_ns = 0
        deadline_ms = int(req_obj['execution_timeout_ms'])
        deadline_ns = 0
        try:
            with (scratch / 'stdout.log').open('ab') as out_f, (scratch / 'stderr.log').open('ab') as err_f:
                with supervisor.SPAWN:
                    p = subprocess_popen_worker(self.worker_bin, scratch, out_f, err_f)
                ident = supervisor.identity(p.pid)
                assert ident['pgid'] == p.pid
                ident_json = json.dumps(ident, sort_keys=True)
                armed_ns = time.monotonic_ns()
                with self.db_lock:
                    self.conn.execute(
                        """
                        UPDATE dispatches
                        SET state='WORKER_ARMED', spawn_count=spawn_count+1, pid=?, pgid=?, proc_identity_json=?, updated_mono_ns=?
                        WHERE slot_key=?
                        """,
                        (ident['pid'], ident['pgid'], ident_json, armed_ns, slot_key),
                    )
                    self.conn.execute(
                        """
                        INSERT INTO worker_invocations(slot_key, idempotency_key, epoch, sequence_no, nonce, pid, pgid, proc_identity_json, armed_mono_ns)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (slot_key, meta_row['idempotency_key'], meta_row['epoch'], meta_row['sequence_no'], meta_row['nonce'], ident['pid'], ident['pgid'], ident_json, armed_ns),
                    )
                    self.conn.commit()
                self._emit_hook(f"{meta_row['nonce']}.armed", {'pid': ident['pid'], 'pgid': ident['pgid'], 'slot_key': slot_key})

                start_ns = time.monotonic_ns()
                deadline_ns = start_ns + deadline_ms * 1_000_000
                with self.db_lock:
                    self.conn.execute("UPDATE dispatches SET state='EXECUTING', updated_mono_ns=? WHERE slot_key=?", (start_ns, slot_key))
                    self.conn.commit()
                p.stdin.write(b'\x01')
                p.stdin.flush()

                while p.poll() is None and time.monotonic_ns() < deadline_ns:
                    rem = (deadline_ns - time.monotonic_ns()) / 1e9
                    time.sleep(min(0.01, max(0.0, rem)))
                if p.poll() is None:
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                        killed = True
                    except ProcessLookupError:
                        pass
                exitcode = p.wait(timeout=5)
                end_ns = time.monotonic_ns()
        finally:
            if p is not None:
                if p.poll() is None:
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    p.wait(timeout=5)
                if p.stdin:
                    try:
                        p.stdin.close()
                    except OSError:
                        pass

        elapsed_ms = max(0, (end_ns - start_ns) // 1_000_000) if start_ns else 0
        absent = supervisor.group_gone(ident['pgid']) if ident else True
        deadline_met = bool(end_ns <= deadline_ns) if deadline_ns else False

        outcome = 'TERMINAL_HOLD'
        reason = 'indeterminate_termination'
        output_hex = None
        gas_used = None

        if absent and not killed and deadline_met and exitcode == 0 and (scratch / 'worker-result.json').exists():
            res_obj = json.loads((scratch / 'worker-result.json').read_bytes())
            r = res_obj.get('result', {})
            out_b = bytes(r.get('output', []))
            gas_used = int(r.get('gas_used', 0))
            if r.get('success'):
                outcome = 'VERIFIED_SUCCESS'
                reason = 'completed'
                output_hex = out_b.hex()
            else:
                outcome = 'VERIFIED_EXECUTION_FAILURE'
                reason = str(r.get('error') or 'native_trap')
        elif absent and killed:
            outcome = 'VERIFIED_EXECUTION_FAILURE'
            reason = 'killed_timeout'
        elif absent and exitcode == 0 and not deadline_met:
            outcome = 'VERIFIED_EXECUTION_FAILURE'
            reason = 'late_exit'

        payload_obj = self._make_receipt_payload(
            receiver_node_id=meta_row['issuer_node_id'],
            slot_key=slot_key,
            idempotency_key=meta_row['idempotency_key'],
            canonical_request_digest=meta_row['canonical_request_digest'],
            ailee_grant_pair_digest=meta_row['ailee_grant_pair_digest'],
            epoch=meta_row['epoch'],
            sequence_no=meta_row['sequence_no'],
            nonce=meta_row['nonce'],
            outcome=outcome,
            reason=reason,
            output_hex=output_hex,
            gas_used=gas_used,
            exec_elapsed_mono_ms=elapsed_ms,
            exec_deadline_mono_ms=deadline_ms,
        )
        payload_cbor = encode_cbor(payload_obj)
        bundle = protocol42b.sign_vcp_bundle(payload_cbor, meta_row['epoch'], meta_row['nonce'])
        bundle_ser = {
            **{k: v for k, v in bundle.items() if k not in ('ed25519_sig', 'mldsa65_sig')},
            'ed25519_sig_hex': bundle['ed25519_sig'].hex(),
            'mldsa65_sig_hex': bundle['mldsa65_sig'].hex(),
        }
        bundle_json = json.dumps(bundle_ser, sort_keys=True)

        fin_ns = time.monotonic_ns()
        with self.db_lock:
            self.conn.execute(
                """
                UPDATE dispatches
                SET state=?, outcome=?, reason=?, output_hex=?, gas_used=?, exec_elapsed_mono_ms=?,
                    receipt_payload_cbor=?, receipt_bundle_json=?, updated_mono_ns=?
                WHERE slot_key=?
                """,
                (outcome, outcome, reason, output_hex, gas_used, elapsed_ms, payload_cbor, bundle_json, fin_ns, slot_key),
            )
            self.conn.execute(
                """
                UPDATE worker_invocations
                SET finished_mono_ns=?, exit_code=?, signal_num=?, deadline_met=?
                WHERE slot_key=?
                """,
                (
                    fin_ns,
                    exitcode if (exitcode is not None and exitcode >= 0) else None,
                    -exitcode if (exitcode is not None and exitcode < 0) else None,
                    1 if deadline_met else 0,
                    slot_key,
                ),
            )
            self.conn.commit()
        self._emit_hook(f"{meta_row['nonce']}.committed", {'slot_key': slot_key, 'outcome': outcome})
        with self.events_lock:
            ev = self.inflight_events.get(slot_key)
            if ev:
                ev.set()

    def _handle_conn(self, raw_sock: socket.socket) -> None:
        tls_sock = None
        try:
            raw_sock.settimeout(PRE_AUTH_TIMEOUT_S)
            tls_sock = self.tls_ctx.wrap_socket(raw_sock, server_side=True)
            tls_sock.settimeout(15.0)
            if tls_sock.version() != 'TLSv1.3':
                return
            peer_cert_der = tls_sock.getpeercert(binary_form=True)
            if not peer_cert_der:
                return
            peer_spki, peer_cert_sha = cert_spki_sha256(peer_cert_der)
            allowed_certs = {ep['tls_spki_sha256']: ep['tls_cert_sha256'] for ep in self.allowlist['epoch_keys'].values()}
            allowed_certs[self.standby_entry['tls_spki_sha256']] = self.standby_entry['tls_cert_sha256']
            if peer_spki not in allowed_certs or allowed_certs[peer_spki] != peer_cert_sha:
                return

            _, outer = read_wire_frame(tls_sock)
            if outer.get('protocol_version') != protocol42d.PROTOCOL_VERSION_42D:
                write_wire_frame(tls_sock, self._sign_reject('VERSION_MISMATCH', 'protocol_version mismatch'))
                return

            msg_type = outer.get('msg_type')
            payload_cbor = outer.get('payload_cbor')
            if type(payload_cbor) is not bytes:
                write_wire_frame(tls_sock, self._sign_reject('BAD_PAYLOAD', 'payload_cbor must be bytes'))
                return
            payload = decode_cbor(payload_cbor, allow_tag18=False)
            if type(payload) is not dict:
                write_wire_frame(tls_sock, self._sign_reject('BAD_PAYLOAD', 'payload must decode to dict'))
                return

            if msg_type == 'GovernedEpochAdvance':
                self._handle_epoch_advance(tls_sock, peer_spki, outer, payload_cbor, payload)
                return
            if msg_type == 'StatusQuery':
                self._handle_status_query(tls_sock, peer_spki, outer, payload_cbor, payload)
                return
            if msg_type != 'DispatchGrant':
                write_wire_frame(tls_sock, self._sign_reject('UNKNOWN_MSG_TYPE', f'unsupported msg_type {msg_type}'))
                return

            # Anti-failover fencing: reject ANY standby / competing coordinator unconditionally
            if peer_spki == self.standby_entry['tls_spki_sha256'] or payload.get('sender_node_id') == protocol42d.STANDBY_NODE_ID_42D:
                self._record_anomaly(
                    code='AUTHORITY_FENCED',
                    slot_key=payload.get('slot_key'),
                    idempotency_key=payload.get('idempotency_key'),
                    sender_node_id=payload.get('sender_node_id'),
                    epoch=payload.get('epoch'),
                    advisory_utc_ns=payload.get('advisory_utc_ns'),
                    detail='standby/competing coordinator rejected; automatic failover forbidden without governed epoch+1 PoP',
                )
                write_wire_frame(
                    tls_sock,
                    self._sign_reject('AUTHORITY_FENCED', 'automatic failover forbidden; governed epoch+1 PoP required', epoch=int(payload.get('epoch', 1)), nonce=str(payload.get('nonce', 'fenced'))),
                )
                return

            if payload.get('sender_node_id') != protocol42d.ISSUER_NODE_ID_42D or payload.get('receiver_node_id') != protocol42d.EXECUTOR_NODE_ID_42D:
                write_wire_frame(tls_sock, self._sign_reject('NODE_ID_MISMATCH', 'sender/receiver mismatch'))
                return

            epoch = payload.get('epoch')
            if type(epoch) is not int or str(epoch) not in self.allowlist['epoch_keys']:
                write_wire_frame(tls_sock, self._sign_reject('UNKNOWN_EPOCH', f'unconfigured epoch {epoch}'))
                return

            ep_entry = self.allowlist['epoch_keys'][str(epoch)]
            if payload.get('sender_tls_spki_sha256') != peer_spki or peer_spki != ep_entry['tls_spki_sha256']:
                write_wire_frame(tls_sock, self._sign_reject('SPKI_EPOCH_MISMATCH', 'peer TLS SPKI does not match pinned epoch key'))
                return

            auth = outer.get('auth', {})
            ed_b = auth.get('ed25519_cose')
            pq_b = auth.get('mldsa65_cose')
            if not protocol42b.verify_ailee_cose([ed_b, pq_b], ep_entry, payload_cbor, epoch, 'ailee-42d-dispatch-v1'):
                write_wire_frame(tls_sock, self._sign_reject('SIGNATURE_INVALID', 'dual AILEE COSE_Sign1 verification failed'))
                return

            with self.db_lock:
                min_epoch = int(self._get_meta('min_accepted_epoch') or '1')
                quarantined = self._get_meta('quarantined') == '1'
            if epoch < min_epoch:
                self._record_anomaly(
                    code='STALE_EPOCH',
                    slot_key=payload.get('slot_key'),
                    idempotency_key=payload.get('idempotency_key'),
                    sender_node_id=payload.get('sender_node_id'),
                    epoch=epoch,
                    advisory_utc_ns=payload.get('advisory_utc_ns'),
                    detail=f'grant epoch {epoch} < min_accepted_epoch {min_epoch} (advisory_utc_ns={payload.get("advisory_utc_ns")})',
                )
                write_wire_frame(
                    tls_sock,
                    self._sign_reject('STALE_EPOCH', f'epoch {epoch} rejected (< min_accepted_epoch {min_epoch})', epoch=min_epoch, nonce=str(payload.get('nonce', 'stale'))),
                )
                return

            # Validate canonical request & idempotency tuples
            req_bytes = payload.get('canonical_request_bytes')
            in_bytes = payload.get('input_bytes')
            try:
                req_obj, req_digest, mod_spec = protocol42d.validate_canonical_request_42d(req_bytes, in_bytes)
            except WireParseError as e:
                write_wire_frame(tls_sock, self._sign_reject(e.code, e.detail, epoch=epoch))
                return

            nonce = payload.get('nonce')
            seq_no = payload.get('sequence_no')
            if type(nonce) is not str or not nonce or type(seq_no) is not int:
                write_wire_frame(tls_sock, self._sign_reject('BAD_DISPATCH_FIELDS', 'nonce/sequence_no invalid', epoch=epoch))
                return
            slot_key = protocol42b.slot_key_hex(protocol42d.ISSUER_NODE_ID_42D, protocol42d.EXECUTOR_NODE_ID_42D, epoch, nonce)
            idem_key = protocol42b.idempotency_key_hex(protocol42d.ISSUER_NODE_ID_42D, protocol42d.EXECUTOR_NODE_ID_42D, req_digest, epoch, nonce)
            pair_digest = protocol42b.cose_pair_digest_hex([ed_b, pq_b])

            if payload.get('slot_key') != slot_key or payload.get('idempotency_key') != idem_key or payload.get('canonical_request_digest') != req_digest:
                write_wire_frame(tls_sock, self._sign_reject('BINDING_MISMATCH', 'idempotency tuple mismatch', epoch=epoch))
                return

            is_new = False
            ev = None
            with self.db_lock:
                existing = self.conn.execute('SELECT * FROM dispatches WHERE slot_key = ?', (slot_key,)).fetchone()
                if existing is not None:
                    if existing['idempotency_key'] != idem_key:
                        self._record_anomaly(
                            code='IDEMPOTENCY_CONFLICT',
                            slot_key=slot_key,
                            idempotency_key=idem_key,
                            sender_node_id=protocol42d.ISSUER_NODE_ID_42D,
                            epoch=epoch,
                            detail='same slot_key reused with different canonical_request_digest',
                        )
                        write_wire_frame(tls_sock, self._sign_reject('IDEMPOTENCY_CONFLICT', 'slot_key already bound to different request', epoch=epoch, nonce=nonce))
                        return
                    if existing['state'] == 'PILOT_CEILING_EXCEEDED':
                        write_wire_frame(tls_sock, self._sign_reject(
                            'PILOT_CEILING_EXCEEDED', 'max_total_grants durable executor admission ceiling reached',
                            epoch=epoch, nonce=nonce,
                        ))
                        return
                    if existing['state'] in ('ADMITTED_PRE_SPAWN', 'WORKER_ARMED', 'EXECUTING'):
                        write_wire_frame(
                            tls_sock,
                            self._sign_response(
                                'DispatchStatus',
                                {
                                    'advisory_utc_ns': self._advisory_utc_ns(),
                                    'idempotency_key': idem_key,
                                    'msg_type': 'DispatchStatus',
                                    'nonce': nonce,
                                    'profile_id': PROFILE_VCP_NATIVE,
                                    'protocol_version': protocol42d.PROTOCOL_VERSION_42D,
                                    'receiver_node_id': protocol42d.ISSUER_NODE_ID_42D,
                                    'sender_ed25519_pub_hex': self.exe_entry['ed25519_pub_hex'],
                                    'sender_mldsa65_pub_hex': self.exe_entry['mldsa65_pub_hex'],
                                    'sender_node_id': protocol42d.EXECUTOR_NODE_ID_42D,
                                    'sender_tls_spki_sha256': self.exe_entry['tls_spki_sha256'],
                                    'slot_key': slot_key,
                                    'spawn_count': int(existing['spawn_count']),
                                    'state': existing['state'],
                                    'status': 'IN_PROGRESS',
                                },
                                epoch,
                                nonce,
                            ),
                        )
                        return
                    write_wire_frame(tls_sock, self._serialize_terminal_receipt(existing))
                    return

                if quarantined:
                    write_wire_frame(tls_sock, self._sign_reject('QUARANTINED', 'executor quarantined after containment failure', epoch=epoch, nonce=nonce))
                    return

                now_ns = time.monotonic_ns()
                try:
                    self.conn.execute('BEGIN IMMEDIATE')
                    admitted_count = int(self.conn.execute(
                        "SELECT COUNT(*) FROM dispatches WHERE state IN "
                        "('ADMITTED_PRE_SPAWN','WORKER_ARMED','EXECUTING','VERIFIED_SUCCESS',"
                        "'VERIFIED_EXECUTION_FAILURE','TERMINAL_HOLD')"
                    ).fetchone()[0])
                    ceiling_denied = self.pilot_max_total_grants is not None and admitted_count >= self.pilot_max_total_grants
                    self.conn.execute(
                        """
                        INSERT INTO dispatches(
                            slot_key, idempotency_key, issuer_node_id, epoch, sequence_no, nonce,
                            canonical_request_digest, ailee_grant_pair_digest, wasm_name, input_hex,
                            fuel_limit, timeout_ms, advisory_utc_ns, state, spawn_count, created_mono_ns, updated_mono_ns
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                        """,
                        (
                            slot_key,
                            idem_key,
                            protocol42d.ISSUER_NODE_ID_42D,
                            epoch,
                            seq_no,
                            nonce,
                            req_digest,
                            pair_digest,
                            mod_spec['name'],
                            in_bytes.hex(),
                            int(req_obj['fuel_limit']),
                            int(req_obj['execution_timeout_ms']),
                            int(payload.get('advisory_utc_ns', 0)),
                            'PILOT_CEILING_EXCEEDED' if ceiling_denied else 'ADMITTED_PRE_SPAWN',
                            now_ns,
                            now_ns,
                        ),
                    )
                    if ceiling_denied:
                        self.conn.execute(
                            """
                            INSERT INTO worker_invocations(
                                slot_key, idempotency_key, epoch, sequence_no, nonce,
                                pid, pgid, proc_identity_json, armed_mono_ns, finished_mono_ns,
                                exit_code, signal_num, deadline_met, spawn_count, admission_code
                            ) VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?, ?, NULL, NULL, 0, 0, 'PILOT_CEILING_EXCEEDED')
                            """,
                            (
                                slot_key, idem_key, epoch, seq_no, nonce,
                                json.dumps({'spawned': False, 'admission_code': 'PILOT_CEILING_EXCEEDED'}, sort_keys=True),
                                now_ns, now_ns,
                            ),
                        )
                    self.conn.commit()
                except BaseException:
                    if self.conn.in_transaction:
                        self.conn.rollback()
                    raise
                if ceiling_denied:
                    write_wire_frame(tls_sock, self._sign_reject(
                        'PILOT_CEILING_EXCEEDED', 'max_total_grants durable executor admission ceiling reached',
                        epoch=epoch, nonce=nonce,
                    ))
                    return
                is_new = True
                ev = threading.Event()
                with self.events_lock:
                    self.inflight_events[slot_key] = ev

            if is_new:
                t = threading.Thread(
                    target=self._run_supervised_worker,
                    args=(
                        slot_key,
                        mod_spec,
                        in_bytes,
                        req_obj,
                        {
                            'issuer_node_id': protocol42d.ISSUER_NODE_ID_42D,
                            'idempotency_key': idem_key,
                            'canonical_request_digest': req_digest,
                            'ailee_grant_pair_digest': pair_digest,
                            'epoch': epoch,
                            'sequence_no': seq_no,
                            'nonce': nonce,
                        },
                    ),
                    daemon=True,
                )
                t.start()
                finished = ev.wait(timeout=(req_obj['execution_timeout_ms'] / 1000.0) + 5.0)
                with self.db_lock:
                    row = self.conn.execute('SELECT * FROM dispatches WHERE slot_key = ?', (slot_key,)).fetchone()
                if finished and row and row['state'] in ('VERIFIED_SUCCESS', 'VERIFIED_EXECUTION_FAILURE', 'TERMINAL_HOLD'):
                    self._maybe_wait_send_hook(nonce)
                    write_wire_frame(tls_sock, self._serialize_terminal_receipt(row))
                elif row:
                    write_wire_frame(
                        tls_sock,
                        self._sign_response(
                            'DispatchStatus',
                            {
                                'advisory_utc_ns': self._advisory_utc_ns(),
                                'idempotency_key': idem_key,
                                'msg_type': 'DispatchStatus',
                                'nonce': nonce,
                                'profile_id': PROFILE_VCP_NATIVE,
                                'protocol_version': protocol42d.PROTOCOL_VERSION_42D,
                                'receiver_node_id': protocol42d.ISSUER_NODE_ID_42D,
                                'sender_ed25519_pub_hex': self.exe_entry['ed25519_pub_hex'],
                                'sender_mldsa65_pub_hex': self.exe_entry['mldsa65_pub_hex'],
                                'sender_node_id': protocol42d.EXECUTOR_NODE_ID_42D,
                                'sender_tls_spki_sha256': self.exe_entry['tls_spki_sha256'],
                                'slot_key': slot_key,
                                'spawn_count': int(row['spawn_count']),
                                'state': row['state'],
                                'status': 'IN_PROGRESS',
                            },
                            epoch,
                            nonce,
                        ),
                    )
        except (OSError, WireParseError, ssl.SSLError, TimeoutError):
            pass
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except OSError:
                    pass
            else:
                try:
                    raw_sock.close()
                except OSError:
                    pass

    def _handle_status_query(self, tls_sock, peer_spki: str, outer: dict, payload_cbor: bytes, payload: dict) -> None:
        if peer_spki == self.standby_entry['tls_spki_sha256'] or payload.get('sender_node_id') == protocol42d.STANDBY_NODE_ID_42D:
            self._record_anomaly(
                code='AUTHORITY_FENCED',
                slot_key=payload.get('slot_key'),
                idempotency_key=payload.get('idempotency_key'),
                sender_node_id=payload.get('sender_node_id'),
                epoch=payload.get('epoch'),
                detail='standby StatusQuery fenced',
            )
            write_wire_frame(tls_sock, self._sign_reject('AUTHORITY_FENCED', 'standby fenced'))
            return
        epoch = payload.get('epoch')
        ep_entry = self.allowlist['epoch_keys'].get(str(epoch))
        if not ep_entry or peer_spki != ep_entry['tls_spki_sha256']:
            write_wire_frame(tls_sock, self._sign_reject('UNAUTHORIZED_QUERY', 'unknown epoch or SPKI'))
            return
        auth = outer.get('auth', {})
        if not protocol42b.verify_ailee_cose([auth.get('ed25519_cose'), auth.get('mldsa65_cose')], ep_entry, payload_cbor, epoch, 'ailee-42d-status-query-v1'):
            write_wire_frame(tls_sock, self._sign_reject('SIGNATURE_INVALID', 'status query signature invalid'))
            return
        slot_key = payload.get('slot_key')
        idem_key = payload.get('idempotency_key')
        with self.db_lock:
            row = self.conn.execute('SELECT * FROM dispatches WHERE slot_key = ?', (slot_key,)).fetchone()
        if not row:
            write_wire_frame(tls_sock, self._sign_reject('UNKNOWN_SLOT', 'slot_key not found'))
            return
        if row['idempotency_key'] != idem_key:
            write_wire_frame(tls_sock, self._sign_reject('IDEMPOTENCY_CONFLICT', 'idempotency_key mismatch on status query'))
            return
        if row['state'] in ('ADMITTED_PRE_SPAWN', 'WORKER_ARMED', 'EXECUTING'):
            write_wire_frame(
                tls_sock,
                self._sign_response(
                    'DispatchStatus',
                    {
                        'advisory_utc_ns': self._advisory_utc_ns(),
                        'idempotency_key': idem_key,
                        'msg_type': 'DispatchStatus',
                        'nonce': row['nonce'],
                        'profile_id': PROFILE_VCP_NATIVE,
                        'protocol_version': protocol42d.PROTOCOL_VERSION_42D,
                        'receiver_node_id': protocol42d.ISSUER_NODE_ID_42D,
                        'sender_ed25519_pub_hex': self.exe_entry['ed25519_pub_hex'],
                        'sender_mldsa65_pub_hex': self.exe_entry['mldsa65_pub_hex'],
                        'sender_node_id': protocol42d.EXECUTOR_NODE_ID_42D,
                        'sender_tls_spki_sha256': self.exe_entry['tls_spki_sha256'],
                        'slot_key': slot_key,
                        'spawn_count': int(row['spawn_count']),
                        'state': row['state'],
                        'status': 'IN_PROGRESS',
                    },
                    epoch,
                    row['nonce'],
                ),
            )
            return
        write_wire_frame(tls_sock, self._serialize_terminal_receipt(row))

    def _handle_epoch_advance(self, tls_sock, peer_spki: str, outer: dict, payload_cbor: bytes, payload: dict) -> None:
        old_epoch = payload.get('old_epoch')
        new_epoch = payload.get('new_epoch')
        if type(old_epoch) is not int or type(new_epoch) is not int or str(new_epoch) not in self.allowlist['epoch_keys']:
            write_wire_frame(tls_sock, self._sign_reject('INVALID_EPOCH_ADVANCE', 'unknown new_epoch'))
            return
        new_ep = self.allowlist['epoch_keys'][str(new_epoch)]
        old_ep = self.allowlist['epoch_keys'].get(str(old_epoch))
        if not old_ep or peer_spki != new_ep['tls_spki_sha256'] or payload.get('new_tls_spki_sha256') != new_ep['tls_spki_sha256']:
            write_wire_frame(tls_sock, self._sign_reject('EPOCH_SPKI_MISMATCH', 'new_epoch SPKI mismatch'))
            return
        auth = outer.get('auth', {})
        rec_pair = auth.get('recovery_pair')
        pop_pair = auth.get('replacement_pop_pair')
        if not (isinstance(rec_pair, list) and len(rec_pair) == 2 and isinstance(pop_pair, list) and len(pop_pair) == 2):
            write_wire_frame(tls_sock, self._sign_reject('MISSING_EPOCH_PROOF', 'missing recovery or PoP proof'))
            return
        if not protocol42b.verify_ailee_cose(rec_pair, self.rec_entry, payload_cbor, old_epoch, 'ailee-42d-recovery-auth-v1'):
            write_wire_frame(tls_sock, self._sign_reject('RECOVERY_AUTH_INVALID', 'recovery authority signature invalid'))
            return
        if not protocol42b.verify_ailee_cose(pop_pair, new_ep, payload_cbor, new_epoch, 'ailee-42d-replacement-pop-v1'):
            write_wire_frame(tls_sock, self._sign_reject('REPLACEMENT_POP_INVALID', 'replacement PoP signature invalid'))
            return
        if new_ep['ed25519_pub_hex'] == old_ep['ed25519_pub_hex'] or new_ep['mldsa65_pub_hex'] == old_ep['mldsa65_pub_hex']:
            write_wire_frame(tls_sock, self._sign_reject('KEY_REUSE', 'replacement key must be distinct from old key'))
            return

        with self.db_lock:
            cur_min = int(self._get_meta('min_accepted_epoch') or '1')
            if new_epoch != cur_min + 1:
                write_wire_frame(tls_sock, self._sign_reject('EPOCH_NONMONOTONIC', f'expected {cur_min + 1}, got {new_epoch}'))
                return
            self._set_meta('min_accepted_epoch', str(new_epoch))
            self.conn.execute(
                """
                INSERT INTO epoch_transitions(old_epoch, new_epoch, quarantine_head_digest, expected_count, new_tls_spki_sha256, committed_mono_ns)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    old_epoch,
                    new_epoch,
                    str(payload.get('quarantine_head_digest', '')),
                    int(payload.get('expected_count', 0)),
                    new_ep['tls_spki_sha256'],
                    time.monotonic_ns(),
                ),
            )
            self.conn.commit()
        write_wire_frame(
            tls_sock,
            self._sign_response(
                'EpochAdvanceAck',
                {
                    'advisory_utc_ns': self._advisory_utc_ns(),
                    'min_accepted_epoch': new_epoch,
                    'msg_type': 'EpochAdvanceAck',
                    'profile_id': PROFILE_VCP_NATIVE,
                    'protocol_version': protocol42d.PROTOCOL_VERSION_42D,
                    'receiver_node_id': protocol42d.ISSUER_NODE_ID_42D,
                    'sender_ed25519_pub_hex': self.exe_entry['ed25519_pub_hex'],
                    'sender_mldsa65_pub_hex': self.exe_entry['mldsa65_pub_hex'],
                    'sender_node_id': protocol42d.EXECUTOR_NODE_ID_42D,
                    'sender_tls_spki_sha256': self.exe_entry['tls_spki_sha256'],
                },
                new_epoch,
                f'epoch-advance-{new_epoch}',
            ),
        )

    def serve(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.bind_ip, 0))
        srv.listen(64)
        srv.settimeout(0.25)
        port = srv.getsockname()[1]

        def _on_sig(signum, frame):
            self._stop.set()

        signal.signal(signal.SIGTERM, _on_sig)
        with self.db_lock:
            min_epoch = int(self._get_meta('min_accepted_epoch') or '1')
            quarantined = self._get_meta('quarantined') == '1'
        sys.stdout.write(
            json.dumps({
                'pid': os.getpid(),
                'bind_ip': self.bind_ip,
                'port': port,
                'mode': 'executor',
                'min_accepted_epoch': min_epoch,
                'quarantined': quarantined,
            })
            + '\n'
        )
        sys.stdout.flush()

        try:
            while not self._stop.is_set():
                try:
                    c, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                threading.Thread(target=self._handle_conn, args=(c,), daemon=True).start()
        finally:
            try:
                srv.close()
            except OSError:
                pass
            with self.db_lock:
                self.conn.close()


def subprocess_popen_worker(worker_bin: Path, scratch: Path, out_f, err_f):
    import subprocess

    return subprocess.Popen(
        [str(worker_bin)],
        cwd=scratch,
        env=supervisor.worker_env(scratch),
        stdin=subprocess.PIPE,
        stdout=out_f,
        stderr=err_f,
        start_new_session=True,
        close_fds=True,
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--bind-ip', required=True)
    ap.add_argument('--state-dir', required=True)
    ap.add_argument('--allowlist', required=True)
    ap.add_argument('--cert', required=True)
    ap.add_argument('--key', required=True)
    ap.add_argument('--ca', required=True)
    ap.add_argument('--skew-sec', type=int, default=0)
    ap.add_argument('--hook-dir', default='')
    ap.add_argument('--pilot-max-total-grants', type=int, default=None)
    args = ap.parse_args()

    allowlist = json.loads(Path(args.allowlist).read_text())
    exe = Phase42DExecutor(
        bind_ip=args.bind_ip,
        state_dir=Path(args.state_dir),
        allowlist=allowlist,
        cert_file=args.cert,
        key_file=args.key,
        ca_file=args.ca,
        skew_sec=args.skew_sec,
        hook_dir=Path(args.hook_dir) if args.hook_dir else None,
        pilot_max_total_grants=args.pilot_max_total_grants,
    )
    exe.serve()


if __name__ == '__main__':
    main()
