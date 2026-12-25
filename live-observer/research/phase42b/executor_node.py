"""Separate allowlisted node-executor mTLS 1.3 daemon with durable SQLite WAL + 41D WasmEdge supervision."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import protocol42b as _protocol42b_path_init  # noqa: E402, F401
from cbor42a import WireParseError, decode_cbor, encode_cbor, frame_encode  # noqa: E402
from protocol42b import (  # noqa: E402
    EXECUTOR_ACTIVE_STATES,
    EXECUTOR_NODE_ID,
    ISSUER_NODE_ID,
    MAX_CONCURRENT_CONNECTIONS,
    MAX_INFLIGHT_FRAMES,
    PRE_AUTH_TIMEOUT_S,
    PROFILE_AILEE_COSE,
    PROFILE_VCP_NATIVE,
    PROTOCOL_VERSION_42B,
    TERMINAL_OUTCOMES,
    WIRE_SCHEMA,
    append_jsonl_fsync,
    build_tls_context,
    canonical_request_digest_hex,
    cose_pair_digest_hex,
    idempotency_key_hex,
    make_outer_frame,
    open_wal_db,
    read_wire_frame,
    sha256_hex,
    sign_vcp_bundle,
    slot_key_hex,
    transport_policy_snapshot,
    validate_allowlist_and_raw_keys,
    validate_canonical_request_bytes,
    verify_ailee_cose,
    write_wire_frame,
)
import supervisor  # noqa: E402


class ExecutorDaemon:
    """Loopback mTLS 1.3 executor with single-slot durable admission and decoupled worker supervision."""

    def __init__(
        self,
        allowlist_path: str | Path,
        cert_file: str | Path,
        key_file: str | Path,
        ca_file: str | Path,
        state_dir: str | Path,
        *,
        min_epoch: int = 1,
        fault_config_path: str | Path | None = None,
    ) -> None:
        self.allowlist_path = Path(allowlist_path)
        self.allowlist = json.loads(self.allowlist_path.read_bytes())
        validate_allowlist_and_raw_keys({'schema': self.allowlist['schema'], 'peers': self.allowlist['peers']})
        self.ex_entry = self.allowlist['peers'][EXECUTOR_NODE_ID]
        self.self_spki_sha = self.ex_entry['tls_spki_sha256']

        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / 'workers').mkdir(exist_ok=True)
        self.db_path = self.state_dir / 'executor.db'
        self.journal_path = self.state_dir / 'executor_journal.jsonl'
        self.invocations_path = self.state_dir / 'worker_invocations.jsonl'
        self.metrics_path = self.state_dir / 'executor_metrics.json'
        self.quarantine_path = self.state_dir / 'quarantine.json'

        self.fault_config = (
            json.loads(Path(fault_config_path).read_bytes()) if fault_config_path else {}
        )
        self._fault_fired: set[str] = set()
        self._barriers: dict[str, threading.Barrier] = {}
        self._slot_events: dict[str, tuple[threading.Event, threading.Event]] = {}
        self._active_workers: list[threading.Thread] = []

        self.db_lock = threading.RLock()
        self.metrics_lock = threading.Lock()
        self.sem = threading.BoundedSemaphore(MAX_CONCURRENT_CONNECTIONS)
        self.conn = open_wal_db(self.db_path, check_same_thread=False)
        self._init_schema(min_epoch=min_epoch)
        self._load_metrics()
        self._recover_on_startup()

        self.ssl_ctx = build_tls_context(server=True, cert_file=cert_file, key_file=key_file, ca_file=ca_file)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]

    def _init_schema(self, *, min_epoch: int) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS dispatches (
                slot_key TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                issuer_node_id TEXT NOT NULL,
                executor_node_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                nonce TEXT NOT NULL,
                canonical_request_digest TEXT NOT NULL,
                ailee_grant_pair_digest TEXT NOT NULL,
                canonical_request_bytes BLOB NOT NULL,
                input_bytes BLOB NOT NULL,
                grant_frame_sha256 TEXT NOT NULL,
                state TEXT NOT NULL,
                spawn_count INTEGER NOT NULL DEFAULT 0,
                worker_identity_json TEXT,
                outcome TEXT,
                reason TEXT,
                output_hex TEXT,
                output_digest TEXT,
                gas_used INTEGER,
                execution_time_ms INTEGER,
                promotion_allowed INTEGER NOT NULL DEFAULT 0,
                receipt_payload_cbor BLOB,
                receipt_frame_bytes BLOB,
                conflict_count INTEGER NOT NULL DEFAULT 0,
                updated_seq INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS anomalies (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                slot_key TEXT,
                kind TEXT NOT NULL,
                detail_json TEXT NOT NULL
            );
            """
        )
        defaults = {
            'min_epoch': str(int(min_epoch)),
            'quarantined': '0',
            'quarantine_reason': '',
            'journal_head_sha256': '0' * 64,
            'journal_count': '0',
        }
        self.conn.execute('BEGIN IMMEDIATE;')
        for k, v in defaults.items():
            self.conn.execute('INSERT OR IGNORE INTO meta(k, v) VALUES(?, ?);', (k, v))
        # Allow explicit min_epoch elevation across restarts without lowering an existing floor.
        cur_epoch = int(self._meta('min_epoch'))
        if min_epoch > cur_epoch:
            self.conn.execute("UPDATE meta SET v = ? WHERE k = 'min_epoch';", (str(int(min_epoch)),))
        self.conn.execute('COMMIT;')
        self.min_epoch = int(self._meta('min_epoch'))
        self.quarantined = self._meta('quarantined') == '1'
        self.quarantine_reason = self._meta('quarantine_reason')

    def _meta(self, key: str) -> str:
        row = self.conn.execute('SELECT v FROM meta WHERE k = ?;', (key,)).fetchone()
        return row['v'] if row else ''

    def _load_metrics(self) -> None:
        if self.metrics_path.exists():
            self.metrics = json.loads(self.metrics_path.read_bytes())
        else:
            self.metrics = {
                'tls_handshake_rejections': 0,
                'allowlist_rejections': 0,
                'pre_auth_rejections': 0,
                'crypto_verifications': 0,
                'crypto_rejections': 0,
                'accepted_hellos': 0,
                'admitted_new_dispatches': 0,
                'idempotent_cache_hits': 0,
                'idempotent_in_progress_hits': 0,
                'idempotency_conflicts': 0,
                'unauthorized_queries': 0,
                'stale_epoch_rejections': 0,
                'quarantine_rejections': 0,
                'worker_spawns': 0,
                'recovery_holds_sealed': 0,
                'recovery_quarantines': 0,
                'last_error_code': None,
            }
            self._flush_metrics()

    def _overwrite_atomic(self, path: Path, data: bytes) -> None:
        tmp = path.with_name(f'.tmp-{path.name}.{os.getpid()}.{threading.get_ident()}')
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        supervisor.syncdir(path.parent)

    def _flush_metrics(self) -> None:
        self._overwrite_atomic(
            self.metrics_path,
            (json.dumps(self.metrics, sort_keys=True, indent=2) + '\n').encode(),
        )

    def _bump(self, field: str, *, error_code: str | None = None, inc: int = 1) -> None:
        with self.metrics_lock:
            self.metrics[field] = int(self.metrics.get(field, 0)) + inc
            if error_code is not None:
                self.metrics['last_error_code'] = error_code
            self._flush_metrics()

    def _append_journal_tx(self, *, event: str, slot_key: str, idempotency_key: str, state: str, outcome: str | None, spawn_count: int) -> int:
        """Append hash-chained record to executor_journal.jsonl and advance DB journal head inside open tx."""
        head = self._meta('journal_head_sha256')
        seq = int(self._meta('journal_count')) + 1
        body = {
            'seq': seq,
            'prev_hash': head,
            'event': event,
            'slot_key': slot_key,
            'idempotency_key': idempotency_key,
            'state': state,
            'outcome': outcome,
            'spawn_count': spawn_count,
        }
        entry_hash = sha256_hex(json.dumps(body, sort_keys=True, separators=(',', ':')).encode())
        body['entry_hash'] = entry_hash
        append_jsonl_fsync(self.journal_path, body)
        self.conn.execute("UPDATE meta SET v = ? WHERE k = 'journal_head_sha256';", (entry_hash,))
        self.conn.execute("UPDATE meta SET v = ? WHERE k = 'journal_count';", (str(seq),))
        return seq

    def _verify_journal_integrity(self) -> tuple[bool, str]:
        expected_head = self._meta('journal_head_sha256')
        expected_count = int(self._meta('journal_count'))
        if expected_count == 0 and not self.journal_path.exists():
            return True, 'empty'
        if not self.journal_path.exists():
            return False, 'corrupt_journal_missing_file'
        raw_lines = self.journal_path.read_bytes().splitlines()
        if len(raw_lines) != expected_count:
            return False, f'corrupt_journal_count_mismatch:{len(raw_lines)}!={expected_count}'
        prev = '0' * 64
        for idx, raw in enumerate(raw_lines, start=1):
            try:
                rec = json.loads(raw.decode('utf-8'))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return False, f'corrupt_journal_frame_line_{idx}'
            if not isinstance(rec, dict) or rec.get('seq') != idx or rec.get('prev_hash') != prev:
                return False, f'corrupt_journal_chain_line_{idx}'
            claimed = rec.get('entry_hash')
            check_obj = {k: v for k, v in rec.items() if k != 'entry_hash'}
            actual = sha256_hex(json.dumps(check_obj, sort_keys=True, separators=(',', ':')).encode())
            if claimed != actual:
                return False, f'corrupt_journal_hash_line_{idx}'
            prev = claimed
        if prev != expected_head:
            return False, 'corrupt_journal_head_mismatch'
        return True, 'ok'

    def _enter_quarantine(self, reason: str, *, detail: dict | None = None) -> None:
        self.quarantined = True
        self.quarantine_reason = reason
        self.conn.execute('BEGIN IMMEDIATE;')
        self.conn.execute("UPDATE meta SET v = '1' WHERE k = 'quarantined';")
        self.conn.execute("UPDATE meta SET v = ? WHERE k = 'quarantine_reason';", (reason,))
        self.conn.execute(
            'INSERT INTO anomalies(slot_key, kind, detail_json) VALUES(?, ?, ?);',
            (detail.get('slot_key') if detail else None, 'QUARANTINE_ESCALATION', json.dumps({'reason': reason, 'detail': detail or {}}, sort_keys=True)),
        )
        self.conn.execute('COMMIT;')
        self._overwrite_atomic(
            self.quarantine_path,
            (json.dumps({'quarantined': True, 'reason': reason, 'detail': detail or {}}, sort_keys=True) + '\n').encode(),
        )
        self._bump('recovery_quarantines', error_code='EXECUTOR_QUARANTINED')

    def _build_signed_receipt_frame(
        self,
        *,
        issuer_node_id: str,
        epoch: int,
        nonce: str,
        slot_key: str,
        idempotency_key: str,
        canonical_request_digest: str,
        ailee_grant_pair_digest: str,
        outcome: str,
        reason: str,
        output_bytes: bytes,
        gas_used: int,
        execution_time_ms: int,
        spawn_count: int,
    ) -> tuple[bytes, bytes, bool]:
        promotion_allowed = outcome == 'VERIFIED_SUCCESS'
        payload = {
            'ailee_grant_pair_digest': ailee_grant_pair_digest,
            'canonical_request_digest': canonical_request_digest,
            'epoch': epoch,
            'execution_time_ms': int(execution_time_ms),
            'gas_used': int(gas_used),
            'idempotency_key': idempotency_key,
            'msg_type': 'ExecutionReceipt',
            'nonce': nonce,
            'outcome': outcome,
            'output_digest': sha256_hex(output_bytes),
            'output_hex': output_bytes.hex(),
            'profile_id': PROFILE_VCP_NATIVE,
            'promotion_allowed': promotion_allowed,
            'protocol_version': PROTOCOL_VERSION_42B,
            'reason': reason,
            'receiver_node_id': issuer_node_id,
            'sender_ed25519_pub_hex': self.ex_entry['ed25519_pub_hex'],
            'sender_node_id': EXECUTOR_NODE_ID,
            'sender_tls_spki_sha256': self.self_spki_sha,
            'slot_key': slot_key,
            'spawn_count': int(spawn_count),
        }
        payload_cbor = encode_cbor(payload)
        bundle = sign_vcp_bundle(payload_cbor, epoch, nonce)
        outer = make_outer_frame(
            'ExecutionReceipt',
            payload_cbor,
            PROFILE_VCP_NATIVE,
            {'bundle': bundle, 'kind': 'vcp_hybrid_v1'},
        )
        frame_bytes = frame_encode(encode_cbor(outer))
        return payload_cbor, frame_bytes, promotion_allowed

    def _recover_on_startup(self) -> None:
        ok, jstatus = self._verify_journal_integrity()
        if not ok:
            self._enter_quarantine(jstatus)
            return
        if self.quarantined:
            return

        rows = self.conn.execute(
            'SELECT * FROM dispatches WHERE state IN (?, ?, ?) ORDER BY updated_seq ASC;',
            EXECUTOR_ACTIVE_STATES,
        ).fetchall()
        for row in rows:
            slot_key = row['slot_key']
            if row['state'] == 'ADMITTED_PRE_SPAWN':
                # Crash happened prior to arming/sending GO; seal permanent TERMINAL_HOLD with zero re-spawn.
                self._seal_recovery_hold(row, reason='indeterminate_pre_spawn_crash')
                continue

            ident = json.loads(row['worker_identity_json']) if row['worker_identity_json'] else None
            probe_status = supervisor.probe(ident) if ident else 'INCONCLUSIVE'
            if probe_status == 'CONFIRMED_GONE':
                if ident and ident.get('pgid'):
                    # Non-destructive check/wait if process group already torn down by stdin watchdog.
                    supervisor.wait_gone(ident, seconds=2.0)
                self._seal_recovery_hold(row, reason='indeterminate_termination')
            else:
                # Never signal/kill an ambiguous or live matching orphan PID; isolate via quarantine.
                self._enter_quarantine(
                    f'orphan_worker_{probe_status}',
                    detail={'slot_key': slot_key, 'probe_status': probe_status, 'ident': ident},
                )
                return

    def _seal_recovery_hold(self, row, *, reason: str) -> None:
        payload_cbor, frame_bytes, promotion_allowed = self._build_signed_receipt_frame(
            issuer_node_id=row['issuer_node_id'],
            epoch=row['epoch'],
            nonce=row['nonce'],
            slot_key=row['slot_key'],
            idempotency_key=row['idempotency_key'],
            canonical_request_digest=row['canonical_request_digest'],
            ailee_grant_pair_digest=row['ailee_grant_pair_digest'],
            outcome='TERMINAL_HOLD',
            reason=reason,
            output_bytes=b'',
            gas_used=0,
            execution_time_ms=0,
            spawn_count=row['spawn_count'],
        )
        self.conn.execute('BEGIN IMMEDIATE;')
        seq = self._append_journal_tx(
            event='RECOVERY_SEAL_TERMINAL_HOLD',
            slot_key=row['slot_key'],
            idempotency_key=row['idempotency_key'],
            state='TERMINAL_HOLD',
            outcome='TERMINAL_HOLD',
            spawn_count=row['spawn_count'],
        )
        self.conn.execute(
            """
            UPDATE dispatches
               SET state = 'TERMINAL_HOLD',
                   outcome = 'TERMINAL_HOLD',
                   reason = ?,
                   output_hex = '',
                   output_digest = ?,
                   gas_used = 0,
                   execution_time_ms = 0,
                   promotion_allowed = ?,
                   receipt_payload_cbor = ?,
                   receipt_frame_bytes = ?,
                   updated_seq = ?
             WHERE slot_key = ?;
            """,
            (
                reason,
                sha256_hex(b''),
                1 if promotion_allowed else 0,
                payload_cbor,
                frame_bytes,
                seq,
                row['slot_key'],
            ),
        )
        self.conn.execute('COMMIT;')
        self._bump('recovery_holds_sealed')

    def _lookup_peer(self, tls_sock: ssl.SSLSocket) -> tuple[str, str, dict]:
        cert_der = tls_sock.getpeercert(binary_form=True)
        if not cert_der:
            raise ValueError('ERR_PEER_CERT_MISSING')
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        cert = x509.load_der_x509_certificate(cert_der)
        spki_sha = sha256_hex(
            cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        )
        cert_sha = sha256_hex(cert_der)
        all_peers = dict(self.allowlist['peers'])
        all_peers.update(self.allowlist.get('secondary_peers', {}))
        for node_id, entry in all_peers.items():
            if node_id == EXECUTOR_NODE_ID:
                continue
            if entry['tls_spki_sha256'] == spki_sha and entry['tls_cert_sha256'] == cert_sha:
                return node_id, spki_sha, entry
        raise ValueError('ERR_PEER_NOT_ALLOWLISTED')

    def _send_reject(
        self,
        sock: ssl.SSLSocket,
        error_code: str,
        detail: str,
        *,
        pre_auth: bool,
        receiver_node_id: str | None = None,
        epoch: int | None = None,
        slot_key: str = '',
        idempotency_key: str = '',
    ) -> None:
        nonce = sha256_hex(f'reject:{error_code}:{slot_key}:{idempotency_key}'.encode())[:32]
        use_epoch = epoch if isinstance(epoch, int) and epoch >= 1 else self.min_epoch
        payload = {
            'authority_granted': False,
            'detail': detail,
            'epoch': use_epoch,
            'error_code': error_code,
            'idempotency_key': idempotency_key,
            'msg_type': 'WireReject',
            'nonce': nonce,
            'pre_auth': pre_auth,
            'profile_id': PROFILE_VCP_NATIVE if not pre_auth else PROFILE_AILEE_COSE,
            'protocol_version': PROTOCOL_VERSION_42B,
            'receiver_node_id': receiver_node_id or ISSUER_NODE_ID,
            'sender_node_id': EXECUTOR_NODE_ID,
            'sender_tls_spki_sha256': self.self_spki_sha,
            'slot_key': slot_key,
        }
        payload_cbor = encode_cbor(payload)
        if pre_auth:
            auth = {'kind': 'none'}
            prof = PROFILE_AILEE_COSE
        else:
            auth = {'bundle': sign_vcp_bundle(payload_cbor, use_epoch, nonce), 'kind': 'vcp_hybrid_v1'}
            prof = PROFILE_VCP_NATIVE
        msg = make_outer_frame('WireReject', payload_cbor, prof, auth)
        try:
            write_wire_frame(sock, msg)
        except OSError:
            pass

    def _supervise_execution(
        self,
        *,
        slot_key: str,
        idempotency_key: str,
        issuer_node_id: str,
        epoch: int,
        nonce: str,
        req_obj: dict,
        req_digest: str,
        pair_digest: str,
        module_spec: dict,
        input_bytes: bytes,
        armed_evt: threading.Event,
        done_evt: threading.Event,
    ) -> None:
        """Detached 41D worker supervision thread; never aborted by mTLS client disconnect."""
        wdir = self.state_dir / 'workers' / slot_key
        scratch = wdir / 'scratch'
        scratch.mkdir(parents=True, exist_ok=True)
        supervisor.atomic(scratch / 'module.wasm', module_spec['wasm'])
        supervisor.jsonfile(
            scratch / 'worker-input.json',
            {'function': module_spec['function'], 'gas': int(req_obj['fuel_limit']), 'input': list(input_bytes)},
        )

        stdout_p = scratch / 'stdout.log'
        stderr_p = scratch / 'stderr.log'
        out_f = open(stdout_p, 'wb')
        err_f = open(stderr_p, 'wb')
        proc = None
        ident = None
        outcome = 'VERIFIED_EXECUTION_FAILURE'
        reason = 'supervisor_error'
        output_bytes = b''
        gas_used = 0
        exec_ms = 0
        watchdog_kill = False

        try:
            proc = subprocess.Popen(
                [os.environ['AILEE_41D_WORKER']],
                cwd=str(scratch),
                stdin=subprocess.PIPE,
                stdout=out_f,
                stderr=err_f,
                env=supervisor.worker_env(scratch),
                start_new_session=True,
            )
            ident = supervisor.identity(proc.pid)
            armed_ns = time.monotonic_ns()
            with self.db_lock:
                self.conn.execute('BEGIN IMMEDIATE;')
                cur = self.conn.execute('SELECT spawn_count FROM dispatches WHERE slot_key = ?;', (slot_key,)).fetchone()
                if cur is None or int(cur['spawn_count']) != 0:
                    self.conn.execute('ROLLBACK;')
                    raise RuntimeError(f'invariant violation: duplicate spawn attempt for {slot_key}')
                inv_entry = {
                    'slot_key': slot_key,
                    'idempotency_key': idempotency_key,
                    'epoch': epoch,
                    'nonce': nonce,
                    'wasm_module_sha256': module_spec['sha256'],
                    'wasm_name': module_spec['name'],
                    'pid': ident['pid'],
                    'pgid': ident['pgid'],
                    'identity': ident,
                    'armed_at_monotonic_ns': armed_ns,
                }
                inv_entry['entry_hash'] = sha256_hex(json.dumps(inv_entry, sort_keys=True, separators=(',', ':')).encode())
                append_jsonl_fsync(self.invocations_path, inv_entry)
                seq = self._append_journal_tx(
                    event='WORKER_ARMED',
                    slot_key=slot_key,
                    idempotency_key=idempotency_key,
                    state='WORKER_ARMED',
                    outcome=None,
                    spawn_count=1,
                )
                self.conn.execute(
                    """
                    UPDATE dispatches
                       SET state = 'WORKER_ARMED',
                           spawn_count = 1,
                           worker_identity_json = ?,
                           updated_seq = ?
                     WHERE slot_key = ?;
                    """,
                    (json.dumps(ident, sort_keys=True), seq, slot_key),
                )
                self.conn.execute('COMMIT;')
            self._bump('worker_spawns')

            # Arm complete: send 0x01 GO and KEEP stdin pipe open for worker lifetime.
            proc.stdin.write(b'\x01')
            proc.stdin.flush()

            with self.db_lock:
                self.conn.execute('BEGIN IMMEDIATE;')
                seq = self._append_journal_tx(
                    event='EXECUTING',
                    slot_key=slot_key,
                    idempotency_key=idempotency_key,
                    state='EXECUTING',
                    outcome=None,
                    spawn_count=1,
                )
                self.conn.execute(
                    "UPDATE dispatches SET state = 'EXECUTING', updated_seq = ? WHERE slot_key = ?;",
                    (seq, slot_key),
                )
                self.conn.execute('COMMIT;')

            # Optional deterministic readiness marker for crash/in-flight tests.
            armed_dir = self.fault_config.get('armed_marker_dir')
            if armed_dir:
                self._overwrite_atomic(
                    Path(armed_dir) / f'armed-{nonce}.json',
                    (json.dumps({'slot_key': slot_key, 'nonce': nonce, 'pid': proc.pid, 'pgid': ident['pgid'], 'identity': ident}, sort_keys=True) + '\n').encode(),
                )
            armed_evt.set()

            timeout_s = float(req_obj['execution_timeout_ms']) / 1000.0
            try:
                proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                watchdog_kill = True
                try:
                    os.killpg(ident['pgid'], signal.SIGKILL)
                except OSError:
                    pass
                proc.wait(timeout=3.0)

            supervisor.wait_gone(ident, seconds=3.0)
            res_path = scratch / 'worker-result.json'
            if watchdog_kill:
                outcome = 'VERIFIED_EXECUTION_FAILURE'
                reason = 'execution_timeout'
            elif res_path.exists():
                wres = json.loads(supervisor.bounded_file(res_path, 65536).decode('utf-8'))
                inner = wres.get('result', {})
                gas_used = int(inner.get('gas_used', 0))
                exec_ms = int(inner.get('execution_time_ms', 0))
                if inner.get('success'):
                    output_bytes = bytes(inner.get('output', []))
                    outcome = 'VERIFIED_SUCCESS'
                    reason = 'completed'
                else:
                    outcome = 'VERIFIED_EXECUTION_FAILURE'
                    reason = inner.get('error') or 'native_trap'
            else:
                outcome = 'VERIFIED_EXECUTION_FAILURE'
                reason = 'missing_worker_result'
        finally:
            try:
                if proc and proc.stdin:
                    proc.stdin.close()
            except OSError:
                pass
            out_f.close()
            err_f.close()

        armed_evt.set()
        payload_cbor, frame_bytes, promotion_allowed = self._build_signed_receipt_frame(
            issuer_node_id=issuer_node_id,
            epoch=epoch,
            nonce=nonce,
            slot_key=slot_key,
            idempotency_key=idempotency_key,
            canonical_request_digest=req_digest,
            ailee_grant_pair_digest=pair_digest,
            outcome=outcome,
            reason=reason,
            output_bytes=output_bytes,
            gas_used=gas_used,
            execution_time_ms=exec_ms,
            spawn_count=1,
        )
        with self.db_lock:
            self.conn.execute('BEGIN IMMEDIATE;')
            seq = self._append_journal_tx(
                event=f'OUTCOME_{outcome}',
                slot_key=slot_key,
                idempotency_key=idempotency_key,
                state=outcome,
                outcome=outcome,
                spawn_count=1,
            )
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
                       updated_seq = ?
                 WHERE slot_key = ?;
                """,
                (
                    outcome,
                    outcome,
                    reason,
                    output_bytes.hex(),
                    sha256_hex(output_bytes),
                    gas_used,
                    exec_ms,
                    1 if promotion_allowed else 0,
                    payload_cbor,
                    frame_bytes,
                    seq,
                    slot_key,
                ),
            )
            self.conn.execute('COMMIT;')
        done_evt.set()

    def _validate_outer_and_common_payload(self, outer: dict, peer_node_id: str, peer_spki_sha: str) -> tuple[dict, list[bytes]]:
        expected_outer = {'auth', 'msg_type', 'payload_cbor', 'profile_id', 'protocol_version', 'wire_schema'}
        if type(outer) is not dict or set(outer) != expected_outer:
            raise WireParseError('ERR_ENVELOPE_SHAPE', 'invalid outer envelope keys')
        if outer['wire_schema'] != WIRE_SCHEMA:
            raise WireParseError('ERR_WIRE_SCHEMA', 'unexpected wire schema')
        if outer['protocol_version'] != PROTOCOL_VERSION_42B:
            raise WireParseError('ERR_VERSION_MISMATCH', f"unsupported version {outer['protocol_version']}")
        if outer['profile_id'] != PROFILE_AILEE_COSE:
            raise WireParseError('ERR_PROFILE_MISMATCH', f"unsupported profile {outer['profile_id']}")
        if outer['msg_type'] not in ('NodeHello', 'DispatchGrant', 'StatusQuery'):
            raise WireParseError('ERR_MSG_TYPE', f"unexpected msg_type {outer['msg_type']}")
        if type(outer['payload_cbor']) is not bytes:
            raise WireParseError('ERR_PAYLOAD_TYPE', 'payload_cbor must be bytes')

        payload = decode_cbor(outer['payload_cbor'], allow_tag18=False)
        if type(payload) is not dict:
            raise WireParseError('ERR_PAYLOAD_SHAPE', 'payload must be CBOR map')
        if payload.get('protocol_version') != PROTOCOL_VERSION_42B or payload.get('profile_id') != PROFILE_AILEE_COSE:
            raise WireParseError('ERR_DOWNGRADE_OR_PROFILE_MISMATCH', 'signed payload version/profile mismatch')
        if payload.get('msg_type') != outer['msg_type']:
            raise WireParseError('ERR_MSG_TYPE_SPLICE', 'signed msg_type != outer msg_type')
        if payload.get('sender_node_id') != peer_node_id:
            raise WireParseError('ERR_SENDER_NODE_ID_MISMATCH', 'sender_node_id != mTLS peer')
        if payload.get('receiver_node_id') != EXECUTOR_NODE_ID:
            raise WireParseError('ERR_RECEIVER_NODE_ID_MISMATCH', 'receiver_node_id != executor')
        if payload.get('sender_tls_spki_sha256') != peer_spki_sha:
            raise WireParseError('ERR_TLS_SPKI_BINDING_MISMATCH', 'sender_tls_spki_sha256 != mTLS SPKI')
        epoch = payload.get('epoch')
        if type(epoch) is not int or epoch < 1:
            raise WireParseError('ERR_EPOCH_SHAPE', 'invalid epoch')
        if epoch < self.min_epoch:
            raise WireParseError('ERR_STALE_EPOCH', f'epoch {epoch} < active min_epoch {self.min_epoch}')
        nonce = payload.get('nonce')
        if type(nonce) is not str or len(nonce) != 32:
            raise WireParseError('ERR_NONCE_SHAPE', 'invalid nonce')

        auth = outer['auth']
        if type(auth) is not dict or set(auth) != {'kind', 'pair'} or auth['kind'] != 'cose_pair_v1':
            raise WireParseError('ERR_AUTH_SHAPE', 'invalid auth container')
        pair = auth['pair']
        if type(pair) is not list or len(pair) != 2 or not all(type(x) is bytes and len(x) > 0 for x in pair):
            raise WireParseError('ERR_HYBRID_PAIR_INCOMPLETE', 'both Ed25519 and ML-DSA-65 COSE envelopes required')
        return payload, pair

    def _should_fire_fault_once(self, hook: str, key: str) -> bool:
        targets = self.fault_config.get(hook, [])
        tag = f'{hook}:{key}'
        if key in targets and tag not in self._fault_fired:
            self._fault_fired.add(tag)
            return True
        return False

    def _handle_conn(self, raw_sock: socket.socket) -> None:
        tls_sock = None
        try:
            raw_sock.settimeout(PRE_AUTH_TIMEOUT_S)
            tls_sock = self.ssl_ctx.wrap_socket(raw_sock, server_side=True, do_handshake_on_connect=False)
            try:
                tls_sock.do_handshake()
            except (ssl.SSLError, OSError, TimeoutError):
                self._bump('tls_handshake_rejections', error_code='ERR_TLS_HANDSHAKE')
                return

            try:
                peer_node_id, peer_spki_sha, peer_entry = self._lookup_peer(tls_sock)
            except ValueError as exc:
                self._bump('allowlist_rejections', error_code=str(exc))
                return

            for _ in range(MAX_INFLIGHT_FRAMES):
                if self.fault_config.get('timeout_all_frames'):
                    time.sleep(0.05)
                    return
                try:
                    framed_bytes, outer = read_wire_frame(tls_sock)
                except EOFError:
                    break
                except (WireParseError, TimeoutError, ssl.SSLError, OSError) as exc:
                    code = exc.code if isinstance(exc, WireParseError) else 'ERR_FRAME_READ'
                    self._bump('pre_auth_rejections', error_code=code)
                    self._send_reject(tls_sock, code, str(exc), pre_auth=True, receiver_node_id=peer_node_id)
                    break

                try:
                    payload, pair_bytes = self._validate_outer_and_common_payload(outer, peer_node_id, peer_spki_sha)
                except WireParseError as exc:
                    if exc.code == 'ERR_STALE_EPOCH':
                        self._bump('stale_epoch_rejections', error_code=exc.code)
                    else:
                        self._bump('pre_auth_rejections', error_code=exc.code)
                    self._send_reject(tls_sock, exc.code, exc.detail, pre_auth=True, receiver_node_id=peer_node_id)
                    break

                self._bump('crypto_verifications')
                kind_map = {
                    'NodeHello': 'ailee-42b-hello-v1',
                    'DispatchGrant': 'ailee-42b-dispatch-v1',
                    'StatusQuery': 'ailee-42b-status-query-v1',
                }
                if not verify_ailee_cose(pair_bytes, peer_entry, outer['payload_cbor'], payload['epoch'], kind_map[outer['msg_type']]):
                    self._bump('crypto_rejections', error_code='ERR_SIGNATURE_INVALID')
                    self._send_reject(
                        tls_sock,
                        'ERR_SIGNATURE_INVALID',
                        'dual-profile signature verification failed',
                        pre_auth=False,
                        receiver_node_id=peer_node_id,
                        epoch=payload['epoch'],
                    )
                    break

                if outer['msg_type'] == 'NodeHello':
                    if (
                        payload.get('sender_ed25519_pub_hex') != peer_entry['ed25519_pub_hex']
                        or payload.get('sender_mldsa65_pub_sha256') != sha256_hex(bytes.fromhex(peer_entry['mldsa65_pub_hex']))
                    ):
                        self._bump('pre_auth_rejections', error_code='ERR_HELLO_KEY_BINDING')
                        self._send_reject(tls_sock, 'ERR_HELLO_KEY_BINDING', 'hello key binding mismatch', pre_auth=False, receiver_node_id=peer_node_id, epoch=payload['epoch'])
                        break
                    self._bump('accepted_hellos')
                    ack_nonce = sha256_hex(b'42b-hello-ack:' + outer['payload_cbor'])[:32]
                    ack_payload = {
                        'accepted_protocol_version': PROTOCOL_VERSION_42B,
                        'epoch': payload['epoch'],
                        'executor_min_epoch': self.min_epoch,
                        'hello_digest': sha256_hex(outer['payload_cbor']),
                        'msg_type': 'NodeHelloAck',
                        'nonce': ack_nonce,
                        'profile_id': PROFILE_VCP_NATIVE,
                        'protocol_version': PROTOCOL_VERSION_42B,
                        'quarantined': self.quarantined,
                        'receiver_node_id': peer_node_id,
                        'sender_ed25519_pub_hex': self.ex_entry['ed25519_pub_hex'],
                        'sender_mldsa65_pub_sha256': sha256_hex(bytes.fromhex(self.ex_entry['mldsa65_pub_hex'])),
                        'sender_node_id': EXECUTOR_NODE_ID,
                        'sender_tls_spki_sha256': self.self_spki_sha,
                    }
                    ack_cbor = encode_cbor(ack_payload)
                    bundle = sign_vcp_bundle(ack_cbor, payload['epoch'], ack_nonce)
                    write_wire_frame(
                        tls_sock,
                        make_outer_frame('NodeHelloAck', ack_cbor, PROFILE_VCP_NATIVE, {'bundle': bundle, 'kind': 'vcp_hybrid_v1'}),
                    )
                    continue

                if outer['msg_type'] == 'DispatchGrant':
                    self._handle_dispatch_grant(tls_sock, peer_node_id, payload, pair_bytes, framed_bytes)
                    if tls_sock.fileno() == -1:
                        break
                    continue

                if outer['msg_type'] == 'StatusQuery':
                    self._handle_status_query(tls_sock, peer_node_id, payload)
                    if tls_sock.fileno() == -1:
                        break
                    continue
        finally:
            try:
                if tls_sock is not None:
                    tls_sock.close()
                else:
                    raw_sock.close()
            except OSError:
                pass
            self.sem.release()

    def _send_status_in_progress(self, tls_sock: ssl.SSLSocket, *, peer_node_id: str, epoch: int, nonce: str, slot_key: str, idempotency_key: str, pair_digest: str, executor_state: str, spawn_count: int) -> None:
        st_nonce = sha256_hex(f'status:{slot_key}:{executor_state}'.encode())[:32]
        st_payload = {
            'ailee_grant_pair_digest': pair_digest,
            'epoch': epoch,
            'executor_state': executor_state,
            'grant_nonce': nonce,
            'idempotency_key': idempotency_key,
            'msg_type': 'DispatchStatus',
            'nonce': st_nonce,
            'profile_id': PROFILE_VCP_NATIVE,
            'protocol_version': PROTOCOL_VERSION_42B,
            'receiver_node_id': peer_node_id,
            'sender_node_id': EXECUTOR_NODE_ID,
            'sender_tls_spki_sha256': self.self_spki_sha,
            'slot_key': slot_key,
            'spawn_count': int(spawn_count),
            'state': 'IN_PROGRESS',
        }
        st_cbor = encode_cbor(st_payload)
        bundle = sign_vcp_bundle(st_cbor, epoch, st_nonce)
        write_wire_frame(
            tls_sock,
            make_outer_frame('DispatchStatus', st_cbor, PROFILE_VCP_NATIVE, {'bundle': bundle, 'kind': 'vcp_hybrid_v1'}),
        )

    def _handle_status_query(self, tls_sock: ssl.SSLSocket, peer_node_id: str, payload: dict) -> None:
        slot_key = payload.get('slot_key', '')
        idem_key = payload.get('idempotency_key', '')
        pair_digest = payload.get('ailee_grant_pair_digest', '')
        with self.db_lock:
            row = self.conn.execute(
                'SELECT * FROM dispatches WHERE slot_key = ? OR idempotency_key = ?;',
                (slot_key, idem_key),
            ).fetchone()
            if row is None:
                self._send_reject(tls_sock, 'ERR_UNKNOWN_DISPATCH', 'unknown slot_key/idempotency_key', pre_auth=False, receiver_node_id=peer_node_id, epoch=payload['epoch'], slot_key=slot_key, idempotency_key=idem_key)
                return
            if row['issuer_node_id'] != peer_node_id:
                self.conn.execute('BEGIN IMMEDIATE;')
                self.conn.execute(
                    'INSERT INTO anomalies(slot_key, kind, detail_json) VALUES(?, ?, ?);',
                    (row['slot_key'], 'UNAUTHORIZED_REQUESTER', json.dumps({'caller': peer_node_id, 'owner': row['issuer_node_id'], 'idempotency_key': idem_key}, sort_keys=True)),
                )
                self.conn.execute('COMMIT;')
                self._bump('unauthorized_queries', error_code='UNAUTHORIZED_REQUESTER')
                self._send_reject(tls_sock, 'UNAUTHORIZED_REQUESTER', 'caller does not own dispatch slot', pre_auth=False, receiver_node_id=peer_node_id, epoch=payload['epoch'], slot_key=slot_key, idempotency_key=idem_key)
                return
            if row['idempotency_key'] != idem_key or row['slot_key'] != slot_key or (pair_digest and row['ailee_grant_pair_digest'] != pair_digest):
                self._send_reject(tls_sock, 'IDEMPOTENCY_CONFLICT', 'StatusQuery binding mismatch', pre_auth=False, receiver_node_id=peer_node_id, epoch=payload['epoch'], slot_key=slot_key, idempotency_key=idem_key)
                return
            if row['state'] in TERMINAL_OUTCOMES:
                self._bump('idempotent_cache_hits')
                tls_sock.sendall(bytes(row['receipt_frame_bytes']))
                return
            self._bump('idempotent_in_progress_hits')
            self._send_status_in_progress(
                tls_sock,
                peer_node_id=peer_node_id,
                epoch=row['epoch'],
                nonce=row['nonce'],
                slot_key=row['slot_key'],
                idempotency_key=row['idempotency_key'],
                pair_digest=row['ailee_grant_pair_digest'],
                executor_state=row['state'],
                spawn_count=row['spawn_count'],
            )

    def _handle_dispatch_grant(
        self,
        tls_sock: ssl.SSLSocket,
        peer_node_id: str,
        payload: dict,
        pair_bytes: list[bytes],
        framed_bytes: bytes,
    ) -> None:
        epoch = payload['epoch']
        nonce = payload['nonce']
        req_bytes = payload.get('canonical_request_bytes')
        input_bytes = payload.get('input_bytes')
        try:
            req_obj, req_digest, module_spec = validate_canonical_request_bytes(req_bytes, input_bytes)
        except WireParseError as exc:
            self._bump('pre_auth_rejections', error_code=exc.code)
            self._send_reject(tls_sock, exc.code, exc.detail, pre_auth=False, receiver_node_id=peer_node_id, epoch=epoch)
            return

        calc_slot = slot_key_hex(peer_node_id, EXECUTOR_NODE_ID, epoch, nonce)
        calc_idem = idempotency_key_hex(peer_node_id, EXECUTOR_NODE_ID, req_digest, epoch, nonce)
        pair_digest = cose_pair_digest_hex(pair_bytes)
        if (
            payload.get('slot_key') != calc_slot
            or payload.get('idempotency_key') != calc_idem
            or payload.get('canonical_request_digest') != req_digest
        ):
            self._bump('pre_auth_rejections', error_code='ERR_DIGEST_BINDING_MISMATCH')
            self._send_reject(tls_sock, 'ERR_DIGEST_BINDING_MISMATCH', 'claimed idempotency/slot/request digest mismatch', pre_auth=False, receiver_node_id=peer_node_id, epoch=epoch)
            return

        # Optional deterministic Scenario 5 hook: drop connection BEFORE persistence.
        if self._should_fire_fault_once('drop_before_persist_nonces', nonce):
            tls_sock.close()
            return

        # Optional deterministic Scenario 4 race barrier before atomic SQLite admission.
        if calc_slot in self.fault_config.get('pre_commit_barrier_slots', []):
            with self.db_lock:
                barrier = self._barriers.setdefault(calc_slot, threading.Barrier(2, timeout=5.0))
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass

        admitted_new = False
        events = None
        with self.db_lock:
            self.conn.execute('BEGIN IMMEDIATE;')
            row = self.conn.execute('SELECT * FROM dispatches WHERE slot_key = ?;', (calc_slot,)).fetchone()
            if row is not None:
                if row['issuer_node_id'] != peer_node_id:
                    self.conn.execute(
                        'INSERT INTO anomalies(slot_key, kind, detail_json) VALUES(?, ?, ?);',
                        (calc_slot, 'UNAUTHORIZED_REQUESTER', json.dumps({'caller': peer_node_id, 'owner': row['issuer_node_id']}, sort_keys=True)),
                    )
                    self.conn.execute('COMMIT;')
                    self._bump('unauthorized_queries', error_code='UNAUTHORIZED_REQUESTER')
                    self._send_reject(tls_sock, 'UNAUTHORIZED_REQUESTER', 'slot belongs to a different issuer', pre_auth=False, receiver_node_id=peer_node_id, epoch=epoch, slot_key=calc_slot, idempotency_key=calc_idem)
                    return

                if row['idempotency_key'] != calc_idem:
                    self.conn.execute(
                        'UPDATE dispatches SET conflict_count = conflict_count + 1 WHERE slot_key = ?;',
                        (calc_slot,),
                    )
                    self.conn.execute(
                        'INSERT INTO anomalies(slot_key, kind, detail_json) VALUES(?, ?, ?);',
                        (
                            calc_slot,
                            'IDEMPOTENCY_CONFLICT',
                            json.dumps(
                                {
                                    'existing_idem': row['idempotency_key'],
                                    'incoming_idem': calc_idem,
                                    'existing_req_digest': row['canonical_request_digest'],
                                    'incoming_req_digest': req_digest,
                                },
                                sort_keys=True,
                            ),
                        ),
                    )
                    self.conn.execute('COMMIT;')
                    self._bump('idempotency_conflicts', error_code='IDEMPOTENCY_CONFLICT')
                    self._send_reject(
                        tls_sock,
                        'IDEMPOTENCY_CONFLICT',
                        'slot_key reused with different canonical_request_digest',
                        pre_auth=False,
                        receiver_node_id=peer_node_id,
                        epoch=epoch,
                        slot_key=calc_slot,
                        idempotency_key=calc_idem,
                    )
                    return

                if row['state'] in TERMINAL_OUTCOMES:
                    self.conn.execute('COMMIT;')
                    self._bump('idempotent_cache_hits')
                    splice_map = self.fault_config.get('splice_receipt_by_nonce', {})
                    frame_to_send = bytes(row['receipt_frame_bytes'])
                    if nonce in splice_map:
                        other = self.conn.execute('SELECT receipt_frame_bytes FROM dispatches WHERE nonce = ?;', (splice_map[nonce],)).fetchone()
                        if other and other['receipt_frame_bytes']:
                            frame_to_send = bytes(other['receipt_frame_bytes'])
                    tls_sock.sendall(frame_to_send)
                    return

                state_snap = row['state']
                sc = int(row['spawn_count'])
                self.conn.execute('COMMIT;')
                self._bump('idempotent_in_progress_hits')
                # Non-terminal active execution: return signed IN_PROGRESS without waiting indefinitely or respawning.
                self._send_status_in_progress(
                    tls_sock,
                    peer_node_id=peer_node_id,
                    epoch=epoch,
                    nonce=nonce,
                    slot_key=calc_slot,
                    idempotency_key=calc_idem,
                    pair_digest=pair_digest,
                    executor_state=state_snap,
                    spawn_count=sc,
                )
                return

            # New slot admission checks.
            if self.quarantined:
                self.conn.execute('COMMIT;')
                self._bump('quarantine_rejections', error_code='EXECUTOR_QUARANTINED')
                self._send_reject(
                    tls_sock,
                    'EXECUTOR_QUARANTINED',
                    f'executor quarantined: {self.quarantine_reason}',
                    pre_auth=False,
                    receiver_node_id=peer_node_id,
                    epoch=epoch,
                    slot_key=calc_slot,
                    idempotency_key=calc_idem,
                )
                return

            if peer_node_id != ISSUER_NODE_ID:
                self.conn.execute('COMMIT;')
                self._bump('unauthorized_queries', error_code='UNAUTHORIZED_REQUESTER')
                self._send_reject(tls_sock, 'UNAUTHORIZED_REQUESTER', 'only primary issuer may open slots', pre_auth=False, receiver_node_id=peer_node_id, epoch=epoch, slot_key=calc_slot, idempotency_key=calc_idem)
                return

            seq = self._append_journal_tx(
                event='ADMITTED_PRE_SPAWN',
                slot_key=calc_slot,
                idempotency_key=calc_idem,
                state='ADMITTED_PRE_SPAWN',
                outcome=None,
                spawn_count=0,
            )
            self.conn.execute(
                """
                INSERT INTO dispatches (
                    slot_key, idempotency_key, issuer_node_id, executor_node_id,
                    epoch, nonce, canonical_request_digest, ailee_grant_pair_digest,
                    canonical_request_bytes, input_bytes, grant_frame_sha256,
                    state, spawn_count, updated_seq
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ADMITTED_PRE_SPAWN', 0, ?);
                """,
                (
                    calc_slot,
                    calc_idem,
                    peer_node_id,
                    EXECUTOR_NODE_ID,
                    epoch,
                    nonce,
                    req_digest,
                    pair_digest,
                    req_bytes,
                    input_bytes,
                    sha256_hex(framed_bytes),
                    seq,
                ),
            )
            self.conn.execute('COMMIT;')
            admitted_new = True
            armed_evt = threading.Event()
            done_evt = threading.Event()
            self._slot_events[calc_slot] = (armed_evt, done_evt)

        if admitted_new:
            self._bump('admitted_new_dispatches')
            t = threading.Thread(
                target=self._supervise_execution,
                kwargs={
                    'slot_key': calc_slot,
                    'idempotency_key': calc_idem,
                    'issuer_node_id': peer_node_id,
                    'epoch': epoch,
                    'nonce': nonce,
                    'req_obj': req_obj,
                    'req_digest': req_digest,
                    'pair_digest': pair_digest,
                    'module_spec': module_spec,
                    'input_bytes': input_bytes,
                    'armed_evt': armed_evt,
                    'done_evt': done_evt,
                },
                daemon=False,
            )
            t.start()
            self._active_workers.append(t)

            # Optional Scenario 3 fault hook: sever mTLS response socket right after WORKER_ARMED while worker runs!
            if self._should_fire_fault_once('drop_ack_after_armed_nonces', nonce):
                armed_evt.wait(timeout=5.0)
                tls_sock.close()
                return

            done_evt.wait(timeout=float(req_obj['execution_timeout_ms']) / 1000.0 + 10.0)

            # Optional Scenario 2 fault hook: sever mTLS response AFTER durable receipt flush!
            if self._should_fire_fault_once('drop_ack_after_receipt_nonces', nonce):
                tls_sock.close()
                return

            with self.db_lock:
                row = self.conn.execute('SELECT state, spawn_count, receipt_frame_bytes FROM dispatches WHERE slot_key = ?;', (calc_slot,)).fetchone()
            if row and row['state'] in TERMINAL_OUTCOMES and row['receipt_frame_bytes']:
                frame_to_send = bytes(row['receipt_frame_bytes'])
                splice_map = self.fault_config.get('splice_receipt_by_nonce', {})
                if nonce in splice_map:
                    with self.db_lock:
                        other = self.conn.execute('SELECT receipt_frame_bytes FROM dispatches WHERE nonce = ?;', (splice_map[nonce],)).fetchone()
                    if other and other['receipt_frame_bytes']:
                        frame_to_send = bytes(other['receipt_frame_bytes'])
                tls_sock.sendall(frame_to_send)
            else:
                self._send_status_in_progress(
                    tls_sock,
                    peer_node_id=peer_node_id,
                    epoch=epoch,
                    nonce=nonce,
                    slot_key=calc_slot,
                    idempotency_key=calc_idem,
                    pair_digest=pair_digest,
                    executor_state=row['state'] if row else 'EXECUTING',
                    spawn_count=int(row['spawn_count']) if row else 1,
                )

    def serve(self) -> None:
        stop = threading.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: stop.set())

        meta = {
            'min_epoch': self.min_epoch,
            'pid': os.getpid(),
            'port': self.port,
            'quarantine_reason': self.quarantine_reason,
            'quarantined': self.quarantined,
            'transport_policy': transport_policy_snapshot(self.ssl_ctx),
        }
        sys.stdout.write(json.dumps(meta, sort_keys=True) + '\n')
        sys.stdout.flush()

        self.sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if not self.sem.acquire(blocking=False):
                conn.close()
                continue
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

        for wt in self._active_workers:
            wt.join(timeout=5.0)
        self.sock.close()
        self.conn.close()


def main() -> None:
    p = argparse.ArgumentParser(description='Phase 42B node-executor daemon')
    p.add_argument('--allowlist', required=True)
    p.add_argument('--cert', required=True)
    p.add_argument('--key', required=True)
    p.add_argument('--ca', required=True)
    p.add_argument('--state-dir', required=True)
    p.add_argument('--min-epoch', type=int, default=1)
    p.add_argument('--fault-config', default=None)
    args = p.parse_args()
    srv = ExecutorDaemon(
        args.allowlist,
        args.cert,
        args.key,
        args.ca,
        args.state_dir,
        min_epoch=args.min_epoch,
        fault_config_path=args.fault_config,
    )
    srv.serve()


if __name__ == '__main__':
    main()
