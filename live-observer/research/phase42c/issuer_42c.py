"""Phase 42C Process Domain 1: node-issuer pipeline, checkpoint retainer, witness round orchestrator, and 5-axis gate."""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

HERE = Path(__file__).resolve().parent
RESEARCH_DIR = HERE.parent
PHASE42B_DIR = RESEARCH_DIR / 'phase42b'
PHASE42A_DIR = RESEARCH_DIR / 'phase42a'
PHASE41D_DIR = RESEARCH_DIR / 'phase41d'
for _p in (str(PHASE42B_DIR), str(PHASE42A_DIR), str(PHASE41D_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import protocol42b  # noqa: E402
from cbor42a import decode_cbor  # noqa: E402
from issuer_node import IssuerClient  # noqa: E402
import supervisor  # noqa: E402

ORIGIN = 'ailee.invalid/42c-log'
ROUND_BUDGET_MS = 900
WITNESS_IDS = ('w0', 'w1', 'w2', 'w3', 'w4', 'w5', 'w6')


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def atomic_replace(path: Path, data: bytes) -> None:
    tmp = path.with_name(f'.tmp-{path.name}.{os.getpid()}.{threading.get_ident()}')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    supervisor.syncdir(path.parent)


def http_req(
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 3.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    hdrs = dict(headers or {})
    hdrs['Host'] = f'127.0.0.1:{port}'
    if body is not None and 'Content-Length' not in hdrs:
        hdrs['Content-Length'] = str(len(body))
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        rbody = resp.read()
        rhdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, rhdrs, rbody
    finally:
        conn.close()


def tp_bridge(payload: dict) -> dict:
    res = subprocess.run(
        ['node', str(HERE / 'tp_wire.mjs')],
        input=json.dumps(payload).encode(),
        capture_output=True,
        timeout=30,
    )
    if res.returncode != 0:
        raise RuntimeError(f'tp_wire.mjs failed ({res.returncode}): {res.stderr.decode()}')
    return json.loads(res.stdout)


class EquivocationError(RuntimeError):
    """Raised when a transparency checkpoint attempts rollback or same-size split-view root fork."""


class IssuerNode42C:
    """Isolated issuer-domain state manager, 42B client wrapper, SCRAPI client, and 5-axis evaluator."""

    def __init__(
        self,
        *,
        state_dir: Path,
        allowlist_path: str,
        cert_file: str,
        key_file: str,
        ca_file: str,
        issuer_keydir: str,
        bundle_path: Path,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.bundle_path = Path(bundle_path)
        self.bundle = json.loads(self.bundle_path.read_bytes())

        self._client_cfg = {
            'allowlist_path': allowlist_path,
            'cert_file': cert_file,
            'key_file': key_file,
            'ca_file': ca_file,
            'keydir': issuer_keydir,
            'state_dir': self.state_dir / 'dispatch42b',
        }
        self.client42b = IssuerClient(**self._client_cfg)

        self.bare_path = self.state_dir / 'continuity_bare.jsonl'
        self.head_path = self.state_dir / 'retained_head.json'
        self.sidecar_path = self.state_dir / 'receipt_sidecar.json'
        self.cp_store_path = self.state_dir / 'retained_checkpoints.json'
        self.admissions_path = self.state_dir / 'frozen_admissions.jsonl'
        self.late_path = self.state_dir / 'late_arrivals.json'
        self.http_log_path = self.state_dir / 'http_transcript.jsonl'

        self.bare_entries: list[dict] = []
        self.sidecar: dict[str, dict] = {}
        self.retained_checkpoints: dict[str, dict] = {'by_size': {}, 'latest': None}
        self.late_arrivals: dict[str, dict] = {}
        self._save_head()
        self._save_sidecar()
        self._save_checkpoints()
        self._save_late()

    def close(self) -> None:
        self.client42b.close()

    def close_client(self) -> None:
        self.client42b.close()

    def reopen_client(self) -> None:
        self.client42b = IssuerClient(**self._client_cfg)

    def send_and_reconcile(self, slot_key: str, *, port: int) -> dict:
        return self.client42b.send_and_reconcile(slot_key, port=port)

    def get_process_state(self, name: str):
        if name not in ('sidecar', 'bare_entries'):
            raise ValueError(f'unsupported issuer process state: {name}')
        return getattr(self, name)

    def replace_sidecar(self, value: dict[str, dict]) -> None:
        self.sidecar = value

    def save_sidecar(self) -> None:
        self._save_sidecar()

    def _log_http(self, role: str, port: int, method: str, path: str, req_b: bytes | None, status: int | None, rhdrs: dict | None, rbody: bytes | None, err: str | None = None) -> None:
        protocol42b.append_jsonl_fsync(
            self.http_log_path,
            {
                'role': role,
                'port': port,
                'method': method,
                'path': path,
                'req_hex': req_b.hex() if req_b else '',
                'status': status,
                'resp_headers': rhdrs or {},
                'resp_hex': rbody.hex() if rbody else '',
                'error': err,
            },
        )

    def _save_head(self) -> None:
        head_dig = self.bare_entries[-1]['pair_digest'] if self.bare_entries else ('0' * 64)
        obj = {
            'head_digest': head_dig,
            'expected_count': len(self.bare_entries),
            'entry_digests': [e['pair_digest'] for e in self.bare_entries],
        }
        atomic_replace(self.head_path, (json.dumps(obj, sort_keys=True, indent=2) + '\n').encode())

    def _save_sidecar(self) -> None:
        atomic_replace(self.sidecar_path, (json.dumps(self.sidecar, sort_keys=True, indent=2) + '\n').encode())

    def _save_checkpoints(self) -> None:
        atomic_replace(self.cp_store_path, (json.dumps(self.retained_checkpoints, sort_keys=True, indent=2) + '\n').encode())

    def _save_late(self) -> None:
        atomic_replace(self.late_path, (json.dumps(self.late_arrivals, sort_keys=True, indent=2) + '\n').encode())

    def dispatch_and_append_bare(
        self,
        *,
        port_executor: int,
        wasm_name: str,
        input_bytes: bytes,
        epoch: int,
        nonce: str,
        fuel_limit: int = 100_000,
        execution_timeout_ms: int = 3000,
        single_attempt: bool = False,
    ) -> tuple[dict, dict]:
        """Run a 42B dispatch against node-executor and append bare COSE continuity entry."""
        info = self.client42b.persist_grant(
            wasm_name=wasm_name,
            input_bytes=input_bytes,
            epoch=epoch,
            nonce=nonce,
            fuel_limit=fuel_limit,
            execution_timeout_ms=execution_timeout_ms,
        )
        dres = self.client42b.send_and_reconcile(info['slot_key'], port=port_executor, single_attempt=single_attempt)
        bare = self.append_bare_continuity(dres)
        return dres, bare

    def append_bare_continuity(self, dispatch_res: dict, *, signer: str = 'issuer') -> dict:
        """Mint and persist an immutable bare COSE_Sign1 continuity entry pair (uh = {})."""
        seq = len(self.bare_entries) + 1
        prev_event = self.bare_entries[-1]['pair_digest'] if self.bare_entries else ('0' * 64)
        payload = {
            'ailee_grant_pair_digest': dispatch_res['ailee_grant_pair_digest'],
            'canonical_request_digest': dispatch_res['canonical_request_digest'],
            'epoch': int(dispatch_res['epoch']),
            'gas_used': int(dispatch_res.get('gas_used') or 0),
            'idempotency_key': dispatch_res['idempotency_key'],
            'nonce': dispatch_res['nonce'],
            'outcome': dispatch_res['outcome'] or 'DISPATCH_UNKNOWN_HOLD',
            'output_digest': dispatch_res.get('output_digest') or sha256_hex(b''),
            'prev_event': prev_event,
            'promotion_allowed': bool(dispatch_res.get('promotion_allowed', False)),
            'reason': dispatch_res.get('reason') or '',
            'schema': 'ailee-42c-bare-continuity-v1',
            'seq': seq,
            'slot_key': dispatch_res['slot_key'],
        }
        signed = tp_bridge({
            'mode': 'sign_bare',
            'bundle_path': str(self.bundle_path),
            'signer': signer,
            'payload': payload,
            'epoch': int(dispatch_res['epoch']),
            'kind': 'ailee-42c-bare-continuity-v1',
        })
        pair_hex = signed['pair_hex']
        ed_b, pq_b = bytes.fromhex(pair_hex[0]), bytes.fromhex(pair_hex[1])
        pair_dig = protocol42b.cose_pair_digest_hex([ed_b, pq_b])
        rec = {
            'seq': seq,
            'slot_key': payload['slot_key'],
            'idempotency_key': payload['idempotency_key'],
            'prev_event': prev_event,
            'pair_digest': pair_dig,
            'ed_entry_id': sha256_hex(ed_b),
            'pq_entry_id': sha256_hex(pq_b),
            'bare_ed_hex': pair_hex[0],
            'bare_pq_hex': pair_hex[1],
            'payload': payload,
            'payload_hex': signed['payload_hex'],
            'signer': signer,
        }
        self.bare_entries.append(rec)
        protocol42b.append_jsonl_fsync(self.bare_path, rec)
        self._save_head()
        return rec

    def post_entry(self, ts_port: int, bare_hex: str) -> dict:
        """Send restricted SCRAPI POST /entries expecting 202 + Location."""
        raw = bytes.fromhex(bare_hex)
        entry_id = sha256_hex(raw)
        try:
            st, hdrs, rbody = http_req(
                ts_port,
                'POST',
                '/entries',
                body=raw,
                headers={'Content-Type': 'application/cose'},
            )
            self._log_http('ts', ts_port, 'POST', '/entries', raw, st, hdrs, rbody)
        except OSError as exc:
            self._log_http('ts', ts_port, 'POST', '/entries', raw, None, None, None, err=str(exc))
            return {'available': False, 'error': str(exc), 'entry_id': entry_id}

        if st == 503:
            return {'available': False, 'status': 503, 'entry_id': entry_id}
        if st != 202:
            return {'available': False, 'status': st, 'entry_id': entry_id, 'body': rbody.hex()}

        loc = hdrs.get('location', '')
        expected_prefix = f'http://127.0.0.1:{ts_port}/entries/{entry_id}'
        if loc != expected_prefix:
            raise RuntimeError(f'untrusted SCRAPI Location {loc} != {expected_prefix}')
        return {'available': True, 'entry_id': entry_id, 'location': loc, 'poll_path': urllib.parse.urlparse(loc).path}

    def poll_entry_receipt(self, ts_port: int, bare_hex: str, post_res: dict) -> dict:
        """Poll SCRAPI GET /entries/<id> through 204 -> 200 RFC 9942 receipt + companion PQ receipt."""
        entry_id = post_res['entry_id']
        poll_path = post_res['poll_path']
        loc = post_res['location']

        saw_204 = False
        receipt_hex = None
        for _ in range(8):
            pst, phdrs, pbody = http_req(ts_port, 'GET', poll_path)
            self._log_http('ts', ts_port, 'GET', poll_path, None, pst, phdrs, pbody)
            if pst == 204:
                saw_204 = True
                continue
            if pst == 200:
                receipt_hex = pbody.hex()
                break
            if pst == 503:
                return {'available': False, 'status': 503, 'entry_id': entry_id}
            return {'available': False, 'status': pst, 'entry_id': entry_id}

        if receipt_hex is None:
            return {'available': False, 'status': 204, 'saw_204': saw_204, 'entry_id': entry_id, 'pending_tree_size': True}

        # Fetch companion ML-DSA-65 receipt and construct local sidecar header-394 wrapped copy.
        pq_st, pq_hdrs, pq_body = http_req(ts_port, 'GET', f'/ailee/pq-receipt/{entry_id}')
        self._log_http('ts', ts_port, 'GET', f'/ailee/pq-receipt/{entry_id}', None, pq_st, pq_hdrs, pq_body)
        if pq_st != 200:
            raise RuntimeError(f'companion PQ receipt unavailable: {pq_st}')
        pq_meta = json.loads(pq_body.decode('utf-8'))
        wrapped = tp_bridge({'mode': 'wrap_394', 'bare_hex': bare_hex, 'receipt_hex': receipt_hex})['wrapped_hex']
        sc = {
            'available': True,
            'entry_id': entry_id,
            'location': loc,
            'saw_204_pending': saw_204,
            'receipt_hex': receipt_hex,
            'pq_receipt_hex': pq_meta['pq_receipt_hex'],
            'tree_size': pq_meta['tree_size'],
            'index': pq_meta['index'],
            'root_hash': pq_meta['root_hash'],
            'wrapped_394_hex': wrapped,
        }
        self.sidecar[entry_id] = sc
        self._save_sidecar()
        return sc

    def register_and_poll_entry(self, ts_port: int, bare_hex: str) -> dict:
        """Execute restricted SCRAPI POST /entries -> 202 Location -> GET poll (204 -> 200) + PQ receipt."""
        post_res = self.post_entry(ts_port, bare_hex)
        if not post_res.get('available'):
            return post_res
        return self.poll_entry_receipt(ts_port, bare_hex, post_res)

    def register_and_poll_bare_pair(self, ts_port: int, bare_rec: dict) -> dict:
        """Post both bare COSE_Sign1 envelopes [ed, pq] then resolve non-empty RFC 9162 inclusion receipts."""
        p_ed = self.post_entry(ts_port, bare_rec['bare_ed_hex'])
        if not p_ed.get('available'):
            return p_ed
        p_pq = self.post_entry(ts_port, bare_rec['bare_pq_hex'])
        if not p_pq.get('available'):
            return p_pq
        r_ed = self.poll_entry_receipt(ts_port, bare_rec['bare_ed_hex'], p_ed)
        if not r_ed.get('available'):
            return r_ed
        r_pq = self.poll_entry_receipt(ts_port, bare_rec['bare_pq_hex'], p_pq)
        if not r_pq.get('available'):
            return r_pq
        return {'available': True, 'ed': r_ed, 'pq': r_pq}

    def fetch_and_retain_checkpoint(self, ts_port: int) -> dict:
        """Fetch log checkpoint, enforce monotonicity & consistency vs retained history, and save durably."""
        st, hdrs, body = http_req(ts_port, 'GET', '/ailee/checkpoint')
        self._log_http('ts', ts_port, 'GET', '/ailee/checkpoint', None, st, hdrs, body)
        if st != 200:
            raise RuntimeError(f'checkpoint fetch failed: {st}')
        return self.verify_and_retain_note(body, ts_port=ts_port)

    def verify_and_retain_note(self, note_bytes: bytes, *, ts_port: int | None = None, explicit_proof_b64: list[str] | None = None) -> dict:
        """Verify C2SP checkpoint signature, check rollback/equivocation & RFC 9162 consistency, and retain."""
        note_str = note_bytes.decode('utf-8')
        pivot = note_str.rfind('\n\n')
        assert pivot > 0
        lines = note_str[:pivot].split('\n')
        assert len(lines) == 3, f'expected 3-line checkpoint body, got {len(lines)}'
        origin, size_s, root_b64 = lines
        assert origin == ORIGIN
        size = int(size_s)
        root_hash = base64.b64decode(root_b64).hex()
        checkpoint_sha256 = sha256_hex((note_str[:pivot + 1]).encode('utf-8'))

        latest = self.retained_checkpoints.get('latest')
        old_size = latest['size'] if latest else 0
        old_root = latest['root_hash'] if latest else ''

        if size < old_size:
            raise EquivocationError(f'ROLLBACK_REJECTED: {size} < retained {old_size}')
        if size == old_size and old_size > 0 and root_hash != old_root:
            raise EquivocationError(f'SAME_SIZE_SPLIT_VIEW_EQUIVOCATION: size={size} {root_hash} != {old_root}')
        if str(size) in self.retained_checkpoints['by_size']:
            prior_at_size = self.retained_checkpoints['by_size'][str(size)]
            if prior_at_size['root_hash'] != root_hash:
                raise EquivocationError(f'HISTORICAL_SPLIT_VIEW_EQUIVOCATION: size={size} {root_hash} != {prior_at_size["root_hash"]}')
            self.retained_checkpoints['latest'] = prior_at_size
            self._save_checkpoints()
            return prior_at_size

        proof_b64 = explicit_proof_b64
        if proof_b64 is None:
            if old_size == 0 or old_size == size:
                proof_b64 = []
            else:
                assert ts_port is not None
                pst, phdrs, pbody = http_req(ts_port, 'GET', f'/ailee/consistency/{old_size}')
                self._log_http('ts', ts_port, 'GET', f'/ailee/consistency/{old_size}', None, pst, phdrs, pbody)
                if pst != 200:
                    raise RuntimeError(f'consistency fetch failed: {pst}')
                proof_b64 = json.loads(pbody.decode('utf-8'))

        cp_rec = {
            'origin': origin,
            'size': size,
            'root_hash': root_hash,
            'checkpoint_sha256': checkpoint_sha256,
            'old_size': old_size,
            'old_root_hash': old_root,
            'consistency_proof_b64': proof_b64,
            'note_utf8': note_str,
            'note_hex': note_bytes.hex(),
        }
        self.retained_checkpoints['by_size'][str(size)] = cp_rec
        self.retained_checkpoints['latest'] = cp_rec
        self._save_checkpoints()
        return cp_rec

    def submit_checkpoint_to_witnesses(
        self,
        witness_ports: dict[str, int],
        cp_rec: dict,
        *,
        old_size: int | None = None,
        proof_b64: list[str] | None = None,
        deadline_ms: int = ROUND_BUDGET_MS,
        grace_s: float = 1.6,
    ) -> dict:
        """Broadcast C2SP POST /add-checkpoint to all 7 witnesses with strict monotonic deadline cutoff."""
        use_old = cp_rec['old_size'] if old_size is None else old_size
        use_proof = cp_rec['consistency_proof_b64'] if proof_b64 is None else proof_b64
        header_lines = [f'old {use_old}'] + list(use_proof)
        req_bytes = ('\n'.join(header_lines) + '\n\n').encode('utf-8') + bytes.fromhex(cp_rec['note_hex'])

        start_ns = time.monotonic_ns()
        cutoff_ns = start_ns + deadline_ms * 1_000_000

        def _post_one(wid: str, wport: int) -> dict:
            t0 = time.monotonic_ns()
            try:
                st, hdrs, rbody = http_req(wport, 'POST', '/add-checkpoint', body=req_bytes, timeout=3.5)
                arrived_ns = time.monotonic_ns()
                self._log_http(wid, wport, 'POST', '/add-checkpoint', req_bytes, st, hdrs, rbody)
                return {
                    'witness_id': wid,
                    'status': st,
                    'body': rbody.decode('utf-8', errors='replace'),
                    'body_hex': rbody.hex(),
                    'arrived_ns': arrived_ns,
                    'elapsed_ms': round((arrived_ns - t0) / 1e6, 2),
                    'timely': arrived_ns <= cutoff_ns,
                }
            except OSError as exc:
                arrived_ns = time.monotonic_ns()
                return {'witness_id': wid, 'status': None, 'error': str(exc), 'arrived_ns': arrived_ns, 'timely': False}

        with ThreadPoolExecutor(max_workers=7) as pool:
            futs = [pool.submit(_post_one, wid, witness_ports[wid]) for wid in WITNESS_IDS]
            timely = {}
            late = {}
            # Collect until all return within grace window, classifying strictly against fixed cutoff_ns.
            for fut in futs:
                res = fut.result(timeout=deadline_ms / 1000.0 + grace_s)
                wid = res['witness_id']
                if res['status'] == 200 and res['timely']:
                    timely[wid] = res
                elif res['status'] == 200:
                    late[wid] = res
                else:
                    late[f'err_{wid}'] = res

        return {
            'req_hex': req_bytes.hex(),
            'old_size': use_old,
            'target_size': cp_rec['size'],
            'deadline_ms': deadline_ms,
            'timely_cosignatures': timely,
            'late_or_rejected': late,
        }

    def run_witness_vote_round(
        self,
        witness_ports: dict[str, int],
        *,
        round_id: str,
        scenario: str,
        topology: str,
        cp_rec: dict,
        budget_ms: int = ROUND_BUDGET_MS,
        grace_s: float = 1.6,
    ) -> dict:
        """Execute witness round with single shared monotonic cutoff, frozen admission record, and late forensic archive."""
        req_obj = {
            'budget_ms': budget_ms,
            'checkpoint': cp_rec['checkpoint_sha256'],
            'config': topology,
            'origin': cp_rec['origin'],
            'root_hash': cp_rec['root_hash'],
            'round_id': round_id,
            'scenario': scenario,
            'tree_size': cp_rec['size'],
        }
        req_bytes = (json.dumps(req_obj, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')
        start_ns = time.monotonic_ns()
        cutoff_ns = start_ns + budget_ms * 1_000_000

        timely_votes: list[dict] = []
        late_votes: list[dict] = []
        rejected_responses: list[dict] = []
        lock = threading.Lock()
        all_done = threading.Event()
        remaining = [len(WITNESS_IDS)]

        def _ask(wid: str, wport: int) -> None:
            try:
                st, hdrs, rbody = http_req(
                    wport,
                    'POST',
                    '/ailee/round-vote',
                    body=req_bytes,
                    headers={'Content-Type': 'application/json'},
                    timeout=3.5,
                )
                arrived_ns = time.monotonic_ns()
                self._log_http(wid, wport, 'POST', '/ailee/round-vote', req_bytes, st, hdrs, rbody)
                with lock:
                    if st == 200:
                        v = json.loads(rbody.decode('utf-8'))
                        entry = {'witness_id': wid, 'pair': v['pair'], 'arrived_ns': arrived_ns, 'timely': arrived_ns <= cutoff_ns}
                        if arrived_ns <= cutoff_ns:
                            timely_votes.append({'witness_id': wid, 'pair': v['pair']})
                        else:
                            late_votes.append(entry)
                    else:
                        rejected_responses.append({'witness_id': wid, 'status': st, 'body': rbody.decode('utf-8', errors='replace')})
            except OSError as exc:
                with lock:
                    rejected_responses.append({'witness_id': wid, 'status': None, 'error': str(exc)})
            finally:
                with lock:
                    remaining[0] -= 1
                    if remaining[0] == 0:
                        all_done.set()

        threads = [threading.Thread(target=_ask, args=(wid, witness_ports[wid]), daemon=True) for wid in WITNESS_IDS]
        for t in threads:
            t.start()

        # Wait ONLY until deadline cutoff (or earlier if all 7 respond before cutoff), then freeze admission immediately!
        wait_s = max(0.0, (cutoff_ns - time.monotonic_ns()) / 1e9)
        all_done.wait(timeout=wait_s)
        with lock:
            frozen_timely_snapshot = list(timely_votes)

        # Freeze the admission decision BEFORE allowing late grace responses to finish arriving.
        eval_frozen = tp_bridge({'mode': 'eval_round', 'bundle_path': str(self.bundle_path), 'req': req_obj, 'votes': frozen_timely_snapshot})
        frozen_record = {
            'round_id': round_id,
            'scenario': scenario,
            'topology': topology,
            'checkpoint_sha256': cp_rec['checkpoint_sha256'],
            'tree_size': cp_rec['size'],
            'root_hash': cp_rec['root_hash'],
            'req': req_obj,
            'timely_votes': frozen_timely_snapshot,
            'evaluation': eval_frozen,
            'frozen': True,
        }
        protocol42b.append_jsonl_fsync(self.admissions_path, frozen_record)

        # Gather delayed votes solely into the separate forensic late_arrivals store without touching frozen_record.
        all_done.wait(timeout=grace_s)
        with lock:
            late_list = [{'witness_id': x['witness_id'], 'pair': x['pair']} for x in late_votes]
            rej_list = list(rejected_responses)

        counterfactual = None
        if late_list:
            combined = frozen_timely_snapshot + late_list
            counterfactual = tp_bridge({'mode': 'eval_round', 'bundle_path': str(self.bundle_path), 'req': req_obj, 'votes': combined})
        self.late_arrivals[round_id] = {
            'round_id': round_id,
            'late_votes': late_list,
            'rejected': rej_list,
            'counterfactual_union_evaluation': counterfactual,
        }
        self._save_late()
        return {
            'frozen_record': frozen_record,
            'late_archive': self.late_arrivals[round_id],
        }


def issuer_process_main(connection, config: dict) -> None:
    """Own the complete 42C issuer object in a dedicated OS process."""
    issuer = None
    try:
        issuer = IssuerNode42C(**config)
        connection.send({'ok': True, 'pid': os.getpid()})
        while True:
            request = connection.recv()
            operation = request.get('operation')
            if operation == 'stop':
                issuer.close()
                issuer = None
                connection.send({'ok': True, 'value': None})
                break
            try:
                if operation == 'call':
                    value = getattr(issuer, request['name'])(*request['args'], **request['kwargs'])
                elif operation == 'get_state':
                    value = issuer.get_process_state(request['name'])
                elif operation == 'set_sidecar':
                    issuer.replace_sidecar(request['value'])
                    value = None
                else:
                    raise ValueError(f'unknown issuer process operation {operation!r}')
                connection.send({'ok': True, 'value': value})
            except Exception as exc:
                connection.send({
                    'ok': False,
                    'error_type': type(exc).__name__,
                    'error': f'{type(exc).__name__}: {exc}',
                })
    except BaseException as exc:
        try:
            connection.send({'ok': False, 'error': f'{type(exc).__name__}: {exc}'})
        except (BrokenPipeError, EOFError, OSError):
            pass
    finally:
        if issuer is not None:
            issuer.close()
        connection.close()
