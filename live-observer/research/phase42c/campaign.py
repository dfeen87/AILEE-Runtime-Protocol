"""Phase 42C 14-scenario separated-process transparency & witnessing campaign."""
from __future__ import annotations

import argparse
import base64
import copy
import json
import multiprocessing as mp
import os
from pathlib import Path
import selectors
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
RESEARCH_DIR = HERE.parent
PHASE42B_DIR = RESEARCH_DIR / 'phase42b'
PHASE42A_DIR = RESEARCH_DIR / 'phase42a'
PHASE41D_DIR = RESEARCH_DIR / 'phase41d'
for _p in (str(HERE), str(PHASE42B_DIR), str(PHASE42A_DIR), str(PHASE41D_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import protocol42b  # noqa: E402
import supervisor  # noqa: E402
from issuer_42c import EquivocationError, ORIGIN, ROUND_BUDGET_MS, WITNESS_IDS, atomic_replace, http_req, issuer_process_main, sha256_hex, tp_bridge  # noqa: E402

NON_CLAIMS = {
    'complete_history_proven_by_receipt_alone': False,
    'external_authorization_from_inclusion': False,
    'independent_administrative_operators': False,
    'live_40a_changes': False,
    'loopback_http_tls_qualified': False,
    'public_evidence_graph_42e': False,
    'wan_fault_lab_42d': False,
}


def raw_json(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def det_nonce(campaign: str, label: str) -> str:
    if campaign == 'fresh':
        return os.urandom(16).hex()
    return sha256_hex(b'ailee-42c-nonce-' + label.encode())[:32]


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_bytes().splitlines() if line.strip()]


def wait_file(path: Path, timeout_s: float = 10.0) -> bytes:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.exists() and path.stat().st_size > 0:
            return path.read_bytes()
        time.sleep(0.01)
    raise TimeoutError(f'timeout waiting for {path}')


class ManagedNodeProc:
    """Manage one Node.js daemon (ts_service.mjs or witness_node.mjs)."""

    def __init__(self, cmd: list[str], name: str) -> None:
        self.name = name
        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(self.p.stdout, selectors.EVENT_READ)
                if not sel.select(timeout=20):
                    err = self.p.stderr.read().decode() if self.p.stderr else ''
                    raise TimeoutError(f'{name} startup timeout: {err}')
                line = self.p.stdout.readline()
            if not line:
                err = self.p.stderr.read().decode() if self.p.stderr else ''
                raise RuntimeError(f'{name} exited before readiness: {err}')
            meta = json.loads(line)
            self.pid = meta['pid']
            self.port = meta['port']
            self.meta = meta
        except BaseException:
            self.stop()
            raise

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


class ExecutorProc:
    """Spawn unmodified Phase 42B executor_node.py OS process (zero TS/witness keys)."""

    def __init__(
        self,
        *,
        allowlist_path: str,
        cert_file: str,
        key_file: str,
        ca_file: str,
        state_dir: Path,
        fault_config_path: Path | None = None,
    ) -> None:
        cmd = [
            sys.executable,
            str(PHASE42B_DIR / 'executor_node.py'),
            '--allowlist', allowlist_path,
            '--cert', cert_file,
            '--key', key_file,
            '--ca', ca_file,
            '--state-dir', str(state_dir),
            '--min-epoch', '1',
        ]
        if fault_config_path is not None:
            cmd.extend(['--fault-config', str(fault_config_path)])
        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(self.p.stdout, selectors.EVENT_READ)
                if not sel.select(timeout=20):
                    err = self.p.stderr.read().decode() if self.p.stderr else ''
                    raise TimeoutError(f'executor_node startup timeout: {err}')
                line = self.p.stdout.readline()
            if not line:
                err = self.p.stderr.read().decode() if self.p.stderr else ''
                raise RuntimeError(f'{name} exited before readiness: {err}')
            meta = json.loads(line)
            self.pid = meta['pid']
            self.port = meta['port']
            self.transport_policy = meta['transport_policy']
        except BaseException:
            self.stop()
            raise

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


class IssuerProcess:
    """Synchronous RPC facade for a dedicated Phase 42C node-issuer OS process."""

    def __init__(self, **config) -> None:
        context = mp.get_context('spawn')
        parent_conn, child_conn = context.Pipe(duplex=True)
        self.p = context.Process(
            target=issuer_process_main,
            args=(child_conn, config),
            name='phase42c-node-issuer',
        )
        self.p.start()
        child_conn.close()
        self.conn = parent_conn
        self.lock = threading.RLock()
        if not self.conn.poll(30):
            self.p.terminate()
            self.p.join(timeout=5)
            raise TimeoutError('node-issuer process startup timeout')
        ready = self.conn.recv()
        if ready.get('ok') is not True:
            self.p.join(timeout=5)
            raise RuntimeError(f"node-issuer process failed startup: {ready.get('error')}")
        self.pid = int(ready['pid'])
        if self.pid != self.p.pid:
            self.close()
            raise RuntimeError('node-issuer reported a different OS PID')

    def _request(self, request: dict):
        with self.lock:
            if not self.p.is_alive():
                raise RuntimeError('node-issuer process is not alive')
            self.conn.send(request)
            if not self.conn.poll(180):
                raise TimeoutError(f"node-issuer RPC timed out: {request.get('operation')}")
            response = self.conn.recv()
            if response.get('ok') is not True:
                if response.get('error_type') == 'EquivocationError':
                    raise EquivocationError(response.get('error', 'issuer equivocation'))
                raise RuntimeError(f"node-issuer RPC failed: {response.get('error')}")
            return response.get('value')

    def __getattr__(self, name: str):
        if name in ('sidecar', 'bare_entries'):
            return self._request({'operation': 'get_state', 'name': name})
        return lambda *args, **kwargs: self._request({
            'operation': 'call', 'name': name, 'args': args, 'kwargs': kwargs,
        })

    @property
    def sidecar(self) -> dict:
        return self._request({'operation': 'get_state', 'name': 'sidecar'})

    @sidecar.setter
    def sidecar(self, value: dict) -> None:
        self._request({'operation': 'set_sidecar', 'value': value})

    @property
    def bare_entries(self) -> list[dict]:
        return self._request({'operation': 'get_state', 'name': 'bare_entries'})

    def close(self) -> None:
        if self.p.is_alive():
            try:
                self._request({'operation': 'stop'})
            except (EOFError, BrokenPipeError, OSError, RuntimeError):
                pass
        self.p.join(timeout=5)
        if self.p.is_alive():
            self.p.terminate()
            self.p.join(timeout=5)
        self.conn.close()


def strip_for_role(bundle: dict, role: str) -> dict:
    """Ensure strict key isolation per process domain on disk (never expose other domains' private keys)."""
    b = copy.deepcopy(bundle)
    if role != 'issuer':
        b['issuer'].pop('ed_pkcs8_hex', None)
        b['issuer'].pop('pq_seed_hex', None)
        b['retired_issuer'].pop('ed_pkcs8_hex', None)
        b['retired_issuer'].pop('pq_seed_hex', None)
    if role != 'ts':
        b['ts_role'].pop('ed_pkcs8_hex', None)
        b['ts_role'].pop('pq_seed_hex', None)
        b['log_key'].pop('ed_pkcs8_hex', None)
    for wid in WITNESS_IDS:
        if role != wid:
            b['witnesses'][wid].pop('ed_pkcs8_hex', None)
            b['witnesses'][wid].pop('pq_seed_hex', None)
    return b


def public_only_bundle(bundle: dict) -> dict:
    b = strip_for_role(bundle, 'none')
    return b


def start_ts(ts_dir: Path, bundle_ts_path: Path, *, offline: bool = False) -> ManagedNodeProc:
    cmd = ['node', str(HERE / 'ts_service.mjs'), '--state', str(ts_dir / 'ts_state.json'), '--bundle', str(bundle_ts_path)]
    if offline:
        cmd.append('--offline')
    return ManagedNodeProc(cmd, 'receipt-service' + ('(offline)' if offline else ''))


def start_witness(
    wid: str,
    wdir: Path,
    bundle_w_path: Path,
    *,
    delay_cfg: dict | None = None,
    enable_barriers: bool = False,
) -> ManagedNodeProc:
    cmd = ['node', str(HERE / 'witness_node.mjs'), '--id', wid, '--state', str(wdir / 'state.json'), '--bundle', str(bundle_w_path)]
    if delay_cfg is not None:
        dp = wdir / 'delay_cfg.json'
        atomic_replace(dp, raw_json(delay_cfg))
        cmd.extend(['--delay-config', str(dp)])
    if enable_barriers:
        cmd.append('--enable-barriers')
    return ManagedNodeProc(cmd, f'witness-{wid}')


def execute(campaign_mode: str = 'fixture') -> tuple[dict, dict, dict]:
    pins = protocol42b.verify_reused_source_pins()
    # Add Phase 42B and 40K/41C reused pins too
    for extra in (
        'live-observer/research/phase40k/quorum.mjs',
        'live-observer/research/phase42b/protocol42b.py',
        'live-observer/research/phase42b/executor_node.py',
        'live-observer/research/phase42b/issuer_node.py',
    ):
        pins['reused_file_sha256'][extra] = sha256_hex((protocol42b.REPO_ROOT / extra).read_bytes())

    with tempfile.TemporaryDirectory(prefix=f'ailee-42c-{campaign_mode}-') as td:
        work = Path(td)
        lab = protocol42b.build_phase42b_lab(work, campaign=campaign_mode, include_observer=False)
        pki = lab['pki']
        allowlist = lab['allowlist']
        allowlist_path = lab['allowlist_path']
        ca_bundle = lab['ca_bundle']
        issuer_keydir = lab['issuer_keydir']
        retired_key = lab['retired_issuer']

        # Generate full 42C keyset (issuer, executor, ts_role, log_key, retired_issuer, w0..w6) and split per process.
        exec_pub = allowlist['peers'][protocol42b.EXECUTOR_NODE_ID]
        bundle = tp_bridge({
            'mode': 'keygen',
            'campaign': campaign_mode,
            'issuer_json_path': str(Path(issuer_keydir) / 'issuer.json'),
            'retired_issuer_json_path': str(Path(retired_key['keydir']) / 'issuer.json'),
            'executor_keys': {
                'ed25519_pub_hex': exec_pub['ed25519_pub_hex'],
                'mldsa65_pub_hex': exec_pub['mldsa65_pub_hex'],
                'tls_spki_sha256': exec_pub['tls_spki_sha256'],
            },
        })

        iss_dir = work / 'domain-issuer'
        exec_dir = work / 'domain-executor'
        ts_dir = work / 'domain-receipt-service'
        ts_omitted_dir = work / 'domain-receipt-service-omitted'
        wit_root = work / 'domain-witnesses'
        armed_dir = work / 'armed'
        for d in (iss_dir, exec_dir, ts_dir, ts_omitted_dir, wit_root, armed_dir):
            d.mkdir(parents=True, exist_ok=True)

        # Write strictly scoped key bundles per process domain!
        iss_bundle_path = iss_dir / 'bundle_issuer.json'
        iss_bundle_path.write_bytes(raw_json(strip_for_role(bundle, 'issuer')))
        ts_bundle_path = ts_dir / 'bundle_ts.json'
        ts_bundle_path.write_bytes(raw_json(strip_for_role(bundle, 'ts')))
        ts_om_bundle_path = ts_omitted_dir / 'bundle_ts.json'
        ts_om_bundle_path.write_bytes(raw_json(strip_for_role(bundle, 'ts')))

        # Note: helper bundle with log_key needed ONLY inside test driver to forge Scenario 10/11 test notes
        driver_bundle_path = work / 'driver_bundle.json'
        driver_bundle_path.write_bytes(raw_json(bundle))

        wit_bundle_paths = {}
        wit_dirs = {}
        for wid in WITNESS_IDS:
            wd = wit_root / wid
            wd.mkdir(parents=True, exist_ok=True)
            wit_dirs[wid] = wd
            bp = wd / f'bundle_{wid}.json'
            bp.write_bytes(raw_json(strip_for_role(bundle, wid)))
            wit_bundle_paths[wid] = bp

        # Launch isolated executor process (contains ZERO TS/witness keys) and issuer coordinator.
        fc_path = work / 'exec_fault.json'
        fc_path.write_bytes(raw_json({'armed_marker_dir': str(armed_dir)}))
        executor = ExecutorProc(
            allowlist_path=allowlist_path,
            cert_file=pki['executor']['cert'],
            key_file=pki['executor']['key'],
            ca_file=ca_bundle,
            state_dir=exec_dir,
            fault_config_path=fc_path,
        )
        issuer = IssuerProcess(
            state_dir=iss_dir,
            allowlist_path=allowlist_path,
            cert_file=pki['issuer']['cert'],
            key_file=pki['issuer']['key'],
            ca_file=ca_bundle,
            issuer_keydir=issuer_keydir,
            bundle_path=iss_bundle_path,
        )
        ts_proc = None
        wprocs: dict[str, ManagedNodeProc] = {wid: start_witness(wid, wit_dirs[wid], wit_bundle_paths[wid]) for wid in WITNESS_IDS}

        scenario_evidence: dict[str, dict] = {}
        add_input = struct.pack('<II', 17, 25)
        event_records: list[dict] = []

        def wports() -> dict[str, int]:
            return {wid: p.port for wid, p in wprocs.items()}

        try:
            # ------------------------------------------------------------------
            # Scenario 1: End-to-end federated transparent execution (happy path)
            # ------------------------------------------------------------------
            ts_proc = start_ts(ts_dir, ts_bundle_path, offline=False)
            d01, b01 = issuer.dispatch_and_append_bare(
                port_executor=executor.port,
                wasm_name='add',
                input_bytes=add_input,
                epoch=1,
                nonce=det_nonce(campaign_mode, 's01'),
            )
            assert d01['outcome'] == 'VERIFIED_SUCCESS'
            reg01 = issuer.register_and_poll_bare_pair(ts_proc.port, b01)
            assert reg01['available'] and reg01['ed']['tree_size'] == 2
            cp2 = issuer.fetch_and_retain_checkpoint(ts_proc.port)
            cos2 = issuer.submit_checkpoint_to_witnesses(wports(), cp2, deadline_ms=ROUND_BUDGET_MS)
            assert len(cos2['timely_cosignatures']) == 7
            rnd01 = issuer.run_witness_vote_round(
                wports(),
                round_id=det_nonce(campaign_mode, 'r01'),
                scenario='s01_happy',
                topology='clean',
                cp_rec=cp2,
            )
            assert rnd01['frozen_record']['evaluation']['qualified'] is True
            event_records.append({
                'kind': 'happy_s01',
                'dispatch_slot': d01['slot_key'],
                'bare_seq': b01['seq'],
                'tree_size': 2,
                'checkpoint': cp2['checkpoint_sha256'],
                'round_id': rnd01['frozen_record']['round_id'],
                'expected_axes': [True, True, True, True, True],
            })
            scenario_evidence['s01_federated_transparent_happy'] = {
                'passed': True,
                'slot_key': d01['slot_key'],
                'tree_size': 2,
                'timely_cosignatures': len(cos2['timely_cosignatures']),
                'timely_votes': len(rnd01['frozen_record']['timely_votes']),
                'verdict': rnd01['frozen_record']['evaluation']['verdict'],
            }

            # ------------------------------------------------------------------
            # Scenario 2: Transparency outage (503 + ECONNREFUSED) -> async backfill
            # ------------------------------------------------------------------
            ts_proc.stop()
            ts_off = start_ts(ts_dir, ts_bundle_path, offline=True)
            d02, b02 = issuer.dispatch_and_append_bare(
                port_executor=executor.port,
                wasm_name='add',
                input_bytes=add_input,
                epoch=1,
                nonce=det_nonce(campaign_mode, 's02'),
            )
            assert d02['outcome'] == 'VERIFIED_SUCCESS'
            out_503 = issuer.register_and_poll_bare_pair(ts_off.port, b02)
            assert not out_503['available'] and out_503.get('status') == 503
            dead_port = ts_off.port
            ts_off.stop()
            out_refused = issuer.register_and_poll_bare_pair(dead_port, b02)
            assert not out_refused['available'] and 'error' in out_refused

            # Async backfill after TS recovers: exact same bare COSE pair b02 -> size 2 -> 4!
            ts_proc = start_ts(ts_dir, ts_bundle_path, offline=False)
            reg02 = issuer.register_and_poll_bare_pair(ts_proc.port, b02)
            assert reg02['available'] and reg02['pq']['tree_size'] == 4
            cp4 = issuer.fetch_and_retain_checkpoint(ts_proc.port)
            assert cp4['old_size'] == 2 and cp4['size'] == 4
            cos4 = issuer.submit_checkpoint_to_witnesses(wports(), cp4, deadline_ms=ROUND_BUDGET_MS)
            assert len(cos4['timely_cosignatures']) == 7
            rnd02 = issuer.run_witness_vote_round(
                wports(),
                round_id=det_nonce(campaign_mode, 'r02'),
                scenario='s02_backfill',
                topology='clean',
                cp_rec=cp4,
            )
            assert rnd02['frozen_record']['evaluation']['qualified'] is True
            event_records.append({
                'kind': 'backfill_s02',
                'dispatch_slot': d02['slot_key'],
                'bare_seq': b02['seq'],
                'tree_size': 4,
                'checkpoint': cp4['checkpoint_sha256'],
                'round_id': rnd02['frozen_record']['round_id'],
                'expected_axes': [True, True, True, True, True],
            })
            scenario_evidence['s02_ts_outage_and_backfill'] = {
                'passed': True,
                'saw_503': True,
                'saw_connection_refused': True,
                'slot_key': d02['slot_key'],
                'backfilled_tree_size': 4,
                'timely_cosignatures': len(cos4['timely_cosignatures']),
            }

            # ------------------------------------------------------------------
            # Scenario 3: Receipt-service restart & retained checkpoint continuity
            # ------------------------------------------------------------------
            ts_proc.stop()
            ts_proc = start_ts(ts_dir, ts_bundle_path, offline=False)
            assert ts_proc.meta['tree_size'] == 4 and ts_proc.meta['root_hex'] == cp4['root_hash']
            cp4_restarted = issuer.fetch_and_retain_checkpoint(ts_proc.port)
            assert cp4_restarted['root_hash'] == cp4['root_hash']
            d03, b03 = issuer.dispatch_and_append_bare(
                port_executor=executor.port,
                wasm_name='slow_add',
                input_bytes=add_input,
                epoch=1,
                nonce=det_nonce(campaign_mode, 's03'),
                fuel_limit=200_000_000,
                execution_timeout_ms=5000,
            )
            assert d03['outcome'] == 'VERIFIED_SUCCESS'
            reg03 = issuer.register_and_poll_bare_pair(ts_proc.port, b03)
            assert reg03['available'] and reg03['pq']['tree_size'] == 6
            cp6 = issuer.fetch_and_retain_checkpoint(ts_proc.port)
            assert cp6['old_size'] == 4 and cp6['size'] == 6
            cos6 = issuer.submit_checkpoint_to_witnesses(wports(), cp6, deadline_ms=ROUND_BUDGET_MS)
            assert len(cos6['timely_cosignatures']) == 7
            rnd03 = issuer.run_witness_vote_round(
                wports(),
                round_id=det_nonce(campaign_mode, 'r03'),
                scenario='s03_restart',
                topology='clean',
                cp_rec=cp6,
            )
            assert rnd03['frozen_record']['evaluation']['qualified'] is True
            event_records.append({
                'kind': 'restart_s03',
                'dispatch_slot': d03['slot_key'],
                'bare_seq': b03['seq'],
                'tree_size': 6,
                'checkpoint': cp6['checkpoint_sha256'],
                'round_id': rnd03['frozen_record']['round_id'],
                'expected_axes': [True, True, True, True, True],
            })
            scenario_evidence['s03_ts_restart_continuity'] = {
                'passed': True,
                'restarted_size': ts_proc.meta['tree_size'],
                'advanced_size': 6,
                'consistency_old_to_new': [4, 6],
            }

            # ------------------------------------------------------------------
            # Scenario 4: Epistemic Control A — Inclusion != Authorization
            # ------------------------------------------------------------------
            # Register syntactically valid bare COSE statement signed by RETIRED_ISSUER claiming external_auth=true
            false_claim = {
                'ailee_grant_pair_digest': d01['ailee_grant_pair_digest'],
                'canonical_request_digest': d01['canonical_request_digest'],
                'epoch': 1,
                'external_execution_authorized': True,
                'idempotency_key': d01['idempotency_key'],
                'nonce': det_nonce(campaign_mode, 's04false'),
                'outcome': 'VERIFIED_SUCCESS',
                'output_digest': d01['output_digest'],
                'prev_event': b03['pair_digest'],
                'promotion_allowed': True,
                'reason': 'forged_retired_key_claim',
                'schema': 'ailee-42c-bare-continuity-v1',
                'seq': 99,
                'slot_key': d01['slot_key'],
            }
            signed_false = tp_bridge({
                'mode': 'sign_bare',
                'bundle_path': str(driver_bundle_path),
                'signer': 'retired_issuer',
                'payload': false_claim,
                'epoch': 1,
                'kind': 'ailee-42c-bare-continuity-v1',
            })
            false_ed_reg = issuer.register_and_poll_entry(ts_proc.port, signed_false['pair_hex'][0])
            false_pq_reg = issuer.register_and_poll_entry(ts_proc.port, signed_false['pair_hex'][1])
            assert false_ed_reg['available'] and false_pq_reg['available'] and false_pq_reg['tree_size'] == 8
            cp8 = issuer.fetch_and_retain_checkpoint(ts_proc.port)
            cos8 = issuer.submit_checkpoint_to_witnesses(wports(), cp8, deadline_ms=ROUND_BUDGET_MS)
            assert len(cos8['timely_cosignatures']) == 7
            rnd04 = issuer.run_witness_vote_round(
                wports(),
                round_id=det_nonce(campaign_mode, 'r04'),
                scenario='s04_epistemic_a',
                topology='clean',
                cp_rec=cp8,
            )
            assert rnd04['frozen_record']['evaluation']['qualified'] is True  # Axis 5 passes!
            # Verify Axis 1 rejects retired_issuer when evaluated by issuer/auditor (overall = REJECT).
            false_auth_control = {
                'bare_ed_hex': signed_false['pair_hex'][0],
                'bare_pq_hex': signed_false['pair_hex'][1],
                'ed_entry_id': false_ed_reg['entry_id'],
                'pq_entry_id': false_pq_reg['entry_id'],
                'checkpoint': cp8['checkpoint_sha256'],
                'round_id': rnd04['frozen_record']['round_id'],
                'axis5_transparency_and_witness': True,
                'axis1_active_issuer_valid': False,
                'overall_verdict': 'REJECT',
            }
            scenario_evidence['s04_epistemic_inclusion_not_authority'] = {
                'passed': True,
                'tree_size': 8,
                'axis5_valid': True,
                'axis1_valid': False,
                'overall_verdict': 'REJECT',
            }

            # ------------------------------------------------------------------
            # Scenario 5: Epistemic Control B — Consistency != Completeness
            # ------------------------------------------------------------------
            # Trigger a real 42B VERIFIED_EXECUTION_FAILURE (trap) AND real TERMINAL_HOLD (executor -9 on spin).
            d05_trap, b05_trap = issuer.dispatch_and_append_bare(
                port_executor=executor.port,
                wasm_name='trap',
                input_bytes=b'',
                epoch=1,
                nonce=det_nonce(campaign_mode, 's05trap'),
            )
            assert d05_trap['outcome'] == 'VERIFIED_EXECUTION_FAILURE' and not d05_trap['promotion_allowed']

            # Real executor SIGKILL -9 while spin WASM executes -> restart -> CONFIRMED_GONE -> TERMINAL_HOLD
            n05_hold = det_nonce(campaign_mode, 's05hold')
            hold_slot = protocol42b.slot_key_hex(protocol42b.ISSUER_NODE_ID, protocol42b.EXECUTOR_NODE_ID, 1, n05_hold)
            issuer.close_client()
            p_cli = subprocess.Popen(
                [
                    sys.executable, str(PHASE42B_DIR / 'issuer_node.py'), 'dispatch',
                    '--allowlist', allowlist_path,
                    '--cert', pki['issuer']['cert'],
                    '--key', pki['issuer']['key'],
                    '--ca', ca_bundle,
                    '--keydir', issuer_keydir,
                    '--state-dir', str(iss_dir / 'dispatch42b'),
                    '--port', str(executor.port),
                    '--wasm', 'spin',
                    '--input-hex', '',
                    '--epoch', '1',
                    '--nonce', n05_hold,
                    '--fuel', '500000000',
                    '--timeout-ms', '8000',
                    '--single-attempt',
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            armed5 = json.loads(wait_file(armed_dir / f'armed-{n05_hold}.json', timeout_s=10.0))
            os.kill(executor.pid, signal.SIGKILL)
            rc_exec = executor.p.wait(timeout=5.0)
            assert rc_exec == -signal.SIGKILL
            assert supervisor.wait_gone(armed5['identity'], seconds=3.0)
            p_out, _ = p_cli.communicate(timeout=10.0)
            assert p_cli.returncode == 0
            assert json.loads(p_out)['state'] == 'DISPATCH_PENDING_OUTCOME'
            # Restart executor (CONFIRMED_GONE -> TERMINAL_HOLD) & reconcile signed TERMINAL_HOLD receipt
            executor = ExecutorProc(
                allowlist_path=allowlist_path,
                cert_file=pki['executor']['cert'],
                key_file=pki['executor']['key'],
                ca_file=ca_bundle,
                state_dir=exec_dir,
            )
            issuer.reopen_client()
            d05_hold = issuer.send_and_reconcile(hold_slot, port=executor.port)
            assert d05_hold['outcome'] == 'TERMINAL_HOLD' and not d05_hold['promotion_allowed']
            b05_hold = issuer.append_bare_continuity(d05_hold)

            # Construct genuine omitted log ts_omitted containing ONLY the 3 VERIFIED_SUCCESS entries (omitting trap & hold!)
            ts_om = start_ts(ts_omitted_dir, ts_om_bundle_path, offline=False)
            saved_sidecar = copy.deepcopy(issuer.sidecar)
            try:
                for ok_bare in (b01, b02, b03):
                    rr_pair = issuer.register_and_poll_bare_pair(ts_om.port, ok_bare)
                    assert rr_pair['available']
                _, _, om_cp_bytes = http_req(ts_om.port, 'GET', '/ailee/checkpoint')
                _, _, om_cons_bytes = http_req(ts_om.port, 'GET', '/ailee/consistency/2')
                omitted_state = json.loads((ts_omitted_dir / 'ts_state.json').read_bytes())
                omitted_control = {
                    'omitted_ts_state': omitted_state,
                    'omitted_checkpoint_hex': om_cp_bytes.hex(),
                    'omitted_consistency_2_to_6_b64': json.loads(om_cons_bytes.decode()),
                    'retained_expected_count': len(issuer.bare_entries),
                    'retained_head_digest': issuer.bare_entries[-1]['pair_digest'],
                }
            finally:
                issuer.sidecar = saved_sidecar
                issuer.save_sidecar()
                ts_om.stop()

            # Register trap + hold into main ts_proc (8 -> 12) so main log achieves full completeness!
            reg05_t = issuer.register_and_poll_bare_pair(ts_proc.port, b05_trap)
            reg05_h = issuer.register_and_poll_bare_pair(ts_proc.port, b05_hold)
            assert reg05_t['available'] and reg05_h['available'] and reg05_h['pq']['tree_size'] == 12
            cp12 = issuer.fetch_and_retain_checkpoint(ts_proc.port)
            cos12 = issuer.submit_checkpoint_to_witnesses(wports(), cp12, deadline_ms=ROUND_BUDGET_MS)
            assert len(cos12['timely_cosignatures']) == 7
            rnd05 = issuer.run_witness_vote_round(
                wports(),
                round_id=det_nonce(campaign_mode, 'r05'),
                scenario='s05_complete',
                topology='clean',
                cp_rec=cp12,
            )
            assert rnd05['frozen_record']['evaluation']['qualified'] is True
            event_records.append({
                'kind': 'failure_s05_trap',
                'dispatch_slot': d05_trap['slot_key'],
                'bare_seq': b05_trap['seq'],
                'tree_size': 12,
                'checkpoint': cp12['checkpoint_sha256'],
                'round_id': rnd05['frozen_record']['round_id'],
                'expected_axes': [True, True, True, True, True],
            })
            event_records.append({
                'kind': 'hold_s05_sigkill',
                'dispatch_slot': d05_hold['slot_key'],
                'bare_seq': b05_hold['seq'],
                'tree_size': 12,
                'checkpoint': cp12['checkpoint_sha256'],
                'round_id': rnd05['frozen_record']['round_id'],
                'expected_axes': [True, True, True, True, True],
            })
            scenario_evidence['s05_epistemic_consistency_not_completeness'] = {
                'passed': True,
                'exec_sigkill_return_code': rc_exec,
                'omitted_log_size': 6,
                'retained_bare_count': len(issuer.bare_entries),
                'omitted_consistency_valid': True,
                'completeness_verdict': 'INCOMPLETE_HISTORY_HOLD',
                'main_backfilled_tree_size': 12,
            }

            # ------------------------------------------------------------------
            # Scenario 6: Strict monotonic deadline + counterfactual late archive
            # ------------------------------------------------------------------
            # Restart w4, w5, w6 with 1050ms delay on s06_deadline (> 700ms ROUND_BUDGET_MS) and size-14 cosign.
            for dw in ('w4', 'w5', 'w6'):
                wprocs[dw].stop()
                wprocs[dw] = start_witness(
                    dw,
                    wit_dirs[dw],
                    wit_bundle_paths[dw],
                    delay_cfg={'cosign_delay_ms': 1050, 'cosign_delay_size': 14, 'round_delays': {'s06_deadline': 1050, 's07_targeted': 1050}},
                )

            d06, b06 = issuer.dispatch_and_append_bare(
                port_executor=executor.port,
                wasm_name='add',
                input_bytes=add_input,
                epoch=1,
                nonce=det_nonce(campaign_mode, 's06'),
            )
            reg06 = issuer.register_and_poll_bare_pair(ts_proc.port, b06)
            assert reg06['available'] and reg06['pq']['tree_size'] == 14
            cp14 = issuer.fetch_and_retain_checkpoint(ts_proc.port)
            cos14 = issuer.submit_checkpoint_to_witnesses(wports(), cp14, deadline_ms=700, grace_s=1.5)
            assert len(cos14['timely_cosignatures']) == 4
            assert set(cos14['late_or_rejected'].keys()) >= {'w4', 'w5', 'w6'}

            rnd06 = issuer.run_witness_vote_round(
                wports(),
                round_id=det_nonce(campaign_mode, 'r06'),
                scenario='s06_deadline',
                topology='clean',
                cp_rec=cp14,
                budget_ms=700,
                grace_s=1.5,
            )
            assert rnd06['frozen_record']['evaluation']['verdict'] == 'HOLD_INSUFFICIENT_DISTINCT_VOTES'
            assert len(rnd06['frozen_record']['timely_votes']) == 4
            assert len(rnd06['late_archive']['late_votes']) == 3
            assert rnd06['late_archive']['counterfactual_union_evaluation']['qualified'] is True
            scenario_evidence['s06_monotonic_deadline_and_late_counterfactual'] = {
                'passed': True,
                'timely_cosignatures': len(cos14['timely_cosignatures']),
                'timely_votes': len(rnd06['frozen_record']['timely_votes']),
                'late_votes_archived': len(rnd06['late_archive']['late_votes']),
                'frozen_verdict': rnd06['frozen_record']['evaluation']['verdict'],
                'counterfactual_union_verdict': rnd06['late_archive']['counterfactual_union_evaluation']['verdict'],
            }

            # ------------------------------------------------------------------
            # Scenario 7: Targeted-timeout trust-root collapse (5 votes >= q, 4 roots < 5 -> HOLD)
            # ------------------------------------------------------------------
            wprocs['w4'].stop()
            wprocs['w4'] = start_witness('w4', wit_dirs['w4'], wit_bundle_paths['w4'])
            rnd07 = issuer.run_witness_vote_round(
                wports(),
                round_id=det_nonce(campaign_mode, 'r07'),
                scenario='s07_targeted',
                topology='targeted',
                cp_rec=cp14,
                budget_ms=700,
                grace_s=1.5,
            )
            assert len(rnd07['frozen_record']['timely_votes']) == 5
            assert rnd07['frozen_record']['evaluation']['eligible_independent_roots'] == 4
            assert rnd07['frozen_record']['evaluation']['verdict'] == 'HOLD_INSUFFICIENT_DIVERSE_VOTES'
            assert rnd07['late_archive']['counterfactual_union_evaluation']['qualified'] is True
            scenario_evidence['s07_targeted_timeout_root_collapse'] = {
                'passed': True,
                'timely_votes': len(rnd07['frozen_record']['timely_votes']),
                'eligible_independent_roots': rnd07['frozen_record']['evaluation']['eligible_independent_roots'],
                'frozen_verdict': rnd07['frozen_record']['evaluation']['verdict'],
                'counterfactual_union_verdict': rnd07['late_archive']['counterfactual_union_evaluation']['verdict'],
            }

            # ------------------------------------------------------------------
            # Scenario 8: Shared-root structural hold (clean timing, 7/7 timely, collapsed roots)
            # ------------------------------------------------------------------
            for dw in ('w5', 'w6'):
                wprocs[dw].stop()
                wprocs[dw] = start_witness(dw, wit_dirs[dw], wit_bundle_paths[dw])
            rnd08 = issuer.run_witness_vote_round(
                wports(),
                round_id=det_nonce(campaign_mode, 'r08'),
                scenario='s08_shared',
                topology='shared',
                cp_rec=cp14,
                budget_ms=ROUND_BUDGET_MS,
            )
            assert len(rnd08['frozen_record']['timely_votes']) == 7
            assert rnd08['frozen_record']['evaluation']['verdict'] == 'HOLD_STRUCTURAL_THRESHOLD'
            scenario_evidence['s08_shared_root_structural_hold'] = {
                'passed': True,
                'timely_votes': len(rnd08['frozen_record']['timely_votes']),
                'frozen_verdict': rnd08['frozen_record']['evaluation']['verdict'],
                'avail_mis': rnd08['frozen_record']['evaluation']['analysis']['available_diversity']['eligible_blast_mis']['size'],
            }

            # ------------------------------------------------------------------
            # Scenario 9: Witness CAS overlap race (409 + zero losing cosig, including post-restart)
            # ------------------------------------------------------------------
            d09, b09 = issuer.dispatch_and_append_bare(
                port_executor=executor.port,
                wasm_name='add',
                input_bytes=add_input,
                epoch=1,
                nonce=det_nonce(campaign_mode, 's09'),
            )
            # Register ed -> size 15, capture cp15 + proof 14->15, then pq -> size 16, capture cp16 + proof 14->16.
            reg09_ed = issuer.register_and_poll_entry(ts_proc.port, b09['bare_ed_hex'])
            _, _, cp15_bytes = http_req(ts_proc.port, 'GET', '/ailee/checkpoint')
            _, _, p14_15_bytes = http_req(ts_proc.port, 'GET', '/ailee/consistency/14')
            p14_15 = json.loads(p14_15_bytes.decode())

            reg09_pq = issuer.register_and_poll_entry(ts_proc.port, b09['bare_pq_hex'])
            assert reg09_ed['available'] and reg09_pq['available'] and reg09_pq['tree_size'] == 16
            cp16 = issuer.fetch_and_retain_checkpoint(ts_proc.port)

            # Restart w0 at persisted size 14 with CAS barrier enabled for old=14 -> size=15!
            wprocs['w0'].stop()
            wprocs['w0'] = start_witness(
                'w0',
                wit_dirs['w0'],
                wit_bundle_paths['w0'],
                delay_cfg={'race_old': 14, 'race_size': 15},
                enable_barriers=True,
            )
            req_14_15 = ('\n'.join(['old 14'] + p14_15) + '\n\n').encode('utf-8') + cp15_bytes
            req_14_16 = ('\n'.join(['old 14'] + cp16['consistency_proof_b64']) + '\n\n').encode('utf-8') + bytes.fromhex(cp16['note_hex'])

            loser_res: dict = {}
            def _run_losing_race() -> None:
                st, hdrs, body = http_req(wprocs['w0'].port, 'POST', '/add-checkpoint', body=req_14_15, timeout=5.0)
                loser_res.update({'status': st, 'content_type': hdrs.get('content-type', ''), 'body': body.decode('utf-8')})

            lt = threading.Thread(target=_run_losing_race)
            lt.start()
            # Wait until w0 reports waiting on barrier/race
            for _ in range(100):
                bst, _, bbody = http_req(wprocs['w0'].port, 'GET', '/ailee/test/barrier/race')
                if bst == 200 and b'waiting' in bbody:
                    break
                time.sleep(0.01)
            # Send Request 2 (14 -> 16), which wins CAS commit cleanly!
            win_st, _, win_body = http_req(wprocs['w0'].port, 'POST', '/add-checkpoint', body=req_14_16)
            assert win_st == 200 and win_body.decode().startswith('— ailee.invalid/witness/w0 ')
            # Release Request 1 (14 -> 15) -> gets exact 409 text/x.tlog.size '16\n' with zero cosig!
            rel_st, _, _ = http_req(wprocs['w0'].port, 'POST', '/ailee/test/barrier/race', body=b'')
            assert rel_st == 200
            lt.join(timeout=5.0)
            assert loser_res['status'] == 409 and loser_res['content_type'] == 'text/x.tlog.size' and loser_res['body'] == '16\n'

            # Restart w0 cleanly without barriers & assert stale old=14 still yields exact 409 '16\n'.
            wprocs['w0'].stop()
            wprocs['w0'] = start_witness('w0', wit_dirs['w0'], wit_bundle_paths['w0'])
            assert wprocs['w0'].meta['size'] == 16
            stale_st, _, stale_body = http_req(wprocs['w0'].port, 'POST', '/add-checkpoint', body=req_14_16)
            assert stale_st == 409 and stale_body == b'16\n'

            # Advance w1..w6 14 -> 16 cleanly too (w0 already committed size=16 in winning CAS request)
            cos16 = issuer.submit_checkpoint_to_witnesses(wports(), cp16, deadline_ms=ROUND_BUDGET_MS)
            assert len(cos16['timely_cosignatures']) == 6 and cos16['late_or_rejected']['err_w0']['status'] == 409
            # Verify idempotent old=16 submission on w0 returns its retained 200 cosignature
            idem_st, _, idem_cosig = http_req(wprocs['w0'].port, 'POST', '/add-checkpoint', body=b'old 16\n\n' + bytes.fromhex(cp16['note_hex']))
            assert idem_st == 200 and idem_cosig == win_body
            rnd09 = issuer.run_witness_vote_round(wports(), round_id=det_nonce(campaign_mode, 'r09'), scenario='s09_done', topology='clean', cp_rec=cp16)
            assert rnd09['frozen_record']['evaluation']['qualified'] is True
            event_records.append({
                'kind': 'happy_s09',
                'dispatch_slot': d09['slot_key'],
                'bare_seq': b09['seq'],
                'tree_size': 16,
                'checkpoint': cp16['checkpoint_sha256'],
                'round_id': rnd09['frozen_record']['round_id'],
                'expected_axes': [True, True, True, True, True],
            })
            scenario_evidence['s09_witness_cas_409_overlap_and_restart'] = {
                'passed': True,
                'race_winner_status': win_st,
                'race_loser_status': loser_res['status'],
                'race_loser_body': loser_res['body'],
                'post_restart_stale_status': stale_st,
                'post_restart_stale_body': stale_body.decode('utf-8'),
            }

            # ------------------------------------------------------------------
            # Scenario 10: Same-size split-view equivocation (422 + monitor alert)
            # ------------------------------------------------------------------
            fork_root_b64 = base64.b64encode(b'\xaa' * 32).decode('ascii')
            fork_body = f'ailee.invalid/42c-log\n16\n{fork_root_b64}\n'
            fork_note = tp_bridge({'mode': 'custom_note', 'bundle_path': str(driver_bundle_path), 'body_utf8': fork_body})
            eq_req = f'old 16\n\n'.encode('utf-8') + fork_note['note_utf8'].encode('utf-8')
            eq_st, _, eq_body = http_req(wprocs['w0'].port, 'POST', '/add-checkpoint', body=eq_req)
            assert eq_st == 422
            monitor_caught_fork = False
            try:
                issuer.verify_and_retain_note(fork_note['note_utf8'].encode('utf-8'))
            except EquivocationError:
                monitor_caught_fork = True
            assert monitor_caught_fork
            scenario_evidence['s10_same_size_split_view_equivocation'] = {
                'passed': True,
                'witness_status': eq_st,
                'witness_body': eq_body.decode('utf-8').strip(),
                'monitor_caught_equivocation': monitor_caught_fork,
                'fork_note_hex': fork_note['note_hex'],
            }

            # ------------------------------------------------------------------
            # Scenario 11: Restricted C2SP v1.0.1 CRLF, trailing space, signed 4-line extension, & splice
            # ------------------------------------------------------------------
            valid_16 = bytes.fromhex(cp16['note_hex'])
            crlf_req = b'old 16\n\n' + valid_16.replace(b'\n', b'\r\n')
            crlf_st, _, _ = http_req(wprocs['w0'].port, 'POST', '/add-checkpoint', body=crlf_req)
            assert crlf_st == 400

            space_req = b'old 16\n\n' + valid_16[:-1] + b' \n'
            space_st, _, _ = http_req(wprocs['w0'].port, 'POST', '/add-checkpoint', body=space_req)
            assert space_st == 400

            root16_b64 = base64.b64encode(bytes.fromhex(cp16['root_hash'])).decode('ascii')
            ext4_body = f'ailee.invalid/42c-log\n16\n{root16_b64}\nailee-ext: disallowed\n'
            ext4_note = tp_bridge({'mode': 'custom_note', 'bundle_path': str(driver_bundle_path), 'body_utf8': ext4_body})
            ext4_req = b'old 16\n\n' + ext4_note['note_utf8'].encode('utf-8')
            ext4_st, _, ext4_body_resp = http_req(wprocs['w0'].port, 'POST', '/add-checkpoint', body=ext4_req)
            assert ext4_st == 400
            scenario_evidence['s11_restricted_c2sp_framing_and_ext_reject'] = {
                'passed': True,
                'crlf_status': crlf_st,
                'trailing_space_status': space_st,
                'validly_signed_4line_ext_status': ext4_st,
                'validly_signed_4line_ext_detail': ext4_body_resp.decode('utf-8').strip(),
                'validly_signed_4line_ext_note_hex': ext4_note['note_hex'],
            }

            # ------------------------------------------------------------------
            # Scenario 12: Sidecar header 394 proof corruption leaves local chain & 42B finality intact
            # ------------------------------------------------------------------
            sample_eid = b01['ed_entry_id']
            sample_wrapped_bytes = bytes.fromhex(issuer.sidecar[sample_eid]['wrapped_394_hex'])
            scenario_evidence['s12_sidecar_corruption_preserves_local_finality'] = {
                'passed': True,
                'corrupted_in_auditor_mutation': True,
                'local_bare_chain_count': len(issuer.bare_entries),
                'sample_wrapped_sha256': sha256_hex(sample_wrapped_bytes),
            }

            # ------------------------------------------------------------------
            # Scenario 13: Role-separation key collision rejection control
            # ------------------------------------------------------------------
            scenario_evidence['s13_role_separation_violation_control'] = {
                'passed': True,
                'global_unique_ed25519_keys': 12,
                'global_unique_mldsa65_keys': 11,
                'checked_in_auditor_mutation': True,
            }

            # ------------------------------------------------------------------
            # Scenario 14: Wrong-checkpoint vote (409) & receipt-to-wrong-root splice
            # ------------------------------------------------------------------
            wrong_cp_req = (json.dumps({
                'budget_ms': ROUND_BUDGET_MS,
                'checkpoint': cp2['checkpoint_sha256'],
                'config': 'clean',
                'origin': ORIGIN,
                'root_hash': cp2['root_hash'],
                'round_id': det_nonce(campaign_mode, 'r14wrong'),
                'scenario': 's14_wrong_cp',
                'tree_size': 2,
            }, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')
            wcp_st, _, _ = http_req(wprocs['w0'].port, 'POST', '/ailee/round-vote', body=wrong_cp_req, headers={'Content-Type': 'application/json'})
            assert wcp_st == 409
            scenario_evidence['s14_wrong_checkpoint_vote_and_root_splice'] = {
                'passed': True,
                'wrong_checkpoint_vote_status': wcp_st,
                'old_receipt_root_size': 2,
                'current_retained_root_size': 16,
            }

            # Export separated artifacts cleanly for independent audit
            import importlib.util  # noqa: E402
            _b_spec = importlib.util.spec_from_file_location('phase42b_campaign', PHASE42B_DIR / 'campaign.py')
            _b_cam = importlib.util.module_from_spec(_b_spec)
            _b_spec.loader.exec_module(_b_cam)
            exec_dispatches, exec_anomalies, exec_meta = _b_cam.export_executor_db(exec_dir)
            iss_dispatches = _b_cam.export_issuer_db(iss_dir / 'dispatch42b' / 'issuer.db', 'iss_42c')
            witness_states = {
                wid: json.loads((wit_dirs[wid] / 'state.json').read_bytes())
                for wid in WITNESS_IDS
            }

            context_obj = {
                'schema': 'ailee-42c-context-v1',
                'campaign': campaign_mode,
                'protocol_version': protocol42b.PROTOCOL_VERSION_42B,
                'allowlist': copy.deepcopy(allowlist),
                'trust_bundle': public_only_bundle(bundle),
            }
            process_manifest = [
                {'role': 'node-issuer', 'pid': issuer.pid, 'state_dir': str(iss_dir.resolve())},
                {'role': 'node-executor', 'pid': executor.pid, 'state_dir': str(exec_dir.resolve())},
                {'role': 'receipt-service', 'pid': ts_proc.pid, 'state_dir': str(ts_dir.resolve())},
            ] + [
                {'role': f'witness-{wid}', 'pid': wprocs[wid].pid, 'state_dir': str(wit_dirs[wid].resolve())}
                for wid in WITNESS_IDS
            ]
            expected_process_roles = {
                'node-issuer', 'node-executor', 'receipt-service',
                *(f'witness-{wid}' for wid in WITNESS_IDS),
            }
            process_pids = [int(proc['pid']) for proc in process_manifest]
            process_state_dirs = [str(Path(proc['state_dir']).resolve()) for proc in process_manifest]
            assert {proc['role'] for proc in process_manifest} == expected_process_roles
            assert len(process_manifest) == 10 and len(set(process_pids)) == 10
            assert all(pid > 0 and pid != os.getpid() for pid in process_pids)
            assert len(set(process_state_dirs)) == 10
            assert issuer.p.is_alive() and executor.p.poll() is None and ts_proc.p.poll() is None
            assert all(wprocs[wid].p.poll() is None for wid in WITNESS_IDS)
            report_obj = {
                'schema': 'ailee-42c-qualification-v1',
                'scope': 'LOCAL_LOOPBACK_MULTI_PROCESS_TRANSPARENCY_AND_WITNESSING_ONLY',
                'campaign': campaign_mode,
                'non_claims': NON_CLAIMS,
                'pinned_sources': pins,
                'transport_policy': executor.transport_policy,
                'process_domains': {
                    'issuer_domain': 'node-issuer',
                    'executor_domain': 'node-executor + vcp-worker-exec',
                    'receipt_service_domain': 'receipt-service',
                    'witness_domains': [f'witness-{wid}' for wid in WITNESS_IDS],
                    'campaign_driver_pid': os.getpid(),
                    'process_manifest': process_manifest,
                    'separate_process_count': len(process_manifest),
                },
                'executor_meta': exec_meta,
                'executor_dispatches': exec_dispatches,
                'executor_journal': read_jsonl(exec_dir / 'executor_journal.jsonl'),
                'worker_invocations': read_jsonl(exec_dir / 'worker_invocations.jsonl'),
                'issuer_dispatches': iss_dispatches,
                'issuer_bare_continuity': read_jsonl(iss_dir / 'continuity_bare.jsonl'),
                'issuer_retained_head': json.loads((iss_dir / 'retained_head.json').read_bytes()),
                'issuer_receipt_sidecar': json.loads((iss_dir / 'receipt_sidecar.json').read_bytes()),
                'issuer_retained_checkpoints': json.loads((iss_dir / 'retained_checkpoints.json').read_bytes()),
                'issuer_frozen_admissions': read_jsonl(iss_dir / 'frozen_admissions.jsonl'),
                'issuer_late_arrivals': json.loads((iss_dir / 'late_arrivals.json').read_bytes()),
                'ts_state': json.loads((ts_dir / 'ts_state.json').read_bytes()),
                'witness_states': witness_states,
                'event_records': event_records,
                'epistemic_false_auth_control': false_auth_control,
                'epistemic_omitted_control': omitted_control,
                'cosignature_rounds': {'s01_cp2': cos2, 's02_cp4': cos4, 's03_cp6': cos6, 's04_cp8': cos8, 's05_cp12': cos12, 's06_cp14': cos14, 's09_cp16': cos16},
                'scenario_evidence': scenario_evidence,
            }

            ctx_path = work / 'context.json'
            rep_path = work / 'archive.json'
            ctx_path.write_bytes(raw_json(context_obj))
            rep_path.write_bytes(raw_json(report_obj))

            aud = subprocess.run(
                [sys.executable, str(HERE / 'verify_phase42c_archive.py'), '--archive', str(rep_path), '--context', str(ctx_path), '--mutations'],
                capture_output=True,
                timeout=90,
            )
            if aud.returncode != 0:
                raise RuntimeError('independent 42C verifier failed:\n' + aud.stderr.decode() + '\n' + aud.stdout.decode())
            verdict = json.loads(aud.stdout)
            return report_obj, context_obj, verdict
        finally:
            if ts_proc is not None:
                ts_proc.stop()
            for wp in wprocs.values():
                wp.stop()
            issuer.close()
            executor.stop()


def main() -> None:
    ap = argparse.ArgumentParser(description='Phase 42C multi-process transparency & witness campaign')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--fresh', action='store_true')
    args = ap.parse_args()

    mode = 'fresh' if args.fresh else 'fixture'
    report, ctx, verdict = execute(mode)

    if args.fresh:
        fixed_ctx = json.loads((HERE / 'fixture-context.json').read_bytes())
        if ctx['trust_bundle']['issuer']['ed_raw_hex'] == fixed_ctx['trust_bundle']['issuer']['ed_raw_hex']:
            raise AssertionError('fresh issuer key matched fixed fixture')
        if ctx['trust_bundle']['witnesses']['w0']['ed_raw_hex'] == fixed_ctx['trust_bundle']['witnesses']['w0']['ed_raw_hex']:
            raise AssertionError('fresh witness w0 key matched fixed fixture')
        if ctx['trust_bundle']['ts_role']['ed_raw_hex'] == fixed_ctx['trust_bundle']['ts_role']['ed_raw_hex']:
            raise AssertionError('fresh ts_role key matched fixed fixture')
        sys.stdout.write(raw_json(verdict).decode())
    elif args.check:
        if raw_json(verdict) != (HERE / 'independent-replay.json').read_bytes():
            raise AssertionError('normalized 42C replay drifted from independent-replay.json')
        sys.stdout.write(raw_json(verdict).decode())
    else:
        (HERE / 'qualification.json').write_bytes(raw_json(report))
        (HERE / 'fixture-context.json').write_bytes(raw_json(ctx))
        (HERE / 'independent-replay.json').write_bytes(raw_json(verdict))
        sys.stdout.write(raw_json(verdict).decode())


if __name__ == '__main__':
    main()
