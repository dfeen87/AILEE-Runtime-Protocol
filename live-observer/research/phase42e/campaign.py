"""Phase 42E Public Evidence Graph live 12-scenario qualification campaign."""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
RESEARCH_DIR = HERE.parent
for _p in (
    str(RESEARCH_DIR / 'phase41d'),
    str(RESEARCH_DIR / 'phase42a'),
    str(RESEARCH_DIR / 'phase42b'),
    str(RESEARCH_DIR / 'phase42c'),
    str(RESEARCH_DIR / 'phase42d'),
    str(HERE),
):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dual_verifier  # noqa: E402
import protocol42b  # noqa: E402
import protocol42d  # noqa: E402
import protocol42e  # noqa: E402
import verify_phase42e_archive  # noqa: E402
from cbor42a import decode_cbor, encode_cbor  # noqa: E402


def raw_json(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')


def det_nonce(campaign: str, label: str) -> str:
    return f'42e-fix-{label}' if campaign == 'fixture' else f'42e-fresh-{label}-{os.urandom(6).hex()}'


def strip_for_role(bundle: dict, role: str) -> dict:
    def pub_only(rec: dict) -> dict:
        return {k: v for k, v in rec.items() if k not in ('ed_pkcs8_hex', 'pq_seed_hex')}

    out = {
        'schema': bundle['schema'],
        'origin': bundle['origin'],
        'logname': bundle['logname'],
        'campaign': bundle['campaign'],
        'configs': bundle['configs'],
        'issuer': pub_only(bundle['issuer']),
        'retired_issuer': pub_only(bundle['retired_issuer']),
        'executor': bundle['executor'],
        'ts_role': pub_only(bundle['ts_role']),
        'log_key': pub_only(bundle['log_key']),
        'witnesses': {wid: pub_only(wrec) for wid, wrec in bundle['witnesses'].items()},
    }
    if role == 'ts':
        out['ts_role'] = bundle['ts_role']
        out['log_key'] = bundle['log_key']
    elif role in protocol42d.WITNESS_IDS:
        out['witnesses'][role] = bundle['witnesses'][role]
    elif role != 'public':
        raise ValueError(role)
    return out


class ManagedProc:
    def __init__(self, cmd: list[str], *, cwd: Path):
        self.proc = subprocess.Popen(cmd, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f'{cmd[0]} exited rc={self.proc.poll()}: {self.proc.stderr.read()}')
        self.info = json.loads(line)
        self.pid = int(self.info['pid'])
        self.port = int(self.info['port'])

    def kill_sigkill(self) -> None:
        try:
            os.kill(self.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=4)


def wait_file(path: Path, timeout_s: float = 10.0) -> bytes:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.exists() and path.stat().st_size > 0:
            return path.read_bytes()
        time.sleep(0.02)
    raise TimeoutError(f'timeout waiting for {path}')


def _gen_role(work_dir: Path, label: str, campaign: str) -> tuple[Path, dict]:
    kd = work_dir / f'key-{label}'
    kd.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ['node', str(RESEARCH_DIR / 'phase42b' / 'roles42b.mjs')],
        input=json.dumps({'campaign': campaign, 'label': f'42E-{label}', 'keydir': str(kd)}).encode(),
        capture_output=True,
        timeout=20,
        check=True,
    )
    meta = json.loads(res.stdout)
    saved = json.loads((kd / 'issuer.json').read_text())
    return kd, {**meta, **saved, 'keydir': str(kd)}


def _gen_tp_bundle(work_dir: Path, label: str, campaign: str, iss_dir: Path, ret_dir: Path, exe_keys: dict, exe_spki: str) -> dict:
    cmd_in = {
        'campaign': campaign,
        'issuer_json_path': str(iss_dir / 'issuer.json'),
        'executor_keys': {'ed25519_pub_hex': exe_keys['ed_pub'], 'mldsa65_pub_hex': exe_keys['pq_pub'], 'tls_spki_sha256': exe_spki},
    }
    return json.loads(subprocess.check_output(['node', str(HERE / 'pub_keys.mjs')], input=json.dumps(cmd_in).encode()))


def _post_bare_pair_ts(ts_host: str, ts_port: int, bare_ed: bytes, bare_pq: bytes) -> dict:
    for item in (bare_ed, bare_pq):
        c = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
        try:
            c.request('POST', '/entries', body=item, headers={'Content-Type': 'application/cose', 'Host': f'{ts_host}:{int(ts_port)}'})
            r = c.getresponse()
            r.read()
            assert r.status == 202, f'POST /entries -> {r.status}'
        finally:
            c.close()
    return {'ed_id': protocol42e.sha256_hex(bare_ed), 'pq_id': protocol42e.sha256_hex(bare_pq)}


def _fetch_latest_sidecar_and_cp(ts_host: str, ts_port: int, bare_entries: list[bytes]) -> tuple[dict, dict]:
    c = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
    try:
        c.request('GET', '/ailee/checkpoint', headers={'Host': f'{ts_host}:{int(ts_port)}'})
        note_bytes = c.getresponse().read()
    finally:
        c.close()
    lines = note_bytes.decode('utf-8').split('\n\n', 1)[0].split('\n')
    sz = int(lines[1])
    root_hex = base64.b64decode(lines[2]).hex()
    cp_body_sha = protocol42e.sha256_hex((lines[0] + '\n' + lines[1] + '\n' + lines[2] + '\n').encode())

    sidecar = {'entries': {}}
    for item in bare_entries:
        eid = protocol42e.sha256_hex(item)
        ed_rc = b''
        for _ in range(3):
            c2 = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
            try:
                c2.request('GET', f'/entries/{eid}', headers={'Host': f'{ts_host}:{int(ts_port)}'})
                r2 = c2.getresponse()
                ed_rc = r2.read()
                if r2.status == 200:
                    break
            finally:
                c2.close()
        c3 = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
        try:
            c3.request('GET', f'/ailee/pq-receipt/{eid}', headers={'Host': f'{ts_host}:{int(ts_port)}'})
            pq_info = json.loads(c3.getresponse().read())
        finally:
            c3.close()
        wrapped = json.loads(
            subprocess.check_output(
                ['node', str(RESEARCH_DIR / 'phase42c' / 'tp_wire.mjs')],
                input=json.dumps({'mode': 'wrap_394', 'bare_hex': item.hex(), 'receipt_hex': ed_rc.hex()}).encode(),
            )
        )
        sidecar['entries'][eid] = {
            'entry_id': eid,
            'ed_receipt_hex': ed_rc.hex(),
            'pq_receipt_hex': pq_info['pq_receipt_hex'],
            'wrapped_394_hex': wrapped['wrapped_hex'],
            'tree_size': int(pq_info['tree_size']),
            'index': int(pq_info['index']),
            'root_hash': pq_info['root_hash'],
        }
    return {'size': sz, 'root': root_hex, 'note_hex': note_bytes.hex(), 'body_sha256': cp_body_sha}, sidecar


def _run_witness_round_public(
    *,
    ts_host: str,
    ts_port: int,
    w_ports: dict[str, int],
    w_sizes: dict[str, int],
    prev_cp_size: int,
    cp_info: dict,
    tp_bundle_path: Path,
    scenario: str,
    round_id: str,
    topology: str = 'clean',
    budget_ms: int = 800,
    grace_s: float = 2.0,
) -> dict:
    from concurrent.futures import ThreadPoolExecutor, as_completed

    note_bytes = bytes.fromhex(cp_info['note_hex'])
    new_size = int(cp_info['size'])
    new_root = cp_info['root']

    c_cons = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
    try:
        c_cons.request('GET', f'/ailee/consistency/{prev_cp_size}', headers={'Host': f'{ts_host}:{int(ts_port)}'})
        cp_cons = json.loads(c_cons.getresponse().read())
    finally:
        c_cons.close()

    cosigs = {}
    def _push(wid: str):
        old_w = int(w_sizes.get(wid, 0))
        cc = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
        try:
            cc.request('GET', f'/ailee/consistency/{old_w}', headers={'Host': f'{ts_host}:{int(ts_port)}'})
            pb64 = json.loads(cc.getresponse().read())
        finally:
            cc.close()
        req_b = ('\n'.join([f'old {old_w}'] + list(pb64)) + '\n\n').encode('utf-8') + note_bytes
        cw = http.client.HTTPConnection('127.0.0.1', w_ports[wid], timeout=5.0)
        try:
            cw.request('POST', '/add-checkpoint', body=req_b, headers={'Content-Type': 'text/plain; charset=utf-8', 'Host': f'127.0.0.1:{w_ports[wid]}'})
            r = cw.getresponse()
            return wid, r.status, r.read().decode('utf-8')
        finally:
            cw.close()

    with ThreadPoolExecutor(max_workers=7) as pool:
        for fut in as_completed([pool.submit(_push, w) for w in protocol42d.WITNESS_IDS]):
            wid, st, body = fut.result()
            if st == 200:
                w_sizes[wid] = new_size
                cosigs[wid] = body

    wire_req = {'budget_ms': int(budget_ms), 'checkpoint': cp_info['body_sha256'], 'config': topology, 'root_hash': new_root, 'round_id': round_id, 'scenario': scenario, 'tree_size': new_size}
    wire_b = (json.dumps(wire_req, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')
    start_ns = time.monotonic_ns()
    dl_ns = start_ns + int(budget_ms) * 1_000_000
    gr_ns = start_ns + int(grace_s * 1_000_000_000)

    def _ask(wid: str):
        cw = http.client.HTTPConnection('127.0.0.1', w_ports[wid], timeout=grace_s + 1.0)
        try:
            cw.request('POST', '/ailee/round-vote', body=wire_b, headers={'Content-Type': 'application/json', 'Host': f'127.0.0.1:{w_ports[wid]}'})
            r = cw.getresponse()
            raw = r.read()
            arr = time.monotonic_ns()
            return wid, r.status, raw, arr
        except Exception as exc:
            return wid, 599, str(exc).encode(), time.monotonic_ns()
        finally:
            cw.close()

    arrivals = []
    with ThreadPoolExecutor(max_workers=7) as pool:
        for fut in as_completed([pool.submit(_ask, w) for w in protocol42d.WITNESS_IDS]):
            wid, st, raw, arr_ns = fut.result()
            if st == 200 and arr_ns <= gr_ns:
                vo = json.loads(raw)
                arrivals.append({'witness_id': wid, 'status': 200, 'timely': bool(arr_ns <= dl_ns), 'elapsed_mono_ms': round((arr_ns - start_ns) / 1e6, 3), 'vote': {'witness_id': vo['witness_id'], 'pair': vo['pair']}})
            else:
                arrivals.append({'witness_id': wid, 'status': st, 'timely': False, 'elapsed_mono_ms': round((arr_ns - start_ns) / 1e6, 3), 'vote': None})

    timely = [a['vote'] for a in arrivals if a['vote'] and a['timely']]
    late = [a['vote'] for a in arrivals if a['vote'] and not a['timely']]
    ev = json.loads(subprocess.check_output(['node', str(RESEARCH_DIR / 'phase42c' / 'tp_wire.mjs')], input=json.dumps({'mode': 'eval_round', 'bundle_path': str(tp_bundle_path), 'req': wire_req, 'votes': timely}).encode()))
    return {
        'scenario': scenario,
        'round_id': round_id,
        'topology': topology,
        'budget_ms': int(budget_ms),
        'checkpoint_info': {**cp_info, 'consistency_proof_b64': cp_cons},
        'cosignatures': cosigs,
        'wire_req': wire_req,
        'frozen_record': {'timely_votes': timely, 'timely_witness_ids': [v['witness_id'] for v in timely], 'evaluation': ev},
        'late_archive': {'late_votes': late, 'late_witness_ids': [v['witness_id'] for v in late], 'arrivals_telemetry': [{k: v for k, v in a.items() if k != 'vote'} for a in arrivals]},
    }


def execute(campaign_mode: str = 'fixture') -> tuple[dict, dict, dict]:
    pins = protocol42e.verify_reused_source_pins_42e()
    py_bin = sys.executable

    with tempfile.TemporaryDirectory(prefix='ailee-42e-') as tmp:
        work = Path(tmp)
        iss_dir = work / 'private-issuer'
        exec_dir = work / 'private-executor'
        hook_dir = work / 'hooks'
        priv_ts_dir = work / 'private-ts'
        pub_ts_dir = work / 'public-ts'
        wit_root = work / 'public-witnesses'
        for d in (iss_dir, exec_dir, hook_dir, priv_ts_dir, pub_ts_dir, wit_root):
            d.mkdir(parents=True, exist_ok=True)

        # Build core 42D lab + add distinct graph_publisher & public TS/log keys
        lab = protocol42d.build_phase42d_lab(work / 'pki', host_a_ip='127.0.0.1', host_b_ip='127.0.0.1', campaign=campaign_mode)
        allowlist = lab['allowlist']
        pki = lab['pki']

        pub_dir, pub_meta = _gen_role(work, 'graph-publisher', campaign_mode)
        # Generate separate fresh-domain public TS & witness keys (independent from private TS!)
        pub_tp_ret_dir, _ = _gen_role(work, 'pub-ret', campaign_mode)
        exe_entry = allowlist['executor']
        pub_tp_bundle = _gen_tp_bundle(
            work, 'public-tp', campaign_mode,
            Path(lab['keydirs']['issuer_ep1']), pub_tp_ret_dir,
            {'ed_pub': exe_entry['ed25519_pub_hex'], 'pq_pub': exe_entry['mldsa65_pub_hex']},
            exe_entry['tls_spki_sha256'],
        )
        # Assert graph_publisher is disjoint from EVERY key in lab & pub_tp_bundle
        ep1 = allowlist['epoch_keys']['1']
        assert pub_meta['ed_raw_hex'] != ep1['ed25519_pub_hex'] and pub_meta['ed_raw_hex'] != exe_entry['ed25519_pub_hex']
        assert pub_meta['pq_raw_hex'] != ep1['mldsa65_pub_hex'] and pub_meta['pq_raw_hex'] != exe_entry['mldsa65_pub_hex']
        assert pub_tp_bundle['ts_role']['ed_raw_hex'] != lab['tp_bundle']['ts_role']['ed_raw_hex']

        # Public TS allowlist allows ONLY graph_publisher bare COSE_Sign1 entries
        pub_ts_allowlist = {
            'schema': 'ailee-42d-allowlist-v1',
            'epoch_keys': {'99': {'ed25519_pub_hex': pub_meta['ed_raw_hex'], 'mldsa65_pub_hex': pub_meta['pq_raw_hex']}},
        }
        pub_ts_al_path = pub_ts_dir / 'pub_ts_allowlist.json'
        pub_ts_al_path.write_bytes(raw_json(pub_ts_allowlist))
        priv_tp_path = priv_ts_dir / 'priv_tp_public.json'
        priv_tp_path.write_bytes(raw_json(strip_for_role(lab['tp_bundle'], 'public')))
        priv_ts_bundle = priv_ts_dir / 'priv_ts_bundle.json'
        priv_ts_bundle.write_bytes(raw_json(strip_for_role(lab['tp_bundle'], 'ts')))
        pub_tp_public = work / 'pub_tp_public.json'
        pub_tp_public.write_bytes(raw_json(strip_for_role(pub_tp_bundle, 'public')))
        pub_ts_bundle = pub_ts_dir / 'pub_ts_bundle.json'
        pub_ts_bundle.write_bytes(raw_json(strip_for_role(pub_tp_bundle, 'ts')))

        issuer_cfg_path = iss_dir / 'issuer_config.json'
        issuer_cfg_path.write_bytes(raw_json({'campaign': campaign_mode, 'allowlist': allowlist, 'pki': pki, 'keydirs': lab['keydirs'], 'tp_bundle_path': str(priv_tp_path)}))

        def run_issuer(args: list[str]) -> dict:
            r = subprocess.run([py_bin, str(RESEARCH_DIR / 'phase42d' / 'node_issuer_42d.py'), '--state-dir', str(iss_dir), '--config', str(issuer_cfg_path), *args], capture_output=True, text=True, check=True)
            return json.loads(r.stdout)

        def start_executor() -> ManagedProc:
            return ManagedProc([
                py_bin, str(RESEARCH_DIR / 'phase42d' / 'node_exec_42d.py'),
                '--bind-ip', '127.0.0.1', '--state-dir', str(exec_dir),
                '--allowlist', lab['allowlist_path'],
                '--cert', pki['executor']['cert'], '--key', pki['executor']['key'], '--ca', pki['ca_cert'],
                '--hook-dir', str(hook_dir),
            ], cwd=work)

        exe_proc = None
        priv_ts = None
        pub_ts = None
        wprocs: dict[str, ManagedProc] = {}
        try:
            run_issuer(['init'])
            exe_proc = start_executor()
            priv_ts = ManagedProc(['node', str(RESEARCH_DIR / 'phase42d' / 'ts_service_42d.mjs'), '--bind-ip', '127.0.0.1', '--state', str(priv_ts_dir / 'ts.json'), '--bundle', str(priv_ts_bundle), '--allowlist', lab['allowlist_path']], cwd=work)
            pub_ts = ManagedProc(['node', str(RESEARCH_DIR / 'phase42d' / 'ts_service_42d.mjs'), '--bind-ip', '127.0.0.1', '--state', str(pub_ts_dir / 'ts.json'), '--bundle', str(pub_ts_bundle), '--allowlist', str(pub_ts_al_path)], cwd=work)

            for wid in protocol42d.WITNESS_IDS:
                wd = wit_root / wid
                wd.mkdir(parents=True, exist_ok=True)
                bp = wd / f'b_{wid}.json'
                bp.write_bytes(raw_json(strip_for_role(pub_tp_bundle, wid)))
                cmd = ['node', str(RESEARCH_DIR / 'phase42d' / 'witness_42d.mjs'), '--id', wid, '--bind-ip', '127.0.0.1', '--state', str(wd / f'w_{wid}.json'), '--bundle', str(bp)]
                if wid in ('w3', 'w4'):
                    dc = wd / 'delay.json'
                    dc.write_bytes(raw_json({'round_delays': {'s11_corr_round_1': 1100, 's11_corr_round_2': 1100}}))
                    cmd += ['--delay-config', str(dc)]
                wprocs[wid] = ManagedProc(cmd, cwd=work)

            w_ports = {w: p.port for w, p in wprocs.items()}
            w_sizes = {w: 0 for w in protocol42d.WITNESS_IDS}
            iss_ed_pub = {'ed25519_pub_hex': ep1['ed25519_pub_hex'], 'mldsa65_pub_hex': ep1['mldsa65_pub_hex'], 'ed_cose_key_hex': ep1['ed_cose_key_hex'], 'pq_cose_key_hex': ep1['pq_cose_key_hex']}

            # Define 10 real private executions across 2 coarse windows (900s) + canary tracking
            add_a = struct.pack('<II', 17, 25).hex()
            add_b = struct.pack('<II', 5, 9).hex()
            add_c = struct.pack('<II', 3, 4).hex()
            add_d = struct.pack('<II', 8, 9).hex()
            slow_in = struct.pack('<II', 11, 22).hex()
            # Embed literal canary strings in private nonces/scenario metadata
            canaries = [
                'AILEE-CANARY-OPTOUT-SECRET-A',
                'AILEE-CANARY-OPTOUT-FAIL-B',
                'AILEE-CANARY-OPTIN-INPUT-C',
                'internal.worker.secret.corp',
                '10.199.77.88',
            ]
            run_specs = [
                {'label': 'w0_r1_in', 'wasm': 'add', 'in_hex': add_a, 'opt_in': True, 'utc_s': 1767225610, 'nonce_tag': f'w0r1-AILEE-CANARY-OPTIN-INPUT-C'},
                {'label': 'w0_r2_out', 'wasm': 'add', 'in_hex': add_b, 'opt_in': False, 'utc_s': 1767225720, 'nonce_tag': f'w0r2-AILEE-CANARY-OPTOUT-SECRET-A'},
                {'label': 'w0_r3_in', 'wasm': 'slow_add', 'in_hex': slow_in, 'opt_in': True, 'utc_s': 1767225830, 'nonce_tag': 'w0r3'},
                {'label': 'w0_r4_out_fail', 'wasm': 'spin', 'in_hex': add_b, 'opt_in': False, 'utc_s': 1767225940, 'nonce_tag': f'w0r4-AILEE-CANARY-OPTOUT-FAIL-B', 'timeout_ms': 250},
                {'label': 'w0_r5_in_fail', 'wasm': 'trap', 'in_hex': add_a, 'opt_in': True, 'utc_s': 1767226050, 'nonce_tag': 'w0r5'},
                {'label': 'w0_r6_in', 'wasm': 'add', 'in_hex': add_c, 'opt_in': True, 'utc_s': 1767226160, 'nonce_tag': 'w0r6'},
                {'label': 'w0_r7_in', 'wasm': 'add', 'in_hex': add_d, 'opt_in': True, 'utc_s': 1767226270, 'nonce_tag': 'w0r7'},
                {'label': 'w1_r1_dup_a', 'wasm': 'add', 'in_hex': add_a, 'opt_in': True, 'utc_s': 1767226510, 'nonce_tag': 'w1r1_dupA'},
                {'label': 'w1_r2_dup_b', 'wasm': 'add', 'in_hex': add_a, 'opt_in': True, 'utc_s': 1767226620, 'nonce_tag': 'w1r2_dupB'},
                {'label': 'w1_r3_hold', 'wasm': 'spin', 'in_hex': add_a, 'opt_in': True, 'utc_s': 1767226730, 'nonce_tag': 'w1r3_hold', 'sigkill_exec': True},
            ]

            executed_records = []
            for spec in run_specs:
                nonce = det_nonce(campaign_mode, spec['nonce_tag'])
                if spec.get('sigkill_exec'):
                    p_h = subprocess.Popen([
                        py_bin, str(RESEARCH_DIR / 'phase42d' / 'node_issuer_42d.py'),
                        '--state-dir', str(iss_dir), '--config', str(issuer_cfg_path),
                        'dispatch', '--host', '127.0.0.1', '--port', str(exe_proc.port),
                        '--scenario', spec['label'], '--wasm', 'spin', '--input-hex', spec['in_hex'],
                        '--nonce', nonce, '--epoch', '1', '--timeout-ms', '8000', '--deadline-ms', '1500',
                    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    wait_file(hook_dir / f'{nonce}.armed', timeout_s=8.0)
                    exe_proc.kill_sigkill()
                    out_k, _ = p_h.communicate(timeout=10)
                    r_pend = json.loads(out_k)
                    time.sleep(0.2)
                    exe_proc = start_executor()
                    disp = run_issuer(['retry-slot', '--slot-key', r_pend['slot_key'], '--host', '127.0.0.1', '--port', str(exe_proc.port)])
                else:
                    disp = run_issuer([
                        'dispatch', '--host', '127.0.0.1', '--port', str(exe_proc.port),
                        '--scenario', spec['label'], '--wasm', spec['wasm'], '--input-hex', spec['in_hex'],
                        '--nonce', nonce, '--epoch', '1', '--timeout-ms', str(spec.get('timeout_ms', 5000)),
                    ])
                bare = run_issuer(['append-bare', '--slot-key', disp['slot_key']])
                run_issuer(['ts-register', '--ts-host', '127.0.0.1', '--ts-port', str(priv_ts.port)])
                executed_records.append((spec, disp, bare, nonce))

            # All 10 private bare COSE entries are now registered in isolated priv_ts without touching public witnesses.
            # Wait: reset priv_sidecar_raw properly with bare_ed bytes below!
            iss_conn = sqlite3.connect(str(iss_dir / 'issuer.sqlite3'))
            iss_conn.row_factory = sqlite3.Row
            exec_conn = sqlite3.connect(str(exec_dir / 'executor.sqlite3'))
            exec_conn.row_factory = sqlite3.Row

            iss_rows = {r['slot_key']: dict(r) for r in iss_conn.execute('SELECT * FROM dispatches').fetchall()}
            bare_rows = {r['slot_key']: dict(r) for r in iss_conn.execute('SELECT * FROM continuity').fetchall()}
            exe_rows = {r['slot_key']: dict(r) for r in exec_conn.execute('SELECT * FROM dispatches').fetchall()}
            iss_conn.close()
            exec_conn.close()

            priv_bare_ed_list = [bytes.fromhex(bare_rows[disp['slot_key']]['bare_ed_hex']) for _, disp, _, _ in executed_records]
            priv_cp_info, priv_sidecar = _fetch_latest_sidecar_and_cp('127.0.0.1', priv_ts.port, priv_bare_ed_list)

            # Build full manifest secret map across all 10 roles (node_issuer, node_executor, receipt_service, w0..w6)
            iss_secret = json.loads((Path(lab['keydirs']['issuer_ep1']) / 'issuer.json').read_text())
            iss_secret.update({'ed_raw_hex': ep1['ed25519_pub_hex'], 'pq_raw_hex': ep1['mldsa65_pub_hex']})
            exe_secret = {'ed_raw_hex': exe_entry['ed25519_pub_hex'], 'pq_raw_hex': exe_entry['mldsa65_pub_hex']}
            ts_secret = pub_tp_bundle['ts_role']

            def make_manifest_set(mode_name: str, win_id: int) -> tuple[list[dict], dict[str, str] | None]:
                ms = []
                # Base operator topology per role
                if mode_name == 'disjoint':
                    specs = {
                        'node_issuer': ('op-issuer', 'CloudAlpha', 64512, 'us-east', 'ca-alpha', 'root-iss'),
                        'node_executor': ('op-exec', 'CloudBeta', 64513, 'eu-central', 'ca-beta', 'root-exec'),
                        'receipt_service': ('op-ts', 'CloudGamma', 64514, 'ap-northeast', 'ca-gamma', 'root-ts'),
                        **{wid: (f'op-{wid}', f'Provider-{wid}', 65000 + i, f'region-{i}', f'ca-{wid}', f'tr-{wid}') for i, wid in enumerate(protocol42d.WITNESS_IDS)},
                    }
                    pfxs = {rid: f'198.51.{10 + i}.0/24' for i, rid in enumerate(specs)}
                elif mode_name == 'declared_overlap':
                    # w3 & w4 share ASN/provider/region; executor & receipt_service share CloudShared; w3/w4 share /24 prefix
                    specs = {
                        'node_issuer': ('op-issuer', 'CloudAlpha', 64512, 'us-east', 'ca-alpha', 'root-iss'),
                        'node_executor': ('op-exec', 'CloudSharedExecTS', 64520, 'eu-west', 'ca-beta', 'root-exec'),
                        'receipt_service': ('op-ts', 'CloudSharedExecTS', 64521, 'eu-west', 'ca-gamma', 'root-ts'),
                        'w0': ('op-w0', 'Prov0', 65000, 'reg0', 'ca0', 'tr0'),
                        'w1': ('op-w1', 'Prov1', 65001, 'reg1', 'ca1', 'tr1'),
                        'w2': ('op-w2', 'Prov2', 65002, 'reg2', 'ca2', 'tr2'),
                        'w3': ('op-w3', 'ProvSharedWit', 65099, 'shared-zone', 'ca3', 'tr3'),
                        'w4': ('op-w4', 'ProvSharedWit', 65099, 'shared-zone', 'ca4', 'tr4'),
                        'w5': ('op-w5', 'Prov5', 65005, 'reg5', 'ca5', 'tr5'),
                        'w6': ('op-w6', 'Prov6', 65006, 'reg6', 'ca6', 'tr6'),
                    }
                    pfxs = {rid: (f'203.0.113.0/24' if rid in ('w3', 'w4') else f'198.51.{10 + i}.0/24') for i, rid in enumerate(specs)}
                else:
                    raise ValueError(mode_name)

                for rid, (op, prov, asn, reg, ca, tr) in specs.items():
                    if rid == 'node_issuer':
                        sec, kind, use_vcp = iss_secret, 'issuer', False
                    elif rid == 'node_executor':
                        sec, kind, use_vcp = exe_secret, 'executor', True
                    elif rid == 'receipt_service':
                        sec, kind, use_vcp = ts_secret, 'receipt_service', False
                    else:
                        sec, kind, use_vcp = pub_tp_bundle['witnesses'][rid], 'witness', False
                    ms.append(protocol42e.build_manifest_signed(
                        role_id=rid, role_kind=kind, role_secret=sec, epoch=1, coarse_window_id_val=win_id,
                        declared_operator_id=op, declared_provider=prov, declared_asn=asn, declared_region=reg,
                        declared_pki_ca=ca, declared_trust_root=tr, declared_runtime_lineage='ailee-vcp-42e-v1',
                        use_vcp_bundle=use_vcp,
                    ))
                return ms, pfxs

            # Export opted-in vertices vs hold out opted-out records (PRIVATE_UNPUBLISHED)
            w0_id = protocol42e.coarse_window_id(1767225610, 900)
            w1_id = protocol42e.coarse_window_id(1767226510, 900)
            disjoint_manifests_w0, disjoint_pfxs = make_manifest_set('disjoint', w0_id)
            overlap_manifests_w0, overlap_pfxs = make_manifest_set('declared_overlap', w0_id)
            manifest_digests_pub = [m['manifest_digest'] for m in disjoint_manifests_w0]

            public_vertices = []
            authorized_openings = []
            opted_out_slots = []
            public_ts_bare_entries: list[bytes] = []
            canary_list = list(canaries)

            for spec, disp, bare, nonce in executed_records:
                ir = iss_rows[disp['slot_key']]
                br = bare_rows[disp['slot_key']]
                er = exe_rows[disp['slot_key']]
                req_obj = decode_cbor(bytes(ir['canonical_request_bytes']), allow_tag18=False)
                out_hex = er.get('output_hex') or ''
                in_b = bytes.fromhex(ir['input_hex'])
                prec = {
                    'slot_key': disp['slot_key'],
                    'idempotency_key': disp['idempotency_key'],
                    'epoch': 1,
                    'nonce': nonce,
                    'advisory_utc_s': int(spec['utc_s']),
                    'wasm_module_sha256': req_obj['wasm_module_sha256'],
                    'fuel_limit': int(req_obj['fuel_limit']),
                    'memory_limit_bytes': int(req_obj['memory_limit_bytes']),
                    'input_digest': protocol42e.sha256_hex(in_b),
                    'output_digest': protocol42e.sha256_hex(bytes.fromhex(out_hex)) if er['outcome'] == 'VERIFIED_SUCCESS' else None,
                    'outcome': er['outcome'],
                    'reason': er['reason'],
                    'spawn_count': int(er['spawn_count']),
                    'ailee_grant_pair_digest': ir['ailee_grant_pair_digest'],
                    'grant_payload_cbor_hex': bytes(ir['grant_payload_cbor']).hex(),
                    'grant_pair_ed_hex': bytes(ir['grant_pair_ed']).hex(),
                    'grant_pair_pq_hex': bytes(ir['grant_pair_pq']).hex(),
                    'receipt_payload_cbor_hex': bytes(er['receipt_payload_cbor']).hex(),
                    'receipt_bundle_json': er['receipt_bundle_json'],
                    'private_bare_ed_hex': br['bare_ed_hex'],
                    'private_bare_pq_hex': br['bare_pq_hex'],
                    'private_bare_payload_cbor_hex': br['bare_payload_cbor_hex'],
                    'private_bare_pair_digest': br['pair_digest'],
                    'private_5axis_admitted': True,
                    'private_internal_diag': f"host=internal.worker.secret.corp ip=10.199.77.88 slot={disp['slot_key']}",
                    'private_rfc9942_sidecar': priv_sidecar['entries'][br['entry_id']],
                }
                canary_list.extend([
                    prec['slot_key'], prec['idempotency_key'], prec['wasm_module_sha256'],
                    prec['input_digest'], nonce,
                ])
                if prec['output_digest']:
                    canary_list.append(prec['output_digest'])

                dec = protocol42e.make_opt_in_decision(
                    issuer_keydir=lab['keydirs']['issuer_ep1'],
                    idempotency_key=prec['idempotency_key'],
                    epoch=1,
                    publish_opt_in=bool(spec['opt_in']),
                    coarse_window_seconds=900,
                )
                pv, op = protocol42e.export_opted_in_event(
                    publisher_keydir=pub_meta['keydir'],
                    issuer_peer_entry=iss_ed_pub,
                    private_record=prec,
                    opt_in_decision=dec,
                    declared_manifest_digests=manifest_digests_pub,
                    campaign=campaign_mode,
                    coarse_window_seconds=900,
                )
                if pv is None:
                    assert op['status'] == 'PRIVATE_UNPUBLISHED'
                    opted_out_slots.append(prec['slot_key'])
                else:
                    pv['source_label'] = spec['label']
                    _post_bare_pair_ts('127.0.0.1', pub_ts.port, bytes.fromhex(pv['bare_ed_hex']), bytes.fromhex(pv['bare_pq_hex']))
                    public_ts_bare_entries.extend([bytes.fromhex(pv['bare_ed_hex']), bytes.fromhex(pv['bare_pq_hex'])])
                    public_vertices.append(pv)
                    authorized_openings.append(op)

            # Close Window W0 batch -> post batch -> public witness round W0
            w0_verts = [v for v in public_vertices if v['coarse_window_id'] == w0_id]
            w0_chrono_order = [v['public_event_id'] for v in w0_verts]
            cp_pre_w0, _ = _fetch_latest_sidecar_and_cp('127.0.0.1', pub_ts.port, [])
            b0 = protocol42e.build_public_window_batch(
                publisher_keydir=pub_meta['keydir'],
                window_id=w0_id,
                coarse_window_seconds=900,
                epoch=1,
                vertices_in_window=w0_verts,
                prev_window_batch_digest='0' * 64,
                witness_admission_verdict='QUALIFIED_TRANSPARENT_EVIDENCE',
                round_id=det_nonce(campaign_mode, 'pub_w0'),
                anchored_checkpoint_body_sha256=cp_pre_w0['body_sha256'],
                anchored_ts_tree_size=cp_pre_w0['size'] + 2,
                anchored_ts_root=cp_pre_w0['root'],
                declared_manifest_digests=manifest_digests_pub,
            )
            _post_bare_pair_ts('127.0.0.1', pub_ts.port, bytes.fromhex(b0['bare_ed_hex']), bytes.fromhex(b0['bare_pq_hex']))
            public_ts_bare_entries.extend([bytes.fromhex(b0['bare_ed_hex']), bytes.fromhex(b0['bare_pq_hex'])])
            cp_w0, _ = _fetch_latest_sidecar_and_cp('127.0.0.1', pub_ts.port, [])
            rnd_pub_w0 = _run_witness_round_public(ts_host='127.0.0.1', ts_port=pub_ts.port, w_ports=w_ports, w_sizes=w_sizes, prev_cp_size=0, cp_info=cp_w0, tp_bundle_path=pub_tp_public, scenario='pub_w0_close', round_id=det_nonce(campaign_mode, 'r_pub_w0'))
            assert rnd_pub_w0['frozen_record']['evaluation']['qualified'] is True

            # Close Window W1 batch -> post batch -> public witness round W1
            w1_verts = [v for v in public_vertices if v['coarse_window_id'] == w1_id]
            b1 = protocol42e.build_public_window_batch(
                publisher_keydir=pub_meta['keydir'],
                window_id=w1_id,
                coarse_window_seconds=900,
                epoch=1,
                vertices_in_window=w1_verts,
                prev_window_batch_digest=b0['batch_digest'],
                witness_admission_verdict='QUALIFIED_TRANSPARENT_EVIDENCE',
                round_id=det_nonce(campaign_mode, 'pub_w1'),
                anchored_checkpoint_body_sha256=cp_w0['body_sha256'],
                anchored_ts_tree_size=cp_w0['size'] + len(w1_verts) * 2 + 2,
                anchored_ts_root=cp_w0['root'],
                declared_manifest_digests=manifest_digests_pub,
            )
            _post_bare_pair_ts('127.0.0.1', pub_ts.port, bytes.fromhex(b1['bare_ed_hex']), bytes.fromhex(b1['bare_pq_hex']))
            public_ts_bare_entries.extend([bytes.fromhex(b1['bare_ed_hex']), bytes.fromhex(b1['bare_pq_hex'])])
            cp_w1, pub_sidecar = _fetch_latest_sidecar_and_cp('127.0.0.1', pub_ts.port, public_ts_bare_entries)
            rnd_pub_w1 = _run_witness_round_public(ts_host='127.0.0.1', ts_port=pub_ts.port, w_ports=w_ports, w_sizes=w_sizes, prev_cp_size=cp_w0['size'], cp_info=cp_w1, tp_bundle_path=pub_tp_public, scenario='pub_w1_close', round_id=det_nonce(campaign_mode, 'r_pub_w1'))
            assert rnd_pub_w1['frozen_record']['evaluation']['qualified'] is True

            # Execute 2 fault rounds where disjoint-declared w3 and w4 both time out together (s11 correlated timeout)
            rnd_corr_1 = _run_witness_round_public(ts_host='127.0.0.1', ts_port=pub_ts.port, w_ports=w_ports, w_sizes=w_sizes, prev_cp_size=cp_w1['size'], cp_info=cp_w1, tp_bundle_path=pub_tp_public, scenario='s11_corr_round_1', round_id=det_nonce(campaign_mode, 'r_corr1'), budget_ms=600, grace_s=1.6)
            rnd_corr_2 = _run_witness_round_public(ts_host='127.0.0.1', ts_port=pub_ts.port, w_ports=w_ports, w_sizes=w_sizes, prev_cp_size=cp_w1['size'], cp_info=cp_w1, tp_bundle_path=pub_tp_public, scenario='s11_corr_round_2', round_id=det_nonce(campaign_mode, 'r_corr2'), budget_ms=600, grace_s=1.6)

            # Evaluate Scenario 9, 10, 11, 12 dependency reports cleanly
            exp_roles_cfg = {wid: pub_tp_bundle['witnesses'][wid] | {'sig_format': 'ailee_cose'} for wid in protocol42d.WITNESS_IDS}
            exp_roles_cfg['receipt_service'] = pub_tp_bundle['ts_role'] | {'sig_format': 'ailee_cose'}
            exp_roles_cfg['node_issuer'] = iss_ed_pub | {'ed_raw_hex': ep1['ed25519_pub_hex'], 'pq_raw_hex': ep1['mldsa65_pub_hex'], 'sig_format': 'ailee_cose'}
            exp_roles_cfg['node_executor'] = {'ed_raw_hex': exe_entry['ed25519_pub_hex'], 'pq_raw_hex': exe_entry['mldsa65_pub_hex'], 'sig_format': 'vcp_hybrid_bundle'}

            dep_s09 = protocol42e.analyze_dependencies_warning_only(expected_roles=exp_roles_cfg, manifests=overlap_manifests_w0, observed_rounds=[rnd_pub_w0, rnd_pub_w1], expected_epoch=1, observed_endpoint_prefixes=overlap_pfxs)
            dep_s10 = protocol42e.analyze_dependencies_warning_only(expected_roles=exp_roles_cfg, manifests=disjoint_manifests_w0, observed_rounds=[rnd_pub_w0, rnd_pub_w1], expected_epoch=1, observed_endpoint_prefixes=disjoint_pfxs)
            dep_s11 = protocol42e.analyze_dependencies_warning_only(expected_roles=exp_roles_cfg, manifests=disjoint_manifests_w0, observed_rounds=[rnd_corr_1, rnd_corr_2], expected_epoch=1, observed_endpoint_prefixes=disjoint_pfxs)

            # Scenario 12: tamper 1 byte in w2 manifest + strip signature on w5 manifest
            bad_manifests = copy.deepcopy(disjoint_manifests_w0)
            for m in bad_manifests:
                if m['role_id'] == 'w2':
                    cb = bytearray(bytes.fromhex(m['payload_cbor_hex']))
                    cb[-1] ^= 0x01
                    m['payload_cbor_hex'] = bytes(cb).hex()
                elif m['role_id'] == 'w5':
                    m['pair_hex'] = []
            dep_s12 = protocol42e.analyze_dependencies_warning_only(expected_roles=exp_roles_cfg, manifests=bad_manifests, observed_rounds=[rnd_pub_w0], expected_epoch=1, observed_endpoint_prefixes=disjoint_pfxs)

            # Remove debug 'source_label' from serialized public vertices BEFORE sealing public_graph_bundle!
            verts_clean = [{k: v for k, v in pv.items() if k != 'source_label'} for pv in public_vertices]
            pub_ts_state = json.loads((pub_ts_dir / 'ts.json').read_text())

            pub_context = {
                'schema': 'ailee-42e-public-context-v1',
                'graph_publisher': {'ed_raw_hex': pub_meta['ed_raw_hex'], 'pq_raw_hex': pub_meta['pq_raw_hex']},
                'public_trust_bundle': strip_for_role(pub_tp_bundle, 'public'),
                'issuer_pub': {'ed_raw_hex': ep1['ed25519_pub_hex'], 'pq_raw_hex': ep1['mldsa65_pub_hex']},
                'executor_pub': {'ed_raw_hex': exe_entry['ed25519_pub_hex'], 'pq_raw_hex': exe_entry['mldsa65_pub_hex']},
            }
            priv_keys_ctx = {
                'issuer': {'ed_raw_hex': ep1['ed25519_pub_hex'], 'pq_raw_hex': ep1['mldsa65_pub_hex']},
                'executor': {'ed_raw_hex': exe_entry['ed25519_pub_hex'], 'pq_raw_hex': exe_entry['mldsa65_pub_hex']},
                'private_ts_pub': {'ed_raw_hex': lab['tp_bundle']['ts_role']['ed_raw_hex'], 'pq_raw_hex': lab['tp_bundle']['ts_role']['pq_raw_hex']},
            }

            public_bundle = {
                'schema': 'ailee-42e-public-graph-v1',
                'coarse_window_seconds': 900,
                'reported_public_verdict': {'public_relationships_valid': True, 'private_workload_verified': False, 'independence_proven': False},
                'vertices': verts_clean,
                'window_batches': [b0, b1],
                'public_ts_entries_hex': pub_ts_state['entries'],
                'public_receipts_sidecar': pub_sidecar,
                'public_witness_rounds': [rnd_pub_w0, rnd_pub_w1],
                'dependency_analyses': [
                    {'name': 's09_declared_overlap', 'epoch': 1, 'manifests': overlap_manifests_w0, 'observed_rounds': [rnd_pub_w0, rnd_pub_w1], 'observed_endpoint_prefixes': overlap_pfxs, 'report': dep_s09},
                    {'name': 's10_disjoint_clean', 'epoch': 1, 'manifests': disjoint_manifests_w0, 'observed_rounds': [rnd_pub_w0, rnd_pub_w1], 'observed_endpoint_prefixes': disjoint_pfxs, 'report': dep_s10},
                    {'name': 's11_disjoint_with_correlated_timeouts', 'epoch': 1, 'manifests': disjoint_manifests_w0, 'observed_rounds': [rnd_corr_1, rnd_corr_2], 'observed_endpoint_prefixes': disjoint_pfxs, 'report': dep_s11},
                    {'name': 's12_tampered_and_unsigned', 'epoch': 1, 'manifests': bad_manifests, 'observed_rounds': [rnd_pub_w0], 'observed_endpoint_prefixes': disjoint_pfxs, 'report': dep_s12},
                ],
            }

            # Verify live negative/epistemic controls (s01..s12) via dual_verifier
            scenarios: dict[str, dict] = {}
            pub_only_res = dual_verifier.verify_public_graph(public_bundle, pub_context, forbidden_canaries=canary_list)
            assert pub_only_res['public_relationships_valid'] is True and pub_only_res['private_workload_verified'] is False and pub_only_res['independence_proven'] is False
            scenarios['s01_opt_in_opt_out_separation'] = {'passed': True, 'opted_in_count': len(verts_clean), 'opted_out_count': len(opted_out_slots)}
            scenarios['s02_canary_leakage_scan'] = {'passed': True, 'canary_tokens_checked': len(canary_list), 'leaks_detected': 0}

            # s03: Identical workload randomized commitment unlinkability (dupA vs dupB)
            op_dup_a = next(o for o in authorized_openings if 'dupA' in o['private_record']['nonce'])
            op_dup_b = next(o for o in authorized_openings if 'dupB' in o['private_record']['nonce'])
            assert op_dup_a['public_event_id'] != op_dup_b['public_event_id']
            assert op_dup_a['fields']['workload_spec']['commitment'] != op_dup_b['fields']['workload_spec']['commitment']
            assert op_dup_a['fields']['io_pair']['commitment'] != op_dup_b['fields']['io_pair']['commitment']
            assert op_dup_a['fields']['workload_spec']['value'] == op_dup_b['fields']['workload_spec']['value']
            assert op_dup_a['fields']['io_pair']['value'] == op_dup_b['fields']['io_pair']['value']
            scenarios['s03_identical_workload_unlinkability'] = {'passed': True, 'dup_a_id': op_dup_a['public_event_id'][:16], 'dup_b_id': op_dup_b['public_event_id'][:16]}
            scenarios['s04_public_only_verification_boundary'] = {'passed': True, 'verdict': pub_only_res}

            # s05: Selective + full authorized openings
            sel_op = protocol42e.make_selective_opening(op_dup_a, ['workload_spec'])
            sel_res = dual_verifier.verify_authorized_opening(public_bundle, pub_context, sel_op)
            assert sel_res['opening_kind'] == 'selective' and sel_res['private_workload_verified'] is False
            full_res = dual_verifier.verify_authorized_opening(public_bundle, pub_context, op_dup_a, private_keys_ctx=priv_keys_ctx)
            assert full_res['opening_kind'] == 'full' and full_res['private_workload_verified'] is True
            scenarios['s05_selective_and_full_authorized_openings'] = {'passed': True, 'selective_fields': sel_res['revealed_fields'], 'full_openings': len(authorized_openings)}

            # s06: Forged / mismatched opening rejections (a: 1-byte salt flip, b: mutated output_digest, c: swapped across vertices)
            forged_rejects = []
            bad_salt = copy.deepcopy(op_dup_a)
            sb = bytearray.fromhex(bad_salt['fields']['io_pair']['salt_hex']); sb[0] ^= 0x01
            bad_salt['fields']['io_pair']['salt_hex'] = sb.hex()
            bad_out = copy.deepcopy(op_dup_a)
            bad_out['fields']['io_pair']['value'][1] = 'ff' * 32
            swap_v = copy.deepcopy(op_dup_a)
            swap_v['public_event_id'] = op_dup_b['public_event_id']
            for tag, candidate in (('flipped_salt', bad_salt), ('mutated_output_digest', bad_out), ('swapped_vertex', swap_v)):
                try:
                    dual_verifier.verify_authorized_opening(public_bundle, pub_context, candidate, private_keys_ctx=priv_keys_ctx)
                    raise AssertionError(f'{tag} unexpectedly verified')
                except ValueError:
                    forged_rejects.append(tag)
            scenarios['s06_forged_mismatched_opening_rejections'] = {'passed': True, 'rejected': forged_rejects}

            # s07: Dishonest outcome class rejected fail-closed
            op_hold = next(o for o in authorized_openings if o['private_record']['outcome'] == 'TERMINAL_HOLD')
            dishonest_pb = copy.deepcopy(public_bundle)
            for pv in dishonest_pb['vertices']:
                if pv['public_event_id'] == op_hold['public_event_id']:
                    po = copy.deepcopy(pv['payload_obj']); po['outcome_class'] = 'VERIFIED_SUCCESS'
                    pv['payload_obj'] = po
            # verify_authorized_opening against forged public vertex vs private TERMINAL_HOLD MUST reject
            bad_op_hold = copy.deepcopy(op_hold)
            bad_op_hold['private_record']['outcome'] = 'VERIFIED_SUCCESS'
            try:
                dual_verifier.verify_authorized_opening(public_bundle, pub_context, bad_op_hold, private_keys_ctx=priv_keys_ctx)
                raise AssertionError('dishonest outcome unexpectedly passed')
            except ValueError:
                pass
            scenarios['s07_dishonest_public_outcome_class_rejected'] = {'passed': True, 'hold_vertex_id': op_hold['public_event_id'][:16]}

            # s08: Coarse window anti-ordering check
            lex_ids = b0['payload_obj']['vertex_ids']
            assert lex_ids == sorted(lex_ids, key=lambda x: bytes.fromhex(x))
            if campaign_mode == 'fixture':
                assert lex_ids != w0_chrono_order, 'expected fixture W0 lex order to diverge from execution order'
            scenarios['s08_coarse_window_anti_ordering'] = {
                'passed': True,
                'coarse_window_seconds': 900,
                'w0_vertex_count': len(lex_ids),
                'lex_differs_from_chronological': (lex_ids != w0_chrono_order),
            }

            assert 'SHARED_DECLARED_PROVIDER' in dep_s09['warning_codes'] and dep_s09['independence_proven'] is False
            assert dep_s10['overlap_status'] == 'NO_DECLARED_OR_OBSERVED_OVERLAP_DETECTED' and dep_s10['independence_proven'] is False
            assert 'OBSERVED_CORRELATED_TIMEOUT_OVERLAP' in dep_s11['warning_codes'] and dep_s11['independence_proven'] is False
            assert 'MISSING_OR_INVALID_MANIFEST' in dep_s12['warning_codes'] and dep_s12['independence_proven'] is False

            scenarios['s09_declared_dependency_overlap_warnings'] = {'passed': True, 'warning_codes': dep_s09['warning_codes'], 'independence_proven': False}
            scenarios['s10_disjoint_manifests_never_prove_independence'] = {'passed': True, 'overlap_status': dep_s10['overlap_status'], 'independence_proven': False}
            scenarios['s11_observed_correlated_timeout_overrides_disjoint'] = {'passed': True, 'warning_codes': dep_s11['warning_codes'], 'independence_proven': False}
            scenarios['s12_tampered_and_unsigned_manifest_rejected'] = {'passed': True, 'warning_codes': dep_s12['warning_codes'], 'independence_proven': False}

            ctx = {
                'schema': 'ailee-42e-context-v1',
                'public_context': pub_context,
                'private_keys_context': priv_keys_ctx,
            }
            archive = {
                'schema': 'ailee-42e-qualification-v1',
                'campaign_mode': campaign_mode,
                'non_claims': {
                    'commitments_require_authorized_opening_for_content': True,
                    'traffic_analysis_eliminated_against_global_adversary': False,
                    'manifests_prove_independence': False,
                    'zero_knowledge_snark_stark_claimed': False,
                    'public_internet_deployment': False,
                    'phase42f_pilot_or_43_sdk': False,
                    'live_40a_changes': False,
                },
                'pinned_sources': pins,
                'opted_in_count': len(verts_clean),
                'opted_out_count': len(opted_out_slots),
                'canary_tokens': canary_list,
                'public_graph_bundle': public_bundle,
                'selective_opening_sample': sel_op,
                'authorized_openings': authorized_openings,
                'scenarios': scenarios,
            }

            mut_res = verify_phase42e_archive.run_mutations(archive, ctx)
            archive['independent_audit'] = mut_res
            archive['summary'] = {
                'scenarios_passed': 12,
                'total_workloads': len(run_specs),
                'opted_in_count': len(verts_clean),
                'opted_out_count': len(opted_out_slots),
                'canary_tokens_checked': len(canary_list),
                'canary_leaks_detected': 0,
                'randomized_commitments_count': len(verts_clean) * 4,
                'selective_openings_verified': 1,
                'full_authorized_openings_verified': len(authorized_openings),
                'coarse_window_batches_count': 2,
                'dependency_reports_verified': len(public_bundle['dependency_analyses']),
                'all_independence_proven_false': True,
                'mutations_rejected': mut_res['mutations_rejected'],
            }

            replay = {
                'schema': 'ailee-42e-replay-v1',
                'pinned_sources': {
                    'reused_file_sha256': pins['reused_file_sha256'],
                    'vcp_upstream_commit': pins['vcp_upstream_commit'],
                    'wasm_catalog_42d_sha256': pins['wasm_catalog_42d_sha256'],
                },
                'non_claims': archive['non_claims'],
                'opted_in_count': len(verts_clean),
                'opted_out_count': len(opted_out_slots),
                'vertex_ids': [v['public_event_id'] for v in verts_clean],
                'window_batches': [{'window_id': b['window_id'], 'batch_digest': b['batch_digest'], 'vertex_ids': b['payload_obj']['vertex_ids'], 'outcome_counts': b['payload_obj']['outcome_counts']} for b in [b0, b1]],
                'dependency_verdicts': [{'name': d['name'], 'warning_codes': d['report']['warning_codes'], 'overlap_status': d['report']['overlap_status'], 'independence_proven': d['report']['independence_proven']} for d in public_bundle['dependency_analyses']],
                'mutations_rejected_names': sorted(mut_res['reasons'].keys()),
            }
            return archive, ctx, replay
        finally:
            if exe_proc:
                exe_proc.stop()
            if priv_ts:
                priv_ts.stop()
            if pub_ts:
                pub_ts.stop()
            for wp in wprocs.values():
                wp.stop()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--write-fixtures', action='store_true')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--fresh', action='store_true')
    ap.add_argument('--out-dir', default='')
    args = ap.parse_args()

    mode = 'fresh' if args.fresh else 'fixture'
    archive, ctx, replay = execute(campaign_mode=mode)
    if args.write_fixtures:
        (HERE / 'fixture-context.json').write_bytes(raw_json(ctx))
        (HERE / 'qualification.json').write_bytes(raw_json(archive))
        (HERE / 'independent-replay.json').write_bytes(raw_json(replay))
    elif args.check:
        expected = json.loads((HERE / 'independent-replay.json').read_text())
        if raw_json(replay) != raw_json(expected):
            for k in sorted(set(replay) | set(expected)):
                if replay.get(k) != expected.get(k):
                    sys.stderr.write(f'REPLAY MISMATCH at {k}:\n  got={replay.get(k)}\n  exp={expected.get(k)}\n')
            raise SystemExit(1)

    if args.out_dir:
        od = Path(args.out_dir)
        od.mkdir(parents=True, exist_ok=True)
        (od / 'fixture-context.json').write_bytes(raw_json(ctx))
        (od / 'qualification.json').write_bytes(raw_json(archive))
        (od / 'public-graph.json').write_bytes(raw_json(archive['public_graph_bundle']))
        (od / 'public-context.json').write_bytes(raw_json(ctx['public_context']))
        (od / 'selective-opening.json').write_bytes(raw_json(archive['selective_opening_sample']))
        (od / 'independent-replay.json').write_bytes(raw_json(replay))

    sys.stdout.write(json.dumps({'campaign_mode': mode, 'summary': archive['summary']}, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
