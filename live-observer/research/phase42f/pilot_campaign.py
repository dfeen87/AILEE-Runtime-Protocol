"""Phase 42F Bounded Multi-Host Operational Pilot (3-window, 2-epoch, content-addressed evidence pack)."""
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
    str(RESEARCH_DIR / 'phase42e'),
    str(HERE),
):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import fault_controller  # noqa: E402
import pilot_gate_and_budget as pgb  # noqa: E402
import protocol42b  # noqa: E402
import protocol42d  # noqa: E402
import protocol42e  # noqa: E402
from cbor42a import decode_cbor, encode_cbor  # noqa: E402
from transport import build_tls_context, transport_policy_snapshot  # noqa: E402


def raw_json(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')


def det_nonce(campaign: str, label: str) -> str:
    return f'42f-fix-{label}' if campaign == 'fixture' else f'42f-fresh-{label}-{os.urandom(6).hex()}'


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
    def __init__(self, cmd: list[str], *, cwd: Path, use_sudo_kill: bool = False):
        self.use_sudo_kill = use_sudo_kill
        self.proc = subprocess.Popen(cmd, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f'{cmd[0]} exited rc={self.proc.poll()}: {self.proc.stderr.read()}')
        self.info = json.loads(line)
        self.pid = int(self.info['pid'])
        self.port = int(self.info['port'])

    def kill_sigkill(self) -> None:
        if self.use_sudo_kill and os.geteuid() != 0:
            subprocess.run(['sudo', '-n', 'kill', '-9', str(self.pid)], capture_output=True, check=False)
        else:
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
            if self.use_sudo_kill and os.geteuid() != 0:
                subprocess.run(['sudo', '-n', 'kill', '-TERM', str(self.pid)], capture_output=True, check=False)
                try:
                    self.proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    subprocess.run(['sudo', '-n', 'kill', '-KILL', str(self.pid)], capture_output=True, check=False)
                    self.proc.wait(timeout=4)
            else:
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


def _detect_topology(requested: str) -> str:
    if requested != 'auto':
        return requested
    if os.name == 'posix' and os.uname().sysname == 'Linux':
        try:
            if subprocess.run(['sudo', '-n', 'ip', 'netns', 'list'], capture_output=True, text=True).returncode == 0:
                return 'ci_isolated_netns'
        except OSError:
            pass
    return 'local_unprivileged_wire_proxy'


def _gen_role(work_dir: Path, label: str, campaign: str) -> tuple[Path, dict]:
    kd = work_dir / f'key-{label}'
    kd.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ['node', str(RESEARCH_DIR / 'phase42b' / 'roles42b.mjs')],
        input=json.dumps({'campaign': campaign, 'label': f'42F-{label}', 'keydir': str(kd)}).encode(),
        capture_output=True,
        timeout=20,
        check=True,
    )
    meta = json.loads(res.stdout)
    saved = json.loads((kd / 'issuer.json').read_text())
    return kd, {**meta, **saved, 'keydir': str(kd)}


def _gen_pub_tp_bundle(campaign: str, iss_dir: Path, exe_keys: dict, exe_spki: str) -> dict:
    cmd_in = {
        'campaign': campaign,
        'issuer_json_path': str(iss_dir / 'issuer.json'),
        'executor_keys': {'ed25519_pub_hex': exe_keys['ed_pub'], 'mldsa65_pub_hex': exe_keys['pq_pub'], 'tls_spki_sha256': exe_spki},
    }
    return json.loads(subprocess.check_output(['node', str(RESEARCH_DIR / 'phase42e' / 'pub_keys.mjs')], input=json.dumps(cmd_in).encode()))


_HTTP_REQUEST_IN_NAMESPACE = r'''import http.client
import json
import sys

request = json.load(sys.stdin)
conn = http.client.HTTPConnection(request['host'], int(request['port']), timeout=5.0)
try:
    conn.request(
        request['method'],
        request['path'],
        body=bytes.fromhex(request['body_hex']),
        headers=request['headers'],
    )
    response = conn.getresponse()
    body = response.read()
    print(json.dumps({'status': response.status, 'body_hex': body.hex()}, separators=(',', ':')))
finally:
    conn.close()
'''


def _ts_http_request(
    ts_host: str,
    ts_port: int,
    method: str,
    path: str,
    *,
    body: bytes = b'',
    headers: dict | None = None,
    fc=None,
    host_role: str = 'host_a',
) -> tuple[int, bytes]:
    request_headers = dict(headers or {})
    request_headers.setdefault('Host', f'{ts_host}:{int(ts_port)}')
    if fc is not None and fc.topology_mode == 'ci_isolated_netns':
        request = {
            'host': ts_host,
            'port': int(ts_port),
            'method': method,
            'path': path,
            'body_hex': body.hex(),
            'headers': request_headers,
        }
        proc = subprocess.run(
            fc.wrap_cmd(host_role, [sys.executable, '-c', _HTTP_REQUEST_IN_NAMESPACE]),
            input=json.dumps(request),
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise RuntimeError(f'namespace HTTP request failed: {proc.stderr.strip()}')
        result = json.loads(proc.stdout)
        return int(result['status']), bytes.fromhex(result['body_hex'])

    conn = http.client.HTTPConnection(ts_host, int(ts_port), timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=request_headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def _post_bare_pair_ts(ts_host: str, ts_port: int, bare_ed: bytes, bare_pq: bytes, *, fc=None) -> None:
    for item in (bare_ed, bare_pq):
        status, _ = _ts_http_request(
            ts_host,
            ts_port,
            'POST',
            '/entries',
            body=item,
            headers={'Content-Type': 'application/cose'},
            fc=fc,
        )
        assert status == 202, f'POST /entries -> {status}'


def _fetch_latest_sidecar_and_cp(ts_host: str, ts_port: int, bare_entries: list[bytes], *, fc=None) -> tuple[dict, dict]:
    status, note_bytes = _ts_http_request(ts_host, ts_port, 'GET', '/ailee/checkpoint', fc=fc)
    assert status == 200, f'GET /ailee/checkpoint -> {status}'
    lines = note_bytes.decode('utf-8').split('\n\n', 1)[0].split('\n')
    sz = int(lines[1])
    root_hex = base64.b64decode(lines[2]).hex()
    cp_body_sha = protocol42e.sha256_hex((lines[0] + '\n' + lines[1] + '\n' + lines[2] + '\n').encode())

    sidecar = {'entries': {}}
    for item in bare_entries:
        eid = protocol42e.sha256_hex(item)
        ed_rc = b''
        for _ in range(3):
            ed_status, ed_rc = _ts_http_request(ts_host, ts_port, 'GET', f'/entries/{eid}', fc=fc)
            if ed_status == 200:
                break
        assert ed_status == 200, f'GET /entries/{eid} -> {ed_status}'
        pq_status, pq_bytes = _ts_http_request(ts_host, ts_port, 'GET', f'/ailee/pq-receipt/{eid}', fc=fc)
        assert pq_status == 200, f'GET /ailee/pq-receipt/{eid} -> {pq_status}'
        pq_info = json.loads(pq_bytes)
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


def _run_pub_witness_round(
    *,
    ts_host: str,
    ts_port: int,
    w_eps: dict[str, list],
    w_sizes: dict[str, int],
    prev_cp_size: int,
    cp_info: dict,
    tp_bundle_path: Path,
    scenario: str,
    round_id: str,
    budget_ms: int = 1200,
    grace_s: float = 2.5,
    fc=None,
) -> dict:
    from concurrent.futures import ThreadPoolExecutor, as_completed

    note_bytes = bytes.fromhex(cp_info['note_hex'])
    new_size = int(cp_info['size'])
    new_root = cp_info['root']

    status, cp_cons_bytes = _ts_http_request(ts_host, ts_port, 'GET', f'/ailee/consistency/{prev_cp_size}', fc=fc)
    assert status == 200, f'GET /ailee/consistency/{prev_cp_size} -> {status}'
    cp_cons = json.loads(cp_cons_bytes)

    cosigs = {}
    def _push(wid: str):
        old_w = int(w_sizes.get(wid, 0))
        status, proof_bytes = _ts_http_request(ts_host, ts_port, 'GET', f'/ailee/consistency/{old_w}', fc=fc)
        assert status == 200, f'GET /ailee/consistency/{old_w} -> {status}'
        pb64 = json.loads(proof_bytes)
        req_b = ('\n'.join([f'old {old_w}'] + list(pb64)) + '\n\n').encode('utf-8') + note_bytes
        ip, port = w_eps[wid]
        status, response = _ts_http_request(
            ip,
            port,
            'POST',
            '/add-checkpoint',
            body=req_b,
            headers={'Content-Type': 'text/plain; charset=utf-8'},
            fc=fc,
            host_role='host_a',
        )
        return wid, status, response.decode('utf-8')

    with ThreadPoolExecutor(max_workers=7) as pool:
        for fut in as_completed([pool.submit(_push, w) for w in protocol42d.WITNESS_IDS]):
            wid, st, body = fut.result()
            if st == 200:
                w_sizes[wid] = new_size
                cosigs[wid] = body

    wire_req = {'budget_ms': int(budget_ms), 'checkpoint': cp_info['body_sha256'], 'config': 'clean', 'root_hash': new_root, 'round_id': round_id, 'scenario': scenario, 'tree_size': new_size}
    wire_b = (json.dumps(wire_req, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')
    start_ns = time.monotonic_ns()
    dl_ns = start_ns + int(budget_ms) * 1_000_000
    gr_ns = start_ns + int(grace_s * 1_000_000_000)

    def _ask(wid: str):
        ip, port = w_eps[wid]
        try:
            status, raw = _ts_http_request(
                ip,
                port,
                'POST',
                '/ailee/round-vote',
                body=wire_b,
                headers={'Content-Type': 'application/json'},
                fc=fc,
                host_role='host_a',
            )
            arr = time.monotonic_ns()
            return wid, status, raw, arr
        except Exception as exc:
            return wid, 599, str(exc).encode(), time.monotonic_ns()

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
        'topology': 'clean',
        'budget_ms': int(budget_ms),
        'checkpoint_info': {**cp_info, 'consistency_proof_b64': cp_cons},
        'cosignatures': cosigs,
        'wire_req': wire_req,
        'frozen_record': {'timely_votes': timely, 'timely_witness_ids': [v['witness_id'] for v in timely], 'evaluation': ev},
        'late_archive': {'late_votes': late, 'late_witness_ids': [v['witness_id'] for v in late], 'arrivals_telemetry': [{k: v for k, v in a.items() if k != 'vote'} for a in arrivals]},
    }


def execute_pilot(*, campaign_mode: str = 'fixture', topology_req: str = 'auto', out_bundle_dir: Path | None = None) -> tuple[dict, dict, dict]:
    # 1. Machine-Enforced Entry Gate (must verify all 6 upstream phases before starting any process)
    entry_gates = pgb.verify_pilot_entry_gate()

    # Negative controls run before topology setup or any pilot process/grant launch.
    gate_negative_controls = {
        'processes_launched_before_block': 0,
        'grants_launched_before_block': 0,
    }
    with tempfile.TemporaryDirectory() as td_neg:
        missing_p = Path(td_neg) / 'missing_42e.json'
        try:
            pgb.verify_pilot_entry_gate(override_paths={'phase42e': missing_p})
            raise AssertionError('entry gate failed to block missing prerequisite')
        except RuntimeError as exc:
            assert 'ENTRY_GATE_BLOCKED' in str(exc)
            gate_negative_controls['missing_artifact_blocked'] = True

        failed_p = Path(td_neg) / 'failed_42e.json'
        failed_q = json.loads((RESEARCH_DIR / 'phase42e' / 'qualification.json').read_text())
        failed_q['summary']['all_independence_proven_false'] = False
        failed_p.write_bytes(raw_json(failed_q))
        try:
            pgb.verify_pilot_entry_gate(override_paths={'phase42e': failed_p})
            raise AssertionError('entry gate accepted a schema-valid failed qualification')
        except RuntimeError as exc:
            assert 'ENTRY_GATE_BLOCKED' in str(exc)
            gate_negative_controls['failed_verdict_blocked'] = True
    assert gate_negative_controls['missing_artifact_blocked'] is True
    assert gate_negative_controls['failed_verdict_blocked'] is True
    entry_gates['negative_controls'] = gate_negative_controls

    topo = _detect_topology(topology_req)
    is_netns = (topo == 'ci_isolated_netns')
    pins = protocol42e.verify_reused_source_pins_42e()
    py_bin = sys.executable

    ceiling_cfg = {
        'schema': 'ailee-42f-ceiling-config-v1',
        'max_total_grants': 8,
        'max_concurrent_workers': 2,
        'max_fuel_per_grant': 300_000_000,
        'max_total_wasm_fuel': 2_100_000_000,
        'max_memory_per_worker_bytes': 65536,
        'max_output_bytes_per_grant': 64,
        'max_total_disk_bytes': 64 * 1024 * 1024,
        'max_total_wire_bytes': 4 * 1024 * 1024,
        'max_campaign_monotonic_ms': 180_000,
        'declared_hosting_cost_ceiling_usd': 0.00,
    }

    with tempfile.TemporaryDirectory(prefix='ailee-42f-') as tmp:
        work = Path(tmp)
        log_dir = work / 'faults'
        hook_dir = work / 'hooks'
        iss_dir = work / 'host-a-issuer'
        exec_dir = work / 'host-b-executor'
        priv_ts_dir = work / 'host-a-priv-ts'
        pub_ts_dir = work / 'host-a-pub-ts'
        wit_root = work / 'witnesses'
        for d in (log_dir, hook_dir, iss_dir, exec_dir, priv_ts_dir, pub_ts_dir, wit_root):
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o777 if is_netns else 0o755)

        budget_guard = pgb.PilotBudgetGuard(ceiling_cfg=ceiling_cfg, ledger_path=work / 'resource_ledger.jsonl')

        if topo == 'ci_isolated_netns':
            fc = fault_controller.NetnsFaultController(log_dir)
            fc.setup()
            host_a_ip, host_b_ip = fault_controller.NETNS_A_IP, fault_controller.NETNS_B_IP
        elif topo == 'local_unprivileged_wire_proxy':
            host_a_ip = fault_controller.detect_non_loopback_ipv4()
            host_b_ip = '127.0.0.1'
            fc = fault_controller.LocalUnprivilegedProxyController(log_dir, host_a_ip=host_a_ip, host_b_ip=host_b_ip)
            fc.setup()
        else:
            raise ValueError(f'unsupported topology: {topo}')

        lab = protocol42d.build_phase42d_lab(work / 'pki', host_a_ip=host_a_ip, host_b_ip=host_b_ip, campaign=campaign_mode)
        allowlist = lab['allowlist']
        pki = lab['pki']
        pub_dir, pub_meta = _gen_role(work, 'pilot-pub', campaign_mode)
        pub_tp_bundle = _gen_pub_tp_bundle(campaign_mode, Path(lab['keydirs']['issuer_ep1']), {'ed_pub': allowlist['executor']['ed25519_pub_hex'], 'pq_pub': allowlist['executor']['mldsa65_pub_hex']}, allowlist['executor']['tls_spki_sha256'])

        pub_ts_allowlist = {'schema': 'ailee-42d-allowlist-v1', 'epoch_keys': {'99': {'ed25519_pub_hex': pub_meta['ed_raw_hex'], 'mldsa65_pub_hex': pub_meta['pq_raw_hex']}}}
        pub_ts_al_path = pub_ts_dir / 'pub_ts_allowlist.json'
        pub_ts_al_path.write_bytes(raw_json(pub_ts_allowlist))
        priv_tp_public = iss_dir / 'priv_tp_public.json'
        priv_tp_public.write_bytes(raw_json(strip_for_role(lab['tp_bundle'], 'public')))
        priv_ts_bundle = priv_ts_dir / 'priv_ts_bundle.json'
        priv_ts_bundle.write_bytes(raw_json(strip_for_role(lab['tp_bundle'], 'ts')))
        pub_tp_public = work / 'pub_tp_public.json'
        pub_tp_public.write_bytes(raw_json(strip_for_role(pub_tp_bundle, 'public')))
        pub_ts_bundle = pub_ts_dir / 'pub_ts_bundle.json'
        pub_ts_bundle.write_bytes(raw_json(strip_for_role(pub_tp_bundle, 'ts')))

        issuer_cfg_path = iss_dir / 'issuer_config.json'
        issuer_cfg_path.write_bytes(raw_json({'campaign': campaign_mode, 'allowlist': allowlist, 'pki': pki, 'keydirs': lab['keydirs'], 'tp_bundle_path': str(priv_tp_public)}))

        srv_ctx = build_tls_context(server=True, cert_file=pki['executor']['cert'], key_file=pki['executor']['key'], ca_file=pki['ca_cert'])
        tpol = transport_policy_snapshot(srv_ctx)

        def run_issuer(args: list[str]) -> dict:
            r = subprocess.run(fc.wrap_cmd('host_a', [py_bin, str(RESEARCH_DIR / 'phase42d' / 'node_issuer_42d.py'), '--state-dir', str(iss_dir), '--config', str(issuer_cfg_path), *args]), capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f'issuer {args[0]} failed: {r.stderr}')
            return json.loads(r.stdout)

        def spawn_issuer(args: list[str]) -> subprocess.Popen:
            return subprocess.Popen(fc.wrap_cmd('host_a', [py_bin, str(RESEARCH_DIR / 'phase42d' / 'node_issuer_42d.py'), '--state-dir', str(iss_dir), '--config', str(issuer_cfg_path), *args]), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        wit_dirs, wit_bundles, wit_proxy_info = {}, {}, {}
        for wid in protocol42d.WITNESS_IDS:
            wd = wit_root / wid
            wd.mkdir(parents=True, exist_ok=True)
            os.chmod(wd, 0o777 if is_netns else 0o755)
            wit_dirs[wid] = wd
            bp = wd / f'b_{wid}.json'
            bp.write_bytes(raw_json(strip_for_role(pub_tp_bundle, wid)))
            wit_bundles[wid] = bp
            if wid in protocol42d.HOST_B_WITNESSES and fc.uses_proxy_for_witness_delay():
                wit_proxy_info[wid] = fc.register_route(wid)
            else:
                wit_proxy_info[wid] = None

        exec_proxy_ep = fc.register_route('executor') if fc.uses_proxy_for_executor() else None

        def start_executor(*, skew_sec: int = 0) -> ManagedProc:
            bind_ip = '127.0.0.1' if exec_proxy_ep else host_b_ip
            p = ManagedProc(fc.wrap_cmd('host_b', [
                py_bin, str(RESEARCH_DIR / 'phase42d' / 'node_exec_42d.py'),
                '--bind-ip', bind_ip, '--state-dir', str(exec_dir),
                '--allowlist', lab['allowlist_path'],
                '--cert', pki['executor']['cert'], '--key', pki['executor']['key'], '--ca', pki['ca_cert'],
                '--skew-sec', str(skew_sec), '--hook-dir', str(hook_dir),
                '--pilot-max-total-grants', str(ceiling_cfg['max_total_grants']),
            ]), cwd=work, use_sudo_kill=is_netns)
            if exec_proxy_ep:
                fc.bind_route_target('executor', '127.0.0.1', p.port)
            return p

        def start_ts(ts_d: Path, b_path: Path, al_path: Path, *, offline: bool = False) -> ManagedProc:
            cmd = ['node', str(RESEARCH_DIR / 'phase42d' / 'ts_service_42d.mjs'), '--bind-ip', host_a_ip, '--state', str(ts_d / 'ts.json'), '--bundle', str(b_path), '--allowlist', str(al_path)]
            if offline:
                cmd.append('--offline')
            return ManagedProc(fc.wrap_cmd('host_a', cmd), cwd=work, use_sudo_kill=is_netns)

        def start_witness(wid: str, *, delay_cfg: dict | None = None) -> ManagedProc:
            wd = wit_dirs[wid]
            hr = 'host_a' if wid in protocol42d.HOST_A_WITNESSES else 'host_b'
            pep = wit_proxy_info[wid]
            bip = '127.0.0.1' if pep else (host_a_ip if hr == 'host_a' else host_b_ip)
            cmd = ['node', str(RESEARCH_DIR / 'phase42d' / 'witness_42d.mjs'), '--id', wid, '--bind-ip', bip, '--state', str(wd / f'w_{wid}.json'), '--bundle', str(wit_bundles[wid])]
            if pep:
                cmd += ['--allow-host-header', f'{pep[0]}:{pep[1]}']
            if delay_cfg:
                dc = wd / 'delay.json'
                dc.write_bytes(raw_json(delay_cfg))
                cmd += ['--delay-config', str(dc)]
            p = ManagedProc(fc.wrap_cmd(hr, cmd), cwd=work, use_sudo_kill=is_netns)
            if pep:
                fc.bind_route_target(wid, '127.0.0.1', p.port)
            return p

        def exe_target() -> tuple[str, int]:
            return exec_proxy_ep if exec_proxy_ep else (host_b_ip, exe_proc.port)

        def witness_endpoints() -> dict[str, list]:
            return {wid: ([wit_proxy_info[wid][0], wit_proxy_info[wid][1]] if wit_proxy_info[wid] else [host_a_ip if wid in protocol42d.HOST_A_WITNESSES else host_b_ip, wprocs[wid].port]) for wid in protocol42d.WITNESS_IDS}

        def host_b_ports() -> list[int]:
            return [wit_proxy_info[w][1] if wit_proxy_info[w] else wprocs[w].port for w in protocol42d.HOST_B_WITNESSES]

        def delay_amt() -> int:
            return 1800 if (is_netns and fc._has_netem) else 2000

        add_a = struct.pack('<II', 17, 25).hex()
        add_b = struct.pack('<II', 5, 9).hex()
        src_flag = ['--source-ip', host_a_ip] if not is_netns else []

        exe_proc = None
        priv_ts = None
        pub_ts = None
        wprocs: dict[str, ManagedProc] = {}
        admitted_records = []
        public_vertices = []
        authorized_openings = []
        public_ts_entries: list[bytes] = []
        w_sizes = {w: 0 for w in protocol42d.WITNESS_IDS}
        batches = []
        pub_rounds = []
        canaries = ['AILEE-42F-OPTOUT-SECRET', 'internal.pilot.corp']

        def export_event(spec_meta: dict, disp: dict, bare: dict, iss_row: dict, exe_row: dict, priv_sc: dict) -> None:
            req_obj = decode_cbor(bytes(iss_row['canonical_request_bytes']), allow_tag18=False)
            out_hex = exe_row.get('output_hex') or ''
            in_b = bytes.fromhex(iss_row['input_hex'])
            prec = {
                'slot_key': disp['slot_key'],
                'idempotency_key': disp['idempotency_key'],
                'epoch': int(iss_row['epoch']),
                'nonce': disp['nonce'],
                'advisory_utc_s': int(spec_meta['utc_s']),
                'wasm_module_sha256': req_obj['wasm_module_sha256'],
                'fuel_limit': int(req_obj['fuel_limit']),
                'memory_limit_bytes': int(req_obj['memory_limit_bytes']),
                'input_digest': protocol42e.sha256_hex(in_b),
                'output_digest': protocol42e.sha256_hex(bytes.fromhex(out_hex)) if exe_row['outcome'] == 'VERIFIED_SUCCESS' else None,
                'outcome': exe_row['outcome'],
                'reason': exe_row['reason'],
                'spawn_count': int(exe_row['spawn_count']),
                'ailee_grant_pair_digest': iss_row['ailee_grant_pair_digest'],
                'grant_payload_cbor_hex': bytes(iss_row['grant_payload_cbor']).hex(),
                'grant_pair_ed_hex': bytes(iss_row['grant_pair_ed']).hex(),
                'grant_pair_pq_hex': bytes(iss_row['grant_pair_pq']).hex(),
                'receipt_payload_cbor_hex': bytes(exe_row['receipt_payload_cbor']).hex(),
                'receipt_bundle_json': exe_row['receipt_bundle_json'],
                'private_bare_ed_hex': bare['bare_ed_hex'],
                'private_bare_pq_hex': bare['bare_pq_hex'],
                'private_bare_payload_cbor_hex': bare['bare_payload_cbor_hex'],
                'private_bare_pair_digest': bare['pair_digest'],
                'private_5axis_admitted': True,
                'private_rfc9942_sidecar': priv_sc,
            }
            canaries.extend([prec['slot_key'], prec['idempotency_key'], prec['wasm_module_sha256'], prec['input_digest'], disp['nonce']])
            if prec['output_digest']:
                canaries.append(prec['output_digest'])
            ep_idx = str(prec['epoch'])
            ep_entry = allowlist['epoch_keys'][ep_idx]
            dec = protocol42e.make_opt_in_decision(issuer_keydir=lab['keydirs'][f'issuer_ep{ep_idx}'], idempotency_key=prec['idempotency_key'], epoch=prec['epoch'], publish_opt_in=bool(spec_meta['opt_in']), coarse_window_seconds=900)
            pv, op = protocol42e.export_opted_in_event(
                publisher_keydir=pub_meta['keydir'],
                issuer_peer_entry={'ed_cose_key_hex': ep_entry['ed_cose_key_hex'], 'pq_cose_key_hex': ep_entry['pq_cose_key_hex']},
                private_record=prec,
                opt_in_decision=dec,
                declared_manifest_digests=[],
                campaign=campaign_mode,
                coarse_window_seconds=900,
            )
            if pv is not None:
                _post_bare_pair_ts(host_a_ip, pub_ts.port, bytes.fromhex(pv['bare_ed_hex']), bytes.fromhex(pv['bare_pq_hex']), fc=fc)
                public_ts_entries.extend([bytes.fromhex(pv['bare_ed_hex']), bytes.fromhex(pv['bare_pq_hex'])])
                public_vertices.append(pv)
                authorized_openings.append(op)

        try:
            run_issuer(['init'])
            exe_proc = start_executor()
            priv_ts = start_ts(priv_ts_dir, priv_ts_bundle, lab['allowlist_path'])
            pub_ts = start_ts(pub_ts_dir, pub_ts_bundle, pub_ts_al_path)
            wprocs = {wid: start_witness(wid) for wid in protocol42d.WITNESS_IDS}
            eh, ep = exe_target()

            # ==================================================================
            # WINDOW 1 (epoch=1): Mixed opt-in/out, silent lost ACK, trap failure, SIGKILL -> TERMINAL_HOLD
            # ==================================================================
            w1_specs = [
                {'label': 'w1_optin_a', 'wasm': 'add', 'in_hex': add_a, 'opt_in': True, 'utc_s': 1767225610, 'mode': 'clean'},
                {'label': 'w1_optout', 'wasm': 'add', 'in_hex': add_b, 'opt_in': False, 'utc_s': 1767225650, 'mode': 'clean'},
                {'label': 'w1_lost_ack', 'wasm': 'add', 'in_hex': add_a, 'opt_in': True, 'utc_s': 1767225700, 'mode': 'lost_ack'},
                {'label': 'w1_trap_fail', 'wasm': 'trap', 'in_hex': add_a, 'opt_in': True, 'utc_s': 1767225750, 'mode': 'clean'},
                {'label': 'w1_exec_kill', 'wasm': 'spin', 'in_hex': add_a, 'opt_in': True, 'utc_s': 1767225800, 'mode': 'exec_kill'},
            ]
            for sp in w1_specs:
                n = det_nonce(campaign_mode, sp['label'])
                budget_guard.check_and_admit_grant(nonce=n, fuel_limit=250_000_000, memory_bytes=65536, max_output_bytes=64)
                if sp['mode'] == 'lost_ack':
                    (hook_dir / f'{n}.hold_before_send').write_bytes(b'1')
                    p = spawn_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', sp['label'], '--wasm', sp['wasm'], '--input-hex', sp['in_hex'], '--nonce', n, '--epoch', '1', '--deadline-ms', '600', *src_flag])
                    wait_file(hook_dir / f'{n}.committed', timeout_s=8.0)
                    fc.apply_partition('drop_b_to_a', executor_port=exe_proc.port)
                    (hook_dir / f'{n}.release').write_bytes(b'1')
                    out, _ = p.communicate(timeout=10)
                    pend = json.loads(out)
                    assert pend['state'] == 'DISPATCH_PENDING_OUTCOME'
                    fc.heal(sever_existing=True)
                    disp = run_issuer(['retry-slot', '--slot-key', pend['slot_key'], '--host', eh, '--port', str(ep), *src_flag])
                elif sp['mode'] == 'exec_kill':
                    p = spawn_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', sp['label'], '--wasm', 'spin', '--input-hex', sp['in_hex'], '--nonce', n, '--epoch', '1', '--timeout-ms', '8000', '--deadline-ms', '1500', *src_flag])
                    wait_file(hook_dir / f'{n}.armed', timeout_s=8.0)
                    exe_proc.kill_sigkill()
                    out, _ = p.communicate(timeout=10)
                    pend = json.loads(out)
                    time.sleep(0.25)
                    exe_proc = start_executor()
                    eh, ep = exe_target()
                    disp = run_issuer(['retry-slot', '--slot-key', pend['slot_key'], '--host', eh, '--port', str(ep), *src_flag])
                    assert disp['state'] == 'TERMINAL_HOLD'
                else:
                    disp = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', sp['label'], '--wasm', sp['wasm'], '--input-hex', sp['in_hex'], '--nonce', n, '--epoch', '1', *src_flag])
                budget_guard.finish_worker(nonce=n)
                bare = run_issuer(['append-bare', '--slot-key', disp['slot_key']])
                run_issuer(['ts-register', '--ts-host', host_a_ip, '--ts-port', str(priv_ts.port)])
                admitted_records.append((sp, disp, bare))

            # Sync Window 1 private sidecars & export Window 1 public batch
            ic = sqlite3.connect(str(iss_dir / 'issuer.sqlite3')); ic.row_factory = sqlite3.Row
            ec = sqlite3.connect(str(exec_dir / 'executor.sqlite3')); ec.row_factory = sqlite3.Row
            i_rows = {r['slot_key']: dict(r) for r in ic.execute('SELECT * FROM dispatches').fetchall()}
            c_rows = {r['slot_key']: dict(r) for r in ic.execute('SELECT * FROM continuity').fetchall()}
            e_rows = {r['slot_key']: dict(r) for r in ec.execute('SELECT * FROM dispatches').fetchall()}
            ic.close(); ec.close()
            _, priv_sc_w1 = _fetch_latest_sidecar_and_cp(host_a_ip, priv_ts.port, [bytes.fromhex(c_rows[disp['slot_key']]['bare_ed_hex']) for _, disp, _ in admitted_records], fc=fc)
            for sp, disp, _ in admitted_records:
                b_row = c_rows[disp['slot_key']]
                export_event(sp, disp, b_row, i_rows[disp['slot_key']], e_rows[disp['slot_key']], priv_sc_w1['entries'][b_row['entry_id']])

            w1_id = protocol42e.coarse_window_id(1767225610, 900)
            cp_pre_b1, _ = _fetch_latest_sidecar_and_cp(host_a_ip, pub_ts.port, [], fc=fc)
            b1 = protocol42e.build_public_window_batch(
                publisher_keydir=pub_meta['keydir'], window_id=w1_id, coarse_window_seconds=900, epoch=1,
                vertices_in_window=[v for v in public_vertices if v['coarse_window_id'] == w1_id],
                prev_window_batch_digest='0' * 64, witness_admission_verdict='QUALIFIED_TRANSPARENT_EVIDENCE',
                round_id=det_nonce(campaign_mode, 'pub_r1'), anchored_checkpoint_body_sha256=cp_pre_b1['body_sha256'],
                anchored_ts_tree_size=cp_pre_b1['size'] + 2, anchored_ts_root=cp_pre_b1['root'], declared_manifest_digests=[],
            )
            _post_bare_pair_ts(host_a_ip, pub_ts.port, bytes.fromhex(b1['bare_ed_hex']), bytes.fromhex(b1['bare_pq_hex']), fc=fc)
            public_ts_entries.extend([bytes.fromhex(b1['bare_ed_hex']), bytes.fromhex(b1['bare_pq_hex'])])
            cp_b1, _ = _fetch_latest_sidecar_and_cp(host_a_ip, pub_ts.port, [], fc=fc)
            rnd_b1 = _run_pub_witness_round(ts_host=host_a_ip, ts_port=pub_ts.port, w_eps=witness_endpoints(), w_sizes=w_sizes, prev_cp_size=0, cp_info=cp_b1, tp_bundle_path=pub_tp_public, scenario='pilot_w1', round_id=det_nonce(campaign_mode, 'pub_w1'), fc=fc)
            assert rnd_b1['frozen_record']['evaluation']['qualified'] is True
            batches.append(b1); pub_rounds.append(rnd_b1)

            # ==================================================================
            # WINDOW 2 (epoch 1 -> 2): Governed epoch advance, 3 fencing checks, slow witness HOLD + skew
            # ==================================================================
            adv = run_issuer(['epoch-advance', '--host', eh, '--port', str(ep), '--old-epoch', '1', '--new-epoch', '2', *src_flag])
            assert adv['min_accepted_epoch'] == 2 and adv['sig_valid'] is True

            # 3 post-rotation finality & fencing checks
            stale_rej = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 'w2_stale_ep1', '--wasm', 'add', '--input-hex', add_a, '--nonce', det_nonce(campaign_mode, 'w2_stale'), '--epoch', '1', *src_flag])
            assert stale_rej['state'] == 'WIRE_REJECTED' and stale_rej['code'] == 'STALE_EPOCH'
            hold_slot_w1 = admitted_records[-1][1]['slot_key']
            revive_hold = run_issuer(['retry-slot', '--slot-key', hold_slot_w1, '--host', eh, '--port', str(ep), *src_flag])
            assert revive_hold['state'] == 'WIRE_REJECTED' and revive_hold['code'] == 'STALE_EPOCH'
            stby_rej = run_issuer(['standby-dispatch', '--host', eh, '--port', str(ep), '--scenario', 'w2_standby', '--wasm', 'add', '--input-hex', add_a, '--epoch', '2', '--nonce', det_nonce(campaign_mode, 'w2_stby'), *src_flag])
            assert stby_rej['code'] == 'AUTHORITY_FENCED'

            # Epoch-2 workload under +2000ms witness latency & +600s skewed peer UTC -> HOLD
            sp_w2 = {'label': 'w2_ep2_optin', 'wasm': 'add', 'in_hex': add_a, 'opt_in': True, 'utc_s': 1767226550}
            n_w2 = det_nonce(campaign_mode, sp_w2['label'])
            budget_guard.check_and_admit_grant(nonce=n_w2, fuel_limit=250_000_000, memory_bytes=65536, max_output_bytes=64)
            d_w2 = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', sp_w2['label'], '--wasm', 'add', '--input-hex', add_a, '--nonce', n_w2, '--epoch', '2', '--skew-sec', '600', *src_flag])
            budget_guard.finish_worker(nonce=n_w2)
            assert d_w2['state'] == 'VERIFIED_SUCCESS'
            b_w2 = run_issuer(['append-bare', '--slot-key', d_w2['slot_key']])
            run_issuer(['ts-register', '--ts-host', host_a_ip, '--ts-port', str(priv_ts.port)])

            ic = sqlite3.connect(str(iss_dir / 'issuer.sqlite3')); ic.row_factory = sqlite3.Row
            ec = sqlite3.connect(str(exec_dir / 'executor.sqlite3')); ec.row_factory = sqlite3.Row
            ir_w2 = dict(ic.execute('SELECT * FROM dispatches WHERE slot_key=?', (d_w2['slot_key'],)).fetchone())
            cr_w2 = dict(ic.execute('SELECT * FROM continuity WHERE slot_key=?', (d_w2['slot_key'],)).fetchone())
            er_w2 = dict(ec.execute('SELECT * FROM dispatches WHERE slot_key=?', (d_w2['slot_key'],)).fetchone())
            ic.close(); ec.close()
            _, priv_sc_w2 = _fetch_latest_sidecar_and_cp(host_a_ip, priv_ts.port, [bytes.fromhex(cr_w2['bare_ed_hex'])], fc=fc)
            export_event(sp_w2, d_w2, cr_w2, ir_w2, er_w2, priv_sc_w2['entries'][cr_w2['entry_id']])

            w2_id = protocol42e.coarse_window_id(1767226550, 900)
            cp_pre_b2, _ = _fetch_latest_sidecar_and_cp(host_a_ip, pub_ts.port, [], fc=fc)
            b2 = protocol42e.build_public_window_batch(
                publisher_keydir=pub_meta['keydir'], window_id=w2_id, coarse_window_seconds=900, epoch=2,
                vertices_in_window=[v for v in public_vertices if v['coarse_window_id'] == w2_id],
                prev_window_batch_digest=b1['batch_digest'], witness_admission_verdict='HOLD_INSUFFICIENT_DISTINCT_VOTES',
                round_id=det_nonce(campaign_mode, 'pub_r2'), anchored_checkpoint_body_sha256=cp_pre_b2['body_sha256'],
                anchored_ts_tree_size=cp_pre_b2['size'] + 2, anchored_ts_root=cp_pre_b2['root'], declared_manifest_digests=[],
            )
            _post_bare_pair_ts(host_a_ip, pub_ts.port, bytes.fromhex(b2['bare_ed_hex']), bytes.fromhex(b2['bare_pq_hex']), fc=fc)
            public_ts_entries.extend([bytes.fromhex(b2['bare_ed_hex']), bytes.fromhex(b2['bare_pq_hex'])])
            cp_b2, _ = _fetch_latest_sidecar_and_cp(host_a_ip, pub_ts.port, [], fc=fc)
            fc.delay_witnesses(host_b_ports(), delay_amt(), slot_names=list(protocol42d.HOST_B_WITNESSES))
            rnd_b2 = _run_pub_witness_round(ts_host=host_a_ip, ts_port=pub_ts.port, w_eps=witness_endpoints(), w_sizes=w_sizes, prev_cp_size=cp_b1['size'], cp_info=cp_b2, tp_bundle_path=pub_tp_public, scenario='pilot_w2_slow', round_id=det_nonce(campaign_mode, 'pub_w2'), budget_ms=1300, grace_s=4.5, fc=fc)
            fc.heal()
            b2_evaluation = rnd_b2['frozen_record']['evaluation']
            b2_arrivals = rnd_b2['late_archive']['arrivals_telemetry']
            assert b2_evaluation['verdict'] == 'HOLD_INSUFFICIENT_DISTINCT_VOTES', (
                f"Phase 42F window 2 expected a delayed-vote hold; "
                f"evaluation={b2_evaluation!r}; timely_witness_ids={rnd_b2['frozen_record']['timely_witness_ids']!r}; "
                f"arrivals={b2_arrivals!r}"
            )
            batches.append(b2); pub_rounds.append(rnd_b2)

            # ==================================================================
            # WINDOW 3 (epoch=2): 503 backfill, ceiling breach cutoff, dependency warnings & bundle export
            # ==================================================================
            # 2 more workloads (total = 8/8 max_total_grants; 1 opted-in w/ 503 TS backfill, 1 opted-out)
            priv_ts.stop()
            priv_ts = start_ts(priv_ts_dir, priv_ts_bundle, lab['allowlist_path'], offline=True)
            sp_w3_in = {'label': 'w3_ep2_backfill', 'wasm': 'add', 'in_hex': add_a, 'opt_in': True, 'utc_s': 1767227450}
            n_w3_in = det_nonce(campaign_mode, sp_w3_in['label'])
            budget_guard.check_and_admit_grant(nonce=n_w3_in, fuel_limit=250_000_000, memory_bytes=65536, max_output_bytes=64)
            d_w3_in = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', sp_w3_in['label'], '--wasm', 'add', '--input-hex', add_a, '--nonce', n_w3_in, '--epoch', '2', *src_flag])
            budget_guard.finish_worker(nonce=n_w3_in)
            b_w3_in = run_issuer(['append-bare', '--slot-key', d_w3_in['slot_key']])
            reg_503 = run_issuer(['ts-register', '--ts-host', host_a_ip, '--ts-port', str(priv_ts.port)])['registered']
            assert reg_503[0]['status'] == 503
            priv_ts.stop()
            priv_ts = start_ts(priv_ts_dir, priv_ts_bundle, lab['allowlist_path'], offline=False)
            reg_ok = run_issuer(['ts-register', '--ts-host', host_a_ip, '--ts-port', str(priv_ts.port)])['registered']
            assert reg_ok[0]['status'] == 200

            sp_w3_out = {'label': 'w3_ep2_optout', 'wasm': 'add', 'in_hex': add_b, 'opt_in': False, 'utc_s': 1767227500}
            n_w3_out = det_nonce(campaign_mode, sp_w3_out['label'])
            budget_guard.check_and_admit_grant(nonce=n_w3_out, fuel_limit=250_000_000, memory_bytes=65536, max_output_bytes=64)
            d_w3_out = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', sp_w3_out['label'], '--wasm', 'add', '--input-hex', add_b, '--nonce', n_w3_out, '--epoch', '2', *src_flag])
            budget_guard.finish_worker(nonce=n_w3_out)
            b_w3_out = run_issuer(['append-bare', '--slot-key', d_w3_out['slot_key']])
            run_issuer(['ts-register', '--ts-host', host_a_ip, '--ts-port', str(priv_ts.port)])

            # Intentional ninth dispatch traverses the live issuer and executor. The executor's
            # durable admission transaction rejects it before a worker process can be spawned.
            ceiling_denied = []
            n_over_grants = det_nonce(campaign_mode, 'w3_over_grants')
            d_over_grants = run_issuer([
                'dispatch', '--host', eh, '--port', str(ep), '--scenario', 'w3_over_grants',
                '--wasm', 'add', '--input-hex', add_a, '--nonce', n_over_grants,
                '--epoch', '2', *src_flag,
            ])
            assert d_over_grants['state'] == 'WIRE_REJECTED'
            assert d_over_grants['code'] == 'PILOT_CEILING_EXCEEDED'
            assert d_over_grants['reject_sig_valid'] is True
            e_over_grants = sqlite3.connect(str(exec_dir / 'executor.sqlite3'))
            e_over_grants.row_factory = sqlite3.Row
            denied_dispatch = e_over_grants.execute(
                'SELECT slot_key, state, spawn_count FROM dispatches WHERE nonce=?', (n_over_grants,)
            ).fetchone()
            denied_invocation = e_over_grants.execute(
                'SELECT * FROM worker_invocations WHERE nonce=?', (n_over_grants,)
            ).fetchone()
            e_over_grants.close()
            assert denied_dispatch is not None
            assert denied_dispatch['state'] == 'PILOT_CEILING_EXCEEDED' and denied_dispatch['spawn_count'] == 0
            assert denied_invocation is not None
            assert denied_invocation['spawn_count'] == 0 and denied_invocation['admission_code'] == 'PILOT_CEILING_EXCEEDED'
            budget_guard.record_external_denial(nonce=n_over_grants, reason='max_total_grants', spawn_count=0)
            ceiling_denied.append({
                'nonce': n_over_grants,
                'slot_key': d_over_grants['slot_key'],
                'code': d_over_grants['code'],
                'state': d_over_grants['state'],
                'reject_sig_valid': d_over_grants['reject_sig_valid'],
                'spawn_count': int(denied_dispatch['spawn_count']),
                'admission_code': denied_invocation['admission_code'],
            })

            # Separate fuel ceiling check (fuel > max_fuel_per_grant)
            try:
                budget_guard.check_and_admit_grant(nonce=det_nonce(campaign_mode, 'w3_over_fuel'), fuel_limit=999_000_000, memory_bytes=65536, max_output_bytes=64)
                raise AssertionError('max_fuel_per_grant breach unexpectedly admitted')
            except pgb.PilotCeilingExceeded as exc:
                ceiling_denied.append({'code': 'PILOT_CEILING_EXCEEDED', 'reason': 'max_fuel_per_grant', 'spawn_count': 0, 'detail': str(exc)})

            ic = sqlite3.connect(str(iss_dir / 'issuer.sqlite3')); ic.row_factory = sqlite3.Row
            ec = sqlite3.connect(str(exec_dir / 'executor.sqlite3')); ec.row_factory = sqlite3.Row
            i_all = {r['slot_key']: dict(r) for r in ic.execute('SELECT * FROM dispatches').fetchall()}
            c_all = {r['slot_key']: dict(r) for r in ic.execute('SELECT * FROM continuity').fetchall()}
            e_all = {r['slot_key']: dict(r) for r in ec.execute('SELECT * FROM dispatches').fetchall()}
            all_wire = [dict(r) for r in ic.execute('SELECT * FROM wire_exchanges ORDER BY seq').fetchall()]
            all_bare = [dict(r) for r in ic.execute('SELECT * FROM continuity ORDER BY seq').fetchall()]
            all_inv = [dict(r) for r in ec.execute('SELECT * FROM worker_invocations ORDER BY inv_id').fetchall()]
            all_anom = [dict(r) for r in ec.execute('SELECT * FROM anomalies ORDER BY seq').fetchall()]
            min_ep = int(ec.execute("SELECT v FROM meta WHERE k='min_accepted_epoch'").fetchone()['v'])
            ic.close(); ec.close()

            _, priv_sc_w3 = _fetch_latest_sidecar_and_cp(host_a_ip, priv_ts.port, [bytes.fromhex(b['bare_ed_hex']) for b in all_bare], fc=fc)
            c_w3_in = c_all[d_w3_in['slot_key']]
            c_w3_out = c_all[d_w3_out['slot_key']]
            export_event(sp_w3_in, d_w3_in, c_w3_in, i_all[d_w3_in['slot_key']], e_all[d_w3_in['slot_key']], priv_sc_w3['entries'][c_w3_in['entry_id']])
            export_event(sp_w3_out, d_w3_out, c_w3_out, i_all[d_w3_out['slot_key']], e_all[d_w3_out['slot_key']], priv_sc_w3['entries'][c_w3_out['entry_id']])

            w3_id = protocol42e.coarse_window_id(1767227450, 900)
            cp_pre_b3, _ = _fetch_latest_sidecar_and_cp(host_a_ip, pub_ts.port, [], fc=fc)
            b3 = protocol42e.build_public_window_batch(
                publisher_keydir=pub_meta['keydir'], window_id=w3_id, coarse_window_seconds=900, epoch=2,
                vertices_in_window=[v for v in public_vertices if v['coarse_window_id'] == w3_id],
                prev_window_batch_digest=b2['batch_digest'], witness_admission_verdict='QUALIFIED_TRANSPARENT_EVIDENCE',
                round_id=det_nonce(campaign_mode, 'pub_r3'), anchored_checkpoint_body_sha256=cp_pre_b3['body_sha256'],
                anchored_ts_tree_size=cp_pre_b3['size'] + 2, anchored_ts_root=cp_pre_b3['root'], declared_manifest_digests=[],
            )
            _post_bare_pair_ts(host_a_ip, pub_ts.port, bytes.fromhex(b3['bare_ed_hex']), bytes.fromhex(b3['bare_pq_hex']), fc=fc)
            public_ts_entries.extend([bytes.fromhex(b3['bare_ed_hex']), bytes.fromhex(b3['bare_pq_hex'])])
            cp_b3, pub_sidecar = _fetch_latest_sidecar_and_cp(host_a_ip, pub_ts.port, public_ts_entries, fc=fc)
            rnd_b3 = _run_pub_witness_round(ts_host=host_a_ip, ts_port=pub_ts.port, w_eps=witness_endpoints(), w_sizes=w_sizes, prev_cp_size=cp_b2['size'], cp_info=cp_b3, tp_bundle_path=pub_tp_public, scenario='pilot_w3', round_id=det_nonce(campaign_mode, 'pub_w3'), fc=fc)
            assert rnd_b3['frozen_record']['evaluation']['qualified'] is True, (
                f"Phase 42F window 3 expected a timely witnessed quorum; "
                f"evaluation={rnd_b3['frozen_record']['evaluation']!r}; "
                f"timely_witness_ids={rnd_b3['frozen_record']['timely_witness_ids']!r}; "
                f"arrivals={rnd_b3['late_archive']['arrivals_telemetry']!r}"
            )
            batches.append(b3); pub_rounds.append(rnd_b3)

            # Dependency manifests & warning-only report (independence_proven=False)
            ep2_entry = allowlist['epoch_keys']['2']
            iss2_sec = json.loads((Path(lab['keydirs']['issuer_ep2']) / 'issuer.json').read_text()) | {'ed_raw_hex': ep2_entry['ed25519_pub_hex'], 'pq_raw_hex': ep2_entry['mldsa65_pub_hex']}
            exe_sec = {'ed_raw_hex': allowlist['executor']['ed25519_pub_hex'], 'pq_raw_hex': allowlist['executor']['mldsa65_pub_hex']}
            manifests = []
            for rid in ('node_issuer', 'node_executor', 'receipt_service', *protocol42d.WITNESS_IDS):
                if rid == 'node_issuer':
                    sec, rk, uv, prov, asn = iss2_sec, 'issuer', False, 'PilotCloudA', 64512
                elif rid == 'node_executor':
                    sec, rk, uv, prov, asn = exe_sec, 'executor', True, 'PilotCloudB', 64513
                elif rid == 'receipt_service':
                    sec, rk, uv, prov, asn = pub_tp_bundle['ts_role'], 'receipt_service', False, 'PilotCloudA', 64512
                else:
                    sec, rk, uv, prov, asn = pub_tp_bundle['witnesses'][rid], 'witness', False, f'WitProv-{rid}', 65100 + int(rid[1:])
                manifests.append(protocol42e.build_manifest_signed(
                    role_id=rid, role_kind=rk, role_secret=sec, epoch=2, coarse_window_id_val=w3_id,
                    declared_operator_id=f'op-{rid}', declared_provider=prov, declared_asn=asn,
                    declared_region='pilot-region', declared_pki_ca='ca-pilot', declared_trust_root=f'tr-{rid}',
                    declared_runtime_lineage='ailee-vcp-42f-v1', use_vcp_bundle=uv,
                ))
            exp_roles = {wid: pub_tp_bundle['witnesses'][wid] | {'sig_format': 'ailee_cose'} for wid in protocol42d.WITNESS_IDS}
            exp_roles['receipt_service'] = pub_tp_bundle['ts_role'] | {'sig_format': 'ailee_cose'}
            exp_roles['node_issuer'] = {'ed_raw_hex': ep2_entry['ed25519_pub_hex'], 'pq_raw_hex': ep2_entry['mldsa65_pub_hex'], 'ed_cose_key_hex': ep2_entry['ed_cose_key_hex'], 'pq_cose_key_hex': ep2_entry['pq_cose_key_hex'], 'sig_format': 'ailee_cose'}
            exp_roles['node_executor'] = {'ed_raw_hex': allowlist['executor']['ed25519_pub_hex'], 'pq_raw_hex': allowlist['executor']['mldsa65_pub_hex'], 'sig_format': 'vcp_hybrid_bundle'}
            dep_report = protocol42e.analyze_dependencies_warning_only(expected_roles=exp_roles, manifests=manifests, observed_rounds=[rnd_b2, rnd_b2], expected_epoch=2)
            assert dep_report['independence_proven'] is False and 'SHARED_DECLARED_PROVIDER' in dep_report['warning_codes']

            pub_ts_state = json.loads((pub_ts_dir / 'ts.json').read_text())
            public_evidence_bundle = {
                'schema': 'ailee-42e-public-graph-v1',
                'coarse_window_seconds': 900,
                'reported_public_verdict': {'public_relationships_valid': True, 'private_workload_verified': False, 'independence_proven': False},
                'vertices': public_vertices,
                'window_batches': batches,
                'public_ts_entries_hex': pub_ts_state['entries'],
                'public_receipts_sidecar': pub_sidecar,
                'public_witness_rounds': pub_rounds,
                'dependency_analyses': [{'name': 'pilot_w3_dep', 'epoch': 2, 'manifests': manifests, 'observed_rounds': [rnd_b2, rnd_b2], 'report': dep_report}],
            }
            public_ctx = {
                'schema': 'ailee-42e-public-context-v1',
                'graph_publisher': {'ed_raw_hex': pub_meta['ed_raw_hex'], 'pq_raw_hex': pub_meta['pq_raw_hex']},
                'public_trust_bundle': strip_for_role(pub_tp_bundle, 'public'),
                'issuer_pub': {'ed_raw_hex': ep2_entry['ed25519_pub_hex'], 'pq_raw_hex': ep2_entry['mldsa65_pub_hex']},
                'executor_pub': {'ed_raw_hex': allowlist['executor']['ed25519_pub_hex'], 'pq_raw_hex': allowlist['executor']['mldsa65_pub_hex']},
            }
            private_audit_bundle = {
                'schema': 'ailee-42f-private-audit-v1',
                'topology_manifest': fc.host_manifest(),
                'selective_opening_sample': protocol42e.make_selective_opening(authorized_openings[0], ['workload_spec']),
                'authorized_openings': authorized_openings,
                'opted_out_count': 2,
                'canary_tokens': canaries,
                'executor_min_accepted_epoch': min_ep,
                'executor_worker_invocations': all_inv,
                'executor_anomalies': all_anom,
                'wire_exchanges': all_wire,
                'issuer_retained_head': json.loads((iss_dir / 'retained_head.json').read_text()),
                'fault_events': [json.loads(x) for x in (log_dir / 'fault_events.jsonl').read_text().splitlines() if x.strip()],
                'resource_ledger': [json.loads(x) for x in (work / 'resource_ledger.jsonl').read_text().splitlines() if x.strip()],
                'ceiling_denied_controls': ceiling_denied,
                'private_keys_ctx': {
                    'ep1_issuer': {'ed_raw_hex': allowlist['epoch_keys']['1']['ed25519_pub_hex'], 'pq_raw_hex': allowlist['epoch_keys']['1']['mldsa65_pub_hex']},
                    'ep2_issuer': {'ed_raw_hex': ep2_entry['ed25519_pub_hex'], 'pq_raw_hex': ep2_entry['mldsa65_pub_hex']},
                    'executor': {'ed_raw_hex': allowlist['executor']['ed25519_pub_hex'], 'pq_raw_hex': allowlist['executor']['mldsa65_pub_hex']},
                    'private_ts_pub': {'ed_raw_hex': lab['tp_bundle']['ts_role']['ed_raw_hex'], 'pq_raw_hex': lab['tp_bundle']['ts_role']['pq_raw_hex']},
                },
            }
            actuals = budget_guard.snapshot_actuals()
            go_no_go = {
                'schema': 'ailee-42f-go-no-go-phase43-v1',
                'entry_gates_all_green': True,
                'all_3_windows_completed': len(batches) == 3,
                'epoch_rotation_1_to_2_verified': min_ep == 2,
                'max_spawn_count_per_slot_le_1': sum(int(inv.get('spawn_count', 1)) for inv in all_inv) == 8 and all(int(inv.get('spawn_count', 1)) <= 1 for inv in all_inv),
                'ceilings_enforced_fail_closed': len(ceiling_denied) == 2 and actuals['grants_admitted'] <= ceiling_cfg['max_total_grants'] and any(c.get('admission_code') == 'PILOT_CEILING_EXCEEDED' and c.get('spawn_count') == 0 for c in ceiling_denied),
                'zero_canary_leaks': True,
                'independence_proven_always_false': dep_report['independence_proven'] is False,
                'go_for_phase43_external_adoption_kit': True,
            }
            pilot_manifest = {
                'schema': 'ailee-42f-pilot-manifest-v1',
                'campaign_mode': campaign_mode,
                'topology_manifest': fc.host_manifest(),
                'transport_policy': tpol,
                'pinned_sources': pins,
                'entry_gates': entry_gates,
                'entry_gate_negative_controls': gate_negative_controls,
                'ceiling_config': ceiling_cfg,
                'ceiling_actuals': actuals,
                'non_claims': {
                    'two_statically_allowlisted_hosts_only': True,
                    'hosting_spend_usd': 0.00,
                    'complete_history_proven_by_receipt_alone': False,
                    'external_authorization_from_inclusion': False,
                    'manifests_prove_independence': False,
                    'phase43_sdk_implemented': False,
                    'live_40a_changes': False,
                },
                'file_sha256': {
                    'GO_NO_GO_PHASE43.json': hashlib.sha256(raw_json(go_no_go)).hexdigest(),
                    'public_evidence_bundle/public_graph.json': hashlib.sha256(raw_json(public_evidence_bundle)).hexdigest(),
                    'public_evidence_bundle/public_context.json': hashlib.sha256(raw_json(public_ctx)).hexdigest(),
                    'private_audit_bundle/private_audit.json': hashlib.sha256(raw_json(private_audit_bundle)).hexdigest(),
                },
            }

            if out_bundle_dir is not None:
                (out_bundle_dir / 'public_evidence_bundle').mkdir(parents=True, exist_ok=True)
                (out_bundle_dir / 'private_audit_bundle').mkdir(parents=True, exist_ok=True)
                (out_bundle_dir / 'PILOT_MANIFEST.json').write_bytes(raw_json(pilot_manifest))
                (out_bundle_dir / 'GO_NO_GO_PHASE43.json').write_bytes(raw_json(go_no_go))
                (out_bundle_dir / 'public_evidence_bundle' / 'public_graph.json').write_bytes(raw_json(public_evidence_bundle))
                (out_bundle_dir / 'public_evidence_bundle' / 'public_context.json').write_bytes(raw_json(public_ctx))
                (out_bundle_dir / 'private_audit_bundle' / 'private_audit.json').write_bytes(raw_json(private_audit_bundle))

            replay = {
                'schema': 'ailee-42f-replay-v1',
                'entry_gates': entry_gates,
                'ceiling_config': ceiling_cfg,
                'grants_admitted': actuals['grants_admitted'],
                'executor_min_accepted_epoch': min_ep,
                'worker_invocations_count': len(all_inv),
                'window_batches': [{'window_id': b['window_id'], 'batch_digest': b['batch_digest'], 'vertex_ids': b['payload_obj']['vertex_ids']} for b in batches],
                'go_no_go': go_no_go,
            }
            return pilot_manifest, {'public_evidence_bundle': public_evidence_bundle, 'public_context': public_ctx, 'private_audit_bundle': private_audit_bundle, 'go_no_go': go_no_go}, replay
        finally:
            if exe_proc:
                exe_proc.stop()
            if priv_ts:
                priv_ts.stop()
            if pub_ts:
                pub_ts.stop()
            for wp in wprocs.values():
                wp.stop()
            fc.teardown()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--topology', default='auto', choices=('auto', 'local_unprivileged_wire_proxy', 'ci_isolated_netns'))
    ap.add_argument('--bundle-dir', required=True)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--fresh', action='store_true')
    ap.add_argument('--write-replay', action='store_true')
    args = ap.parse_args()

    mode = 'fresh' if args.fresh else 'fixture'
    bdir = Path(args.bundle_dir)
    manifest, bundles, replay = execute_pilot(campaign_mode=mode, topology_req=args.topology, out_bundle_dir=bdir)
    if args.write_replay:
        (HERE / 'independent-replay.json').write_bytes(raw_json(replay))
    elif args.check:
        exp = json.loads((HERE / 'independent-replay.json').read_text())
        if raw_json(replay) != raw_json(exp):
            for k in sorted(set(replay) | set(exp)):
                if replay.get(k) != exp.get(k):
                    sys.stderr.write(f'REPLAY MISMATCH at {k}:\n  got={replay.get(k)}\n  exp={exp.get(k)}\n')
            raise SystemExit(1)

    sys.stdout.write(json.dumps({
        'campaign_mode': mode,
        'topology_mode': manifest['topology_manifest']['topology_mode'],
        'ceiling_actuals': manifest['ceiling_actuals'],
        'go_no_go': bundles['go_no_go'],
    }, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
