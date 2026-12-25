"""Phase 42D Multi-Host Failure Laboratory campaign runner (12 falsifiable scenarios).

Supports:
  --topology auto | local_unprivileged_wire_proxy | ci_isolated_netns
  --campaign fixture | fresh
  --check (verify normalized deterministic replay against independent-replay.json)
  --fresh (fresh keys mode)
  --write-fixtures (refresh checked-in fixture-context.json, qualification.json, independent-replay.json)
"""
from __future__ import annotations

import argparse
import hashlib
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
for _p in (str(RESEARCH_DIR / 'phase41d'), str(RESEARCH_DIR / 'phase42a'), str(RESEARCH_DIR / 'phase42b'), str(RESEARCH_DIR / 'phase42c'), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import fault_controller  # noqa: E402
import protocol42b  # noqa: E402
import protocol42d  # noqa: E402
import verify_phase42d_archive  # noqa: E402
from transport import build_tls_context, transport_policy_snapshot  # noqa: E402


def raw_json(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')


def det_nonce(campaign: str, label: str) -> str:
    if campaign == 'fixture':
        return f'42d-fix-{label}'
    return f'42d-fresh-{label}-{os.urandom(6).hex()}'


def strip_for_role(bundle: dict, role: str) -> dict:
    """Strictly separate cryptographic keys per OS process domain."""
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
    elif role == 'public':
        pass
    else:
        raise ValueError(f'unknown role {role}')
    return out


class ManagedProc:
    def __init__(self, cmd: list[str], *, cwd: Path, use_sudo_kill: bool = False):
        self.cmd = cmd
        self.use_sudo_kill = use_sudo_kill
        self.proc = subprocess.Popen(cmd, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = self.proc.stdout.readline()
        if not line:
            err = self.proc.stderr.read()
            rc = self.proc.poll()
            raise RuntimeError(f'process {cmd[0]} failed rc={rc}: {err}')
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
    raise TimeoutError(f'timed out waiting for marker {path}')


def _detect_topology(requested: str) -> str:
    if requested != 'auto':
        return requested
    if os.name == 'posix' and os.uname().sysname == 'Linux':
        try:
            r = subprocess.run(['sudo', '-n', 'ip', 'netns', 'list'], capture_output=True, text=True)
            if r.returncode == 0:
                return 'ci_isolated_netns'
        except OSError:
            pass
    return 'local_unprivileged_wire_proxy'


def execute(campaign_mode: str = 'fixture', topology_req: str = 'auto') -> tuple[dict, dict, dict]:
    topo = _detect_topology(topology_req)
    pins = protocol42d.verify_reused_source_pins_42d()
    py_bin = sys.executable
    is_netns = (topo == 'ci_isolated_netns')

    with tempfile.TemporaryDirectory(prefix='ailee-42d-') as tmp:
        work = Path(tmp)
        log_dir = work / 'faults'
        hook_dir = work / 'hooks'
        iss_dir = work / 'host-a-issuer'
        exec_dir = work / 'host-b-executor'
        ts_dir = work / 'host-a-receipt-service'
        wit_root = work / 'witnesses'
        for d in (log_dir, hook_dir, iss_dir, exec_dir, ts_dir, wit_root):
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o777 if is_netns else 0o755)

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
            raise ValueError(f'unsupported campaign auto topology: {topo}')

        lab = protocol42d.build_phase42d_lab(work / 'pki-and-keys', host_a_ip=host_a_ip, host_b_ip=host_b_ip, campaign=campaign_mode)
        allowlist = lab['allowlist']
        pki = lab['pki']
        tp_bundle = lab['tp_bundle']

        allowlist_path = Path(lab['allowlist_path'])
        tp_public_path = iss_dir / 'tp_public_bundle.json'
        tp_public_path.write_bytes(raw_json(strip_for_role(tp_bundle, 'public')))
        ts_bundle_path = ts_dir / 'ts_bundle.json'
        ts_bundle_path.write_bytes(raw_json(strip_for_role(tp_bundle, 'ts')))
        ts_state_path = ts_dir / 'ts_state.json'

        issuer_cfg_path = iss_dir / 'issuer_config.json'
        issuer_cfg_path.write_bytes(
            raw_json({
                'campaign': campaign_mode,
                'allowlist': allowlist,
                'pki': pki,
                'keydirs': lab['keydirs'],
                'tp_bundle_path': str(tp_public_path),
            })
        )

        # Capture verifiable TLS 1.3 + 0-RTT disabled policy snapshot
        srv_ctx = build_tls_context(server=True, cert_file=pki['executor']['cert'], key_file=pki['executor']['key'], ca_file=pki['ca_cert'])
        cli_ctx = build_tls_context(server=False, cert_file=pki['issuer_ep1']['cert'], key_file=pki['issuer_ep1']['key'], ca_file=pki['ca_cert'])
        tpol = transport_policy_snapshot(srv_ctx)
        cli_pol = transport_policy_snapshot(cli_ctx)
        assert tpol == cli_pol

        def run_issuer(args: list[str]) -> dict:
            cmd = fc.wrap_cmd('host_a', [py_bin, str(HERE / 'node_issuer_42d.py'), '--state-dir', str(iss_dir), '--config', str(issuer_cfg_path), *args])
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                raise RuntimeError(f'issuer cmd {args[0]} failed rc={res.returncode}:\nSTDOUT:{res.stdout}\nSTDERR:{res.stderr}')
            return json.loads(res.stdout)

        def spawn_issuer(args: list[str]) -> ManagedProc | subprocess.Popen:
            cmd = fc.wrap_cmd('host_a', [py_bin, str(HERE / 'node_issuer_42d.py'), '--state-dir', str(iss_dir), '--config', str(issuer_cfg_path), *args])
            return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        # Prepare per-role witness dirs & bundles
        wit_dirs = {}
        wit_bundles = {}
        wit_proxy_info: dict[str, tuple[str, int] | None] = {}
        for wid in protocol42d.WITNESS_IDS:
            wd = wit_root / wid
            wd.mkdir(parents=True, exist_ok=True)
            os.chmod(wd, 0o777 if is_netns else 0o755)
            wit_dirs[wid] = wd
            bp = wd / f'bundle_{wid}.json'
            bp.write_bytes(raw_json(strip_for_role(tp_bundle, wid)))
            wit_bundles[wid] = bp
            if wid in protocol42d.HOST_B_WITNESSES and fc.uses_proxy_for_witness_delay():
                wit_proxy_info[wid] = fc.register_route(wid)
            else:
                wit_proxy_info[wid] = None

        exec_proxy_ep = fc.register_route('executor') if fc.uses_proxy_for_executor() else None

        def start_executor(*, skew_sec: int = 0) -> ManagedProc:
            bind_ip = '127.0.0.1' if exec_proxy_ep else host_b_ip
            cmd = fc.wrap_cmd(
                'host_b',
                [
                    py_bin,
                    str(HERE / 'node_exec_42d.py'),
                    '--bind-ip',
                    bind_ip,
                    '--state-dir',
                    str(exec_dir),
                    '--allowlist',
                    str(allowlist_path),
                    '--cert',
                    pki['executor']['cert'],
                    '--key',
                    pki['executor']['key'],
                    '--ca',
                    pki['ca_cert'],
                    '--skew-sec',
                    str(skew_sec),
                    '--hook-dir',
                    str(hook_dir),
                ],
            )
            p = ManagedProc(cmd, cwd=work, use_sudo_kill=is_netns)
            if exec_proxy_ep:
                fc.bind_route_target('executor', '127.0.0.1', p.port)
            return p

        def start_ts() -> ManagedProc:
            cmd = fc.wrap_cmd(
                'host_a',
                [
                    'node',
                    str(HERE / 'ts_service_42d.mjs'),
                    '--bind-ip',
                    host_a_ip,
                    '--state',
                    str(ts_state_path),
                    '--bundle',
                    str(ts_bundle_path),
                    '--allowlist',
                    str(allowlist_path),
                ],
            )
            return ManagedProc(cmd, cwd=work, use_sudo_kill=is_netns)

        def start_witness(wid: str, *, delay_cfg: dict | None = None) -> ManagedProc:
            wd = wit_dirs[wid]
            host_role = 'host_a' if wid in protocol42d.HOST_A_WITNESSES else 'host_b'
            p_ep = wit_proxy_info[wid]
            bind_ip = '127.0.0.1' if p_ep else (host_a_ip if host_role == 'host_a' else host_b_ip)
            cmd = [
                'node',
                str(HERE / 'witness_42d.mjs'),
                '--id',
                wid,
                '--bind-ip',
                bind_ip,
                '--state',
                str(wd / f'w_{wid}.json'),
                '--bundle',
                str(wit_bundles[wid]),
            ]
            if p_ep:
                cmd += ['--allow-host-header', f'{p_ep[0]}:{p_ep[1]}']
            if delay_cfg:
                dc_path = wd / 'delay_cfg.json'
                dc_path.write_bytes(raw_json(delay_cfg))
                cmd += ['--delay-config', str(dc_path)]
            p = ManagedProc(fc.wrap_cmd(host_role, cmd), cwd=work, use_sudo_kill=is_netns)
            if p_ep:
                fc.bind_route_target(wid, '127.0.0.1', p.port)
            return p

        def exe_target() -> tuple[str, int]:
            return exec_proxy_ep if exec_proxy_ep else (host_b_ip, exe_proc.port)

        def witness_endpoints() -> dict[str, list]:
            eps = {}
            for wid in protocol42d.WITNESS_IDS:
                if wit_proxy_info[wid]:
                    eps[wid] = [wit_proxy_info[wid][0], wit_proxy_info[wid][1]]
                else:
                    ip = host_a_ip if wid in protocol42d.HOST_A_WITNESSES else host_b_ip
                    eps[wid] = [ip, wprocs[wid].port]
            return eps

        def host_b_real_witness_ports(ids: tuple[str, ...] = protocol42d.HOST_B_WITNESSES) -> list[int]:
            return [wit_proxy_info[w][1] if wit_proxy_info[w] else wprocs[w].port for w in ids]

        def delay_amt() -> int:
            return 1150 if (is_netns and fc._has_netem) else 2000

        add_in = struct.pack('<II', 17, 25).hex()
        slow_in = struct.pack('<II', 40, 2).hex()

        exe_proc = None
        ts_proc = None
        wprocs: dict[str, ManagedProc] = {}
        scenarios: dict[str, dict] = {}
        try:
            run_issuer(['init'])
            exe_proc = start_executor()
            ts_proc = start_ts()
            wprocs = {wid: start_witness(wid) for wid in protocol42d.WITNESS_IDS}
            ts_host, ts_port = host_a_ip, ts_proc.port
            src_flag = ['--source-ip', host_a_ip] if not is_netns else []

            # ------------------------------------------------------------------
            # s01: Clean cross-host baseline
            # ------------------------------------------------------------------
            eh, ep = exe_target()
            n01 = det_nonce(campaign_mode, 's01')
            r01 = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 's01_clean_cross_host', '--wasm', 'add', '--input-hex', add_in, '--nonce', n01, '--epoch', '1', *src_flag])
            assert r01['state'] == 'VERIFIED_SUCCESS' and r01['promoted'] is True
            run_issuer(['append-bare', '--slot-key', r01['slot_key']])
            run_issuer(['ts-register', '--ts-host', ts_host, '--ts-port', str(ts_port)])
            rnd01 = run_issuer([
                'witness-round', '--ts-host', ts_host, '--ts-port', str(ts_port),
                '--witnesses-json', json.dumps(witness_endpoints()),
                '--scenario', 's01_clean_cross_host', '--round-id', det_nonce(campaign_mode, 'r01'),
                '--topology', 'clean', '--budget-ms', '1500', '--grace-s', '4.0',
            ])
            assert rnd01['frozen_record']['evaluation']['qualified'] is True
            scenarios['s01_clean_cross_host'] = {'passed': True, 'slot_key': r01['slot_key'], 'output_hex': r01['output_hex'], 'round_verdict': rnd01['frozen_record']['evaluation']['verdict']}

            # ------------------------------------------------------------------
            # s02: Asymmetric partition — silent lost ACK (host-b -> host-a drop after commit)
            # ------------------------------------------------------------------
            n02 = det_nonce(campaign_mode, 's02')
            (hook_dir / f'{n02}.hold_before_send').write_bytes(b'1')
            p02 = spawn_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 's02_lost_ack', '--wasm', 'add', '--input-hex', add_in, '--nonce', n02, '--epoch', '1', '--deadline-ms', '600', *src_flag])
            wait_file(hook_dir / f'{n02}.committed', timeout_s=8.0)
            fc.apply_partition('drop_b_to_a', executor_port=exe_proc.port)
            (hook_dir / f'{n02}.release').write_bytes(b'1')
            out02, err02 = p02.communicate(timeout=10)
            assert p02.returncode == 0, err02
            res02_try1 = json.loads(out02)
            assert res02_try1['state'] == 'DISPATCH_PENDING_OUTCOME'
            fc.heal(sever_existing=True)
            r02 = run_issuer(['retry-slot', '--slot-key', res02_try1['slot_key'], '--host', eh, '--port', str(ep), *src_flag])
            assert r02['state'] == 'VERIFIED_SUCCESS' and r02['promoted'] is True
            run_issuer(['append-bare', '--slot-key', r02['slot_key']])
            run_issuer(['ts-register', '--ts-host', ts_host, '--ts-port', str(ts_port)])
            scenarios['s02_lost_ack_after_commit'] = {'passed': True, 'slot_key': r02['slot_key'], 'attempts': r02['attempts'], 'receipt_frame_sha256': r02['receipt_frame_sha256']}

            # ------------------------------------------------------------------
            # s03: Asymmetric partition — forward drop (host-a -> host-b blackhole before admission)
            # ------------------------------------------------------------------
            n03 = det_nonce(campaign_mode, 's03')
            fc.apply_partition('drop_a_to_b', executor_port=exe_proc.port)
            r03_try1 = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 's03_forward_blackhole', '--wasm', 'add', '--input-hex', add_in, '--nonce', n03, '--epoch', '1', '--deadline-ms', '500', *src_flag])
            assert r03_try1['state'] == 'DISPATCH_PENDING_OUTCOME'
            fc.heal(sever_existing=True)
            r03 = run_issuer(['retry-slot', '--slot-key', r03_try1['slot_key'], '--host', eh, '--port', str(ep), *src_flag])
            assert r03['state'] == 'VERIFIED_SUCCESS' and r03['promoted'] is True
            run_issuer(['append-bare', '--slot-key', r03['slot_key']])
            run_issuer(['ts-register', '--ts-host', ts_host, '--ts-port', str(ts_port)])
            scenarios['s03_forward_blackhole'] = {'passed': True, 'slot_key': r03['slot_key'], 'attempts': r03['attempts']}

            # ------------------------------------------------------------------
            # s04: Asymmetric partition during in-flight WASM + overlapping IN_PROGRESS retries
            # ------------------------------------------------------------------
            n04 = det_nonce(campaign_mode, 's04')
            p04 = spawn_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 's04_inflight', '--wasm', 'slow_add', '--input-hex', slow_in, '--nonce', n04, '--epoch', '1', '--timeout-ms', '30000', '--deadline-ms', '300', *src_flag])
            wait_file(hook_dir / f'{n04}.armed', timeout_s=30.0)
            fc.apply_partition('drop_b_to_a', executor_port=exe_proc.port, sever_existing=True)
            out04, err04 = p04.communicate(timeout=10)
            assert p04.returncode == 0, err04
            r04_try1 = json.loads(out04)
            assert r04_try1['state'] == 'DISPATCH_PENDING_OUTCOME'
            fc.heal(sever_existing=True)
            r04_inp = run_issuer(['retry-slot', '--slot-key', r04_try1['slot_key'], '--host', eh, '--port', str(ep), '--deadline-ms', '3000', *src_flag])
            # Either IN_PROGRESS (expected while slow_add executes) or fast completion on very fast CPUs
            if r04_inp['state'] == 'IN_PROGRESS':
                assert r04_inp['spawn_count'] == 1
            r04 = r04_inp
            r04_poll_deadline = time.monotonic() + 90.0
            while r04['state'] in ('IN_PROGRESS', 'DISPATCH_PENDING_OUTCOME') and time.monotonic() < r04_poll_deadline:
                r04 = run_issuer(['retry-slot', '--slot-key', r04_try1['slot_key'], '--host', eh, '--port', str(ep), '--poll-in-progress', '--deadline-ms', '5000', *src_flag])
            assert r04['state'] == 'VERIFIED_SUCCESS' and r04['promoted'] is True, (
                f"s04 retry did not complete: initial={r04_inp!r}, final={r04!r}"
            )
            run_issuer(['append-bare', '--slot-key', r04['slot_key']])
            run_issuer(['ts-register', '--ts-host', ts_host, '--ts-port', str(ts_port)])
            scenarios['s04_inflight_retries'] = {'passed': True, 'slot_key': r04['slot_key'], 'observed_in_progress': r04_inp['state'] == 'IN_PROGRESS', 'attempts': r04['attempts']}

            # ------------------------------------------------------------------
            # s05: Unhealed partition stays HOLD (no automatic failover / replacement)
            # ------------------------------------------------------------------
            n05 = det_nonce(campaign_mode, 's05')
            fc.apply_partition('drop_symmetric', executor_port=exe_proc.port)
            r05 = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 's05_unhealed_hold', '--wasm', 'add', '--input-hex', add_in, '--nonce', n05, '--epoch', '1', '--deadline-ms', '500', '--finalize-unknown-hold', *src_flag])
            assert r05['state'] == 'DISPATCH_UNKNOWN_HOLD' and r05['promoted'] is False
            fc.heal(sever_existing=True)
            run_issuer(['append-bare', '--slot-key', r05['slot_key'], '--event-kind', 'DISPATCH_UNKNOWN_HOLD'])
            run_issuer(['ts-register', '--ts-host', ts_host, '--ts-port', str(ts_port)])
            scenarios['s05_unhealed_hold'] = {'passed': True, 'slot_key': r05['slot_key'], 'state': r05['state'], 'promoted': False}

            # ------------------------------------------------------------------
            # s06: No automatic coordinator failover / split-brain negative control
            # ------------------------------------------------------------------
            stby_a = run_issuer(['standby-dispatch', '--host', eh, '--port', str(ep), '--scenario', 's06_standby_unresolved', '--wasm', 'add', '--input-hex', add_in, '--epoch', '1', '--nonce', n05, *src_flag])
            stby_b = run_issuer(['standby-dispatch', '--host', eh, '--port', str(ep), '--scenario', 's06_standby_fresh', '--wasm', 'add', '--input-hex', add_in, '--epoch', '1', '--nonce', det_nonce(campaign_mode, 's06'), *src_flag])
            assert stby_a['msg_type'] == 'WireReject' and stby_a['code'] == 'AUTHORITY_FENCED' and stby_a['reject_sig_valid'] is True
            assert stby_b['msg_type'] == 'WireReject' and stby_b['code'] == 'AUTHORITY_FENCED' and stby_b['reject_sig_valid'] is True
            scenarios['s06_no_auto_failover'] = {'passed': True, 'reject_codes': [stby_a['code'], stby_b['code']]}

            # ------------------------------------------------------------------
            # s07: Governed epoch advance (1 -> 2) & stale epoch-1 fencing + clean ep-2 round
            # ------------------------------------------------------------------
            adv = run_issuer(['epoch-advance', '--host', eh, '--port', str(ep), '--old-epoch', '1', '--new-epoch', '2', *src_flag])
            assert adv['msg_type'] == 'EpochAdvanceAck' and adv['min_accepted_epoch'] == 2 and adv['sig_valid'] is True
            r07_stale = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 's07_stale_epoch', '--wasm', 'add', '--input-hex', add_in, '--nonce', det_nonce(campaign_mode, 's07_stale'), '--epoch', '1', *src_flag])
            assert r07_stale['state'] == 'WIRE_REJECTED' and r07_stale['code'] == 'STALE_EPOCH' and r07_stale['reject_sig_valid'] is True
            r07 = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 's07_ep2_clean', '--wasm', 'add', '--input-hex', add_in, '--nonce', det_nonce(campaign_mode, 's07_ep2'), '--epoch', '2', *src_flag])
            assert r07['state'] == 'VERIFIED_SUCCESS' and r07['promoted'] is True
            run_issuer(['append-bare', '--slot-key', r07['slot_key']])
            run_issuer(['ts-register', '--ts-host', ts_host, '--ts-port', str(ts_port)])
            rnd07 = run_issuer([
                'witness-round', '--ts-host', ts_host, '--ts-port', str(ts_port),
                '--witnesses-json', json.dumps(witness_endpoints()),
                '--scenario', 's07_clean_ep2', '--round-id', det_nonce(campaign_mode, 'r07'),
                '--topology', 'clean', '--budget-ms', '1500', '--grace-s', '4.0',
            ])
            assert rnd07['frozen_record']['evaluation']['qualified'] is True
            scenarios['s07_stale_epoch_fenced'] = {'passed': True, 'stale_code': r07_stale['code'], 'ep2_slot_key': r07['slot_key'], 'min_accepted_epoch': 2}

            # ------------------------------------------------------------------
            # s08: Coordinator SIGKILL (-9) on host-a mid-remote-execution + exact resume
            # ------------------------------------------------------------------
            n08 = det_nonce(campaign_mode, 's08')
            p08 = spawn_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 's08_coord_kill', '--wasm', 'slow_add', '--input-hex', slow_in, '--nonce', n08, '--epoch', '2', '--timeout-ms', '30000', '--hook-dir', str(hook_dir), '--kill-after-send', *src_flag])
            sent_meta = json.loads(wait_file(hook_dir / f'{n08}.sent_to_executor', timeout_s=30.0))
            coord_pid = int(sent_meta['pid'])
            if is_netns and os.geteuid() != 0:
                subprocess.run(['sudo', '-n', 'kill', '-9', str(coord_pid)], capture_output=True, check=False)
            else:
                os.kill(coord_pid, signal.SIGKILL)
            p08.wait(timeout=5)
            # Resume the exact request and keep polling if the workload is still executing.
            time.sleep(1.1)
            res_list = run_issuer(['resume', '--host', eh, '--port', str(ep), '--deadline-ms', '5000', *src_flag])['resumed']
            r08 = next(x for x in res_list if x['slot_key'] == sent_meta['slot_key'])
            r08_poll_deadline = time.monotonic() + 90.0
            while r08['state'] in ('IN_PROGRESS', 'DISPATCH_PENDING_OUTCOME') and time.monotonic() < r08_poll_deadline:
                r08 = run_issuer(['retry-slot', '--slot-key', sent_meta['slot_key'], '--host', eh, '--port', str(ep), '--poll-in-progress', '--deadline-ms', '5000', *src_flag])
            assert r08['state'] == 'VERIFIED_SUCCESS' and r08['nonce'] == n08 and r08['promoted'] is True
            run_issuer(['append-bare', '--slot-key', r08['slot_key']])
            run_issuer(['ts-register', '--ts-host', ts_host, '--ts-port', str(ts_port)])
            scenarios['s08_coordinator_sigkill'] = {'passed': True, 'slot_key': r08['slot_key'], 'nonce': n08}

            # ------------------------------------------------------------------
            # s09: Executor SIGKILL (-9) on host-b mid-execution -> TERMINAL_HOLD across hosts
            # ------------------------------------------------------------------
            n09_hold = det_nonce(campaign_mode, 's09_hold')
            p09 = spawn_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 's09_exec_kill', '--wasm', 'spin', '--input-hex', add_in, '--nonce', n09_hold, '--epoch', '2', '--timeout-ms', '8000', '--deadline-ms', '1500', *src_flag])
            wait_file(hook_dir / f'{n09_hold}.armed', timeout_s=30.0)
            exe_proc.kill_sigkill()
            out09, err09 = p09.communicate(timeout=10)
            assert p09.returncode == 0, err09
            r09_try1 = json.loads(out09)
            assert r09_try1['state'] == 'DISPATCH_PENDING_OUTCOME'
            time.sleep(0.25)
            exe_proc = start_executor()
            eh, ep = exe_target()
            r09_hold = run_issuer(['retry-slot', '--slot-key', r09_try1['slot_key'], '--host', eh, '--port', str(ep), *src_flag])
            assert r09_hold['state'] == 'TERMINAL_HOLD' and r09_hold['reason'] == 'indeterminate_termination' and r09_hold['promoted'] is False
            run_issuer(['append-bare', '--slot-key', r09_hold['slot_key']])
            r09_after = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 's09_after_hold', '--wasm', 'add', '--input-hex', add_in, '--nonce', det_nonce(campaign_mode, 's09_ok'), '--epoch', '2', *src_flag])
            assert r09_after['state'] == 'VERIFIED_SUCCESS' and r09_after['promoted'] is True
            run_issuer(['append-bare', '--slot-key', r09_after['slot_key']])
            run_issuer(['ts-register', '--ts-host', ts_host, '--ts-port', str(ts_port)])
            scenarios['s09_executor_sigkill_hold'] = {'passed': True, 'hold_slot_key': r09_hold['slot_key'], 'after_slot_key': r09_after['slot_key']}

            # ------------------------------------------------------------------
            # s10: Slow cross-host witnesses + monotonic deadline freeze + counterfactual
            # ------------------------------------------------------------------
            fc.delay_witnesses(host_b_real_witness_ports(protocol42d.HOST_B_WITNESSES), delay_amt(), slot_names=list(protocol42d.HOST_B_WITNESSES))
            rnd10 = run_issuer([
                'witness-round', '--ts-host', ts_host, '--ts-port', str(ts_port),
                '--witnesses-json', json.dumps(witness_endpoints()),
                '--scenario', 's10_slow_witnesses', '--round-id', det_nonce(campaign_mode, 'r10'),
                '--topology', 'clean', '--budget-ms', '1500', '--grace-s', '4.5',
            ])
            fc.heal()
            assert rnd10['frozen_record']['evaluation']['verdict'] == 'HOLD_INSUFFICIENT_DISTINCT_VOTES'
            assert rnd10['late_archive']['counterfactual_union_evaluation']['qualified'] is True
            scenarios['s10_slow_witnesses'] = {'passed': True, 'timely_count': len(rnd10['frozen_record']['timely_votes']), 'late_count': len(rnd10['late_archive']['late_votes'])}

            # ------------------------------------------------------------------
            # s11: Targeted trust-root witness partition (5 timely votes >= q, 4 independent roots -> HOLD)
            # ------------------------------------------------------------------
            fc.delay_witnesses(host_b_real_witness_ports(('w5', 'w6')), delay_amt(), slot_names=['w5', 'w6'])
            rnd11 = run_issuer([
                'witness-round', '--ts-host', ts_host, '--ts-port', str(ts_port),
                '--witnesses-json', json.dumps(witness_endpoints()),
                '--scenario', 's11_targeted_root_collapse', '--round-id', det_nonce(campaign_mode, 'r11'),
                '--topology', 'targeted', '--budget-ms', '1500', '--grace-s', '4.5',
            ])
            fc.heal()
            assert len(rnd11['frozen_record']['timely_votes']) == 5
            assert rnd11['frozen_record']['evaluation']['eligible_independent_roots'] == 4
            assert rnd11['frozen_record']['evaluation']['verdict'] == 'HOLD_INSUFFICIENT_DIVERSE_VOTES'
            assert rnd11['late_archive']['counterfactual_union_evaluation']['qualified'] is True
            scenarios['s11_targeted_root_collapse'] = {'passed': True, 'timely_votes': 5, 'eligible_independent_roots': 4}

            # ------------------------------------------------------------------
            # s12: Adversarial peer clock-skew injection (+600s / -600s)
            # ------------------------------------------------------------------
            exe_proc.stop()
            exe_proc = start_executor(skew_sec=-600)
            eh, ep = exe_target()
            for wid in protocol42d.WITNESS_IDS:
                wprocs[wid].stop()
                skew = 600 if wid in protocol42d.HOST_A_WITNESSES else -600
                wprocs[wid] = start_witness(wid, delay_cfg={'default_skew_sec': skew})

            r12_stale = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 's12_skew_stale', '--wasm', 'add', '--input-hex', add_in, '--nonce', det_nonce(campaign_mode, 's12_stale'), '--epoch', '1', '--skew-sec', '600', *src_flag])
            assert r12_stale['state'] == 'WIRE_REJECTED' and r12_stale['code'] == 'STALE_EPOCH'

            r12_ok = run_issuer(['dispatch', '--host', eh, '--port', str(ep), '--scenario', 's12_skew_ok', '--wasm', 'add', '--input-hex', add_in, '--nonce', det_nonce(campaign_mode, 's12_ok'), '--epoch', '2', '--skew-sec', '600', *src_flag])
            assert r12_ok['state'] == 'VERIFIED_SUCCESS' and r12_ok['promoted'] is True
            bare12 = run_issuer(['append-bare', '--slot-key', r12_ok['slot_key'], '--skew-sec', '-600'])
            run_issuer(['ts-register', '--ts-host', ts_host, '--ts-port', str(ts_port)])

            rnd12_clean = run_issuer([
                'witness-round', '--ts-host', ts_host, '--ts-port', str(ts_port),
                '--witnesses-json', json.dumps(witness_endpoints()),
                '--scenario', 's12_clock_skew_clean', '--round-id', det_nonce(campaign_mode, 'r12_clean'),
                '--topology', 'clean', '--budget-ms', '1500', '--grace-s', '4.0', '--skew-sec', '600',
            ])
            assert rnd12_clean['frozen_record']['evaluation']['qualified'] is True

            fc.delay_witnesses(host_b_real_witness_ports(protocol42d.HOST_B_WITNESSES), delay_amt(), slot_names=list(protocol42d.HOST_B_WITNESSES))
            rnd12_late = run_issuer([
                'witness-round', '--ts-host', ts_host, '--ts-port', str(ts_port),
                '--witnesses-json', json.dumps(witness_endpoints()),
                '--scenario', 's12_clock_skew_late_hold', '--round-id', det_nonce(campaign_mode, 'r12_late'),
                '--topology', 'clean', '--budget-ms', '1500', '--grace-s', '4.5', '--skew-sec', '600',
            ])
            fc.heal()
            assert rnd12_late['frozen_record']['evaluation']['verdict'] == 'HOLD_INSUFFICIENT_DISTINCT_VOTES'
            assert rnd12_late['late_archive']['counterfactual_union_evaluation']['qualified'] is True

            # Verify negative advisory UTC delta across continuity (-600s backward jump on seq 10)
            iss_conn_tmp = sqlite3.connect(str(iss_dir / 'issuer.sqlite3'))
            iss_conn_tmp.row_factory = sqlite3.Row
            cont_rows = [dict(r) for r in iss_conn_tmp.execute('SELECT * FROM continuity ORDER BY seq').fetchall()]
            iss_conn_tmp.close()
            utc_delta_s12 = (int(cont_rows[-1]['advisory_utc_ns']) - int(cont_rows[-2]['advisory_utc_ns'])) / 1e9
            assert utc_delta_s12 < -300.0, f'expected negative UTC jump < -300s, got {utc_delta_s12}'
            scenarios['s12_clock_skew_immunity'] = {'passed': True, 'slot_key': r12_ok['slot_key'], 'negative_utc_delta_sec': round(utc_delta_s12, 2), 'clean_skew_qualified': True, 'late_skew_frozen_hold': True}

        finally:
            if exe_proc:
                exe_proc.stop()
            if ts_proc:
                ts_proc.stop()
            for wp in wprocs.values():
                wp.stop()
            fc.teardown()

        # Collect two-host archive from host-a & host-b persisted stores
        iss_conn = sqlite3.connect(str(iss_dir / 'issuer.sqlite3'))
        iss_conn.row_factory = sqlite3.Row
        exec_conn = sqlite3.connect(str(exec_dir / 'executor.sqlite3'))
        exec_conn.row_factory = sqlite3.Row

        def _hex_rows(rows: list, blob_cols: tuple[str, ...]) -> list[dict]:
            out = []
            for r in rows:
                d = dict(r)
                for col in blob_cols:
                    if d.get(col) is not None:
                        d[f'{col}_hex'] = bytes(d.pop(col)).hex()
                    else:
                        d[f'{col}_hex'] = None
                        d.pop(col, None)
                out.append(d)
            return out

        iss_dispatches = _hex_rows(
            iss_conn.execute('SELECT * FROM dispatches ORDER BY sequence_no').fetchall(),
            ('canonical_request_bytes', 'grant_payload_cbor', 'grant_pair_ed', 'grant_pair_pq', 'signed_frame_bytes', 'receipt_payload_cbor'),
        )
        wire_exchanges = [dict(r) for r in iss_conn.execute('SELECT * FROM wire_exchanges ORDER BY seq').fetchall()]
        bare_continuity = [dict(r) for r in iss_conn.execute('SELECT * FROM continuity ORDER BY seq').fetchall()]

        exe_min_ep = int(exec_conn.execute("SELECT v FROM meta WHERE k='min_accepted_epoch'").fetchone()['v'])
        exe_dispatches = _hex_rows(
            exec_conn.execute('SELECT * FROM dispatches ORDER BY sequence_no').fetchall(),
            ('receipt_payload_cbor',),
        )
        exe_invocations = [dict(r) for r in exec_conn.execute('SELECT * FROM worker_invocations ORDER BY inv_id').fetchall()]
        exe_transitions = [dict(r) for r in exec_conn.execute('SELECT * FROM epoch_transitions ORDER BY seq').fetchall()]
        exe_anomalies = [dict(r) for r in exec_conn.execute('SELECT * FROM anomalies ORDER BY seq').fetchall()]
        iss_conn.close()
        exec_conn.close()

        fault_events = [json.loads(line) for line in (log_dir / 'fault_events.jsonl').read_text().splitlines() if line.strip()]
        witness_rounds = [json.loads(line) for line in (iss_dir / 'witness_rounds.jsonl').read_text().splitlines() if line.strip()]
        ts_state = json.loads(ts_state_path.read_text())
        witness_states = {wid: json.loads((wit_dirs[wid] / f'w_{wid}.json').read_text()) for wid in protocol42d.WITNESS_IDS}

        # Scrub any private keys from context artifact
        pub_allowlist = {
            k: v
            for k, v in allowlist.items()
        }
        ctx = {
            'schema': 'ailee-42d-context-v1',
            'allowlist': pub_allowlist,
            'trust_bundle': strip_for_role(tp_bundle, 'public'),
        }

        archive = {
            'schema': 'ailee-42d-qualification-v1',
            'campaign_mode': campaign_mode,
            'topology_manifest': fc.host_manifest(),
            'non_claims': {
                'two_statically_allowlisted_hosts_only': True,
                'internet_scale_networking': False,
                'byzantine_consensus_across_untrusted_nodes': False,
                'dynamic_peer_discovery': False,
                'automatic_ha_failover': False,
                'production_sla': False,
                'live_40a_changes': False,
                'complete_history_proven_by_receipt_alone': False,
                'external_authorization_from_inclusion': False,
            },
            'pinned_sources': pins,
            'transport_policy': tpol,
            'fault_events': fault_events,
            'issuer_dispatches': iss_dispatches,
            'wire_exchanges': wire_exchanges,
            'executor_min_accepted_epoch': exe_min_ep,
            'executor_dispatches': exe_dispatches,
            'executor_worker_invocations': exe_invocations,
            'executor_epoch_transitions': exe_transitions,
            'executor_anomalies': exe_anomalies,
            'issuer_bare_continuity': bare_continuity,
            'issuer_retained_head': json.loads((iss_dir / 'retained_head.json').read_text()),
            'issuer_retained_checkpoint': json.loads((iss_dir / 'retained_checkpoint.json').read_text()),
            'receipts_sidecar': json.loads((iss_dir / 'receipts_sidecar.json').read_text()),
            'ts_entries_hex': ts_state['entries'],
            'witness_states': witness_states,
            'witness_rounds': witness_rounds,
            'scenarios': scenarios,
        }

        mut_res = verify_phase42d_archive.run_mutations(archive, ctx)
        archive['independent_audit'] = mut_res
        archive['summary'] = {
            'scenarios_passed': sum(1 for v in scenarios.values() if v.get('passed')),
            'dispatches_total': len(iss_dispatches),
            'executor_dispatches_total': len(exe_dispatches),
            'worker_spawns_total': sum(int(d['spawn_count']) for d in exe_dispatches),
            'partitions_injected': sum(1 for ev in fault_events if ev['action'] != 'heal'),
            'sigkills_injected': 2,
            'witness_rounds_total': len(witness_rounds),
            'mutations_rejected': mut_res['mutations_rejected'],
            'topology_mode': fc.topology_mode,
            'baseline_rtt_ms': fc.baseline_rtt_ms,
        }

        # Deterministic platform-independent replay manifest (excludes PIDs, ephemeral ports, timestamps, & network/IP jitter)
        replay = {
            'schema': 'ailee-42d-replay-v1',
            'pinned_sources': {
                'reused_file_sha256': pins['reused_file_sha256'],
                'vcp_upstream_commit': pins['vcp_upstream_commit'],
                'wasm_catalog_42d_sha256': pins['wasm_catalog_42d_sha256'],
            },
            'transport_policy': tpol,
            'non_claims': archive['non_claims'],
            'executor_min_accepted_epoch': exe_min_ep,
            'issuer_states': [{'seq': d['sequence_no'], 'nonce': d['nonce'], 'epoch': d['epoch'], 'state': d['state'], 'promoted': d['promoted'], 'req_digest': d['canonical_request_digest'], 'last_error': d['last_error_code']} for d in iss_dispatches],
            'executor_states': [{'seq': d['sequence_no'], 'nonce': d['nonce'], 'epoch': d['epoch'], 'state': d['state'], 'spawn_count': d['spawn_count']} for d in exe_dispatches],
            'anomaly_codes': [a['code'] for a in exe_anomalies],
            'continuity_digests': [{'seq': b['seq'], 'epoch': b['epoch'], 'outcome': b['event_kind'], 'prev_event': b['prev_event'], 'pair_digest': b['pair_digest']} for b in bare_continuity],
            'retained_head': archive['issuer_retained_head'],
            'witness_round_verdicts': [
                {
                    'scenario': r['scenario'],
                    'topology': r['topology'],
                    'timely_witness_ids': sorted(r['frozen_record']['timely_witness_ids']),
                    'frozen_verdict': r['frozen_record']['evaluation']['verdict'],
                    'frozen_roots': r['frozen_record']['evaluation']['eligible_independent_roots'],
                    'late_witness_ids': sorted(r['late_archive']['late_witness_ids']),
                    'union_verdict': r['late_archive']['counterfactual_union_evaluation']['verdict'],
                }
                for r in witness_rounds
            ],
            'mutations_rejected_names': sorted(mut_res['reasons'].keys()),
        }
        return archive, ctx, replay


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--topology', default='auto', choices=('auto', 'local_unprivileged_wire_proxy', 'ci_isolated_netns'))
    ap.add_argument('--write-fixtures', action='store_true')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--fresh', action='store_true')
    ap.add_argument('--out-dir', default='')
    args = ap.parse_args()

    mode = 'fresh' if args.fresh else 'fixture'
    archive, ctx, replay = execute(campaign_mode=mode, topology_req=args.topology)

    if args.write_fixtures:
        (HERE / 'fixture-context.json').write_bytes(raw_json(ctx))
        (HERE / 'qualification.json').write_bytes(raw_json(archive))
        (HERE / 'independent-replay.json').write_bytes(raw_json(replay))
    elif args.check:
        expected = json.loads((HERE / 'independent-replay.json').read_text())
        if raw_json(replay) != raw_json(expected):
            # Pretty-print exact diff keys
            for k in sorted(set(replay) | set(expected)):
                if replay.get(k) != expected.get(k):
                    sys.stderr.write(f'REPLAY MISMATCH at {k}:\n  got={replay.get(k)}\n  exp={expected.get(k)}\n')
            raise SystemExit(1)

    if args.out_dir:
        od = Path(args.out_dir)
        od.mkdir(parents=True, exist_ok=True)
        (od / 'fixture-context.json').write_bytes(raw_json(ctx))
        (od / 'qualification.json').write_bytes(raw_json(archive))
        (od / 'independent-replay.json').write_bytes(raw_json(replay))

    sys.stdout.write(
        json.dumps(
            {
                'campaign_mode': mode,
                'topology_mode': archive['topology_manifest']['topology_mode'],
                'baseline_rtt_ms': archive['topology_manifest']['baseline_rtt_ms'],
                'summary': archive['summary'],
            },
            indent=2,
            sort_keys=True,
        )
        + '\n'
    )


if __name__ == '__main__':
    main()
