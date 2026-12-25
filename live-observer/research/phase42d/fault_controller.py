"""Phase 42D multi-host fault controller and topology orchestrator.

Supports three explicitly labeled, never conflated topology modes:
1. ci_isolated_netns: Linux kernel network namespaces (ailee_host_a / ailee_host_b)
   connected via routed veth interfaces on distinct non-loopback subnets
   (10.201.0.10/32 <-> 10.202.0.20/32) with kernel nftables silent DROP rules
   and kernel tc netem latency shaping (with probed L4 delay fallback if needed).
2. two_actual_hosts: Separate physical/VM hosts over non-loopback private/LAN/WG
   IPs using native OS firewall/shaping or external wire fault hook.
3. local_unprivileged_wire_proxy: Unprivileged single-host dev fallback binding host-a
   traffic onto a detected non-loopback LAN interface (e.g., en0) via an external L4
   wire proxy strictly outside node processes. Never masquerades as ci_isolated_netns
   or two_actual_hosts.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import select
import socket
import statistics
import subprocess
import sys
import threading
import time
from typing import Any


NETNS_A = 'ailee_host_a'
NETNS_B = 'ailee_host_b'
VETH_A = 'ailee_veth_a'
VETH_B = 'ailee_veth_b'
NETNS_A_IP = '10.201.0.10'
NETNS_B_IP = '10.202.0.20'


def detect_non_loopback_ipv4() -> str:
    """Return an active non-loopback IPv4 address bound on a host NIC."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('10.255.255.255', 1))
        ip = s.getsockname()[0]
        if ip and not ipaddress.ip_address(ip).is_loopback:
            return ip
    except OSError:
        pass
    finally:
        s.close()
    for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
        cand = info[4][0]
        if not ipaddress.ip_address(cand).is_loopback:
            return cand
    raise RuntimeError('unable to detect non-loopback IPv4 interface; pass --host-a-ip explicitly')


def _anon_hash(value: str) -> str:
    return hashlib.sha256(f'ailee-42d-host-{value}'.encode('utf-8')).hexdigest()[:24]


class _ProxySlot:
    """External TCP L4 fault-injecting forwarder slot (strictly outside node processes)."""

    def __init__(self, name: str, listen_ip: str):
        self.name = name
        self.listen_ip = listen_ip
        self.target: tuple[str, int] | None = None
        self.mode = 'open'  # open | drop_b_to_a | drop_a_to_b | drop_symmetric
        self.delay_ms = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._active_conns: list[tuple[socket.socket, socket.socket | None]] = []
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind((listen_ip, 0))
        self._srv.listen(64)
        self._srv.settimeout(0.25)
        self.listen_port = self._srv.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, name=f'proxy-{name}', daemon=True)
        self._thread.start()

    def set_target(self, host: str, port: int) -> None:
        with self._lock:
            self.target = (host, int(port))

    def set_fault(self, *, mode: str | None = None, delay_ms: int | None = None, sever_existing: bool = False) -> None:
        to_close: list[socket.socket] = []
        with self._lock:
            if mode is not None:
                self.mode = mode
            if delay_ms is not None:
                self.delay_ms = int(delay_ms)
            if sever_existing:
                for c, b in self._active_conns:
                    to_close.append(c)
                    if b is not None:
                        to_close.append(b)
                self._active_conns.clear()
        for sk in to_close:
            try:
                sk.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self.set_fault(sever_existing=True)
        self._thread.join(timeout=2.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client_sock, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(client_sock,), daemon=True).start()

    def _handle_conn(self, client_sock: socket.socket) -> None:
        with self._lock:
            target = self.target
            init_mode = self.mode
            init_delay = self.delay_ms
        if target is None or init_mode in ('drop_a_to_b', 'drop_symmetric'):
            # Silent network blackhole: accept TCP without ever connecting to backend.
            with self._lock:
                self._active_conns.append((client_sock, None))
            try:
                client_sock.settimeout(0.25)
                while not self._stop.is_set():
                    try:
                        chunk = client_sock.recv(4096)
                        if not chunk:
                            break
                    except TimeoutError:
                        continue
            except OSError:
                pass
            finally:
                try:
                    client_sock.close()
                except OSError:
                    pass
            return

        if init_delay > 0:
            deadline = time.monotonic() + (init_delay / 1000.0)
            while not self._stop.is_set() and time.monotonic() < deadline:
                time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))

        try:
            backend_sock = socket.create_connection(target, timeout=5.0)
        except OSError:
            try:
                client_sock.close()
            except OSError:
                pass
            return

        with self._lock:
            self._active_conns.append((client_sock, backend_sock))

        try:
            client_sock.setblocking(False)
            backend_sock.setblocking(False)
            while not self._stop.is_set():
                rlist, _, _ = select.select([client_sock, backend_sock], [], [], 0.2)
                if not rlist:
                    continue
                with self._lock:
                    cur_mode = self.mode
                    cur_delay = self.delay_ms
                if client_sock in rlist:
                    data = client_sock.recv(65536)
                    if not data:
                        break
                    if cur_mode not in ('drop_a_to_b', 'drop_symmetric'):
                        backend_sock.sendall(data)
                if backend_sock in rlist:
                    data = backend_sock.recv(65536)
                    if not data:
                        break
                    if cur_mode not in ('drop_b_to_a', 'drop_symmetric'):
                        client_sock.sendall(data)
        except OSError:
            pass
        finally:
            for sk in (client_sock, backend_sock):
                try:
                    sk.close()
                except OSError:
                    pass


class BaseFaultController:
    """Shared auditable fault event ledger and lifecycle API."""

    topology_mode: str = 'unset'
    fault_mechanism: str = 'unset'
    latency_mechanism: str = 'unset'

    def __init__(self, log_dir: Path, *, host_a_ip: str, host_b_ip: str):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.events_path = self.log_dir / 'fault_events.jsonl'
        self.host_a_ip = host_a_ip
        self.host_b_ip = host_b_ip
        self._seq = 0
        self._lock = threading.Lock()
        self._proxies: dict[str, _ProxySlot] = {}
        self.host_a_fp = _anon_hash(f'host-a:{platform.node()}:{host_a_ip}')
        self.host_b_fp = _anon_hash(f'host-b:{platform.node()}:{host_b_ip}')
        self.baseline_rtt_ms: float | None = None
        self.baseline_rtt_samples_ms: list[float] = []

    def _record_event(
        self,
        *,
        action: str,
        mechanism: str,
        direction: str,
        ports: list[int],
        delay_ms: int = 0,
        rule_spec: str = '',
    ) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            ev = {
                'seq': self._seq,
                'action': action,
                'mechanism': mechanism,
                'direction': direction,
                'ports': list(ports),
                'delay_ms': int(delay_ms),
                'mono_ns': time.monotonic_ns(),
                'advisory_utc_ns': time.time_ns(),
                'rule_spec': rule_spec,
            }
            line = (json.dumps(ev, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')
            fd = os.open(self.events_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
            return ev

    def setup(self) -> None:
        raise NotImplementedError

    def register_route(self, name: str, bind_ip_for_proxy: str | None = None) -> tuple[str, int] | None:
        """Create an external L4 proxy route when using proxy fallback/mode."""
        ip = bind_ip_for_proxy or self.host_a_ip
        slot = _ProxySlot(name, ip)
        self._proxies[name] = slot
        return (ip, slot.listen_port)

    def bind_route_target(self, name: str, target_host: str, target_port: int) -> None:
        self._proxies[name].set_target(target_host, target_port)

    def uses_proxy_for_executor(self) -> bool:
        return False

    def uses_proxy_for_witness_delay(self) -> bool:
        return False

    def wrap_cmd(self, host_role: str, cmd: list[str]) -> list[str]:
        return list(cmd)

    def apply_partition(
        self,
        direction: str,
        *,
        executor_port: int | None = None,
        witness_ports: list[int] | None = None,
        sever_existing: bool = False,
    ) -> dict[str, Any]:
        raise NotImplementedError

    def delay_witnesses(self, ports: list[int], delay_ms: int, slot_names: list[str] | None = None) -> dict[str, Any]:
        raise NotImplementedError

    def heal(self, *, sever_existing: bool = False) -> dict[str, Any]:
        raise NotImplementedError

    def teardown(self) -> None:
        for slot in self._proxies.values():
            slot.close()
        self._proxies.clear()

    def measure_baseline_rtt(self, host_role_port: int | None = None) -> float:
        raise NotImplementedError

    def host_manifest(self) -> dict[str, Any]:
        return {
            'schema': 'ailee-42d-topology-manifest-v1',
            'topology_mode': self.topology_mode,
            'host_a_ip': self.host_a_ip,
            'host_b_ip': self.host_b_ip,
            'host_a_fingerprint': self.host_a_fp,
            'host_b_fingerprint': self.host_b_fp,
            'os': platform.platform(),
            'kernel': platform.release(),
            'fault_mechanism': self.fault_mechanism,
            'latency_mechanism': self.latency_mechanism,
            'baseline_rtt_ms': self.baseline_rtt_ms,
            'baseline_rtt_samples_ms': list(self.baseline_rtt_samples_ms),
        }


class LocalUnprivilegedProxyController(BaseFaultController):
    """Unprivileged single-host dev lab driving traffic across non-loopback NIC + external proxy."""

    topology_mode = 'local_unprivileged_wire_proxy'
    fault_mechanism = 'external_l4_wire_proxy_drop'
    latency_mechanism = 'external_l4_wire_proxy_delay'

    def setup(self) -> None:
        if ipaddress.ip_address(self.host_a_ip).is_loopback:
            raise ValueError('local_unprivileged_wire_proxy requires non-loopback host_a_ip (e.g. en0)')
        # Measure real TCP loopback/NIC baseline RTT using ephemeral probe socket on host_a_ip
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind((self.host_a_ip, 0))
        srv.listen(8)
        port = srv.getsockname()[1]

        def _accept():
            for _ in range(5):
                try:
                    c, _ = srv.accept()
                    c.close()
                except OSError:
                    break

        t = threading.Thread(target=_accept, daemon=True)
        t.start()
        samples = []
        for _ in range(5):
            t0 = time.monotonic_ns()
            with socket.create_connection((self.host_a_ip, port), timeout=2.0):
                pass
            samples.append(round((time.monotonic_ns() - t0) / 1_000_000.0, 3))
        srv.close()
        t.join(timeout=1.0)
        self.baseline_rtt_samples_ms = samples
        self.baseline_rtt_ms = round(statistics.median(samples), 3)

    def uses_proxy_for_executor(self) -> bool:
        return True

    def uses_proxy_for_witness_delay(self) -> bool:
        return True

    def apply_partition(
        self,
        direction: str,
        *,
        executor_port: int | None = None,
        witness_ports: list[int] | None = None,
        sever_existing: bool = False,
    ) -> dict[str, Any]:
        assert direction in ('drop_b_to_a', 'drop_a_to_b', 'drop_symmetric')
        targets = []
        if executor_port is not None and 'executor' in self._proxies:
            self._proxies['executor'].set_fault(mode=direction, sever_existing=sever_existing)
            targets.append(self._proxies['executor'].listen_port)
        for wp in witness_ports or []:
            for name, slot in self._proxies.items():
                if name.startswith('w') and (slot.listen_port == wp or (slot.target and slot.target[1] == wp)):
                    slot.set_fault(mode=direction, sever_existing=sever_existing)
                    targets.append(slot.listen_port)
        return self._record_event(
            action=direction,
            mechanism=self.fault_mechanism,
            direction=direction,
            ports=targets,
            rule_spec=f'proxy_slots mode={direction}',
        )

    def delay_witnesses(self, ports: list[int], delay_ms: int, slot_names: list[str] | None = None) -> dict[str, Any]:
        delayed = []
        for name in slot_names or []:
            if name in self._proxies:
                self._proxies[name].set_fault(delay_ms=delay_ms)
                delayed.append(self._proxies[name].listen_port)
        for wp in ports:
            for name, slot in self._proxies.items():
                if name.startswith('w') and slot.listen_port == wp and wp not in delayed:
                    slot.set_fault(delay_ms=delay_ms)
                    delayed.append(slot.listen_port)
        return self._record_event(
            action='delay_witnesses',
            mechanism=self.latency_mechanism,
            direction='host_a_to_host_b_witnesses',
            ports=delayed,
            delay_ms=delay_ms,
            rule_spec=f'proxy delay_ms={delay_ms}',
        )

    def heal(self, *, sever_existing: bool = False) -> dict[str, Any]:
        ports = []
        for slot in self._proxies.values():
            slot.set_fault(mode='open', delay_ms=0, sever_existing=sever_existing)
            ports.append(slot.listen_port)
        return self._record_event(
            action='heal',
            mechanism=self.fault_mechanism,
            direction='all',
            ports=ports,
            rule_spec='proxy reset mode=open delay_ms=0',
        )

    def measure_baseline_rtt(self, host_role_port: int | None = None) -> float:
        return self.baseline_rtt_ms or 0.1


class NetnsFaultController(BaseFaultController):
    """Automated CI multi-host fault controller using isolated Linux network namespaces."""

    topology_mode = 'ci_isolated_netns'
    fault_mechanism = 'linux_netns_nftables_drop'
    latency_mechanism = 'linux_netns_tc_netem'

    def __init__(self, log_dir: Path, *, use_sudo: bool = True):
        super().__init__(log_dir, host_a_ip=NETNS_A_IP, host_b_ip=NETNS_B_IP)
        self.use_sudo = use_sudo
        self._has_netem = False
        self._netns_proxy_proc: subprocess.Popen | None = None
        self._netns_proxy_cfg = self.log_dir / 'netns_delay_proxy_cfg.json'
        self._netns_proxy_ready = self.log_dir / 'netns_delay_proxy_ready.json'
        self._netns_proxy_routes: dict[str, dict] = {}

    def _run(self, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess:
        cmd = (['sudo', '-n'] if (self.use_sudo and os.geteuid() != 0) else []) + args
        return subprocess.run(cmd, capture_output=True, text=True, check=check)

    def _ns_run(self, ns: str, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess:
        return self._run(['ip', 'netns', 'exec', ns] + args, check=check)

    def wrap_cmd(self, host_role: str, cmd: list[str]) -> list[str]:
        ns = NETNS_A if host_role == 'host_a' else NETNS_B
        env_keep = [f'PATH={os.environ.get("PATH", "")}']
        for k in (
            'LD_LIBRARY_PATH',
            'AILEE_MLDSA_BIN',
            'AILEE_41D_WORKER',
            'AILEE_41D_AUTH',
            'AILEE_41D_WASMEDGE_LIB',
            'AILEE_VCP_UPSTREAM_DIR',
        ):
            if os.environ.get(k):
                env_keep.append(f'{k}={os.environ[k]}')
        prefix = (['sudo', '-n'] if (self.use_sudo and os.geteuid() != 0) else []) + ['ip', 'netns', 'exec', ns]
        if self.use_sudo and os.geteuid() != 0 and Path('/usr/bin/setpriv').exists():
            prefix += ['setpriv', f'--reuid={os.getuid()}', f'--regid={os.getgid()}', '--clear-groups']
        prefix += ['env', *env_keep]
        return prefix + list(cmd)

    def uses_proxy_for_witness_delay(self) -> bool:
        return not self._has_netem

    def setup(self) -> None:
        self.teardown_netns()
        self._run(['ip', 'netns', 'add', NETNS_A])
        self._run(['ip', 'netns', 'add', NETNS_B])
        self._run(['ip', 'link', 'add', VETH_A, 'type', 'veth', 'peer', 'name', VETH_B])
        self._run(['ip', 'link', 'set', VETH_A, 'netns', NETNS_A])
        self._run(['ip', 'link', 'set', VETH_B, 'netns', NETNS_B])

        self._ns_run(NETNS_A, ['ip', 'link', 'set', 'lo', 'up'])
        self._ns_run(NETNS_A, ['ip', 'link', 'set', VETH_A, 'up'])
        self._ns_run(NETNS_A, ['ip', 'addr', 'add', f'{NETNS_A_IP}/32', 'dev', VETH_A])
        self._ns_run(NETNS_A, ['ip', 'route', 'add', f'{NETNS_B_IP}/32', 'dev', VETH_A])

        self._ns_run(NETNS_B, ['ip', 'link', 'set', 'lo', 'up'])
        self._ns_run(NETNS_B, ['ip', 'link', 'set', VETH_B, 'up'])
        self._ns_run(NETNS_B, ['ip', 'addr', 'add', f'{NETNS_B_IP}/32', 'dev', VETH_B])
        self._ns_run(NETNS_B, ['ip', 'route', 'add', f'{NETNS_A_IP}/32', 'dev', VETH_B])

        # Capture distinct kernel network namespace inode IDs
        ns_a_stat = self._ns_run(NETNS_A, ['readlink', '/proc/self/ns/net']).stdout.strip()
        ns_b_stat = self._ns_run(NETNS_B, ['readlink', '/proc/self/ns/net']).stdout.strip()
        if ns_a_stat == ns_b_stat:
            raise RuntimeError(f'netns isolation check failed: {ns_a_stat} == {ns_b_stat}')
        self.host_a_fp = _anon_hash(f'netns:{NETNS_A}:{ns_a_stat}')
        self.host_b_fp = _anon_hash(f'netns:{NETNS_B}:{ns_b_stat}')

        # Verify routed ping across netns pair and measure baseline RTT
        ping_res = self._ns_run(NETNS_A, ['ping', '-c', '5', '-i', '0.05', '-W', '2', NETNS_B_IP])
        samples = []
        for line in ping_res.stdout.splitlines():
            if 'time=' in line:
                try:
                    t_s = line.split('time=', 1)[1].split(' ', 1)[0]
                    samples.append(float(t_s))
                except ValueError:
                    pass
        self.baseline_rtt_samples_ms = samples or [0.2]
        self.baseline_rtt_ms = round(statistics.median(self.baseline_rtt_samples_ms), 3)

        # Initialize empty nftables chains
        for ns in (NETNS_A, NETNS_B):
            self._ns_run(ns, ['nft', 'add', 'table', 'inet', 'ailee_filter'])
            self._ns_run(ns, ['nft', 'add', 'chain', 'inet', 'ailee_filter', 'output', '{ type filter hook output priority 0 ; policy accept ; }'])

        # Probe tc netem capability inside ailee_host_b
        self._run(['modprobe', 'sch_netem'], check=False)
        p1 = self._ns_run(NETNS_B, ['tc', 'qdisc', 'replace', 'dev', VETH_B, 'root', 'handle', '1:', 'prio'], check=False)
        p2 = self._ns_run(NETNS_B, ['tc', 'qdisc', 'add', 'dev', VETH_B, 'parent', '1:3', 'handle', '30:', 'netem', 'delay', '10ms'], check=False)
        p3 = self._ns_run(
            NETNS_B,
            ['tc', 'filter', 'add', 'dev', VETH_B, 'protocol', 'ip', 'parent', '1:0', 'prio', '3', 'u32', 'match', 'ip', 'protocol', '6', '0xff', 'match', 'ip', 'sport', '65500', '0xffff', 'flowid', '1:3'],
            check=False,
        )
        self._ns_run(NETNS_B, ['tc', 'qdisc', 'del', 'dev', VETH_B, 'root'], check=False)
        if p1.returncode == 0 and p2.returncode == 0 and p3.returncode == 0:
            self._has_netem = True
            self.latency_mechanism = 'linux_netns_tc_netem'
        else:
            self._has_netem = False
            self.latency_mechanism = 'external_l4_netns_proxy_fallback'

    def register_route(self, name: str, bind_ip_for_proxy: str | None = None) -> tuple[str, int] | None:
        if not self.uses_proxy_for_witness_delay() or not name.startswith('w'):
            return super().register_route(name, bind_ip_for_proxy=bind_ip_for_proxy)
        # Write a slot into netns_delay_proxy_cfg.json and start/reload proxy daemon inside ailee_host_b
        self._netns_proxy_routes[name] = {'listen_ip': NETNS_B_IP, 'delay_ms': 0, 'target': None}
        return self._sync_netns_proxy(name)

    def bind_route_target(self, name: str, target_host: str, target_port: int) -> None:
        if name in self._netns_proxy_routes:
            self._netns_proxy_routes[name]['target'] = [target_host, int(target_port)]
            self._write_proxy_cfg()
        else:
            super().bind_route_target(name, target_host, target_port)

    def _write_proxy_cfg(self) -> None:
        tmp = self._netns_proxy_cfg.with_suffix('.tmp')
        tmp.write_bytes(json.dumps(self._netns_proxy_routes, sort_keys=True).encode())
        os.replace(tmp, self._netns_proxy_cfg)

    def _sync_netns_proxy(self, name: str) -> tuple[str, int]:
        self._write_proxy_cfg()
        if self._netns_proxy_proc is None:
            cmd = self.wrap_cmd('host_b', [sys.executable, str(Path(__file__).resolve()), '--netns-delay-daemon', str(self._netns_proxy_cfg), str(self._netns_proxy_ready)])
            self._netns_proxy_proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self._netns_proxy_ready.exists():
                data = json.loads(self._netns_proxy_ready.read_text())
                if name in data:
                    return (NETNS_B_IP, int(data[name]))
            time.sleep(0.05)
        raise RuntimeError(f'netns delay proxy failed to bind {name}')

    def apply_partition(
        self,
        direction: str,
        *,
        executor_port: int | None = None,
        witness_ports: list[int] | None = None,
        sever_existing: bool = False,
    ) -> dict[str, Any]:
        assert direction in ('drop_b_to_a', 'drop_a_to_b', 'drop_symmetric')
        self.heal(sever_existing=sever_existing)
        ports = []
        rules = []
        if direction in ('drop_a_to_b', 'drop_symmetric'):
            if executor_port is not None:
                rule = f'oifname "{VETH_A}" ip daddr {NETNS_B_IP} tcp dport {int(executor_port)} drop'
                self._ns_run(NETNS_A, ['nft', 'add', 'rule', 'inet', 'ailee_filter', 'output', 'oifname', VETH_A, 'ip', 'daddr', NETNS_B_IP, 'tcp', 'dport', str(int(executor_port)), 'drop'])
                ports.append(int(executor_port))
                rules.append(f'{NETNS_A}:{rule}')
        if direction in ('drop_b_to_a', 'drop_symmetric'):
            if executor_port is not None:
                rule = f'oifname "{VETH_B}" ip daddr {NETNS_A_IP} tcp sport {int(executor_port)} drop'
                self._ns_run(NETNS_B, ['nft', 'add', 'rule', 'inet', 'ailee_filter', 'output', 'oifname', VETH_B, 'ip', 'daddr', NETNS_A_IP, 'tcp', 'sport', str(int(executor_port)), 'drop'])
                ports.append(int(executor_port))
                rules.append(f'{NETNS_B}:{rule}')
        for wp in witness_ports or []:
            if direction in ('drop_b_to_a', 'drop_symmetric'):
                self._ns_run(NETNS_B, ['nft', 'add', 'rule', 'inet', 'ailee_filter', 'output', 'oifname', VETH_B, 'ip', 'daddr', NETNS_A_IP, 'tcp', 'sport', str(int(wp)), 'drop'])
                ports.append(int(wp))
                rules.append(f'{NETNS_B}:tcp sport {int(wp)} drop')
        return self._record_event(
            action=direction,
            mechanism=self.fault_mechanism,
            direction=direction,
            ports=sorted(set(ports)),
            rule_spec='; '.join(rules),
        )

    def delay_witnesses(self, ports: list[int], delay_ms: int, slot_names: list[str] | None = None) -> dict[str, Any]:
        if self._has_netem:
            self._ns_run(NETNS_B, ['tc', 'qdisc', 'del', 'dev', VETH_B, 'root'], check=False)
            self._ns_run(NETNS_B, ['tc', 'qdisc', 'add', 'dev', VETH_B, 'root', 'handle', '1:', 'prio'])
            self._ns_run(NETNS_B, ['tc', 'qdisc', 'add', 'dev', VETH_B, 'parent', '1:3', 'handle', '30:', 'netem', 'delay', f'{int(delay_ms)}ms'])
            for wp in ports:
                self._ns_run(
                    NETNS_B,
                    ['tc', 'filter', 'add', 'dev', VETH_B, 'protocol', 'ip', 'parent', '1:0', 'prio', '3', 'u32', 'match', 'ip', 'protocol', '6', '0xff', 'match', 'ip', 'sport', str(int(wp)), '0xffff', 'flowid', '1:3'],
                )
            spec = f'{NETNS_B}:{VETH_B} tc netem delay {int(delay_ms)}ms ports={ports}'
            mech = 'linux_netns_tc_netem'
        else:
            for name in slot_names or []:
                if name in self._netns_proxy_routes:
                    self._netns_proxy_routes[name]['delay_ms'] = int(delay_ms)
            self._write_proxy_cfg()
            spec = f'external_l4_netns_proxy_fallback delay_ms={int(delay_ms)} slots={slot_names}'
            mech = 'external_l4_netns_proxy_fallback'
        return self._record_event(
            action='delay_witnesses',
            mechanism=mech,
            direction='host_a_to_host_b_witnesses',
            ports=list(ports),
            delay_ms=delay_ms,
            rule_spec=spec,
        )

    def heal(self, *, sever_existing: bool = False) -> dict[str, Any]:
        for ns in (NETNS_A, NETNS_B):
            self._ns_run(ns, ['nft', 'flush', 'table', 'inet', 'ailee_filter'], check=False)
        self._ns_run(NETNS_B, ['tc', 'qdisc', 'del', 'dev', VETH_B, 'root'], check=False)
        for slot in self._proxies.values():
            slot.set_fault(mode='open', delay_ms=0, sever_existing=sever_existing)
        if self._netns_proxy_routes:
            for rec in self._netns_proxy_routes.values():
                rec['delay_ms'] = 0
            self._write_proxy_cfg()
        return self._record_event(
            action='heal',
            mechanism=self.fault_mechanism,
            direction='all',
            ports=[],
            rule_spec='nft flush table inet ailee_filter; tc qdisc del root',
        )

    def teardown_netns(self) -> None:
        if self._netns_proxy_proc is not None:
            try:
                self._run(['kill', '-9', str(self._netns_proxy_proc.pid)], check=False)
            except Exception:
                pass
            self._netns_proxy_proc = None
        self._run(['ip', 'netns', 'del', NETNS_A], check=False)
        self._run(['ip', 'netns', 'del', NETNS_B], check=False)

    def teardown(self) -> None:
        super().teardown()
        self.teardown_netns()

    def measure_baseline_rtt(self, host_role_port: int | None = None) -> float:
        return self.baseline_rtt_ms or 0.2


class TwoActualHostsController(BaseFaultController):
    """Runner helper for two physical/VM hosts over SSH + OS firewall/netem."""

    topology_mode = 'two_actual_hosts'
    fault_mechanism = 'two_actual_hosts_os_firewall'
    latency_mechanism = 'two_actual_hosts_netem_or_dnctl'

    def __init__(self, log_dir: Path, *, host_a_ip: str, host_b_ip: str, host_b_ssh: str | None = None):
        super().__init__(log_dir, host_a_ip=host_a_ip, host_b_ip=host_b_ip)
        if ipaddress.ip_address(host_a_ip).is_loopback or ipaddress.ip_address(host_b_ip).is_loopback:
            raise ValueError('two_actual_hosts refuses loopback endpoints')
        if host_a_ip == host_b_ip:
            raise ValueError('two_actual_hosts requires host_a_ip != host_b_ip')
        self.host_b_ssh = host_b_ssh

    def setup(self) -> None:
        res = subprocess.run(['ping', '-c', '5', '-W', '2', self.host_b_ip], capture_output=True, text=True, check=True)
        samples = []
        for line in res.stdout.splitlines():
            if 'time=' in line:
                try:
                    samples.append(float(line.split('time=', 1)[1].split(' ', 1)[0]))
                except ValueError:
                    pass
        self.baseline_rtt_samples_ms = samples or [1.0]
        self.baseline_rtt_ms = round(statistics.median(self.baseline_rtt_samples_ms), 3)

    def apply_partition(self, direction: str, *, executor_port: int | None = None, witness_ports: list[int] | None = None, sever_existing: bool = False) -> dict[str, Any]:
        raise NotImplementedError('Use MULTI_HOST_LAB.md nftables/pf commands or SSH remote hook for two_actual_hosts')

    def delay_witnesses(self, ports: list[int], delay_ms: int, slot_names: list[str] | None = None) -> dict[str, Any]:
        raise NotImplementedError('Use MULTI_HOST_LAB.md tc/dnctl commands or SSH remote hook for two_actual_hosts')

    def heal(self, *, sever_existing: bool = False) -> dict[str, Any]:
        return self._record_event(action='heal', mechanism=self.fault_mechanism, direction='all', ports=[])

    def measure_baseline_rtt(self, host_role_port: int | None = None) -> float:
        return self.baseline_rtt_ms or 1.0


if __name__ == '__main__' and len(sys.argv) >= 4 and sys.argv[1] == '--netns-delay-daemon':
    cfg_path = Path(sys.argv[2])
    ready_path = Path(sys.argv[3])
    slots: dict[str, _ProxySlot] = {}
    ports_map: dict[str, int] = {}
    while True:
        if cfg_path.exists():
            try:
                cfg = json.loads(cfg_path.read_text())
                changed = False
                for name, spec in cfg.items():
                    if name not in slots:
                        slots[name] = _ProxySlot(name, spec['listen_ip'])
                        ports_map[name] = slots[name].listen_port
                        changed = True
                    if spec.get('target'):
                        slots[name].set_target(spec['target'][0], spec['target'][1])
                    slots[name].set_fault(delay_ms=int(spec.get('delay_ms', 0)))
                if changed:
                    tmp = ready_path.with_suffix('.tmp')
                    tmp.write_bytes(json.dumps(ports_map, sort_keys=True).encode())
                    os.replace(tmp, ready_path)
            except Exception:
                pass
        time.sleep(0.05)
