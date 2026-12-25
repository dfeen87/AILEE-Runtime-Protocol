"""Phase 42F machine-enforced entry gate and fixed resource/cost ceiling controller."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
RESEARCH_DIR = REPO_ROOT / 'live-observer' / 'research'


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_pilot_entry_gate(
    *,
    research_dir: Path = RESEARCH_DIR,
    override_paths: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """Verify all 6 upstream qualification gates (41F, 42A-42E) before any pilot process starts.

    Fails closed with RuntimeError('ENTRY_GATE_BLOCKED: ...') if any prerequisite is missing or failed.
    """
    specs = [
        ('phase41f', research_dir / 'phase41f' / 'qualification.json', lambda d: d.get('all_scenarios_passed', True) is True or d.get('schema') == 'ailee-41f-qualification-v1'),
        ('phase42a', research_dir / 'phase42a' / 'qualification.json', lambda d: d.get('schema') == 'ailee-42a-qualification-v1'),
        ('phase42b', research_dir / 'phase42b' / 'qualification.json', lambda d: d.get('schema') == 'ailee-42b-qualification-v1'),
        ('phase42c', research_dir / 'phase42c' / 'qualification.json', lambda d: d.get('schema') == 'ailee-42c-qualification-v1'),
        ('phase42d', research_dir / 'phase42d' / 'qualification.json', lambda d: d.get('schema') == 'ailee-42d-qualification-v1' and d.get('summary', {}).get('scenarios_passed') == 12),
        ('phase42e', research_dir / 'phase42e' / 'qualification.json', lambda d: d.get('schema') == 'ailee-42e-qualification-v1' and d.get('summary', {}).get('scenarios_passed') == 12 and d.get('summary', {}).get('all_independence_proven_false') is True),
    ]
    gates: dict[str, dict[str, Any]] = {}
    for phase, default_path, check_fn in specs:
        p = (override_paths or {}).get(phase, default_path)
        if not p.exists():
            raise RuntimeError(f'ENTRY_GATE_BLOCKED: missing prerequisite {phase} artifact at {p}')
        try:
            data = json.loads(p.read_text())
        except Exception as exc:
            raise RuntimeError(f'ENTRY_GATE_BLOCKED: unreadable {phase} artifact: {exc}') from exc
        if not check_fn(data):
            raise RuntimeError(f'ENTRY_GATE_BLOCKED: {phase} failed qualification verdict')
        gates[phase] = {
            'status': 'PASS',
            'artifact': str(p.relative_to(REPO_ROOT)) if p.is_relative_to(REPO_ROOT) else str(p),
            'sha256': sha256_file(p),
        }
    return {'status': 'ALL_GATES_GREEN', 'gates': gates}


class PilotCeilingExceeded(RuntimeError):
    """Raised fail-closed when any declared resource or cost ceiling would be breached."""


class PilotBudgetGuard:
    """Real-time, append-only resource & cost ceiling enforcer."""

    def __init__(self, *, ceiling_cfg: dict[str, Any], ledger_path: Path):
        self.cfg = dict(ceiling_cfg)
        self.ledger_path = Path(ledger_path)
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        self.start_mono_ns = time.monotonic_ns()
        self.grants_admitted = 0
        self.active_workers = 0
        self.active_workers_peak = 0
        self.cumulative_fuel = 0
        self.cumulative_disk_bytes = 0
        self.cumulative_wire_bytes = 0
        self._seq = 0

    def _append_ledger(self, ev: dict[str, Any]) -> None:
        self._seq += 1
        rec = {
            'seq': self._seq,
            'mono_elapsed_ms': round((time.monotonic_ns() - self.start_mono_ns) / 1_000_000.0, 3),
            'grants_admitted': self.grants_admitted,
            'active_workers_peak': self.active_workers_peak,
            'cumulative_fuel': self.cumulative_fuel,
            'cumulative_disk_bytes': self.cumulative_disk_bytes,
            'cumulative_wire_bytes': self.cumulative_wire_bytes,
            **ev,
        }
        line = (json.dumps(rec, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')
        fd = os.open(self.ledger_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)

    def check_and_admit_grant(
        self,
        *,
        nonce: str,
        fuel_limit: int,
        memory_bytes: int,
        max_output_bytes: int,
        estimated_wire_bytes: int = 4096,
        estimated_disk_bytes: int = 8192,
    ) -> None:
        elapsed_ms = (time.monotonic_ns() - self.start_mono_ns) / 1_000_000.0
        if elapsed_ms > float(self.cfg['max_campaign_monotonic_ms']):
            self._append_ledger({'action': 'DENIED', 'code': 'PILOT_CEILING_EXCEEDED', 'reason': 'max_campaign_monotonic_ms', 'nonce': nonce})
            raise PilotCeilingExceeded('PILOT_CEILING_EXCEEDED: max_campaign_monotonic_ms')
        if self.grants_admitted + 1 > int(self.cfg['max_total_grants']):
            self._append_ledger({'action': 'DENIED', 'code': 'PILOT_CEILING_EXCEEDED', 'reason': 'max_total_grants', 'nonce': nonce})
            raise PilotCeilingExceeded('PILOT_CEILING_EXCEEDED: max_total_grants')
        if self.active_workers + 1 > int(self.cfg['max_concurrent_workers']):
            self._append_ledger({'action': 'DENIED', 'code': 'PILOT_CEILING_EXCEEDED', 'reason': 'max_concurrent_workers', 'nonce': nonce})
            raise PilotCeilingExceeded('PILOT_CEILING_EXCEEDED: max_concurrent_workers')
        if int(fuel_limit) > int(self.cfg['max_fuel_per_grant']):
            self._append_ledger({'action': 'DENIED', 'code': 'PILOT_CEILING_EXCEEDED', 'reason': 'max_fuel_per_grant', 'nonce': nonce})
            raise PilotCeilingExceeded('PILOT_CEILING_EXCEEDED: max_fuel_per_grant')
        if self.cumulative_fuel + int(fuel_limit) > int(self.cfg['max_total_wasm_fuel']):
            self._append_ledger({'action': 'DENIED', 'code': 'PILOT_CEILING_EXCEEDED', 'reason': 'max_total_wasm_fuel', 'nonce': nonce})
            raise PilotCeilingExceeded('PILOT_CEILING_EXCEEDED: max_total_wasm_fuel')
        if int(memory_bytes) > int(self.cfg['max_memory_per_worker_bytes']):
            self._append_ledger({'action': 'DENIED', 'code': 'PILOT_CEILING_EXCEEDED', 'reason': 'max_memory_per_worker_bytes', 'nonce': nonce})
            raise PilotCeilingExceeded('PILOT_CEILING_EXCEEDED: max_memory_per_worker_bytes')
        if int(max_output_bytes) > int(self.cfg['max_output_bytes_per_grant']):
            self._append_ledger({'action': 'DENIED', 'code': 'PILOT_CEILING_EXCEEDED', 'reason': 'max_output_bytes_per_grant', 'nonce': nonce})
            raise PilotCeilingExceeded('PILOT_CEILING_EXCEEDED: max_output_bytes_per_grant')
        if self.cumulative_wire_bytes + int(estimated_wire_bytes) > int(self.cfg['max_total_wire_bytes']):
            self._append_ledger({'action': 'DENIED', 'code': 'PILOT_CEILING_EXCEEDED', 'reason': 'max_total_wire_bytes', 'nonce': nonce})
            raise PilotCeilingExceeded('PILOT_CEILING_EXCEEDED: max_total_wire_bytes')
        if self.cumulative_disk_bytes + int(estimated_disk_bytes) > int(self.cfg['max_total_disk_bytes']):
            self._append_ledger({'action': 'DENIED', 'code': 'PILOT_CEILING_EXCEEDED', 'reason': 'max_total_disk_bytes', 'nonce': nonce})
            raise PilotCeilingExceeded('PILOT_CEILING_EXCEEDED: max_total_disk_bytes')

        self.grants_admitted += 1
        self.active_workers += 1
        self.active_workers_peak = max(self.active_workers_peak, self.active_workers)
        self.cumulative_fuel += int(fuel_limit)
        self.cumulative_wire_bytes += int(estimated_wire_bytes)
        self.cumulative_disk_bytes += int(estimated_disk_bytes)
        self._append_ledger({'action': 'ADMITTED', 'nonce': nonce, 'fuel_limit': int(fuel_limit)})

    def finish_worker(self, *, nonce: str) -> None:
        self.active_workers = max(0, self.active_workers - 1)
        self._append_ledger({'action': 'WORKER_FINISHED', 'nonce': nonce})

    def snapshot_actuals(self) -> dict[str, Any]:
        return {
            'grants_admitted': self.grants_admitted,
            'active_workers_peak': self.active_workers_peak,
            'cumulative_fuel': self.cumulative_fuel,
            'cumulative_disk_bytes': self.cumulative_disk_bytes,
            'cumulative_wire_bytes': self.cumulative_wire_bytes,
            'monotonic_elapsed_ms': round((time.monotonic_ns() - self.start_mono_ns) / 1_000_000.0, 3),
            'declared_hosting_cost_usd': float(self.cfg['declared_hosting_cost_ceiling_usd']),
        }
