"""Phase 42F machine-enforced entry gate and fixed resource/cost ceiling controller."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
RESEARCH_DIR = REPO_ROOT / 'live-observer' / 'research'


def _all_scenarios_passed(data: dict[str, Any], field: str, expected: tuple[str, ...]) -> bool:
    scenarios = data.get(field)
    return (
        isinstance(scenarios, dict)
        and set(scenarios) == set(expected)
        and all(isinstance(scenarios[name], dict) and scenarios[name].get('passed') is True for name in expected)
    )


def _phase_passes(phase: str, data: dict[str, Any]) -> bool:
    """Require substantive qualification evidence; a matching schema is not a pass verdict."""
    schemas = {
        'phase41f': 'ailee-41f-qualification-v1',
        'phase42a': 'ailee-42a-qualification-v1',
        'phase42b': 'ailee-42b-qualification-v1',
        'phase42c': 'ailee-42c-qualification-v1',
        'phase42d': 'ailee-42d-qualification-v1',
        'phase42e': 'ailee-42e-qualification-v1',
    }
    if data.get('schema') != schemas[phase]:
        return False

    if phase == 'phase41f':
        seams = data.get('recovery', {}).get('crash_seams', [])
        expected_seams = (
            'SEAM_1_AFTER_EXIT_AUTH',
            'SEAM_2_SUCCESSIVE_RECOVERY_AND_SECOND_SIGKILL',
            'SEAM_3_AFTER_POP_BEFORE_ACTIVE_SWITCH',
            'SEAM_4_AFTER_QUARANTINE_CLEAR_BEFORE_PENDING_CLEAR',
        )
        controls = data.get('authority_finality_controls', [])
        expected_controls = {
            'replay_pre_quarantine_spent_grant', 'reuse_spent_grant_id_epoch2',
            'revive_terminal_hold_sigkill_grant', 'revive_terminal_hold_quarantine_grant',
            'redispatch_terminal_hold_grant_id_epoch2', 'promote_terminal_hold_in_ledger',
            'retired_key_epoch2_grant', 'retired_key_epoch2_continuity_checkpoint',
            'competing_replacement_pop_without_supersession',
        }
        backfill = data.get('backfill', {})
        omissions = data.get('merkle_omission_controls', {})
        return (
            [s.get('seam') for s in seams] == list(expected_seams)
            and sum(int(s.get('sigkill_count', 0)) for s in seams) == 5
            and all(len(s.get('child_returncodes', [])) == int(s.get('sigkill_count', -1)) for s in seams)
            and all(all(rc == -9 for rc in s.get('child_returncodes', [])) for s in seams)
            and seams[1].get('candidate_key_preserved_across_attempts') is True
            and len(backfill.get('receipts', [])) == 14
            and len(backfill.get('wrapped', [])) == 14
            and set(c.get('name') for c in controls) == expected_controls
            and set(omissions) == {'omitted_quarantined', 'omitted_terminal_hold'}
            and all(o.get('omitted_outcome') for o in omissions.values())
            and data.get('executions', {}).get('g4', {}).get('post', {}).get('status') == 200
        )

    if phase == 'phase42a':
        nc = data.get('negative_controls', {})
        preauth = (
            'oversized_frame_pre_auth', 'over_deep_cbor_pre_auth',
            'indefinite_map_pre_auth', 'indefinite_bytes_pre_auth',
            'noncanonical_int_pre_auth', 'duplicate_map_key_pre_auth',
            'unsorted_map_keys_pre_auth', 'trailing_garbage_pre_auth',
        )
        policy = nc.get('pre_handshake_and_zero_rtt_disabled', {})
        return (
            all(nc.get(k, {}).get('pre_auth_rejected') is True
                and nc[k].get('crypto_verifications_before') == nc[k].get('crypto_verifications_after')
                for k in preauth)
            and nc.get('tls12_downgrade_rejected', {}).get('rejected') is True
            and policy.get('raw_pre_handshake_rejected') is True
            and policy.get('crypto_verifications_unchanged') is True
            and all(policy.get(side, {}).get('tls_min_version') == 'TLSv1_3'
                    and policy.get(side, {}).get('tls_max_version') == 'TLSv1_3'
                    and policy.get(side, {}).get('max_early_data_size') == 0
                    for side in ('client_policy', 'server_policy'))
            and nc.get('raw_key_role_collision', {}).get('rejected') is True
        )

    if phase == 'phase42b':
        required = tuple(f's{i:02d}_' + suffix for i, suffix in enumerate((
            'happy_and_deterministic_replay', 'lost_ack_after_receipt',
            'inflight_lost_ack_concurrent_retry', 'simultaneous_duplicate_race',
            'lost_request_before_persist', 'issuer_sigkill_recovery',
            'executor_sigkill_hold_finality', 'persistent_outage_unknown_hold',
            'idempotency_slot_collision', 'unauthorized_retrieval_and_impersonation',
            'stale_epoch_and_retired_key', 'return_path_receipt_splice',
            'crash_containment_and_corrupt_journal',
        ), 1))
        evidence = data.get('scenario_evidence', {})
        collision = evidence.get('s09_idempotency_slot_collision', {})
        return (
            _all_scenarios_passed(data, 'scenario_evidence', required)
            and collision.get('error_code') == 'IDEMPOTENCY_CONFLICT'
            and collision.get('leaked_original_receipt') is False
        )

    if phase == 'phase42c':
        required = tuple(f's{i:02d}_' + suffix for i, suffix in enumerate((
            'federated_transparent_happy', 'ts_outage_and_backfill',
            'ts_restart_continuity', 'epistemic_inclusion_not_authority',
            'epistemic_consistency_not_completeness', 'monotonic_deadline_and_late_counterfactual',
            'targeted_timeout_root_collapse', 'shared_root_structural_hold',
            'witness_cas_409_overlap_and_restart', 'same_size_split_view_equivocation',
            'restricted_c2sp_framing_and_ext_reject', 'sidecar_corruption_preserves_local_finality',
            'role_separation_violation_control', 'wrong_checkpoint_vote_and_root_splice',
        ), 1))
        ev = data.get('scenario_evidence', {})
        c4 = ev.get('s04_epistemic_inclusion_not_authority', {})
        false_auth = data.get('epistemic_false_auth_control', {})
        c9 = ev.get('s09_witness_cas_409_overlap_and_restart', {})
        c11 = ev.get('s11_restricted_c2sp_framing_and_ext_reject', {})
        process_manifest = data.get('process_domains', {}).get('process_manifest', [])
        process_pids = [p.get('pid') for p in process_manifest]
        process_state_dirs = [p.get('state_dir') for p in process_manifest]
        expected_process_roles = {
            'node-issuer', 'node-executor', 'receipt-service',
            *(f'witness-w{i}' for i in range(7)),
        }
        return (
            _all_scenarios_passed(data, 'scenario_evidence', required)
            and data.get('process_domains', {}).get('separate_process_count') == 10
            and len(process_manifest) == 10 and len(set(process_pids)) == 10
            and all(type(pid) is int and pid > 0 for pid in process_pids)
            and data.get('process_domains', {}).get('campaign_driver_pid') not in process_pids
            and {p.get('role') for p in process_manifest} == expected_process_roles
            and len(set(process_state_dirs)) == 10
            and all(type(p) is str and Path(p).is_absolute() for p in process_state_dirs)
            and c4.get('overall_verdict') == 'REJECT' and c4.get('axis5_valid') is True
            and false_auth.get('axis1_active_issuer_valid') is False
            and false_auth.get('axis5_transparency_and_witness') is True
            and false_auth.get('overall_verdict') == 'REJECT'
            and c9.get('race_winner_status') == 200 and c9.get('race_loser_status') == 409
            and c11.get('validly_signed_4line_ext_status') == 400
        )

    if phase == 'phase42d':
        summary = data.get('summary', {})
        scenarios = data.get('scenarios', {})
        return (
            summary.get('scenarios_passed') == 12
            and summary.get('mutations_rejected') == 13
            and len(scenarios) == 12
            and all(isinstance(s, dict) and s.get('passed') is True for s in scenarios.values())
        )

    if phase == 'phase42e':
        summary = data.get('summary', {})
        return (
            summary.get('scenarios_passed') == 12
            and summary.get('mutations_rejected') == 13
            and summary.get('all_independence_proven_false') is True
            and summary.get('canary_leaks_detected') == 0
            and _all_scenarios_passed(data, 'scenarios', tuple(f's{i:02d}_' + suffix for i, suffix in enumerate((
                'opt_in_opt_out_separation', 'canary_leakage_scan', 'identical_workload_unlinkability',
                'public_only_verification_boundary', 'selective_and_full_authorized_openings',
                'forged_mismatched_opening_rejections', 'dishonest_public_outcome_class_rejected',
                'coarse_window_anti_ordering', 'declared_dependency_overlap_warnings',
                'disjoint_manifests_never_prove_independence', 'observed_correlated_timeout_overrides_disjoint',
                'tampered_and_unsigned_manifest_rejected',
            ), 1)))
        )
    return False


def _offline_audit_passes(phase: str, archive_path: Path) -> bool:
    """Run the phase's standalone auditor and require its full mutation gate to pass."""
    phase_dir = RESEARCH_DIR / phase
    context_name = 'fixture-trust.json' if phase == 'phase41f' else 'fixture-context.json'
    if phase == 'phase41f':
        command = [sys.executable, str(phase_dir / 'audit.py'), '--report', str(archive_path),
                   '--context', str(phase_dir / context_name), '--mutations']
    elif phase == 'phase42a':
        command = [sys.executable, str(phase_dir / 'audit.py'), '--report', str(archive_path),
                   '--context', str(phase_dir / context_name), '--mutations']
    else:
        command = [sys.executable, str(phase_dir / f'verify_{phase}_archive.py'),
                   '--archive', str(archive_path), '--context', str(phase_dir / context_name), '--mutations']
    try:
        result = subprocess.run(command, cwd=REPO_ROOT, capture_output=True, text=True, timeout=90)
        if result.returncode != 0:
            return False
        verdict = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return False

    expected_mutations = {
        'phase41f': 14,
        'phase42a': 12,
        'phase42b': 14,
        'phase42c': 15,
        'phase42d': 13,
        'phase42e': 13,
    }[phase]
    if phase in ('phase41f', 'phase42a'):
        return len(verdict.get('archive_mutations_rejected', [])) == expected_mutations
    if phase in ('phase42b', 'phase42c'):
        return verdict.get('all_mutations_rejected') is True and verdict.get('mutation_count') == expected_mutations
    return (
        verdict.get('baseline', {}).get('verified') is True
        and verdict.get('mutations_tested') == expected_mutations
        and verdict.get('mutations_rejected') == expected_mutations
    )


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
        ('phase41f', research_dir / 'phase41f' / 'qualification.json'),
        ('phase42a', research_dir / 'phase42a' / 'qualification.json'),
        ('phase42b', research_dir / 'phase42b' / 'qualification.json'),
        ('phase42c', research_dir / 'phase42c' / 'qualification.json'),
        ('phase42d', research_dir / 'phase42d' / 'qualification.json'),
        ('phase42e', research_dir / 'phase42e' / 'qualification.json'),
    ]
    gates: dict[str, dict[str, Any]] = {}
    for phase, default_path in specs:
        p = (override_paths or {}).get(phase, default_path)
        if not p.exists():
            raise RuntimeError(f'ENTRY_GATE_BLOCKED: missing prerequisite {phase} artifact at {p}')
        try:
            artifact_bytes = p.read_bytes()
            artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
            data = json.loads(artifact_bytes)
        except Exception as exc:
            raise RuntimeError(f'ENTRY_GATE_BLOCKED: unreadable {phase} artifact: {exc}') from exc
        if not _phase_passes(phase, data) or not _offline_audit_passes(phase, p):
            raise RuntimeError(f'ENTRY_GATE_BLOCKED: {phase} failed independent qualification audit')
        if sha256_file(p) != artifact_sha256:
            raise RuntimeError(f'ENTRY_GATE_BLOCKED: {phase} artifact changed during qualification audit')
        gates[phase] = {
            'status': 'PASS',
            'artifact': str(p.relative_to(REPO_ROOT)) if p.is_relative_to(REPO_ROOT) else str(p),
            'sha256': artifact_sha256,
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

    def record_external_denial(self, *, nonce: str, reason: str, spawn_count: int) -> None:
        if spawn_count != 0:
            raise ValueError('a denied grant must have spawn_count == 0')
        self._append_ledger({
            'action': 'DENIED',
            'code': 'PILOT_CEILING_EXCEEDED',
            'reason': reason,
            'nonce': nonce,
            'spawn_count': 0,
            'enforced_by': 'node_executor_durable_admission',
        })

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
