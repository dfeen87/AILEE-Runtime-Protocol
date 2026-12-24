#!/usr/bin/env python3
"""
Phase 39G End-to-End Scientific and Engineering Qualification Runner.

Runs and records real observed outputs from:
1. Normal CMake build (-DENABLE_HEARTBEAT=OFF) + CTest + fail-closed heartbeat mutation gate.
2. Genuine heartbeat CMake build (-DENABLE_HEARTBEAT=ON) + CTest.
3. Dual 500-tick heartbeat deterministic execution + byte-exact replay verification.
4. Dual-Clock deterministic replay equivalence (build/ailee_dual_clock).
5. Python & FastAPI integration/regression + regtest + mutation pytest suite.
6. TypeScript typecheck & Jest suite.
7. Phase 39F laboratory & isolated regtest campaign.
8. SHA-256 inventory of all changed/added v39 source files and v12/v39 artifacts.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO_ROOT / "artifacts" / "v39" / "v39_evidence_manifest.json"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return "0x" + h.hexdigest()


def _run(cmd: List[str], env: Dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=merged_env,
        capture_output=True,
        text=True,
        check=check,
    )


def _parse_ctest_summary(output: str) -> Dict[str, Any]:
    m = re.search(r"(\d+)% tests passed,\s*(\d+) tests failed out of (\d+)", output)
    return {
        "percent_passed": int(m.group(1)) if m else 0,
        "failed": int(m.group(2)) if m else -1,
        "total": int(m.group(3)) if m else 0,
    }


def main() -> int:
    manifest: Dict[str, Any] = {
        "phase": "39G",
        "baseline_version_preserved": "38.0.0",
        "proposed_version": "39.0.0",
        "release_reconciled": False,
        "branch": _run(["git", "rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip(),
        "head_commit_before_manifest": _run(["git", "rev-parse", "HEAD"]).stdout.strip(),
    }

    # 1. Normal build (-DENABLE_HEARTBEAT=OFF) + fail-closed heartbeat mutation gate
    normal_dir = Path(tempfile.mkdtemp(prefix="ailee_build_normal_"))
    try:
        _run(["cmake", "-S", ".", "-B", str(normal_dir), "-DENABLE_HEARTBEAT=OFF", "-DBUILD_TESTS=ON", "-DCMAKE_BUILD_TYPE=Release"])
        _run(["cmake", "--build", str(normal_dir), "--parallel"])
        ct_norm = _run(["ctest", "--test-dir", str(normal_dir), "--output-on-failure"])
        hb_disabled_mut = _run(
            [str(normal_dir / "ailee_node"), "--heartbeat", "--simulate-wnn", "--ticks", "500"],
            check=False,
        )
        assert hb_disabled_mut.returncode != 0, "Normal build MUST reject --heartbeat --simulate-wnn"
        manifest["normal_build_off"] = {
            "cmake_flag": "-DENABLE_HEARTBEAT=OFF",
            "ctest": _parse_ctest_summary(ct_norm.stdout),
            "heartbeat_disabled_gate_rejected_nonzero_exit": hb_disabled_mut.returncode,
        }
    finally:
        shutil.rmtree(normal_dir, ignore_errors=True)

    # 2. Genuine Heartbeat build (-DENABLE_HEARTBEAT=ON) + CTest + Deterministic Replay
    _run(["cmake", "-S", ".", "-B", "build", "-DENABLE_HEARTBEAT=ON", "-DBUILD_TESTS=ON", "-DCMAKE_BUILD_TYPE=Release"])
    _run(["cmake", "--build", "build", "--parallel"])
    ct_on = _run(["ctest", "--test-dir", "build", "--output-on-failure"])

    run1 = _run(["./build/ailee_node", "--heartbeat", "--simulate-wnn", "--ticks", "500"])
    run2 = _run(["./build/ailee_node", "--heartbeat", "--simulate-wnn", "--ticks", "500"])
    assert run1.stdout == run2.stdout, "Heartbeat 500-tick output must replay byte-for-byte deterministically"
    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
        tf.write(run1.stdout)
        hb_tmp = Path(tf.name)
    try:
        hb_ver = _run([".venv/bin/python", "scripts/verify_heartbeat_log.py", "--log", str(hb_tmp), "--expected-ticks", "500", "--min-epochs", "1"])
        manifest["heartbeat_build_on"] = {
            "cmake_flag": "-DENABLE_HEARTBEAT=ON",
            "ctest": _parse_ctest_summary(ct_on.stdout),
            "heartbeat_500_tick_deterministic_replay_match": run1.stdout == run2.stdout,
            "heartbeat_verifier_output": hb_ver.stdout.strip(),
            "heartbeat_log_sha256": _sha256_file(hb_tmp),
        }
    finally:
        hb_tmp.unlink(missing_ok=True)

    # 3. Dual-Clock deterministic replay equivalence
    with tempfile.TemporaryDirectory(prefix="ailee_dc_replay_") as dtmp:
        replay_in = Path(dtmp) / "replay.json"
        replay_in.write_text(
            json.dumps([
                {"kind": 0, "fast_ticks": 60},
                {
                    "kind": 2,
                    "source": "REPLAY_INPUT",
                    "source_seq": 1,
                    "block": {
                        "height": 1,
                        "block_hash": "a" * 64,
                        "prev_block_hash": "0" * 64,
                        "chainwork": "0" * 63 + "4",
                        "confirmations": 1,
                        "chain_name": "simulated",
                        "informational_block_time": 1700000001,
                        "connected": True,
                    },
                },
                {"kind": 0, "fast_ticks": 60},
            ]),
            encoding="utf-8",
        )
        dc1 = _run(["./build/ailee_dual_clock", "--mode", "SIMULATED", "--replay", str(replay_in)])
        dc2 = _run(["./build/ailee_dual_clock", "--mode", "SIMULATED", "--replay", str(replay_in)])
        assert dc1.stdout == dc2.stdout, "Dual-Clock replay mismatch"
        dc_json = json.loads(dc1.stdout)
        manifest["dual_clock_replay_deterministic_match"] = (dc1.stdout == dc2.stdout)
        manifest["dual_clock_replay_state_root"] = dc_json["local_state_root"]
        manifest["dual_clock_replay_journal_hash"] = dc_json["last_journal_entry_hash"]

    # 4. Run Phase 39F laboratory (updates artifacts/v39/phase39f_laboratory_report.json)
    _run([".venv/bin/python", "scripts/run_phase39f_laboratory.py"])
    _run(["./build/ailee_independence_audit"]).stdout  # regenerate fresh? already archived cleanly

    # 5. Full Python + FastAPI + Regtest + Mutation pytest suite
    py_res = _run([".venv/bin/python", "-m", "pytest", "-v"])
    py_summary_line = [ln for ln in py_res.stdout.splitlines() if "passed" in ln][-1].strip()
    manifest["pytest_suite"] = {
        "command": ".venv/bin/python -m pytest -v",
        "exit_code": py_res.returncode,
        "summary": py_summary_line,
    }

    # 6. TypeScript typecheck & Jest
    _run(["npm", "run", "typecheck"])
    jest_res = _run(["npm", "test", "--", "--runInBand"])
    jest_output = jest_res.stdout + "\n" + jest_res.stderr
    suites_m = re.search(r"Test Suites:\s*([^\n]+)", jest_output)
    tests_m = re.search(r"Tests:\s*([^\n]+)", jest_output)
    manifest["typescript_suite"] = {
        "typecheck_exit_code": 0,
        "jest_suites": suites_m.group(1).strip() if suites_m else "unknown",
        "jest_tests": tests_m.group(1).strip() if tests_m else "unknown",
    }

    # 7. Source & Artifact SHA-256 Hashes
    diff_files = [
        p.strip()
        for p in _run(["git", "diff", "--name-only", "main...HEAD"]).stdout.splitlines()
        if p.strip()
    ]
    untracked = [
        p.strip()
        for p in _run(["git", "ls-files", "--others", "--exclude-standard"]).stdout.splitlines()
        if p.strip() and not p.startswith(".venv")
    ]
    all_changed = sorted(set(diff_files + untracked))
    source_hashes: Dict[str, str] = {}
    for rel in all_changed:
        fp = REPO_ROOT / rel
        if fp.is_file() and not rel.startswith("artifacts/"):
            source_hashes[rel] = _sha256_file(fp)

    artifact_hashes: Dict[str, str] = {}
    for sub in ("v12", "v39"):
        adir = REPO_ROOT / "artifacts" / sub
        if adir.exists():
            for fp in sorted(adir.rglob("*")):
                if fp.is_file() and fp != MANIFEST_PATH:
                    artifact_hashes[str(fp.relative_to(REPO_ROOT))] = _sha256_file(fp)

    manifest["source_sha256_hashes"] = source_hashes
    manifest["artifact_sha256_hashes"] = artifact_hashes

    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Qualification complete. Wrote {MANIFEST_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
