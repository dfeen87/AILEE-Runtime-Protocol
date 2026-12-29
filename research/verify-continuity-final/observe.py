"""Offline read-only Observatory projection for a trusted local verifier.

No HTTP, promotion, report import, operator database, secrets or cache.
The recipient supplies the CLI path, independent policy digest and evaluation time.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess


def require(ok):
    if not ok:
        raise ValueError("unusable verification result")


def observe(binary, evidence, policy, policy_sha256, at):
    unknown = dict(comparison="unavailable", integrity=None, site_fresh=None,
                   directory_fresh=None, heartbeat_link=None, historical_inclusion=None,
                   inclusion_at_selected_tip=None, live_verified=False, authority=False)
    try:
        require(re.fullmatch("[0-9a-f]{64}", policy_sha256) and 0 < at < 2**64)
        run = subprocess.run([Path(binary).resolve(strict=True), "service", "verify-continuity",
                              "--evidence", evidence, "--policy", policy, "--at", str(at)],
                             env={"PATH": ""}, capture_output=True, stdin=subprocess.DEVNULL,
                             timeout=20)
        require(run.returncode in (0, 3) and not run.stderr and len(run.stdout) <= 16384)
        v = json.loads(run.stdout)
        require(v["version"] == "ailee-continuity-report/1" and v["evaluated_at"] == at
                and v["policy_sha256"] == policy_sha256
                and v["scope"] == "offline_comparison_under_supplied_pins_and_time"
                and v["eligible"] is (run.returncode == 0))
        for key in ("operational_authority", "work_authorized", "settlement_verified",
                    "funding_verified", "continuity_anchored", "bitcoin_finality_verified",
                    "historical_capture_authenticated", "pin_source_independence_verified",
                    "independent_administration_verified", "physical_execution_verified",
                    "publisher_identity_verified", "simultaneity_verified", "historical_time_verified"):
            require(v[key] is False)
        h, b, d = v["heartbeat"], v["bitcoin"], v["directory"]
        require(h["signatures_verified"] is True and h["predecessor_verified"] is True
                and h["association_signed_by_ci"] is False and h["latest_run_verified"] is False
                and h["github_attestation_verified"] is False and d["signature_verified"] is True
                and v["site"]["body_rehashed"] is False and v["site"]["live_https_peer_authenticated"] is False
                and b["historical_inclusion_verified"] is True and b["chain_selection_verified"] is False
                and b["association"] == "archived_transaction_only" and v["earned_sat"] == 0)
        holds = v["holds"]
        require(type(holds) is list and all(re.fullmatch("[a-z_]{1,48}", s) for s in holds)
                and (not holds) == v["eligible"])
        site = 0 <= at - v["site"]["observed_at"] <= v["max_capture_age"]
        require(type(d["fresh"]) is bool and type(b["qualifies_at_selected_tip"]) is bool
                and v["eligible"] == (site and d["fresh"] and b["qualifies_at_selected_tip"]))
        return run.returncode, dict(
            comparison="historical_match" if v["eligible"] else "historical_hold",
            evaluated_at=at, holds=holds, evidence_id=v["evidence_id"],
            integrity="verified_against_supplied_pins", site_fresh=site,
            directory_fresh=d["fresh"], signed_expiry=d["expires_at"],
            status_generated_at=d["generated_at"], heartbeat_link=True,
            ignite_runs=h["runs"], synthetic=h["synthetic"],
            historical_inclusion=True, inclusion_at_selected_tip=b["qualifies_at_selected_tip"],
            inclusion_scope=b["association"], observed_height=b["observed"]["height"],
            historical_depth=b["confirmations"], live_verified=False, authority=False)
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
        return 1, unknown


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "evidence", "policy"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--policy-sha256", required=True)
    parser.add_argument("--at", required=True, type=int)
    code, result = observe(**vars(parser.parse_args()))
    print(json.dumps(result, indent=2, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
