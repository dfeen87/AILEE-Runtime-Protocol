"""Bounded observatory regression and mutation checks (synthetic oracle fixtures)."""
import copy
import hashlib
import json
import math
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys

from scripts.observatory import build, canonical, digest, epoch_root, parse_json, verify

COMMIT = "a" * 40
TIME = "2026-12-24T07:00:00Z"
GENESIS = "0x" + hashlib.sha256(b"AILEE_HEARTBEAT_GENESIS_V39A").hexdigest()


def make_log(forge_epoch=False):
    """Independent fixture uses uniform angular steps, not executed runtime."""
    prev, last_anchor, last_epoch = GENESIS, "none", 0
    rows = []
    for tick in range(1, 501):
        theta = tick * 0.126
        epoch = math.floor(theta / math.tau)
        phase = f"{theta % math.tau:.12f}"
        rollover = epoch != last_epoch
        outcome = "EPOCH_ROLLOVER" if rollover else "PHASE_ADVANCE"
        eroot = epoch_root(epoch) if rollover else "none"
        if rollover and epoch == 1 and forge_epoch:
            eroot = "0x" + "f" * 64
        state = "0x" + hashlib.sha256(
            f"AILEE_HB_TICK_V1|{prev}|{tick}|{phase}|{epoch}|{outcome}|{eroot}".encode()
        ).hexdigest()
        anchor = "none"
        if rollover:
            anchor = "0x" + hashlib.sha256(epoch.to_bytes(8, "big") + state.encode()).hexdigest()
            last_anchor = anchor
        rows.append(dict(record_type="heartbeat_tick", tick_index=tick,
                         phase=float(phase), phase_repr=phase, raw_theta=theta, epoch_id=epoch,
                         completed_epochs=epoch, previous_root=prev, state_root=state,
                         epoch_exec_root=eroot, transition_outcome=outcome,
                         local_anchor_commitment=anchor, state_accepted=True))
        prev, last_epoch = state, epoch
    rows.append(dict(record_type="heartbeat_summary", status="COMPLETED",
                     build_heartbeat_enabled=True, ticks_requested=500, ticks_executed=500,
                     initial_tick_index=0, final_tick_index=500, completed_epochs=last_epoch,
                     final_epoch_id=last_epoch, genesis_root=GENESIS, final_state_root=prev,
                     final_local_anchor_commitment=last_anchor, error_message=""))
    return "\n".join(json.dumps(x, separators=(",", ":")) for x in rows) + "\n"


def rehash(bundle):
    bundle["integrity_sha256"] = digest(canonical(bundle["payload"]))
    return bundle


class ObservatoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.log = make_log()
        cls.bundle = build(cls.log, COMMIT, TIME, "123")

    def test_fixed_graph_and_deterministic_bytes(self):
        result = verify(self.bundle)
        self.assertEqual((result["ticks"], result["epochs"], result["nodes"], result["edges"]), (500, 10, 522, 521))
        self.assertFalse(result["producer_identity_verified"])
        self.assertFalse(result["on_chain_settled"])
        self.assertEqual(canonical(self.bundle), canonical(build(self.log, COMMIT, TIME, "123")))
        ids = {node["id"] for node in self.bundle["payload"]["graph"]["nodes"]}
        self.assertEqual(len(ids), 522)
        self.assertTrue(all(e["source"] in ids and e["target"] in ids for e in self.bundle["payload"]["graph"]["edges"]))

    def test_digest_and_rehashed_graph_tampering(self):
        corrupt = copy.deepcopy(self.bundle)
        corrupt["payload"]["graph"]["edges"][1]["target"] = "invented"
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            verify(corrupt)
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify(rehash(corrupt))

    def test_rehashed_fake_settlement_and_authority(self):
        for field, value in [("on_chain_settled", True), ("authorization", "APPROVED"), ("identity_verified", True)]:
            corrupt = copy.deepcopy(self.bundle)
            corrupt["payload"]["boundary"][field] = value
            with self.assertRaises(ValueError):
                verify(rehash(corrupt))

    def test_semantically_forged_epoch_root_with_recomputed_hash_chain(self):
        with self.assertRaisesRegex(ValueError, "execution root mismatches"):
            build(make_log(forge_epoch=True), COMMIT, TIME)

    def test_truncated_duplicate_and_wrong_summary(self):
        rows = self.log.splitlines()
        for changed in [rows[:-1], rows[:8] + [rows[7]] + rows[8:], [rows[0].replace('"tick_index":1', '"tick_index":1,"tick_index":1')] + rows[1:]]:
            with self.assertRaises(ValueError):
                build("\n".join(changed) + "\n", COMMIT, TIME)

    def test_unrecognized_or_sensitive_diagnostic_fields_rejected(self):
        rows = self.log.splitlines()
        rec = json.loads(rows[0])
        rec["unrecognized_data"] = "not permitted in distributable evidence"
        with self.assertRaisesRegex(ValueError, "Unrecognized"):
            build("\n".join([json.dumps(rec)] + rows[1:]), COMMIT, TIME)
        with self.assertRaises(ValueError):
            build("[HeartbeatOrchestrator] diagnostic\n" + self.log, COMMIT, TIME)

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate JSON key"):
            parse_json('{"payload":{},"payload":{}}')

    def test_reported_freshness_bound(self):
        recent = datetime(2026, 12, 24, 7, 0, 30, tzinfo=timezone.utc)
        self.assertEqual(verify(self.bundle, 60, recent)["reported_timestamp_age_seconds"], 30)
        with self.assertRaisesRegex(ValueError, "stale or in the future"):
            verify(self.bundle, 10, recent)
        with self.assertRaises(ValueError):
            verify(self.bundle, 60, datetime(2026, 12, 24, 6, 59, tzinfo=timezone.utc))

    def test_invalid_source_identity_and_time(self):
        for commit, stamp in [("invalid", TIME), (COMMIT, "2026-12-24")]:
            with self.assertRaises(ValueError):
                build(self.log, commit, stamp)

    def test_cli_build_verify_and_fail(self):
        script = Path(__file__).resolve().parents[1] / "scripts/observatory.py"
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "heartbeat.txt"
            out = Path(tmp) / "bundle.json"
            log.write_text(self.log, encoding="ascii")
            cmd = [sys.executable, str(script)]
            subprocess.run(cmd + ["build", "--log", str(log), "--out", str(out),
                                  "--source-commit", COMMIT, "--recorded-at", TIME], check=True, capture_output=True)
            subprocess.run(cmd + ["verify", "--bundle", str(out)], check=True, capture_output=True)
            out.write_bytes(out.read_bytes()[:-10])
            bad = subprocess.run(cmd + ["verify", "--bundle", str(out)], capture_output=True)
            self.assertNotEqual(bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
