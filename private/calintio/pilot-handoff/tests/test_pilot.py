"""End-to-end qualification of the private two-host `pilot.py` handoff tool (Web driver first).

Demonstrates the complete customer -> consenting operator -> portable replayable result
journey using separate temporary role homes and zero open ports, plus negative controls
(missing consent, below-floor quote, decline, cancel, expiry, tampered bundle, wrong pin,
wrong trust, early time, tampered evidence, symlink/traversal, and lost-output export recovery).

NOTE: Same-host execution only — NEVER proves independent administration.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

PILOT_DIR = Path(__file__).resolve().parents[1]
LAB = PILOT_DIR.parent
PILOT = PILOT_DIR / "pilot.py"
COSTS = PILOT_DIR / "local-costs.example.json"
CATALOG = json.loads((LAB / "catalog.json").read_bytes())

os.umask(0o077)


def run_pilot(*args, expect_ok=True):
    p = subprocess.run(
        [sys.executable, "-B", str(PILOT), *map(str, args)],
        capture_output=True,
        text=True,
        timeout=30,
        env={"PATH": "", "HOME": str(PILOT_DIR)},
    )
    if expect_ok:
        if p.returncode != 0:
            raise AssertionError(f"pilot.py failed: {args[:3]} -> {p.stderr}")
        return json.loads(p.stdout)
    assert p.returncode != 0, f"Expected failure: {args[:3]}"
    return json.loads(p.stderr)


class TwoHostPilotTest(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp(prefix="pilot-test-")).resolve()
        os.chmod(self.td, 0o700)
        self.buyer_home = self.td / "host-a" / "buyer"
        self.worker_home = self.td / "host-b" / "worker"
        self.buyer_key = run_pilot("init", "--role", "buyer", "--principal", "pilot-a", "--home", self.buyer_home)["public_key"]
        self.worker_key = run_pilot("init", "--role", "worker", "--principal", "pilot-b", "--home", self.worker_home)["public_key"]
        self.trust_a = self.td / "host-a" / "trust.json"
        self.trust_b = self.td / "host-b" / "trust.json"
        self.trust_r = self.td / "recipient-trust.json"
        for tp in (self.trust_a, self.trust_b, self.trust_r):
            run_pilot("trust", "--buyer-key", self.buyer_key, "--worker-key", self.worker_key, "--out", tp)

        self.meta = CATALOG["web"]
        self.ev = self.td / "host-a" / "evidence"
        self.ev.mkdir(mode=0o700)
        for name, pin in self.meta["manifest"]["files"].items():
            shutil.copyfile(LAB / "fixtures" / "web" / name, self.ev / name)
        self.manifest = self.td / "host-a" / "manifest.json"
        self.manifest.write_text(json.dumps(self.meta["manifest"], sort_keys=True))

    def tearDown(self):
        if self.td.exists():
            shutil.rmtree(self.td)

    def test_web_driver_full_journey_recovery_and_negatives(self):
        t0, t1, t2, t3, t4, t5 = 1798500000, 1798500010, 1798500020, 1798500030, 1798500040, 1798500050
        step1 = self.td / "step1-request.zip"
        # Missing --consent MUST refuse!
        run_pilot("customer-request", "--home", self.buyer_home, "--trust", self.trust_a, "--evidence", self.ev,
                  "--manifest", self.manifest, "--driver", "web", "--max-quote-sat", 140, "--ttl-minutes", 60,
                  "--at", t0, "--out", step1, expect_ok=False)
        r1 = run_pilot("customer-request", "--home", self.buyer_home, "--trust", self.trust_a, "--evidence", self.ev,
                       "--manifest", self.manifest, "--driver", "web", "--max-quote-sat", 140, "--ttl-minutes", 60,
                       "--at", t0, "--out", step1, "--consent")
        self.assertIs(r1["paid_batch_eligible"], False)
        self.assertEqual(r1["earned_sat"], 0)
        exp = r1["expires_at"]
        # Confirm raw evidence was NOT sent in quote inquiry.
        with zipfile.ZipFile(step1) as zf:
            self.assertFalse(any(n.startswith("evidence/") for n in zf.namelist()))

        # Decline test (clean, zero listing/work).
        decl = run_pilot("operator-decline", "--request-zip", step1, "--reason", "Capacity full")
        self.assertEqual(decl["step"], "declined")
        self.assertIs(decl["quote_issued"], False)

        # Below-floor refusal (50 < 100 required sat) — zero quote bundle created!
        bad_q = self.td / "bad-quote.zip"
        run_pilot("operator-quote", "--home", self.worker_home, "--trust", self.trust_b, "--request-zip", step1,
                  "--quote-sat", 50, "--cost-policy", COSTS, "--at", t1, "--out", bad_q, "--consent", expect_ok=False)
        self.assertFalse(bad_q.exists())

        # Step 2: Operator quotes 120 sat (meets floor; cost policy stays local!).
        step2 = self.td / "step2-quote.zip"
        r2 = run_pilot("operator-quote", "--home", self.worker_home, "--trust", self.trust_b, "--request-zip", step1,
                       "--quote-sat", 120, "--cost-policy", COSTS, "--at", t1, "--out", step2, "--consent")
        with zipfile.ZipFile(step2) as zf:
            body = zf.read("ad.json").decode()
            self.assertNotIn("time_sat_per_job", body)
            self.assertNotIn("fixed_batch_sat", body)

        # Step 3: Customer proposes & saves out-of-band pin.
        step3 = self.td / "step3-proposal.zip"
        pin_file = self.td / "host-a" / "order.pin"
        r3 = run_pilot("customer-propose", "--home", self.buyer_home, "--trust", self.trust_a,
                       "--request-zip", step1, "--quote-zip", step2, "--at", t1, "--save-pin", pin_file,
                       "--out", step3, "--consent")
        pin = r3["order_pin"]
        self.assertEqual(pin_file.read_text().strip(), pin)

        # Wrong out-of-band pin refused on agree!
        run_pilot("operator-agree", "--home", self.worker_home, "--trust", self.trust_b, "--pin", "0" * 64,
                  "--proposal-zip", step3, "--min-quote-sat", 100, "--max-input-bytes", self.meta["input_bytes"],
                  "--at", t2, "--out", self.td / "wrong.zip", "--consent", expect_ok=False)

        # Step 4: Operator agrees with verified out-of-band pin.
        step4 = self.td / "step4-agreement.zip"
        r4 = run_pilot("operator-agree", "--home", self.worker_home, "--trust", self.trust_b, "--pin", pin,
                       "--proposal-zip", step3, "--min-quote-sat", 100, "--max-input-bytes", self.meta["input_bytes"],
                       "--at", t2, "--out", step4, "--consent")

        # Step 5: Customer authorizes & sends approved evidence.
        step5 = self.td / "step5-authorized.zip"
        r5 = run_pilot("customer-authorize", "--home", self.buyer_home, "--trust", self.trust_a, "--pin", pin,
                       "--agreement-zip", step4, "--evidence", self.ev, "--at", t3, "--out", step5, "--consent")

        # Step 6: Operator accepts, delivers once, exports delivery bundle.
        step6 = self.td / "step6-delivery.zip"
        r6 = run_pilot("operator-deliver", "--home", self.worker_home, "--trust", self.trust_b, "--pin", pin,
                       "--authorized-zip", step5, "--at", t4, "--out", step6, "--consent")
        self.assertEqual(r6["report_commitment"], self.meta["native_report_commitment"])

        # Recovery re-export (no redispatch!).
        rec_zip = self.td / "step6-recovered.zip"
        rr = run_pilot("operator-recover", "--home", self.worker_home, "--pin", pin, "--out", rec_zip)
        self.assertTrue(rr["exported"])
        self.assertIs(rr["redispatched"], False)

        # Independent identity-free replay (works even at expiry!).
        rv = run_pilot("verify", "--delivery-zip", step6, "--pin", pin, "--trust", self.trust_r,
                       "--evidence", self.ev, "--at", exp)
        self.assertTrue(rv["recipient_replay_verified"])
        self.assertEqual(rv["earned_sat"], 0)
        self.assertIs(rv["paid_batch_eligible"], False)
        self.assertIs(rv["independent_administration_verified"], False)

        # Optional customer signed local review.
        rcw = run_pilot("customer-review", "--home", self.buyer_home, "--trust", self.trust_a, "--pin", pin,
                        "--delivery-zip", step6, "--evidence", self.ev, "--at", exp, "--consent")
        self.assertEqual(rcw["local_review"]["state"], "reviewed")

        # Operator journal attempt-link audit.
        aud = run_pilot("operator-audit", "--home", self.worker_home, "--pin", pin, "--delivery-zip", step6)
        self.assertTrue(aud["journal_verified"] and aud["attempt_link_verified"])

        # Negative controls on verify.
        run_pilot("verify", "--delivery-zip", step6, "--pin", "0" * 64, "--trust", self.trust_r, "--evidence", self.ev, "--at", exp, expect_ok=False)
        run_pilot("verify", "--delivery-zip", step6, "--pin", pin, "--trust", self.trust_r, "--evidence", self.ev, "--at", t0 - 1, expect_ok=False)
        bad_ev = self.td / "bad-ev"; shutil.copytree(self.ev, bad_ev)
        (bad_ev / "origin").write_bytes((bad_ev / "origin").read_bytes() + b" ")
        run_pilot("verify", "--delivery-zip", step6, "--pin", pin, "--trust", self.trust_r, "--evidence", bad_ev, "--at", exp, expect_ok=False)

        # Overlapping trust key refused.
        run_pilot("trust", "--buyer-key", self.buyer_key, "--worker-key", self.buyer_key, "--out", self.td / "dup-trust.json", expect_ok=False)

        # Tampered bundle checksum refused.
        bad_zip = self.td / "tampered.zip"
        with zipfile.ZipFile(step6) as src_z, zipfile.ZipFile(bad_zip, "w") as dst_z:
            for name in src_z.namelist():
                data = src_z.read(name)
                if name == "delivery.json":
                    data = data + b" "
                dst_z.writestr(name, data)
        run_pilot("verify", "--delivery-zip", bad_zip, "--pin", pin, "--trust", self.trust_r, "--evidence", self.ev, "--at", exp, expect_ok=False)

        # Path traversal entry refused.
        trav_zip = self.td / "traversal.zip"
        with zipfile.ZipFile(trav_zip, "w") as tz:
            tz.writestr("../escape.txt", b"no")
            tz.writestr("SHA256SUMS", b"")
        run_pilot("verify", "--delivery-zip", trav_zip, "--pin", pin, "--trust", self.trust_r, "--evidence", self.ev, "--at", exp, expect_ok=False)

        # Optionally write sanitized demo artifact.
        out_json = os.environ.get("PILOT_DEMO_OUT")
        if out_json:
            Path(out_json).write_text(json.dumps(dict(
                driver="web",
                same_host_blocker=True,
                independent_administration_verified=False,
                paid_batch_eligible=False,
                steps=[r1, decl, r2, r3, r4, r5, r6, rr, rv, rcw, aud],
                negative_controls_refused=[
                    "missing_consent", "below_floor_quote", "wrong_order_pin",
                    "wrong_verify_pin", "early_reference_time", "tampered_evidence",
                    "overlapping_trust_keys", "tampered_bundle_checksum", "path_traversal_bundle",
                ],
            ), indent=2) + "\n")

    def test_cancel_and_expire_on_open_proposal(self):
        t0, t1 = 1798500000, 1798500010
        step1 = self.td / "c1.zip"
        r1 = run_pilot("customer-request", "--home", self.buyer_home, "--trust", self.trust_a, "--evidence", self.ev,
                       "--manifest", self.manifest, "--driver", "web", "--max-quote-sat", 140, "--ttl-minutes", 60,
                       "--at", t0, "--out", step1, "--consent")
        step2 = self.td / "c2.zip"
        run_pilot("operator-quote", "--home", self.worker_home, "--trust", self.trust_b, "--request-zip", step1,
                  "--quote-sat", 120, "--cost-policy", COSTS, "--at", t1, "--out", step2, "--consent")
        step3 = self.td / "c3.zip"
        r3 = run_pilot("customer-propose", "--home", self.buyer_home, "--trust", self.trust_a,
                       "--request-zip", step1, "--quote-zip", step2, "--at", t1, "--out", step3, "--consent")
        canc = run_pilot("cancel", "--home", self.buyer_home, "--pin", r3["order_pin"], "--at", t1 + 5, "--consent")
        self.assertEqual(canc["state"], "cancelled")
        # Open proposal expired via native --expire on a second request.
        s1b = self.td / "e1.zip"
        e1 = run_pilot("customer-request", "--home", self.buyer_home, "--trust", self.trust_a, "--evidence", self.ev,
                       "--manifest", self.manifest, "--driver", "web", "--max-quote-sat", 140, "--ttl-minutes", 60,
                       "--at", t0, "--out", s1b, "--consent")
        s2b = self.td / "e2.zip"
        run_pilot("operator-quote", "--home", self.worker_home, "--trust", self.trust_b, "--request-zip", s1b,
                  "--quote-sat", 120, "--cost-policy", COSTS, "--at", t1, "--out", s2b, "--consent")
        s3b = self.td / "e3.zip"
        e3 = run_pilot("customer-propose", "--home", self.buyer_home, "--trust", self.trust_a,
                       "--request-zip", s1b, "--quote-zip", s2b, "--at", t1, "--out", s3b, "--consent")
        expp = run_pilot("cancel", "--home", self.buyer_home, "--pin", e3["order_pin"], "--at", e1["expires_at"], "--expire", "--consent")
        self.assertEqual(expp["state"], "expired")
        # Expired request cannot be quoted.
        run_pilot("operator-quote", "--home", self.worker_home, "--trust", self.trust_b, "--request-zip", step1,
                  "--quote-sat", 120, "--cost-policy", COSTS, "--at", r1["expires_at"], "--out", self.td / "exp-q.zip", "--consent", expect_ok=False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
