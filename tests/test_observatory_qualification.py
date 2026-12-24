"""H.5 independent reference audit, mutation observability, regtest controls."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from scripts.observatory import build as hb_build,canonical
from scripts.governed_graph import build as graph_build
from scripts.observatory_publication import build_package,coordinates
from scripts.observatory_qualification import independent,campaign,regtest_report,context,qualify,wire

ROOT=Path(__file__).resolve().parents[1]
INPUT=json.loads((ROOT/"artifacts/v39/phase39h2_governed_graph_sample.json").read_text())["payload"]["inputs"]
SRC=coordinates("b"*40,"98765","1");TIME="2026-12-24T07:00:00Z";END="2026-12-24T07:01:00Z"
VERSION="Bitcoin Core daemon version v30.2.0 bitcoind"
def report():
    # JUnit format control only, not real regtest execution evidence.
    return b'<testsuites><testsuite name="pytest" tests="2" errors="0" failures="0" skipped="0"><testcase classname="tests.test_regtest_dual_clock" name="test_dual_clock_cli_mode_guards_and_replay"/><testcase classname="tests.test_regtest_dual_clock" name="test_regtest_observation_unavailable_and_controlled_reorg"/></testsuite></testsuites>'

class QualificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.root=Path(cls.temp.name)
        h=hb_build(INPUT["heartbeat"]["payload"]["evidence"]["heartbeat_log"],SRC["checkout_sha"],TIME,SRC["run_id"])
        g=graph_build(h,INPUT["synthetic_accepted_wal"],INPUT["probe_summary"],INPUT["synthetic_observation"],SRC["checkout_sha"],SRC["run_id"])
        a=cls.root/"h";b=cls.root/"g";a.write_bytes(canonical(h)+b"\n");b.write_bytes(canonical(g)+b"\n")
        cls.package=cls.root/"pkg";build_package(a,b,cls.package,SRC,END)
        cls.report=cls.root/"regtest.xml";cls.report.write_bytes(report())
        cls.ctx=cls.root/"context.json";cls.ctx.write_bytes(wire(context(report(),SRC["checkout_sha"],SRC["run_id"],SRC["run_attempt"],VERSION))+b"\n")
    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()
    def test_reference_checks_actual_rows_and_counts(self):
        r=independent(self.package)
        self.assertEqual((r["tick_roots"],r["empty_epoch_roots"],r["local_commitments"],r["wal_record_digests"],r["synthetic_block_and_journal_pairs"]),(500,10,10,4,2))
        self.assertEqual((r["graph_vertices"],r["graph_edges"],r["content_file_digests"]),(541,544,6))
    def test_full_campaign_observed_outcomes_and_fault_reaches_oracle(self):
        r=campaign(self.package,SRC)
        self.assertEqual((r["positive_controls"],r["positive_controls_accepted"]),(2,2))
        self.assertEqual((r["negative_cases"],r["negative_cases_rejected"],r["discrepancies"]),(23,23,0))
        self.assertIn("Epoch 1 execution root mismatches",r["cases"][-1]["reason"])
        self.assertEqual(len({c["case"] for c in r["cases"]}),r["total"])
        self.assertTrue(all(c["expected"]==c["observed"] for c in r["cases"]))
    def test_junit_controls_skip_failure_and_fabricated_denominator(self):
        self.assertEqual(regtest_report(report())["tests"],2)
        for raw in [
            report().replace(b'tests="2"',b'tests="3"'),
            report().replace(b'skipped="0"',b'skipped="1"'),
            report().replace(b'/>',b'><skipped/></testcase>',1).replace(b'skipped="0"',b'skipped="1"'),
            report().replace(b'/>',b'><failure/></testcase>',1).replace(b'failures="0"',b'failures="1"'),
            report().replace(b'test_dual_clock_cli_mode_guards_and_replay',b'test_unrelated'),
            b'<!DOCTYPE testsuites [<!ENTITY q "a">]>'+report(),
        ]:
            with self.assertRaises((ValueError,ET.ParseError)):regtest_report(raw)
    def test_context_rejects_wrong_report_and_source(self):
        for key,value in (("run_attempt","2"),("run_id","9999"),("checkout_sha","c"*40),("report_sha256","0"*64),("bitcoin_core_version","wrong")):
            p=self.root/"badcontext.json";c=json.loads(self.ctx.read_bytes());c[key]=value;p.write_bytes(wire(c)+b"\n")
            with self.assertRaisesRegex(ValueError,"context does not match"):qualify(self.package,self.report,p,True)
        with self.assertRaisesRegex(ValueError,"context missing"):qualify(self.package,self.report,None,True)
    def test_complete_qualification_with_matching_declared_context(self):
        r=qualify(self.package,self.report,self.ctx,True)
        self.assertTrue(r["regtest"]["declared_same_workflow_context_checked"])
        self.assertEqual(r["mutation_campaign"]["discrepancies"],0)
    def test_historical_report_without_context_cannot_claim_same_workflow(self):
        r=qualify(self.package,self.report)
        self.assertFalse(r["regtest"]["declared_same_workflow_context_checked"])

if __name__=="__main__":unittest.main()
