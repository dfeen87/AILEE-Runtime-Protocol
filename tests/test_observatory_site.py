"""H.6 site assembly controls. JUnit sample is a test-only fixture."""
import json
from pathlib import Path
import tempfile
import unittest
from scripts.observatory import build as hb_build,canonical
from scripts.governed_graph import build as graph_build
from scripts.observatory_publication import build_package,coordinates
from scripts.observatory_qualification import qualify,context,wire
from scripts.observatory_site import build,files,verify

ROOT=Path(__file__).resolve().parents[1]
INPUT=json.loads((ROOT/"artifacts/v39/phase39h2_governed_graph_sample.json").read_text())["payload"]["inputs"]
SRC=coordinates("c"*40,"54321","1")
JUNIT=b'<testsuites><testsuite name="pytest" tests="2" errors="0" failures="0" skipped="0"><testcase classname="tests.test_regtest_dual_clock" name="test_dual_clock_cli_mode_guards_and_replay"/><testcase classname="tests.test_regtest_dual_clock" name="test_regtest_observation_unavailable_and_controlled_reorg"/></testsuite></testsuites>'

class SiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.root=Path(cls.temp.name)
        h=hb_build(INPUT["heartbeat"]["payload"]["evidence"]["heartbeat_log"],SRC["checkout_sha"],"2026-12-24T08:00:00Z",SRC["run_id"])
        g=graph_build(h,INPUT["synthetic_accepted_wal"],INPUT["probe_summary"],INPUT["synthetic_observation"],SRC["checkout_sha"],SRC["run_id"])
        a=cls.root/"h";b=cls.root/"g";a.write_bytes(canonical(h)+b"\n");b.write_bytes(canonical(g)+b"\n")
        cls.pkg=cls.root/"package";build_package(a,b,cls.pkg,SRC,"2026-12-24T08:01:00Z")
        cls.reg=cls.root/"reg.xml";cls.reg.write_bytes(JUNIT)
        cls.ctx=cls.root/"context.json";cls.ctx.write_bytes(wire(context(JUNIT,SRC["checkout_sha"],SRC["run_id"],SRC["run_attempt"],"Bitcoin Core daemon version v30.2.0 bitcoind"))+b"\n")
        cls.q=cls.root/"q.json";cls.q.write_bytes(wire(qualify(cls.pkg,cls.reg,cls.ctx,True))+b"\n")
        cls.old=cls.root/"old.json";cls.old.write_bytes(wire(qualify(cls.pkg,cls.reg))+b"\n")
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def test_qualified_site_exact_allowlist_and_unchanged_offline_files(self):
        d=self.root/"strict"
        m=build(self.pkg,self.q,self.reg,self.ctx,d);out,expected=files(self.pkg,self.q,self.reg,self.ctx)
        verify(d,out);self.assertEqual(m,expected)
        self.assertEqual(m["payload"]["mode"],"QUALIFIED_STATIC_CANDIDATE")
        self.assertEqual(len(m["payload"]["files"]),11)
        self.assertEqual((d/"evidence"/"index.html").read_bytes(),(self.pkg/"index.html").read_bytes())
        self.assertIn(b"connect-src 'none'",(d/"evidence"/"index.html").read_bytes())
        self.assertIn(b"connect-src 'self'",(d/"index.html").read_bytes())
        self.assertIn(b'referrer" content="no-referrer"',(d/"index.html").read_bytes())
        self.assertNotIn(b"regtest.xml",b" ".join(n.encode() for n in out))
        with self.assertRaisesRegex(ValueError,"destination exists"):build(self.pkg,self.q,self.reg,self.ctx,d)
    def test_retrospective_preview_never_passes_strict_gate(self):
        d=self.root/"preview";m=build(self.pkg,self.old,self.reg,None,d,True)
        self.assertEqual(m["payload"]["mode"],"RETROSPECTIVE_PREVIEW_ONLY")
        with self.assertRaisesRegex(ValueError,"context missing"):files(self.pkg,self.old,self.reg,None,False)
        with self.assertRaisesRegex(ValueError,"Preview/context"):files(self.pkg,self.q,self.reg,self.ctx,True)
    def test_report_mutation_rejected_even_if_canonical(self):
        p=self.root/"mutated.json";q=json.loads(self.q.read_bytes());q["mutation_campaign"]["negative_cases_rejected"]=24;p.write_bytes(wire(q)+b"\n")
        with self.assertRaisesRegex(ValueError,"differs from independent reconstruction"):files(self.pkg,p,self.reg,self.ctx)
    def test_verify_rejects_extra_file_and_altered_public_loader(self):
        d=self.root/"mutate";out,_=files(self.pkg,self.q,self.reg,self.ctx)
        for n,v in out.items():
            p=d/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(v)
        (d/"unexpected.txt").write_text("extra")
        with self.assertRaisesRegex(ValueError,"inventory mismatch"):verify(d,out)
        (d/"unexpected.txt").unlink();p=d/"public-loader.js";p.write_bytes(p.read_bytes()+b"\n// altered")
        with self.assertRaisesRegex(ValueError,"file mismatch"):verify(d,out)

if __name__=="__main__":unittest.main()
