"""H.4 bounded publication packaging with provenance and mutation gates."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from scripts.observatory import build as heartbeat_build, canonical, digest
from scripts.governed_graph import build as graph_build
from scripts.observatory_publication import build_package, verify_package, coordinates

ROOT=Path(__file__).resolve().parents[1]
SOURCE=coordinates("a"*40,"123456789","1")
TIME="2026-12-24T07:52:00Z"
PACKAGED="2026-12-24T07:53:03Z"
NATIVE=json.loads((ROOT/"artifacts/v39/phase39h2_governed_graph_sample.json").read_text())["payload"]["inputs"]

def fixture(source=SOURCE, recorded=TIME):
    # The native sample's actual sources are intentionally different. Rebuild
    # its synthetic inputs in a test-only declared matching CI context.
    h=heartbeat_build(NATIVE["heartbeat"]["payload"]["evidence"]["heartbeat_log"],
                      source["checkout_sha"],recorded,source["run_id"])
    g=graph_build(h,NATIVE["synthetic_accepted_wal"],NATIVE["probe_summary"],
                  NATIVE["synthetic_observation"],source["checkout_sha"],source["run_id"])
    return canonical(h)+b"\n",canonical(g)+b"\n"

class PublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.h,cls.g=fixture()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.hb=self.root/"hb.json";self.gb=self.root/"gb.json";self.out=self.root/"snapshot"
        self.hb.write_bytes(self.h);self.gb.write_bytes(self.g)
    def tearDown(self):
        self.tmp.cleanup()
    def build(self,packaged=PACKAGED,source=SOURCE,out=None):
        return build_package(self.hb,self.gb,out or self.out,source,packaged)
    def alter_manifest(self,mutator):
        p=self.out/"manifest.json";m=json.loads(p.read_text());mutator(m["payload"])
        m["integrity_sha256"]=digest(canonical(m["payload"]));p.write_bytes(canonical(m)+b"\n")
    def test_roundtrip_exact_file_inventory_and_deterministic_bytes(self):
        m=self.build();self.assertEqual(m,verify_package(self.out,SOURCE))
        self.assertEqual(m["payload"]["summary"]["reported_packaging_delay_seconds"],63)
        self.assertEqual(m["payload"]["summary"]["vertices"],541)
        self.assertEqual(m["payload"]["summary"]["edges"],544)
        self.assertEqual(len(m["payload"]["files"]),6)
        second=self.root/"next";self.assertEqual(m,self.build(out=second))
        self.assertEqual({p.name:p.read_bytes() for p in self.out.iterdir()},
                         {p.name:p.read_bytes() for p in second.iterdir()})
    def test_no_overwrite_and_changed_attempt_has_distinct_id(self):
        m=self.build()
        with self.assertRaisesRegex(ValueError,"already exists"):self.build()
        second=coordinates(SOURCE["checkout_sha"],SOURCE["run_id"],"2")
        self.assertNotEqual(m["payload"]["snapshot_id"],self.build(source=second,out=self.root/"attempt2")["payload"]["snapshot_id"])
        with self.assertRaisesRegex(ValueError,"coordinates mismatch"):verify_package(self.out,second)
    def test_timestamp_window_and_identity(self):
        for time in ("2026-12-24T07:51:59Z","2026-12-24T08:52:01Z","2026-12-24T07:52:00+00:00"):
            with self.assertRaises(ValueError):self.build(packaged=time)
            self.assertFalse(self.out.exists())
        edge=self.build(packaged="2026-12-24T08:52:00Z")
        nextm=self.build(out=self.root/"another")
        self.assertNotEqual(edge["payload"]["snapshot_id"],nextm["payload"]["snapshot_id"])
    def test_reject_different_source_or_run(self):
        for other in (coordinates("b"*40,SOURCE["run_id"],"1"),coordinates(SOURCE["checkout_sha"],"999","1")):
            with self.assertRaisesRegex(ValueError,"source does not match"):self.build(source=other)
            self.assertFalse(self.out.exists())
    def test_reject_mixed_run_embedded_heartbeat_even_with_same_coordinates(self):
        h,_=fixture(recorded="2026-12-24T07:51:59Z")
        self.hb.write_bytes(h)
        with self.assertRaisesRegex(ValueError,"Embedded heartbeat differs"):self.build()
    def test_reject_noncanonical_or_digest_changed_evidence(self):
        self.hb.write_bytes(self.h.rstrip())
        with self.assertRaisesRegex(ValueError,"Noncanonical"):self.build()
        self.hb.write_bytes(self.h)
        g=json.loads(self.g);g["payload"]["boundary"]["on_chain_settled"]=True
        g["integrity_sha256"]=digest(canonical(g["payload"]))
        self.gb.write_bytes(canonical(g)+b"\n")
        with self.assertRaises(ValueError):self.build()
    def test_reject_extra_file_missing_file_or_symlink(self):
        self.build();p=self.out/"unapproved-wallet.json";p.write_text("{}")
        with self.assertRaisesRegex(ValueError,"allowlist"):verify_package(self.out)
        p.unlink();index=self.out/"index.html";index.unlink()
        with self.assertRaisesRegex(ValueError,"allowlist"):verify_package(self.out)
        index.symlink_to(ROOT/"web/observatory/index.html")
        with self.assertRaisesRegex(ValueError,"regular file"):verify_package(self.out)
    def test_reject_rehashed_viewer_tampering(self):
        self.build();p=self.out/"observatory.js";raw=p.read_bytes()+b"\n// altered"
        p.write_bytes(raw)
        self.alter_manifest(lambda m:m["files"].update({p.name:{"sha256":digest(raw),"bytes":len(raw)}}))
        with self.assertRaisesRegex(ValueError,"differ from reconstruction"):verify_package(self.out)
    def test_reject_rehashed_false_live_or_authority_claim(self):
        self.build()
        for key in ("live_network","producer_authenticated","authority_independently_verified","on_chain_settled"):
            self.alter_manifest(lambda m:m["boundary"].update({key:True}))
            with self.assertRaisesRegex(ValueError,"differ from reconstruction"):verify_package(self.out)
    def test_reject_rehashed_fake_landing_and_manifest_identity(self):
        self.build();p=self.out/"snapshot.html";raw=p.read_bytes()+b"<p>LIVE</p>";p.write_bytes(raw)
        self.alter_manifest(lambda m:m["files"].update({p.name:{"sha256":digest(raw),"bytes":len(raw)}}))
        with self.assertRaisesRegex(ValueError,"differ from reconstruction"):verify_package(self.out)
    def test_cli_build_verify_and_declared_coordinates(self):
        exe=[sys.executable,str(ROOT/"scripts/observatory_publication.py")]
        coords=["--source-commit",SOURCE["checkout_sha"],"--run-id",SOURCE["run_id"],"--run-attempt","1"]
        r=subprocess.run(exe+["build","--heartbeat",str(self.hb),"--graph",str(self.gb),"--out",str(self.out),"--packaged-at",PACKAGED]+coords,capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
        v=subprocess.run(exe+["verify","--directory",str(self.out)]+coords,capture_output=True,text=True)
        self.assertEqual(v.returncode,0,v.stderr);self.assertEqual(json.loads(r.stdout),json.loads(v.stdout))
        denied=subprocess.run(exe+["verify","--directory",str(self.out),"--run-id","123"],capture_output=True,text=True)
        self.assertNotEqual(denied.returncode,0)

if __name__=="__main__":unittest.main()
