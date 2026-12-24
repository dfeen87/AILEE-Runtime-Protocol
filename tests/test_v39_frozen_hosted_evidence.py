"""Frozen pre-reconciliation hosted result: exact artifact bytes, not fresh CI."""
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "artifacts/v39/hosted_run_51543685319"
ZIP_SHA256 = "f25eb83cc6918a407eb94765e50611e0f01edf2ac26d3a777012c710bad080dc"
SITE_DIGEST = "98aafb3fa68093aa0f481d8346f25e10922e6d72ba91759768009976ea8dad76"
CHECKOUT = "b77e185a7acfb56b7fe837510f834b12bbb046a3"

def sha(data):
    return hashlib.sha256(data).hexdigest()


class FrozenHostedEvidenceTests(unittest.TestCase):
    def test_original_site_zip_and_embedded_reports(self):
        self.assertEqual(sha((ARCHIVE / "observatory-site.zip").read_bytes()), ZIP_SHA256)
        with ZipFile(ARCHIVE / "observatory-site.zip") as archive:
            self.assertIsNone(archive.testzip())
            manifest_bytes = archive.read("site-manifest.json")
            self.assertEqual(manifest_bytes, (ARCHIVE / "site-manifest.json").read_bytes())
            self.assertEqual(archive.read("qualification.json"), (ARCHIVE / "observatory-qualification.json").read_bytes())
            manifest = json.loads(manifest_bytes)
            self.assertEqual(manifest["integrity_sha256"], SITE_DIGEST)
            payload = manifest["payload"]
            self.assertEqual(payload["mode"], "QUALIFIED_STATIC_CANDIDATE")
            self.assertEqual(len(payload["files"]), 11)
            self.assertEqual(sorted(archive.namelist()), sorted(["site-manifest.json", *payload["files"]]))
            for name, record in payload["files"].items():
                raw = archive.read(name)
                self.assertEqual(record, {"sha256": sha(raw), "bytes": len(raw)})

    def test_binding_of_regtest_and_browser_report(self):
        report = json.loads((ARCHIVE / "observatory-qualification.json").read_bytes())
        browser = json.loads((ARCHIVE / "observatory-browser-qualification.json").read_bytes())
        context = json.loads((ARCHIVE / "regtest-qualification-context.json").read_bytes())
        self.assertEqual(context["checkout_sha"], CHECKOUT)
        self.assertEqual(context["run_id"], "51543685319")
        self.assertEqual(context["run_attempt"], "1")
        self.assertEqual(report["regtest"]["report_sha256"], sha((ARCHIVE / "regtest-qualification.xml").read_bytes()))
        self.assertEqual(context["report_sha256"], report["regtest"]["report_sha256"])
        self.assertTrue(report["regtest"]["declared_same_workflow_context_checked"])
        self.assertEqual(report["mutation_campaign"]["discrepancies"], 0)
        self.assertEqual(browser["site_integrity_sha256"], SITE_DIGEST)
        self.assertEqual(browser["external_or_mutating_page_requests"], 0)
        self.assertEqual(browser["uncaught_browser_exceptions"], 0)
        self.assertTrue(browser["mutated_graph_rejected"])

    def test_frozen_archive_inventory_matches_release_manifest(self):
        manifest = json.loads((ROOT/"artifacts/v39/v39_evidence_manifest.json").read_bytes())
        expected = manifest["release_reconciliation"]["frozen_archive_sha256"]
        actual = {p.relative_to(ROOT).as_posix(): sha(p.read_bytes()) for p in ARCHIVE.iterdir() if p.is_file()}
        self.assertEqual(actual, expected)
        self.assertTrue(manifest["release_reconciled"])
        self.assertEqual(manifest["release_reconciliation"]["version"], "39.0.0")
        self.assertEqual(manifest["release_reconciliation"]["qualified_prior_pr_head"],
                         "556d7c7377770793c3411c24196691e0d8537e82")


if __name__ == "__main__":
    unittest.main()
