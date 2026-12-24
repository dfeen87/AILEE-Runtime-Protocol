import sys
from pathlib import Path
from datetime import datetime, timezone
import tempfile
import unittest
import json

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import observatory_promotion as p


def evidence(timestamp):
    return {"payload": {"summary": {"recorded_at_utc": timestamp}}}


def manifest(digest):
    return {"integrity_sha256": digest}


class PromotionTests(unittest.TestCase):
    def test_newer_recorded_snapshot_promotable(self):
        now = datetime(2026, 12, 24, 10, tzinfo=timezone.utc)
        self.assertEqual(p.promotion_decision(manifest("new"), manifest("old"),
                         evidence("2026-12-24T09:00:00Z"), evidence("2026-12-24T08:00:00Z"), now), "PROMOTE")

    def test_stale_equal_future_and_old_candidate_rejected(self):
        now = datetime(2026, 12, 24, 10, tzinfo=timezone.utc)
        for new, old in [
            ("2026-12-24T08:00:00Z", "2026-12-24T09:00:00Z"),
            ("2026-12-24T09:00:00Z", "2026-12-24T09:00:00Z"),
            ("2026-12-24T11:00:00Z", "2026-12-24T09:00:00Z"),
            ("2026-12-21T09:00:00Z", "2026-12-20T09:00:00Z"),
        ]:
            with self.subTest(new=new, old=old), self.assertRaises(ValueError):
                p.promotion_decision(manifest("new"), manifest("old"), evidence(new), evidence(old), now)

    def test_identical_digest_is_noop(self):
        self.assertEqual(p.promotion_decision(manifest("same"), manifest("same"), {}, {},
                         datetime.now(timezone.utc)), "ALREADY_PUBLISHED")

    def test_browser_reports_fail_closed(self):
        report = dict(schema="ailee-observatory-browser-smoke-v1",
                      scope="LOCALHOST_CHROME_SMOKE_NOT_PUBLIC_DEPLOYMENT", browser="Chrome/159.0",
                      site_integrity_sha256="a"*64, external_or_mutating_page_requests=0,
                      uncaught_browser_exceptions=0, **dict.fromkeys(p.BROWSER_FLAGS, True))
        p.validate_browser(report, "a"*64)
        for key in [*p.BROWSER_FLAGS, "site_integrity_sha256", "external_or_mutating_page_requests",
                    "uncaught_browser_exceptions", "scope", "browser"]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                p.validate_browser(dict(report, **{key: 1}), "a"*64)

    def test_config_isolated_project_only(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/"site").mkdir()
            p.write_config(root)
            rc = json.loads((root/".firebaserc").read_text())
            cfg = json.loads((root/"firebase.json").read_text())
            self.assertEqual(rc["projects"], {"default": "calintio-ailee-observatory"})
            self.assertEqual(rc["targets"][p.PROJECT]["hosting"][p.TARGET], [p.PROJECT])
            self.assertEqual(cfg["hosting"][0]["public"], "site")
            with self.assertRaises(FileExistsError):
                p.write_config(root)


if __name__ == "__main__":
    unittest.main()
