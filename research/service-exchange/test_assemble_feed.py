import json
import tempfile
import unittest
from pathlib import Path

from assemble_feed import assemble

class FeedTest(unittest.TestCase):
    def test_empty_is_real_zero_demand(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(assemble(Path(d)), b"[]\n")

    def test_order_is_independent_of_filenames(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            def put(directory, name, issuer):
                item = {"body":{"version":"ailee-service-listing/1",
                        "network":"regtest","issuer_key":issuer,"issued_at":1,
                        "listing":{"kind":"request","entry":{}}},"signature":""}
                (Path(directory)/name).write_text(json.dumps(item))
            put(first,"a.json","one")
            put(first,"b.json","two")
            put(second,"b.json","one")
            put(second,"a.json","two")
            self.assertEqual(assemble(Path(first)), assemble(Path(second)))
            self.assertEqual(len(json.loads(assemble(Path(first)))),2)

if __name__ == "__main__":
    unittest.main()
