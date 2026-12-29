"""Stop paths on fresh dedicated service identities. No wallet or node required."""

import os
import secrets
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from premium import HERE, Case, choices, encode, init, parse


class Decisions(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.b, self.o = (Path(td.name).resolve() / r for r in ("buyer", "operator"))
        m = parse((HERE / "catalog.json").read_bytes())["web"]["manifest"]
        init(self.b, "buyer", "bcrt1qkdxkzy7s8n4y5fd0l7w9hq28s8q9uvxqyk4dk5", m, HERE / "fixtures/web")
        init(self.o, "operator", "bcrt1q5j57m22pe6t3yqcutmmwyw2p02g4wm5674y3y8")
        self.step(self.b, "pair", peer=Case(self.o).s["key"])
        self.step(self.o, "pair", peer=Case(self.b).s["key"])
        self.draft = {
            "kind": "request",
            "entry": {
                "request_id": secrets.token_hex(32),
                "opt_in": True,
                "driver": "web",
                "evidence_sha256": Case(self.b).s["evidence_sha256"],
                "max_quote_sat": 11000,
                "expires_at": int(time.time()) + 300,
            },
        }

    def step(self, root, action, **kw):
        case = Case(root)
        case.apply(action, case.s["revision"], True, **kw)
        return case.s

    def request(self):
        self.step(self.b, "draft", file=encode(self.draft))
        self.step(self.b, "request")
        self.step(self.o, "inquiry", file=(self.b / "01-request.zip").read_bytes())

    def test_wrong_digest_duplicate_and_expired_drafts(self):
        for changes in ({"evidence_sha256": "0" * 64}, {"max_quote_sat": 100}, {"expires_at": 1}, {"opt_in": False}):
            with self.assertRaises(ValueError):
                self.step(
                    self.b, "draft", file=encode({"kind": "request", "entry": {**self.draft["entry"], **changes}})
                )
        with self.assertRaises(ValueError):
            self.step(self.b, "draft", file=b'{"kind":"x",' + encode(self.draft)[1:])
        self.assertFalse((self.b / "request.json").exists())

    def test_operator_can_decline(self):
        self.request()
        self.assertEqual(choices(self.step(self.o, "stop")), [])
        self.assertFalse((self.o / "02-quote.zip").exists())
        self.assertEqual(Case(self.o).ex("inbox")["orders"], [])

    def test_buyer_cancels_before_evidence_release(self):
        self.request()
        self.step(self.o, "quote", amount=10000)
        self.step(self.b, "read_quote", file=(self.o / "02-quote.zip").read_bytes())
        pin = self.step(self.b, "propose")["pin"]
        self.step(self.o, "proposal", file=(self.b / "03-proposal.zip").read_bytes(), pin=pin)
        self.step(self.o, "agree")
        self.step(self.b, "agreement", file=(self.o / "04-agreement.zip").read_bytes())
        self.step(self.b, "approve")
        self.step(self.b, "stop")
        with self.assertRaises(ValueError):
            self.step(self.b, "authorize")
        self.assertFalse((self.b / "05-authorized.zip").exists())
        self.assertEqual(Case(self.b).ex("inbox")["orders"][0]["state"], "cancelled")
        self.step(self.o, "stop")
        self.assertEqual(Case(self.o).ex("inbox")["orders"][0]["state"], "cancelled")


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
