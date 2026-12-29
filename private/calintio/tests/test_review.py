"""Regression checks for paid preview decisions and free review boundaries."""

import sys, unittest, tempfile, os, shutil
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from contextlib import ExitStack

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from premium import Case, init, HERE, encode, parse
from preview import restore_export, _summarize_incoming
from transport import NoRedirect
from free import lab
from urllib.request import Request, urlopen
from urllib.error import HTTPError


class Boundaries(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.d = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()

    def paid(self):
        m = parse((HERE / "catalog.json").read_bytes())["web"]["manifest"]
        root = self.d / "buyer"
        init(
            root,
            "buyer",
            "bcrt1qkdxkzy7s8n4y5fd0l7w9hq28s8q9uvxqyk4dk5",
            m,
            HERE / "fixtures/web",
            service_selectable=True,
        )
        return Case(root)

    def test_ambiguous_offer_cannot_be_previewed_or_used(self):
        c = self.paid()
        offers = [dict(driver="history", quote_sat=546), dict(driver="web", quote_sat=12000)]
        ad = dict(
            body=dict(issuer_key="b" * 64, listing=dict(entry=dict(offers=offers, expires_at=c.at + 600)))
        )
        c.pack("02-quote.zip", {"ad.json": encode(ad)})
        raw = (c.root / "02-quote.zip").read_bytes()
        self.assertNotIn("quote_sat", _summarize_incoming(c, "read_quote", raw))
        with self.assertRaisesRegex(ValueError, "single quote"):
            c.do_read_quote(raw)
        self.assertFalse((c.root / "feed.json").exists())

    def test_bound_scope_and_paired_address(self):
        c = self.paid()
        c.s["pending_request_draft"] = {"scope": "web"}
        with self.assertRaisesRegex(ValueError, "scope locked"):
            c.select_service("reuse")
        c.s["invited_payee"] = "bcrt1q5j57m22pe6t3yqcutmmwyw2p02g4wm5674y3y8"
        with self.assertRaisesRegex(ValueError, "paired address"):
            c.do_inspect(b"", c.s["address"])
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, "", {}, "http://127.0.0.1/"))

    def test_outbox_bridge_repairs_exact_export_once(self):
        c = self.paid()
        c.apply("pair", 0, True, peer="b" * 64)
        c.apply(
            "draft",
            1,
            True,
            file=encode(
                dict(
                    kind="request",
                    entry=dict(
                        driver="web",
                        request_id="c" * 64,
                        evidence_sha256=c.s["evidence_sha256"],
                        max_quote_sat=10000,
                        expires_at=c.at + 600,
                        opt_in=True,
                    ),
                )
            ),
        )
        (c.root / "relay-state.sqlite3").touch()
        c.apply("request", 2, True)
        calls = []
        server = SimpleNamespace(
            root=c.root,
            transport_keys=None,
            relay_state=SimpleNamespace(
                get_session=lambda: dict(status="paired", peer_sk=c.s["peer"], expires_at=c.at + 900),
                enqueue=lambda *args, **kwargs: calls.append((args, kwargs)),
            ),
        )
        path = c.root / "01-request.zip"
        original = path.read_bytes()
        with patch("preview.identity_intact", return_value=True):
            path.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                restore_export(server)
            path.write_bytes(original)
            restore_export(server)
            restore_export(server)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0][2], original)
        self.assertEqual(calls[0][1]["expires_at"], c.s["expires"])

    def test_custom_input_case_restart_and_receipt(self):
        custom = self.d / "sample"
        shutil.copytree(HERE / "fixtures/reuse", custom / "evidence")
        from premium import call, BIN, sha

        m = parse((HERE / "catalog.json").read_bytes())["reuse"]["manifest"]
        data = call(
            BIN, ["compute-web", "--snapshot", "snapshot", "--chunk-bytes", "2048"], custom / "evidence"
        )
        m["pins"]["chunk"] = "2048"
        m["files"]["receipt"] = sha(encode(data))
        (custom / "evidence/receipt").write_bytes(encode(data))
        (custom / "manifest.json").write_bytes(encode(m))
        root = self.d / "persistent"

        def decide(a, action, **kwargs):
            a.decide(dict(revision=a.view()["revision"], action=action, consent=True, params=kwargs))

        with lab(root, custom) as servers:
            c, o = (s.actor for s in servers.values())
            decide(o, "enable", drivers=["reuse"], limit=150000, jobs=1, budget=150000, destination=None)
            o.sync()
            c.sync()
            decide(c, "request", driver="reuse")
            c.sync()
            o.sync()
            decide(o, "accept")
            o.sync()
            c.sync()
            decide(c, "release")
        with lab(root) as servers:
            c, o = (s.actor for s in servers.values())
            c.sync()
            o.sync()
            self.assertEqual(o.view()["stage"], "ready")
            self.assertEqual(o.view()["attempts"], 0)
            decide(o, "run")
            o.sync()
            c.sync()
            self.assertEqual(c.view()["stage"], "verified")
            pin = c.view()["request"]
            result = c.view()["result"]["report"]
            self.assertNotEqual(
                result, parse((HERE / "catalog.json").read_bytes())["reuse"]["native_report_commitment"]
            )
        with lab(root) as servers:
            c = servers["customer"].actor
            self.assertEqual(c.receipt(pin)[-1]["body"]["report"], result)

    def test_origin_token_stage_and_data_boundaries(self):
        with lab(self.d / "http") as servers:
            c = servers["customer"]
            origin = "http://" + c.authority
            for role, src, action, status in [
                ("operator", origin, "request", 403),
                ("customer", "null", "request", 403),
                ("customer", origin, "submit", 400),
                ("customer", origin, "tip", 400),
                ("customer", origin, "accept", 400),
            ]:
                req = Request(
                    origin + "/decision",
                    data=encode(dict(action=action, revision=0, consent=True, params={})),
                    headers={
                        "Content-Type": "application/json",
                        "Origin": src,
                        "X-Case": servers[role].token,
                    },
                )
                with self.assertRaises(HTTPError) as e:
                    urlopen(req, timeout=3)
                self.assertEqual(e.exception.code, status)
            self.assertEqual(c.actor.view()["revision"], 0)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
