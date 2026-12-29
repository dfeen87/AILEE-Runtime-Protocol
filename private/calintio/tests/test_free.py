"""Protocol/transport integration on a disposable private loopback relay, with no Core node."""

from contextlib import ExitStack
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
import os, shutil, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from free import serve
from free_service import Endpoint, provision
from free_protocol import now, replay, seal, validate
from premium import HERE, parse, encode, sha
from relay import make_relay_server
from transport import open_envelope

ADDR = "bcrt1q5j57m22pe6t3yqcutmmwyw2p02g4wm5674y3y8"
OTHER = "bcrt1qkdxkzy7s8n4y5fd0l7w9hq28s8q9uvxqyk4dk5"


class Checks(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.relay = serve(stack, make_relay_server(self.root / "relay.sqlite3"))
        provision(self.root, self.relay.url)
        self.restart()

    def restart(self):
        self.c = Endpoint(self.root / "customer", self.relay.url)
        self.o = Endpoint(self.root / "operator", self.relay.url)

    def cmd(self, a, name, **params):
        return dict(action=name, revision=a.view()["revision"], consent=True, params=params)

    def go(self, a, name, **params):
        a.decide(self.cmd(a, name, **params))
        self.sync()

    def sync(self):
        self.c.sync()
        self.o.sync()
        self.c.sync()

    def enable(self, **changes):
        opts = dict(drivers=["web", "history"], jobs=1, budget=10000, limit=10000, destination=ADDR)
        self.go(self.o, "enable", **{**opts, **changes})

    def accepted(self, **opts):
        self.enable(**opts)
        self.go(self.c, "request", driver="web")
        self.go(self.o, "accept")

    def prepared(self, **opts):
        self.accepted(**opts)
        self.go(self.c, "release")

    def verified(self, **opts):
        self.prepared(**opts)
        self.go(self.o, "run")
        self.assertEqual(self.c.view()["stage"], "verified")

    def test_off_by_default_and_strict_limits(self):
        with self.assertRaises(ValueError):
            self.go(self.c, "request", driver="web")
        for bad in [
            dict(drivers=[]),
            dict(drivers=["other"]),
            dict(drivers=["web", "web"]),
            dict(limit=0),
            dict(limit=262145),
            dict(jobs=True),
            dict(jobs=6),
            dict(budget=1048577),
            dict(budget=-1),
            dict(destination="bc1" + ADDR[5:]),
            dict(destination=ADDR[:-1] + "q"),
            dict(destination=""),
        ]:
            with self.assertRaises(ValueError):
                self.enable(**bad)
        self.enable(drivers=["web"], limit=9666)
        for k in ("web", "history"):
            with self.assertRaises(ValueError):
                self.go(self.c, "request", driver=k)
        self.assertEqual(self.o.view()["attempts"], 0)

    def test_separate_consent_and_operator_decline(self):
        self.enable()
        self.go(self.c, "request", driver="web")
        self.assertNotIn("files", self.o.load())
        for a, name in [(self.c, "release"), (self.c, "skip"), (self.o, "run"), (self.c, "request")]:
            with self.assertRaises(ValueError):
                self.go(a, name)
        self.go(self.o, "decline")
        self.assertEqual(self.c.view()["stage"], "declined")
        self.assertEqual(self.o.view()["reserved"], 0)
        self.assertFalse(self.c.view()["saved"])

    def test_pause_cancel_and_reservations_survive_restart(self):
        self.enable()
        self.go(self.o, "pause")
        with self.assertRaises(ValueError):
            self.go(self.c, "request", driver="web")
        self.go(self.o, "resume")
        self.go(self.c, "request", driver="web")
        self.go(self.o, "accept")
        with self.assertRaises(ValueError):
            self.c.decide({**self.cmd(self.c, "release"), "consent": False})
        self.go(self.c, "cancel")
        self.restart()
        self.assertEqual(self.o.view()["reserved"], 1)
        self.assertEqual(self.o.view()["attempts"], 0)
        self.assertEqual(self.o.view()["stage"], "cancelled")
        self.assertNotIn("destination", self.c.view())

    def test_duplicate_submission_lost_ack_and_slot(self):
        self.enable()
        data = self.cmd(self.c, "request", driver="web")

        def submit(_):
            try:
                self.c.decide(data)
                return "ok"
            except ValueError:
                return "stale"

        with ThreadPoolExecutor(max_workers=5) as pool:
            self.assertEqual(list(pool.map(submit, range(5))).count("ok"), 1)
        env = self.c.load()["outbox"][0]
        status, resp = self.c.client.post_envelope(self.c.sid, env)
        self.assertEqual(status, 200)
        self.assertFalse(resp["duplicate"])
        self.assertTrue(self.c.client.post_envelope(self.c.sid, env)[1]["duplicate"])
        self.assertEqual(
            self.c.client.post_envelope(self.c.sid, {**env, "expires_at": env["expires_at"] - 1})[0], 409
        )
        self.restart()
        self.sync()
        self.assertEqual(self.o.view()["stage"], "review")
        self.go(self.o, "accept")
        with self.assertRaises(ValueError):
            self.o.receive(self.o.load(), "request", self.c.load()["chain"][1])
        self.assertEqual(self.o.view()["reserved"], 1)
        with self.assertRaises(ValueError):
            self.c.decide(data)

    def test_outage_restart_before_and_after_work(self):
        self.accepted()
        self.c.decide(self.cmd(self.c, "release"))
        with patch.object(self.c.client, "post_envelope", side_effect=OSError("offline")):
            with self.assertRaises(OSError):
                self.c.sync()
        self.assertEqual(self.c.view()["queued"], 1)
        self.restart()
        self.sync()
        self.assertEqual(self.o.view()["attempts"], 0)
        self.o.decide(self.cmd(self.o, "run"))
        self.restart()
        self.sync()
        self.assertEqual(self.c.view()["stage"], "verified")
        with self.assertRaises(ValueError):
            self.go(self.o, "run")
        self.assertEqual(self.o.view()["attempts"], 1)
        self.assertEqual(self.c.view()["result"]["fee_sat"], 0)

    def test_no_repeat_after_crash_in_native_execution(self):
        self.prepared()
        with patch("free_service.verify_native", side_effect=SystemExit):
            with self.assertRaises(SystemExit):
                self.go(self.o, "run")
        self.restart()
        self.sync()
        self.assertEqual(self.c.view()["stage"], "interrupted")
        with self.assertRaises(ValueError):
            self.go(self.o, "run")
        self.assertEqual(self.o.view()["attempts"], 1)
        self.assertFalse(self.c.view()["saved"])

    def test_expiry_stops_execution(self):
        self.prepared()
        expiry = self.c.view()["job"]["until"]
        with patch("free_service.now", return_value=expiry):
            with self.assertRaises(ValueError):
                self.go(self.o, "run")
            self.sync()
        self.assertEqual(self.o.view()["stage"], "expired")
        self.assertFalse(self.c.view()["saved"])

    def test_quota_job_and_total(self):
        self.verified(jobs=2, budget=9667 + 4443 - 1)
        self.restart()
        self.go(self.c, "again")
        self.go(self.c, "request", driver="history")
        self.sync()  # Operator queues its refusal on receive. Deliver it on the next relay tick.
        self.assertEqual(self.c.view()["stage"], "refused")
        self.assertEqual(self.o.view()["volume"], 9667)
        self.assertEqual(self.o.view()["attempts"], 1)

    def test_job_count_cap_and_archive_pin(self):
        self.verified(jobs=1, budget=30000)
        pin = self.c.view()["request"]
        before = self.c.receipt(pin)
        self.go(self.c, "again")
        self.go(self.c, "request", driver="history")
        self.sync()  # Operator queues its refusal on receive. Deliver it on the next relay tick.
        self.assertEqual(self.c.view()["stage"], "refused")
        self.assertEqual(self.c.receipt(pin), before)
        self.assertEqual(self.o.view()["attempts"], 1)

    def test_evidence_consent_authentication_and_size(self):
        self.accepted()
        self.c.decide(self.cmd(self.c, "release"))
        env = self.c.load()["outbox"][0]
        self.assertNotIn(b"origin", encode(env))
        payload = parse(
            open_envelope(
                self.o.keys, env, session_id=self.o.sid, expected_sender_tk=self.c.keys.sign_pub_hex
            )["payload"]
        )["data"]
        for edit in ["auth", "changed", "extra"]:
            bad = deepcopy(payload)
            if edit == "auth":
                bad["auth"]["body"]["at"] -= 1
            elif edit == "changed":
                bad["files"]["origin"] = "eA=="
            else:
                bad["files"]["extra"] = "eA=="
            with self.assertRaises(ValueError):
                self.o.receive(self.o.load(), "release", bad)
        self.sync()
        self.assertEqual(self.o.view()["attempts"], 0)
        self.assertFalse(self.c.view()["saved"])

    def test_receipt_replay_pins_expiry_invalid_result(self):
        self.verified()
        s = self.c.load()
        records = s["chain"]
        files = self.c.originals(s["chain"][1]["body"])
        pin = s["request"]
        with patch("free_protocol.now", return_value=now() + 99999):
            self.assertTrue(replay(records, self.c.pins, files, pin)["locally_replayed"])
        for idx in range(5):
            edited = deepcopy(records)
            edited[idx]["body"]["paid"] = True
            with self.assertRaises(ValueError):
                replay(edited, self.c.pins, files, pin)
        for k in self.c.pins:
            with self.assertRaises(ValueError):
                replay(records, {**self.c.pins, k: "1" * 64}, files, pin)
        with self.assertRaises(ValueError):
            replay(records, self.c.pins, files, "0" * 64)
        with self.assertRaises(ValueError):
            replay(records, self.c.pins, {**files, "origin": "YQ=="}, pin)
        for field, value in [("destination", OTHER), ("report", "1" * 64), ("at", now() + 2)]:
            signed = seal(self.o.identity, "delivery", {**records[-1]["body"], field: value})
            with self.assertRaises(ValueError):
                replay(records[:-1] + [signed], self.c.pins, files, pin)

    def test_tip_never_changes_result_or_sends_message(self):
        self.verified()
        prev = self.c.load()
        for bad in (True, 0, -1, 545, 100001, 5000.5, "2500"):
            with self.assertRaises(ValueError):
                self.go(self.c, "tip", amount=bad)
        with self.assertRaises(ValueError):
            self.go(self.c, "tip", amount=2500, destination=OTHER)
        self.go(self.c, "tip", amount=2500)
        self.restart()
        self.assertEqual(self.c.view()["tip"]["destination"], ADDR)
        self.assertFalse(self.c.view()["tip"]["payment_verified"])
        with self.assertRaises(ValueError):
            self.go(self.c, "tip", amount=2500)
        for k in ("archive", "chain", "result", "seq", "outbox"):
            self.assertEqual(prev[k], self.c.load()[k])

    def test_restored_tip_must_still_match_signed_result(self):
        self.verified()
        self.go(self.c, "tip", amount=2500)
        s = self.c.load()
        s["tip"]["destination"] = OTHER
        self.c.save(s)
        with self.assertRaises(ValueError):
            self.restart()

    def test_no_address_no_tip(self):
        self.verified(destination=None)
        with self.assertRaises(ValueError):
            self.go(self.c, "tip", amount=2500)
        self.assertIsNone(self.c.view()["destination"])

    def test_skip_is_local_and_durable(self):
        self.verified()
        seq = self.c.load()["seq"]
        self.go(self.c, "skip")
        self.restart()
        self.assertEqual(self.c.view()["tip"], {"choice": "skipped"})
        self.assertEqual(self.c.load()["seq"], seq)
        with self.assertRaises(ValueError):
            self.go(self.c, "tip", amount=2500)
        self.assertTrue(self.c.view()["result"]["locally_replayed"])

    def test_ineligible_unsigned_request(self):
        self.accepted()
        chain = self.c.load()["chain"][:2]
        for patch_fields in [
            dict(bytes=0),
            dict(bytes=15000),
            dict(until=now() + 3000),
            dict(offer="0" * 64),
        ]:
            msg = seal(self.c.identity, "request", {**chain[1]["body"], **patch_fields})
            with self.assertRaises(ValueError):
                validate([chain[0], msg], self.c.pins, 2)
        chain[1]["body"]["id"] = "0" * 64
        with self.assertRaises(ValueError):
            validate(chain, self.c.pins, 2)

    def test_valid_manifest_invalid_native_evidence_and_custom_input(self):
        # Correct digests are not evidence that the actual native predicate holds.
        custom = self.root / "custom"
        shutil.copytree(HERE / "fixtures/web", custom / "evidence")
        m = parse((HERE / "catalog.json").read_bytes())["web"]["manifest"]
        (custom / "evidence/graph").write_bytes(b"{}")
        m["files"]["graph"] = sha(b"{}")
        (custom / "manifest.json").write_bytes(encode(m))
        root = self.root / "other"
        provision(root, self.relay.url, custom)
        self.root = root
        self.restart()
        self.prepared()
        self.go(self.o, "run")
        self.assertEqual(self.c.view()["stage"], "failed")
        self.assertFalse(self.c.view()["saved"])
        self.assertEqual(self.o.view()["attempts"], 1)
        with self.assertRaises(ValueError):
            self.go(self.o, "run")


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
