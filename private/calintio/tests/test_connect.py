"""Deterministic transport interruptions. Never depend on a live operator or wallet."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from connected_service import Customer, PrivateCenter, Provider
from control_center import check_engine
from free import serve
from free_protocol import seal
from free_service import provision
from pairing import store_state
from pilot_process import Pilot, read, trial
from premium import HERE, atomic, encode, parse
from relay import make_relay_server
from transport import TransportKeys, open_envelope


class PilotTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.relay = serve(self.stack, make_relay_server(self.root / "relay.db"))
        # Deterministic scheduling of the same endpoints. These unit cases use test-only
        # provisioning; the CLI/browser suite covers the actual two-party bootstrap.
        custom = self.root / "sample"
        custom.mkdir()
        (custom / "evidence").mkdir()
        self.manifest = parse((HERE/"catalog.json").read_bytes())["web"]["manifest"]
        (custom/"manifest.json").write_bytes(encode(self.manifest))
        for f in self.manifest["files"]:
            (custom / "evidence" / f).write_bytes((HERE / "fixtures" / "web" / f).read_bytes())
        provision(self.root, self.relay.url, custom)
        for name in ("operator", "customer"):
            folder = self.root / name
            cfg = parse((folder / "config.json").read_bytes())
            state = parse((folder / "state.json").read_bytes())
            store_state(folder, cfg, state, TransportKeys.load(folder/"identity"))
        self.restart()

    def restart(self):
        self.op = Provider(self.root/"operator", self.relay.url)
        self.cu = Customer(self.root/"customer", self.relay.url)
        self.center = PrivateCenter(self.root, self.op, check_engine(), threading.Event())

    def sync(self):
        for a in [self.op, self.cu]*2:
            a.sync()

    def decision(self, actor, action, **params):
        s = actor.view()
        return dict(action=action, params=params, revision=s["revision"], request=s.get("request"), consent=True)

    def go(self, actor, action, **params):
        data = self.decision(actor, action, **params)
        (self.cu if actor == self.cu else self.center).decide(data)
        self.sync()

    def offer(self):
        self.go(self.op, "enable", drivers=["web"], jobs=1, limit=10000, budget=10000, destination=None)

    def accepted(self):
        self.offer()
        self.go(self.cu, "request", driver="web")
        self.go(self.op, "accept")

    def ready(self):
        self.accepted()
        self.go(self.cu, "release")

    def test_metadata_only_then_exact_release_and_no_financial_routes(self):
        for action in ("initialize", "register", "observe", "tip", "replay"):
            with self.assertRaises(ValueError):
                self.go(self.op, action)
        with self.assertRaises(ValueError):
            self.go(self.op, "enable", drivers=["web"], jobs=1, limit=10000, budget=10000,
                    destination="bcrt1q5j57m22pe6t3yqcutmmwyw2p02g4wm5674y3y8")
        self.accepted()
        self.assertIsNone(self.op.load().get("files"))
        self.assertEqual(self.op.view()["attempts"], 0)
        self.assertFalse(self.cu.view()["choices"]["web"]["example"])
        msg = self.decision(self.cu, "release")
        for delta in [dict(consent=False), dict(request="a"*64), dict(revision=0)]:
            with self.assertRaises(ValueError):
                self.cu.decide({**msg, **delta})
        src = self.cu.folder/"web.json"
        raw = src.read_bytes()
        atomic(src, encode({**parse(raw), "graph":"eA=="}))
        with self.assertRaises(ValueError):
            self.cu.decide(msg)
        self.assertIsNone(self.op.load().get("files"))
        atomic(src, raw)
        self.go(self.cu, "release")
        self.assertEqual(self.op.load()["files"], parse(raw))
        self.assertNotIn("files", self.center.snapshot())
        self.go(self.op, "run")
        self.assertIsNone(self.op.load()["files"])
        self.assertIsNone(self.center.customer)
        self.assertEqual(self.cu.view()["stage"],"verified")
        self.assertFalse(self.center.snapshot()["remote_confirmed"])

    def test_dropped_ack_reopens_exact_envelope_no_second_execution(self):
        self.accepted()
        self.cu.decide(self.decision(self.cu, "release"))
        env = self.cu.load()["outbox"][0]
        decoded = open_envelope(self.op.keys, env, session_id=self.op.sid, expected_sender_tk=self.cu.keys.sign_pub_hex)
        self.assertEqual(parse(decoded["payload"])["type"], "release")
        self.assertFalse(self.cu.client.post_envelope(self.cu.sid, env)[1]["duplicate"])
        self.restart()
        self.assertEqual(self.cu.load()["outbox"],[env])
        self.sync()
        self.assertEqual(self.op.view()["stage"], "ready")
        self.center.decide(self.decision(self.op, "run"))
        msg = self.op.load()["outbox"][0]
        self.assertFalse(self.op.client.post_envelope(self.op.sid, msg)[1]["duplicate"])
        self.restart()
        self.assertEqual(self.op.load()["outbox"],[msg])
        self.sync()
        self.assertEqual(self.cu.view()["stage"], "verified")
        self.assertEqual(self.op.view()["attempts"], 1)
        self.assertEqual(len(self.cu.view()["saved"]), 1)
        with self.assertRaises(ValueError):
            self.go(self.op, "run")

    def test_optional_thank_you_replays_first_and_stays_local(self):
        from test_free import ADDR, OTHER
        self.center = PrivateCenter(self.root, self.op, check_engine(), threading.Event(), regtest_tips=True)
        offer = dict(drivers=["web"], jobs=1, limit=10000, budget=10000)
        for invalid in ("bc1q" + ADDR[6:], ADDR[:-1]+"q", ""):
            with self.assertRaises(ValueError):
                self.go(self.op, "enable", **offer, destination=invalid)
        self.go(self.op, "enable", **offer, destination=ADDR)
        self.assertNotIn(ADDR, str(self.cu.view()))
        self.go(self.cu, "request", driver="web")
        self.go(self.op, "accept")
        self.go(self.cu, "release")
        with self.assertRaises(ValueError):
            self.go(self.cu, "tip", amount=2500)
        self.center.decide(self.decision(self.op,"run"))
        chain=self.op.load()["sent"][self.cu.view()["request"]]["chain"]
        wrong = seal(self.op.identity, "delivery", {**chain[-1]["body"], "destination": OTHER})
        with self.assertRaisesRegex(ValueError, "Receiving address"):
            self.cu.receive(self.cu.load(), "delivery", wrong)
        self.assertFalse(self.cu.view()["saved"])
        self.sync()
        before = self.cu.load()
        choice = self.decision(self.cu, "tip", amount=2500)
        for change in [dict(request="0"*64),dict(consent=False),dict(revision=-1),
                       dict(params=dict(destination=OTHER,amount=2500))]:
            with self.assertRaises(ValueError):
                self.cu.decide({**choice,**change})
        with patch.object(self.cu,"sync",side_effect=AssertionError("relay used for tip")):
            self.cu.decide(choice)
        self.restart()
        self.assertEqual(self.cu.view()["tip"]["destination"], ADDR)
        for key in ("archive","chain","seq","result","outbox"):
            self.assertEqual(before[key],self.cu.load()[key])
        self.assertFalse(self.center.snapshot()["payment_verified"])

    def test_local_operator_wait_never_delays_outbox_deadline_or_customer(self):
        from pilot_worker import Schedule
        for stage in ("review","accepted","ready"):
            state=dict(revision=1, received=2, seq=2, stage=stage, outbox=[],
                       chain=[{},dict(body=dict(until=110))])
            plan=Schedule()
            self.assertEqual(plan.delay(state,False,200,100,local_relay=True),4)
            self.assertEqual(plan.delay(state,False,200,100),.4)
            self.assertAlmostEqual(plan.delay(state,False,200,109.9,local_relay=True),.1)
            state["outbox"]=[1]
            self.assertEqual(plan.delay(state,False,200,100,local_relay=True),.4)
            self.assertEqual(plan.delay(state,True,200,100,local_relay=True),.5)

    def test_exit_inside_native_attempt_consumes_reservation(self):
        self.ready()
        with patch("connected_service.verify_native_full", side_effect=SystemExit):
            with self.assertRaises(SystemExit):
                self.go(self.op, "run")
        self.assertEqual(self.op.load()["stage"],"running")
        self.restart()
        self.sync()
        for a in (self.cu, self.op):
            self.assertEqual(a.view()["stage"],"interrupted")
        self.assertEqual(self.op.view()["attempts"],1)
        self.assertEqual(self.op.view()["reserved"],1)
        self.assertIsNone(self.op.load()["files"])
        with self.assertRaises(ValueError):
            self.go(self.op, "run")

    def test_queued_evidence_never_dispatched_past_deadline(self):
        self.accepted()
        self.cu.decide(self.decision(self.cu, "release"))
        with patch("free_service.now", return_value=self.cu.view()["job"]["until"]), \
             patch.object(self.cu.client,"post_envelope", side_effect=AssertionError("late evidence")):
            self.sync()
            self.assertEqual(self.op.view()["stage"], "expired")
            self.assertEqual(self.cu.view()["queued"],1)
            self.assertIn("uncertain", self.cu.view()["problem"])
            self.assertIsNone(self.op.load().get("files"))
            self.assertEqual(self.op.view()["attempts"],0)

    def test_ready_expiry_refuses_attempt_and_issues_status_only(self):
        self.ready()
        with patch("free_service.now", return_value=self.op.view()["job"]["until"]):
            with self.assertRaises(ValueError):
                self.go(self.op,"run")
            self.sync()
        self.assertEqual(self.op.view()["attempts"],0)
        self.assertEqual(self.cu.view()["stage"],"expired")
        self.assertFalse(self.cu.view()["derived_report"]["verdict"]["result_issued"])

    def test_presentation_failure_never_changes_delivery(self):
        self.ready()
        with patch("connected_service.redacted_views",side_effect=ValueError("no display")):
            self.go(self.op,"run")
        s = self.cu.view()
        self.assertEqual(s["stage"],"verified")
        pin = s["request"]
        self.assertEqual(self.center.receipt(pin),self.cu.receipt(pin))
        self.assertNotIn(pin, self.center.snapshot()["derived_reports"])
        with patch("free_service.now", return_value=self.cu.cfg["until"]+1):
            self.restart()
            self.sync()
            self.assertIn("ended", self.cu.view()["problem"])
            self.assertEqual(self.cu.report(pin)["provenance"]["native_report_commitment"],s["result"]["report"])

    def test_authenticated_but_wrong_native_report_cannot_issue_result(self):
        self.ready()
        self.center.decide(self.decision(self.op,"run"))
        record = self.op.load()["sent"][self.cu.view()["request"]]["chain"]
        forged = seal(self.op.identity, "delivery", {**record[-1]["body"],"report":"0"*64})
        with self.assertRaisesRegex(ValueError, "differs"):
            self.cu.receive(self.cu.load(),"delivery", forged)
        self.assertFalse(self.cu.view()["saved"])
        self.assertEqual(self.cu.view()["stage"], "released")

    def test_signed_local_state_configuration_and_keys_required(self):
        self.ready()
        path = self.op.folder/"state.json"
        raw = path.read_bytes()
        doc = parse(raw)
        doc["body"]["state"]["used"] = {}
        atomic(path, encode(doc))
        with self.assertRaises(ValueError):
            self.restart()
        atomic(path,raw)
        config = self.op.folder/"config.json"
        raw = config.read_bytes()
        atomic(config, encode({**parse(raw), "peer_enc":"1"*64}))
        with self.assertRaises(ValueError):
            self.restart()
        atomic(config,raw)
        (self.op.folder/"transport-keys.json").unlink()
        with self.assertRaises(ValueError):
            self.restart()

    def test_no_accept_after_customer_cancel_crosses_inbox(self):
        self.offer()
        self.go(self.cu, "request",driver="web")
        old = self.decision(self.op,"accept")
        self.cu.decide(self.decision(self.cu,"cancel"))
        self.cu.sync()
        with self.assertRaises(ValueError):
            self.center.decide(old)
        self.assertEqual(self.op.view()["reserved"],0)
        self.assertEqual(self.op.view()["stage"],"cancelled")

    def test_same_revision_race_executes_once(self):
        self.ready()
        msg = self.decision(self.op,"run")
        def attempt(_):
            try:
                self.center.decide(msg)
                return True
            except ValueError:
                return False
        with ThreadPoolExecutor(3) as pool:
            self.assertEqual(sum(pool.map(attempt,range(3))),1)
        self.sync()
        self.assertEqual(self.op.view()["attempts"],1)
        self.assertEqual(self.cu.view()["stage"],"verified")


class PairedRecovery(unittest.TestCase):
    def test_older_signed_operator_snapshot_cannot_repeat_work(self):
        op, cu = "operator", "customer"
        with trial() as p:
            p.do(op, "enable", "--driver", "web", "--limit", "10000", "--budget", "10000", "--jobs", "1")
            p.until(cu, "available")
            p.do(cu, "request", "--driver", "web")
            p.until(op, "review")
            p.do(op, "accept")
            p.until(cu, "accepted")
            p.do(cu, "release")
            p.until(op, "ready")
            state = p.root/op/"endpoint"/"state.json"
            older = state.read_bytes()
            p.do(op, "run")
            p.until(cu, "verified")
            p.stop(op)
            saved = state.read_bytes()
            atomic(state, older)
            from connect import session
            with self.assertRaisesRegex(ValueError,"matching operator"):
                with session(p.root/op, op, p.forward.remote):
                    self.fail("accepted older case")
            atomic(state, saved)
            p.launch(op, True)
            self.assertEqual(p.until(op, "delivered")["attempts"], 1)

    def test_pairing_requires_both_comparisons_and_rejects_role_change(self):
        from types import SimpleNamespace
        from pilot_process import unused
        from connect import session
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            port = unused()
            p = Pilot(root, SimpleNamespace(remote=port, server_address=("127.0.0.1",port)))
            op = p.launch("operator")
            try:
                read(op, "Waiting for the customer")
                with self.assertRaisesRegex(ValueError,"Pairing stopped"):
                    with session(root/"customer","customer",port,confirm=lambda code: False):
                        self.fail("mismatch")
                read(op, "Pairing code ")
                op.stdin.write(b"MATCH\n")
                import time
                time.sleep(1)
                for name in ("customer","operator"):
                    self.assertFalse((root/name/".pilot-session").exists())
                    self.assertFalse((root/name/"endpoint"/"state.json").exists())
                with self.assertRaisesRegex(ValueError,"Wrong role"):
                    with session(root/"customer","operator",port):
                        self.fail("role switch")
            finally:
                p.stop("operator",True)


if __name__ == "__main__":
    unittest.main()
