"""Consent, shared state, recovery, lifecycle and local presentation tests."""

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_free import ADDR

import control_center as cc
import platform_support
import free_service
from free import lab
from premium import BIN, HERE, atomic, call, encode, parse

START = HERE / "ailee-verify"


class Controls(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.temp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.root = self.temp / "case"
        self.start()

    def start(self, home=None):
        self.lifecycle = ExitStack()
        self.stack.callback(self.lifecycle.close)
        self.servers = self.lifecycle.enter_context(cc.session(self.root, home=home))
        self.web = self.servers["operator"]
        self.center = self.web.center
        self.op = self.center.op
        self.c = self.center.customer
        self.op.sync()

    def sync(self):
        self.op.sync()
        self.c.sync()
        self.op.sync()
        self.c.sync()

    def order(self, action, **params):
        s = self.op.view()
        return dict(
            action=action, request=s.get("request"), revision=s["revision"], params=params, consent=True
        )

    def operate(self, action, **params):
        self.center.decide(self.order(action, **params))
        self.sync()

    def customer(self, action, **params):
        self.c.decide(
            dict(action=action, revision=self.c.view()["revision"], params=params, consent=True)
        )
        self.sync()

    def offer(self, address=None):
        self.operate("enable", drivers=["web"], limit=10000, budget=20000, jobs=2, destination=address)

    def ready(self, address=None):
        self.offer(address)
        self.customer("request", driver="web")
        self.operate("accept")
        self.customer("release")
        self.assertEqual(self.op.view()["stage"], "ready")

    def http(self, method, path, body=None, **kw):
        headers = {
            "Origin": "http://" + self.web.authority,
            "Content-Type": "application/json",
            "X-Case": self.web.token,
            **kw,
        }
        conn = HTTPConnection("127.0.0.1", self.web.server_port, timeout=10)
        try:
            conn.request(method, path, encode(body) if body else None, headers)
            res = conn.getresponse()
            return res.status, parse(res.read())
        finally:
            conn.close()

    def test_role_boundary_loopback_and_read_only_views(self):
        for s in self.servers.values():
            self.assertEqual(s.server_address[0], "127.0.0.1")
        self.assertEqual((self.root / cc.LIVE).stat().st_mode & 0o777, 0o600)
        self.assertEqual(
            self.http("GET", "/state", **{"X-Case": self.servers["customer"].token})[0], 403
        )
        self.assertEqual(self.http("GET", "/state", Host="invalid")[0], 403)
        self.assertEqual(self.http("POST", "/decision", self.order("stop"), Origin="null")[0], 403)
        for name in ("request", "release", "tip", "submit", "register-payment", "sign"):
            self.assertEqual(self.http("POST", "/decision", self.order(name))[0], 400)
        s = self.http("GET", "/state")[1]
        self.assertFalse(s["remote_confirmed"] or s["directory_checked"])
        self.assertFalse(s["earnings_verified"] or s["payment_verified"])
        self.assertEqual(s["stage"], "off")
        self.assertNotIn("files", s)
        self.assertFalse((self.root / "native").exists())

    def test_unchanged_terminal_and_second_writer(self):
        for args in [["--version"], ["operator-status"], ["dashboard"]]:
            env = {"PATH": "/usr/bin:/bin", "HOME": str(self.temp)}
            results = [
                subprocess.run([b, *args], env=env, input=b"0\n", capture_output=True, check=True).stdout
                for b in (BIN, START)
            ]
            self.assertEqual(*results)
        for opener in (cc.session, lab):
            with self.assertRaises(BlockingIOError), opener(self.root):
                self.fail()
        with self.assertRaises(ValueError):
            self.center.decide({**self.order("pause"), "consent": False})

    def test_terminal_onboarding_appears_in_window(self):
        home = self.root / "native"
        subprocess.run(
            [START, "onboard"],
            input=b"cedar\nregtest\ncreate\n\n",
            env=dict(os.environ, AILEE_HOME=str(home)),
            capture_output=True,
            check=True,
        )
        expected = call(BIN, ["operator-status"], self.root, home)
        self.assertEqual(expected["operator"], "cedar")
        self.assertEqual(self.http("GET", "/refresh")[1]["native"]["status"], expected)
        self.lifecycle.close()
        self.start(home)
        with self.assertRaisesRegex(ValueError, "terminal"):
            self.operate("register", key=expected["operator_public_key"], address=ADDR)
        self.assertFalse(self.center.snapshot()["native"]["status"]["registration_authenticated"])

    def test_wrong_request_and_simultaneous_gui_cli_run_once(self):
        self.ready()
        payload = self.order("run")
        bad = {**payload, "request": "a" * 64}
        self.assertEqual(self.http("POST", "/decision", bad)[0], 400)
        self.assertEqual(self.op.view()["attempts"], 0)
        args = [
            START,
            "control",
            "run",
            "--case",
            self.root,
            "--request",
            payload["request"],
            "--revision",
            str(payload["revision"]),
            "--consent",
        ]
        with ThreadPoolExecutor(2) as ex:
            command = ex.submit(subprocess.run, args, capture_output=True, check=False)
            web = ex.submit(self.http, "POST", "/decision", payload)
            self.assertEqual((command.result().returncode == 0) + (web.result()[0] == 200), 1)
        self.sync()
        self.assertEqual(self.c.view()["stage"], "verified")
        self.assertEqual(self.center.snapshot()["attempts"], 1)
        self.assertEqual(len(self.center.snapshot()["receipts"]), 1)

    def test_old_free_case_to_center_and_back(self):
        self.lifecycle.close()
        with lab(self.root) as old:
            a = old["operator"].actor
            a.decide(
                dict(
                    action="enable",
                    consent=True,
                    revision=0,
                    params=dict(drivers=["web"], limit=10000, budget=20000, jobs=2, destination=None),
                )
            )
            a.sync()
            old["customer"].actor.sync()
        self.start()
        self.customer("request", driver="web")
        self.operate("accept")
        self.operate("cancel")
        self.lifecycle.close()
        with lab(self.root) as old:
            s = old["operator"].actor.view()
            self.assertEqual((s["reserved"], s["attempts"], s["stage"]), (1, 0, "declined"))

    def test_interrupted_native_attempt_never_repeated(self):
        self.ready()
        with (
            patch("free_service.verify_native", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.operate("run")
        self.lifecycle.close()
        self.start()
        self.sync()
        s = self.center.snapshot()
        self.assertEqual((s["stage"], s["attempts"], s["reserved"]), ("interrupted", 1, 1))
        self.assertEqual(self.c.view()["stage"], "interrupted")
        with self.assertRaises(ValueError):
            self.operate("run")

    def test_shutdown_drains_approved_work_and_preserves_outbox(self):
        self.ready()
        payload = self.order("run")
        gate = threading.Event()
        started = threading.Event()
        verify = free_service.verify_native

        def delayed(*a):
            started.set()
            assert gate.wait(6)
            return verify(*a)

        with patch("free_service.verify_native", delayed), ThreadPoolExecutor(2) as pool:
            pending = pool.submit(self.http, "POST", "/decision", payload)
            self.assertTrue(started.wait(5))
            close = pool.submit(self.lifecycle.close)
            time.sleep(0.27)
            self.assertFalse(close.done())
            gate.set()
            self.assertEqual(pending.result()[0], 200)
            close.result()
        self.start()
        self.sync()
        self.assertEqual(self.c.view()["stage"], "verified")
        self.assertEqual(self.op.view()["attempts"], 1)

    def test_relay_loss_retains_decision_and_rejects_new_acceptance(self):
        self.offer()
        self.customer("request", driver="web")
        with self.op.mu:
            self.op.last_poll -= 10
            with self.assertRaisesRegex(ValueError, "fresh"):
                self.operate("accept")
            self.op.sync()
            self.center.decide(self.order("accept"))
            with (
                patch.object(self.op.client, "post_envelope", side_effect=OSError),
                self.assertRaises(OSError),
            ):
                self.op.sync()
            self.assertEqual(self.op.view()["queued"], 1)
        self.sync()
        self.assertEqual(self.c.view()["stage"], "accepted")
        self.assertEqual(self.op.view()["reserved"], 1)

    def test_bad_engine_and_altered_saved_request_fail_closed(self):
        with patch.dict(platform_support.PINS, {}, clear=True), self.assertRaisesRegex(ValueError, "verifier"):
            self.offer()
        self.offer()
        self.customer("request", driver="web")
        self.lifecycle.close()
        path = self.root / "operator/state.json"
        s = parse(path.read_bytes())
        s["chain"][1]["body"]["bytes"] += 1
        atomic(path, encode(s))
        with self.assertRaisesRegex(ValueError, "Unauthenticated"):
            self.start()

    def test_observation_is_unverified_and_bound_to_offer(self):
        self.ready(ADDR)
        self.operate("run")
        self.customer("tip", amount=2500)
        s = self.center.snapshot()
        self.assertNotIn("amount_sat", str(s))
        params = dict(
            network="regtest",
            destination=ADDR,
            request=s["request"],
            amount_sat=2500,
            txid="1" * 64,
            output=0,
            depth=2,
            tip="2" * 64,
            observed_at=int(time.time()),
        )
        for wrong in (
            dict(network="mainnet"),
            dict(amount_sat=0),
            dict(destination=""),
            dict(request="1" * 64),
            dict(verified=True),
        ):
            with self.assertRaises(ValueError):
                self.operate("observe", **{**params, **wrong})
        self.operate("observe", **params)
        self.lifecycle.close()
        self.start()
        s = self.center.snapshot()
        self.assertEqual(s["observation"], params)
        self.assertFalse(s["payment_verified"] or s["earnings_verified"])


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
