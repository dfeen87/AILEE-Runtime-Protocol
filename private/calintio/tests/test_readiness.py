"""Disposable cases only. No changes to system time, installed services or networking."""
from contextlib import ExitStack, closing
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from pilot_process import HERE, trial, unused
# Packaged pilot launchers live one level up; repository launchers live with the source.
LAUNCH_ROOT = HERE.parent if HERE.name == "pilot" else HERE
sys.path.insert(0, str(HERE))
from connected_service import Customer
from pairing import PrivateStore
from pilot_worker import Schedule, run
from premium import encode
from relay import RelayError
from transport import TransportKeys, seal_envelope


class Timing(unittest.TestCase):
    def test_idle_active_and_failures(self):
        plan = Schedule()
        s = dict(revision=1, received=1, seq=1, stage="off", outbox=[], chain=[])
        def sample(offline=False):
            return plan.delay(s, offline, 300, 100)
        self.assertEqual([sample() for _ in range(6)], [.48,.96,1.92,3.84,4,4])
        s["received"] += 1
        self.assertEqual(sample(), .48)
        s["outbox"] = [1]
        self.assertEqual(sample(), .4)
        s.update(stage="accepted", chain=[{}, {"body":{"until":102}}], outbox=[])
        self.assertEqual([sample() for _ in range(7)], [.4]*7)
        self.assertEqual([sample(True) for _ in range(5)], [.5,1,2,2,2])
        self.assertAlmostEqual(plan.delay(s,True,300,101.8), .2)
        self.assertEqual(sample(), .4)
        s.update(stage="verified")
        self.assertEqual([sample(True) for _ in range(7)], [.5,1,2,4,8,12,12])
        self.assertEqual(sample(), .48)
        self.assertAlmostEqual(plan.delay(s,False,300,299.9), .1)
        self.assertIsNone(plan.delay(s,False,300,300))

    def test_session_deadline_stops_worker_keeps_records_and_prunes_only_on_access(self):
        with trial() as p:
            p.close()
            folder = p.root/"customer"/"endpoint"
            actor = Customer(folder, "http://127.0.0.1:8787")
            deadline = actor.cfg["until"]
            before = (folder/"state.json").read_bytes()
            with patch("free_service.now", return_value=deadline), patch("connected_service.now", return_value=deadline), \
                 patch("pilot_worker.time.time", return_value=deadline), \
                 patch.object(actor.client,"fetch",side_effect=AssertionError("post-expiry poll")) as fetch:
                run(actor, threading.Event())
                self.assertEqual(actor.view()["connection"], "expired")
                fetch.assert_not_called()
            db = p.root/"operator"/"relay.sqlite3"
            store = PrivateStore(db, clock=lambda:deadline)
            with closing(store._connect()) as conn:
                self.assertEqual(conn.execute("select count(*) from messages").fetchone()[0],2)
            self.assertEqual(store.health()["sessions_active"],0)
            self.assertEqual(store.health()["envelopes_stored"],0)
            self.assertEqual((folder/"state.json").read_bytes(), before)
            self.assertTrue(db.exists())
            self.assertTrue((folder/"transport-keys.json").exists())

    def test_offline_backoff_reconnect_without_restart_or_new_consent(self):
        with trial() as p:
            op, cu = "operator","customer"
            p.do(op, "enable", "--driver","web","--jobs","1","--limit","10000","--budget","10000")
            p.until(cu,"available")
            p.do(cu,"request","--driver","web")
            p.until(op,"review")
            p.do(op,"accept")
            state = p.until(cu,"accepted")
            p.forward.online = False
            p.do(cu,"release",snapshot=state,refuse=True)
            time.sleep(2)
            self.assertEqual(p.ctl(cu,"status")["connection"], "offline")
            p.forward.online = True
            begin = time.monotonic()
            while p.ctl(cu,"status")["connection"] != "responded":
                self.assertLess(time.monotonic()-begin,14)
                time.sleep(.1)
            print("Recovery observed after %.2f s" % (time.monotonic()-begin),flush=True)
            self.assertEqual(p.ctl(cu,"status")["stage"],"accepted")
            self.assertEqual(p.ctl(op,"status")["attempts"],0)
            p.do(cu,"cancel")
            self.assertEqual(p.until(op,"cancelled")["attempts"],0)

    def test_real_session_message_and_byte_caps_with_disposable_envelopes(self):
        # Use fresh, closed test relays. No test envelope reaches a running endpoint.
        for large, code in [(False,429),(True,413)]:
            with trial() as p:
                p.close()
                op = p.root/"operator"
                cu = p.root/"customer"/"endpoint"
                cfg = json.loads((cu/"config.json").read_bytes())
                keys = TransportKeys.load(cu)
                sid = cfg["pins"]["session"]
                store = PrivateStore(op/"relay.sqlite3",allowed_operators={cfg["peer"]})
                store.incoming = threading.Event()
                size = 200000 if large else 10
                def post():
                    return store.post_message(keys.sign_pub_hex,sid,encode(env),env)
                for seq in range(3,66):
                    _,env = seal_envelope(keys,session_id=sid,recipient_tk=cfg["peer"],
                            recipient_ek=cfg["peer_enc"],seq=seq,kind="free-check",
                            payload=b"z"*size,expires_at=cfg["until"])
                    store.incoming.clear()
                    try:
                        reply=post()
                    except RelayError as exc:
                        self.assertEqual(exc.status,code)
                        self.assertFalse(store.incoming.is_set())
                        break
                    self.assertTrue(store.incoming.is_set())
                    self.assertFalse(reply["duplicate"])
                    store.incoming.clear()
                    self.assertTrue(post()["duplicate"])
                    self.assertFalse(store.incoming.is_set())
                else:
                    self.fail("expected capacity stop")
                info=store.health()
                self.assertLessEqual(info["stored_bytes"],6291456)
                self.assertLessEqual(info["envelopes_stored"],64)
                if not large:
                    self.assertEqual(info["envelopes_stored"],64)
                print("Capacity refusal",code,info["envelopes_stored"],"messages",info["stored_bytes"],"bytes",flush=True)


class Guided(unittest.TestCase):
    def test_unsupported_platform_guard_fixture(self):
        # Simulate the identification step only. This does not run the kit on Linux.
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            probe = home/"uname"
            probe.write_text("#!/bin/sh\necho Linux\n")
            probe.chmod(0o700)
            result = subprocess.run([LAUNCH_ROOT/"Start Private Operator.command","--no-open"],
                       env=dict(HOME=d, PATH=d+":/usr/bin:/bin"),capture_output=True,timeout=5)
            self.assertEqual(result.returncode,1)
            self.assertIn(b"Apple Silicon Mac",result.stderr)
            self.assertFalse((home/"Library").exists())


    def test_customer_first_minimal_path_explicit_confirmation_and_reopen(self):
        with ExitStack() as stack:
            home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="Pilot test ")))
            env = dict(PATH="/usr/bin:/bin:/usr/sbin:/sbin",HOME=str(home),LANG="en_US.UTF-8")
            port = unused()
            def launch(role):
                cmd = LAUNCH_ROOT/("Start Private "+role.title()+".command")
                p = subprocess.Popen([cmd,"--no-open","--port",str(port)],cwd=home,env=env,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,bufsize=0)
                def close():
                    if p.poll() is None:
                        p.terminate()
                    p.wait(timeout=12)
                    p.stdout.close()
                    p.stdin.close()
                stack.callback(close)
                return p
            def wait(p,prefix):
                import select
                end = time.monotonic()+15
                while time.monotonic()<end:
                    self.assertTrue(select.select([p.stdout],[],[],max(0,end-time.monotonic()))[0],prefix)
                    line=p.stdout.readline().decode().strip()
                    self.assertTrue(line, prefix)
                    self.assertNotIn("http://",line)
                    self.assertNotIn("token",line)
                    if line.startswith(prefix):
                        return line[len(prefix):]
                self.fail("setup timeout")
            cu = launch("customer")
            for text in ["1 of 4","2 of 4","Offline."]:
                wait(cu,text)
            op = launch("operator")
            for text in ["1 of 4","2 of 4","Waiting for the customer"]:
                wait(op,text)
            for p in [op,cu]:
                wait(p,"3 of 4")
            self.assertTrue(wait(op,"Pairing code ") == wait(cu,"Pairing code "))
            cu.stdin.write(b"MATCH\n")
            wait(cu,"Waiting for both")
            parent = home/"Library/Application Support/AILEE Private Pilot"
            self.assertEqual(list(parent.rglob(".pilot-session")),[])
            op.stdin.write(b"MATCH\n")
            for role,p in [("customer",cu),("operator",op)]:
                wait(p,"4 of 4")
                wait(p,role+" ready")
            records=list(parent.rglob(".pilot-session"))
            self.assertEqual(len(records),2)
            for item in records:
                self.assertEqual(stat.S_IMODE(item.stat().st_mode),0o600)
                self.assertEqual(stat.S_IMODE(item.parent.stat().st_mode),0o700)
            self.assertEqual(len({json.loads(f.read_bytes())["port"] for f in records}),2)
            saved={x:x.read_bytes() for x in parent.rglob("transport-keys.json")}
            self.assertEqual(len(saved),4)
            print("Guided setup · 2 role launches, 1 full code comparison, 2 typed confirmations. No service enabled.",flush=True)
            for p in [cu,op]:
                p.terminate()
                self.assertEqual(p.wait(timeout=10),0)
            self.assertFalse(list(parent.rglob(".pilot-session")))
            for role in ["operator","customer"]:
                p=launch(role)
                wait(p,"Enter a case number")
                p.stdin.write(b"1\n")
                wait(p,"3 of 4   Checking")
                wait(p,role+" ready")
            self.assertTrue(all(f.read_bytes()==raw for f,raw in saved.items()))
            self.assertEqual(len(list(parent.rglob("case-*"))),2)
            print("Resume · 2 launches and 2 case selections. Original keys retained.",flush=True)


if __name__ == "__main__":
    unittest.main()
