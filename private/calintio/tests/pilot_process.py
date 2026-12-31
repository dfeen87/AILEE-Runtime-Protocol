"""Separate processes and a stoppable loopback TCP forward. No remote host or human is simulated as independent."""
import argparse
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager

HERE = Path(__file__).resolve().parents[1]
EXE = HERE / "ailee-verify"


def dump(d, v):
    d.write_text(json.dumps(v, indent=2, sort_keys=True) + "\n")


def unused():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Forward(socketserver.BaseRequestHandler):
    def handle(self):
        if not self.server.online:
            return
        try:
            with socket.create_connection(("127.0.0.1", self.server.remote), timeout=6) as remote:
                while self.server.online:
                    objs, _, _ = select.select([remote, self.request], [], [], 6)
                    if not objs:
                        break
                    for src in objs:
                        buf = src.recv(65536)
                        if not buf:
                            return
                        target = remote if src == self.request else self.request
                        target.sendall(buf)
                        self.server.transfer[int(src == remote)] += len(buf)
        except OSError:
            pass


def read(proc, prefix, timeout=12):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if not select.select([proc.stdout], [], [], max(0, end-time.monotonic()))[0]:
            break
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("Role failed during " + prefix)
        if line.startswith(prefix.encode()):
            return line.decode().strip()[len(prefix):]
    raise TimeoutError(prefix)


class Pilot:
    def __init__(self, root, forward):
        self.root, self.forward = root, forward
        self.proc, self.links, self.stats = {}, {}, []
        self.start = time.monotonic()

    def launch(self, role, resume=False):
        port = self.forward.remote if role == "operator" else self.forward.server_address[1]
        p = subprocess.Popen([EXE, "pilot", role, "--port", str(port), "--case", self.root/role, "--no-open"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        self.proc[role] = p
        if resume:
            self.ready(role, p)
        return p

    def ready(self, role, p):
        assert read(p, role+" ") == "ready"
        live = json.loads((self.root/role/".pilot-session").read_bytes())
        self.links[role] = "http://127.0.0.1:"+str(live["port"])+"/#"+live["token"]

    def pair(self):
        op = self.launch("operator")
        read(op, "Waiting for the customer")
        cu = self.launch("customer")
        a, b = read(op, "Pairing code "), read(cu, "Pairing code ")
        assert a == b and len(a) == 19
        # Test-only comparison of two disposable processes. Real setup is manual.
        for p in (op, cu):
            p.stdin.write(b"MATCH\n")
        for role, p in self.proc.items():
            self.ready(role, p)
        assert op.pid != cu.pid and self.links["customer"].split("#")[0] != self.links["operator"].split("#")[0]

    def stop(self, role, hard=False):
        p = self.proc.pop(role)
        if hard:
            p.kill()
        else:
            p.terminate()
        _, status, ru = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
        p.stdin.close()
        p.stdout.close()
        self.stats.append(dict(role=role, exit=p.returncode, user_s=round(ru.ru_utime, 4),
                               system_s=round(ru.ru_stime, 4), max_rss_bytes=ru.ru_maxrss * (1024 if sys.platform=="linux" else 1)))
        assert p.returncode == (-9 if hard else 0)

    def ctl(self, role, *args, json_output=True, refuse=False):
        r = subprocess.run([EXE, "pilot", "control", "--case", self.root/role, *args],
                           capture_output=True, timeout=90)
        assert (r.returncode != 0) == refuse, (role, args, r.stderr[:180])
        if not refuse:
            return json.loads(r.stdout) if json_output else r.stdout

    def until(self, role, stage, timeout=13):
        end = time.monotonic() + timeout
        while True:
            s = self.ctl(role, "status")
            if s["stage"] == stage:
                return s
            assert time.monotonic() < end, (role, s["stage"], s.get("problem"), stage)
            time.sleep(.15)

    def do(self, role, action, *args, snapshot=None, refuse=False):
        s = snapshot or self.ctl(role, "status")
        common = ["--revision", str(s["revision"]), "--consent"]
        if s.get("request"):
            common += ["--request", s["request"]]
        return self.ctl(role, action, *common, *args, refuse=refuse)

    def close(self):
        for role in list(self.proc):
            self.stop(role)

    def measure(self):
        op = self.root / "operator"
        cu = self.root / "customer"
        assert not (cu/"relay.sqlite3").exists()
        def key(role, folder):
            return json.loads((role/"endpoint"/folder/"transport-keys.json").read_bytes())["sign_pub"]
        assert len({key(role, folder) for role in (op, cu) for folder in ("", "identity")}) == 4
        db = op / "relay.sqlite3"
        with sqlite3.connect(db) as conn:
            rows = conn.execute("select envelope_json,byte_len from messages order by cursor").fetchall()
            assert conn.execute("select count(*) from directory").fetchone()[0] == 0
            assert conn.execute("select count(*) from pending_joins").fetchone()[0] == 0
        conn.close()
        # Spot checks complement the envelope checks in the unit suites.
        raw = b"".join(f.read_bytes() for f in op.glob("relay.sqlite3*"))
        for value in (b'"manifest"', b'"files"', b'"request"', b'"free-check"', b'graph_verified'):
            assert value not in raw
        for spec in json.loads((HERE/"catalog.json").read_bytes()).values():
            assert spec["native_report_commitment"].encode() not in raw
            for h in spec["manifest"]["files"].values():
                assert h.encode() not in raw
        def size(folder):
            return sum(p.stat().st_size for p in folder.rglob("*") if p.is_file())
        return dict(scope="one host, loopback TCP forwarding, automatic test code comparison",
                    elapsed_s=round(time.monotonic()-self.start, 3), processes=self.stats,
                    messages=len(rows), encrypted_envelope_bytes=sum(n for _, n in rows),
                    http_bytes_customer_to_relay=self.forward.transfer[0],
                    http_bytes_relay_to_customer=self.forward.transfer[1],
                    relay_db_bytes=db.stat().st_size, operator_endpoint_bytes=size(op/"endpoint"),
                    customer_endpoint_bytes=size(cu/"endpoint"), plaintext_marker_checks="passed")


@contextmanager
def trial():
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        server = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Forward))
        server.remote = unused()
        server.online = True
        server.transfer = [0, 0]
        threading.Thread(target=server.serve_forever, args=(.05,), daemon=True).start()
        stack.callback(server.shutdown)
        p = Pilot(root, server)
        stack.callback(p.close)
        p.pair()
        yield p


def terminal(dest):
    op, cu = "operator", "customer"
    with trial() as p:
        assert p.until(op, "off")["attempts"] == 0
        p.do(op, "enable", "--driver", "web", "--jobs", "3", "--limit", "10000", "--budget", "30000")
        p.until(cu, "available")
        p.do(op, "pause")
        p.until(cu, "waiting")
        p.do(op, "resume")
        p.until(cu, "available")
        p.do(cu, "request", "--driver", "web")
        p.until(op, "review")
        p.do(op, "decline")
        p.until(cu, "declined")
        p.do(cu, "again")
        p.do(cu, "request", "--driver", "web")
        before = p.until(op, "review")
        p.do(op, "accept")
        p.do(op, "accept", snapshot=before, refuse=True)
        p.until(cu, "accepted")
        p.forward.online = False
        p.do(cu, "release", refuse=True)
        p.do(cu, "cancel")
        assert p.until(cu, "cancelled")["queued"] == 1
        p.stop(cu, True)
        p.forward.online = True
        p.launch(cu, True)
        assert p.until(op, "cancelled")["reserved"] == 1
        print("PASS terminal offer, pause, resume, decline, stale acceptance, disconnected release blocked, offline cancellation restored")
        p.do(cu, "again")
        p.do(cu, "request", "--driver", "web")
        p.until(op, "review")
        p.do(op, "accept")
        p.until(cu, "accepted")
        p.do(cu, "release")
        ready = p.until(op, "ready")
        p.stop(op, True)
        p.launch(op, True)
        assert p.until(op, "ready")["attempts"] == 0
        p.do(op, "cancel")
        p.until(cu, "declined")
        p.do(cu, "again")
        p.do(cu, "request", "--driver", "web")
        p.until(op, "review")
        p.do(op, "accept")
        accepted = p.until(cu, "accepted")
        p.do(cu, "release")
        p.until(op, "ready")
        p.do(op, "run", snapshot=ready, refuse=True)
        p.stop(cu, True)
        p.do(op, "run")
        assert p.until(op, "delivered")["attempts"] == 1
        p.stop(op, True)
        p.launch(op, True)
        p.launch(cu, True)
        result = p.until(cu, "verified")
        pin = result["request"]
        assert pin == accepted["request"] and result["result"]["locally_replayed"]
        assert p.ctl(op, "receipt", "--request", pin) == p.ctl(cu, "receipt", "--request", pin)
        for role in [op, cu]:
            report = p.ctl(role, "report", "--request", pin)
            assert report["provenance"]["native_report_commitment"] == result["result"]["report"]
            assert report["provenance"]["replayed_this_action"] == (role == cu)
        p.do(op, "run", refuse=True)
        status = p.ctl(op, "status")
        assert (status["attempts"], status["reserved"]) == (1, 3)
        assert status["remote_confirmed"] is False
        p.do(cu, "again")
        p.do(cu, "request", "--driver", "web", refuse=True)
        print("PASS hard restarts before work and after signing, operator cancellation, wrong job, signed delivery, replay, duplicate refusal, budget exhaustion")
        p.close()
        dump(dest/"terminal.json", p.measure())


def browser(dest, mobile):
    out = dest / ("mobile" if mobile else "desktop")
    out.mkdir()
    with trial() as p:
        env = dict(links=p.links, dest=str(out), mobile=mobile)
        # Browser test can disconnect only this disposable forward.
        stop = threading.Event()
        marker = out/".disconnect"
        def monitor():
            while not stop.wait(.05):
                p.forward.online = not marker.exists()
        monitor_thread = threading.Thread(target=monitor,daemon=True)
        monitor_thread.start()
        try:
            subprocess.run(["node", HERE/"tests/pilot_browser.cjs"], input=json.dumps(env).encode(), check=True, timeout=180)
        finally:
            stop.set()
            monitor_thread.join()
            marker.unlink(missing_ok=True)
        end = p.until("operator", "delivered")
        cu = p.until("customer", "verified")
        assert end["reserved"] == end["attempts"] == len(cu["saved"]) == 5
        assert end["volume"] == sum(c["bytes"] for c in cu["choices"].values())
        for name in cu["choices"]:
            rec = out/(name+".receipt.json")
            chain = json.loads(rec.read_bytes())
            pin = next(item["pin"] for item in json.loads((out/"browser.json").read_bytes())["drivers"]
                       if item["name"] == name)
            assert chain == p.ctl("operator", "receipt", "--request", pin)
            assert chain[-1]["body"]["destination"] is None
            assert chain[0]["body"]["fee_sat"] == 0 and len(chain) == 5
        a,b = [p.ctl(role,"compare") for role in ("operator","customer")]
        assert a["checked"]=="signed delivery" and b["checked"]=="local replay"
        assert a["receipts"]==b["receipts"] and a["set_sha256"]==b["set_sha256"]
        assert len(a["receipts"])==5 and {r["driver"] for r in a["receipts"]}==set(cu["choices"])
        dump(out/"comparison.json", [a,b])
        dump(out/"pins.json", cu["pins"])
        p.close()
        dump(out/"resources.json", p.measure())
    # No live case, service, process, private key or relay is required here.
    replay(out)


def expired_browser(dest):
    # Reopen real signed disposable cases at their session deadline.
    # Only these in-process clocks advance. No timestamp or saved record is edited.
    from types import SimpleNamespace
    from unittest.mock import patch
    sys.path.insert(0,str(HERE))
    from connect import session
    with trial() as p, ExitStack() as stack:
        p.close()
        until = json.loads((p.root/"operator/endpoint/config.json").read_bytes())["until"]
        for module in ("free_service","pairing","connected_service","control_center"):
            stack.enter_context(patch(module+".now",return_value=until))
        stack.enter_context(patch("pilot_worker.time", SimpleNamespace(time=lambda:until)))
        links={}
        for role, port in (("operator",p.forward.remote),("customer",p.forward.server_address[1])):
            server = stack.enter_context(session(p.root/role,role,port))
            assert server.actor.view()["connection"]=="expired"
            links[role]=server.url
        for mobile in (True,False):
            folder=dest/("expired-mobile" if mobile else "expired-desktop")
            folder.mkdir()
            config = dict(expired=True,links=links,dest=str(folder),mobile=mobile)
            subprocess.run(["node", HERE/"tests/pilot_browser.cjs"],input=json.dumps(config).encode(),
                           check=True,timeout=60)


def replay(out):
    pins = json.loads((out/"pins.json").read_bytes())
    for row in json.loads((out/"browser.json").read_bytes())["drivers"]:
        name = row["name"]
        cmd = [sys.executable, "-B", HERE/"free_protocol.py", out/(name+".receipt.json"), HERE/"fixtures"/name,
               "--request", row["pin"], "--report-format", "json"]
        for k,v in pins.items():
            cmd += ["--"+k, v]
        with tempfile.TemporaryDirectory() as td:
            raw = subprocess.check_output(cmd, cwd=td, env={"HOME":td, "PATH":""})
        assert raw == (out/(name+".report.json")).read_bytes()
        print("PASS identity-free offline replay and byte-identical report", name)


if __name__ == "__main__":
    assert __debug__
    os.umask(0o077)
    ap = argparse.ArgumentParser()
    ap.add_argument("folder", type=Path)
    ap.add_argument("mode", choices=["terminal","desktop","mobile","replay","expired"])
    a = ap.parse_args()
    path = a.folder.resolve()
    path.mkdir(exist_ok=True)
    if a.mode == "replay":
        replay(path)
    elif a.mode == "expired":
        expired_browser(path)
    elif a.mode == "terminal":
        terminal(path)
    else:
        browser(path, a.mode == "mobile")
