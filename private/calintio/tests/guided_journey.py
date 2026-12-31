"""Installed-kit acceptance run. Disposable cases, loopback and bundled samples only."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import pty
import subprocess
import sys
import tempfile
from types import SimpleNamespace

from pilot_process import HERE, Pilot, dump, read, replay, unused

CLI = HERE.parent / "ailee-verify"
OP, CU = "operator", "customer"
MENU = "Choose 1–6"
CAT = json.loads((HERE / "catalog.json").read_bytes())


def journey(out, cancel=False):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="Guided test "))).resolve()
        port = unused()
        p = Pilot(root, SimpleNamespace(remote=port, server_address=("127.0.0.1", port)))
        stack.callback(p.close)
        env = dict(os.environ, HOME=str(root), AILEE_HOME=str(root / "unused"))
        installed = os.getenv("AILEE_TEST_CARGO_BIN")
        if installed:
            (root/"Downloads").mkdir()
            (root/"Downloads/Ready").symlink_to(HERE.parent, target_is_directory=True)
        cmd = [installed or CLI, "serve", "--case", root/OP, "--port", str(port)]

        def launch():
            proc = subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, bufsize=0)
            def close():
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=15)
                proc.stdout.close()
                proc.stdin.close()
            stack.callback(close)
            if installed:
                read(proc,"4  Use once")
                proc.stdin.write(b"4\n")
            return proc

        op = launch()
        def send(*keys):
            op.stdin.write(("\n".join(keys) + "\n").encode())
        def expect(*texts):
            for text in texts:
                read(op, text, timeout=20)
        def step(*keys):
            send(*keys)
            expect(MENU)
        def request(name):
            p.do(CU, "request", "--driver", name)
            return p.until(OP, "review")["request"]

        expect("Start ")
        send("?", "bad", "2", "1")
        expect("1 Set an offer", "Choose 1, 2", "Services |", "Waiting for the customer")
        cu = p.launch(CU)
        a, b = read(op, "Pairing code "), read(cu, "Pairing code ")
        assert a == b and len(a) == 19
        # Automated comparison for these throwaway test roles only.
        send("MATCH")
        cu.stdin.write(b"MATCH\n")
        p.ready(CU, cu)
        expect("Operator ready", MENU)
        assert p.until(OP, "off")["attempts"] == 0
        send("4", "99", "1", "1,1", "6", "7", "6", "5", "262145", "", "1048577", "", "B")
        expect("Optional tips", "Choose a listed", "Choose distinct", "Enter a whole number",
               "Enter a whole number", "Enter a whole number", "Enter a whole number", MENU)
        assert p.ctl(OP, "status")["offer"] is None
        step("1", "6", "5", "", "", "yes")
        assert p.ctl(OP, "status")["offer"] is None
        if cancel:
            step("1", "6", "5", "", "", "ENABLE")
        else:
            step("1", "A", "ENABLE")
        offer = p.until(CU, "available")["offer"]
        human = subprocess.check_output([installed or CLI,"operator-status","--human","--case",root/OP,
                                         "--companion", HERE],env=env).decode()
        assert "0/5 reserved" in human and "customer presence unknown" in human and "1 slot max" in human, human
        assert not (root/".ailee-terminal").exists()
        print("PASS live operator-status --human, explicit case, limits, customer presence unknown, no saved configuration")
        if installed:
            print("PASS standalone Cargo install, visible kit choice, private case, offer and manual confirmations")
        assert set(offer["drivers"]) == set(CAT) and offer["jobs"] == 5
        assert offer["limit"] == offer["budget"] == 262144 and offer["capacity"] == 1
        assert offer["fee_sat"] == 0 and offer["destination_hash"] is None
        step("1", "1", "PAUSE")
        p.until(CU, "waiting")
        step("1", "1", "RESUME")
        p.until(CU, "available")
        print("PASS off duty, help, invalid input, back, wrong confirmation, free offer, pause and resume")
        if cancel:
            request("web")
            send("2", "1")
            expect("Type ACCEPT")
            p.do(CU, "cancel")
            p.until(OP, "cancelled")
            send("ACCEPT")
            expect("State changed", MENU)
            assert p.ctl(OP, "status")["reserved"] == 0
            p.do(CU, "again")
            request("web")
            step("2", "2", "DECLINE")
            p.until(CU, "declined")
            p.do(CU, "again")
            request("web")
            step("2", "1", "ACCEPT")
            p.until(CU, "accepted")
            step("2", "2", "cancel")
            assert p.ctl(OP, "status")["stage"] == "accepted"
            step("2", "2", "0")
            assert p.ctl(OP, "status")["stage"] == "accepted"
            send("2", "2", "CANCEL")
            expect("Saved decision: cancel", MENU)
            p.until(CU, "declined")
            s = p.ctl(OP, "status")
            assert s["reserved"] == 1 and s["attempts"] == 0 and not s["receipts"]
            send("3")
            expect("No signed deliveries", MENU)
            p.do(CU, "again")
            request("web")
            send("2", "1")
            expect("Type ACCEPT")
            op.stdin.write(b"ACCEPT")
            op.stdin.close()
            assert op.wait(timeout=10) != 0
            op = launch()
            send("1")
            expect("Reopened saved case", MENU)
            assert p.until(OP, "review")["reserved"] == 1
            print("PASS stale approval after customer cancellation, decline, cancel/0 back, exact CANCEL closes reservation, retained capacity, partial EOF")
        else:
            rows = []
            for i, name in enumerate(["history", "web", "custody", "reuse", "collective"]):
                if i:
                    p.do(CU, "again")
                pin = request(name)
                send("2", "1", "B")
                expect("Request scope", "Request "+pin, "Files and SHA-256", "Expected values", "Type ACCEPT", MENU)
                assert p.ctl(OP, "status")["reserved"] == i
                step("2", "1", "ACCEPT")
                assert p.until(CU, "accepted")["request"] == pin
                send("2", "1", "B")
                expect("No decision submitted", "Request choice", MENU)
                assert p.ctl(OP, "status")["stage"] == "accepted"
                p.do(CU, "release")
                assert p.until(OP, "ready")["attempts"] == i
                if not i:
                    op.kill()
                    assert op.wait() == -9
                    op = launch()
                    send("1")
                    expect("Reopened saved case", MENU)
                    assert p.until(OP, "ready")["request"] == pin
                    print("PASS hard restart with released files, original pin and zero automatic attempts")
                send("2", "1", "no")
                expect("Released evidence", "Request "+pin, "Type RUN", "No decision submitted", MENU)
                assert p.ctl(OP, "status")["attempts"] == i
                send("2", "1", "RUN")
                expect("Saved decision: run | status: delivered", MENU)
                done = p.until(CU, "verified")
                result = done["result"]
                assert result["locally_replayed"] and result["fee_sat"] == 0
                assert not result["payment_verified"] and not done["tip"] and not done["destination"]
                assert result["report"] == CAT[name]["native_report_commitment"]
                assert result["predicate"] == CAT[name]["predicate"]
                chain = p.ctl(CU, "receipt", "--request", pin)
                assert chain == p.ctl(OP, "receipt", "--request", pin) and len(chain) == 5
                assert chain[4]["body"]["report"] == result["report"] and chain[4]["body"]["destination"] is None
                dump(out/(name+".receipt.json"), chain)
                for role in (OP, CU):
                    raw = p.ctl(role, "report", "--request", pin, json_output=False)
                    report = json.loads(raw)
                    assert report["provenance"]["native_report_commitment"] == result["report"]
                    assert report["provenance"]["replayed_this_action"] == (role == CU)
                    if role == CU:
                        (out/(name+".report.json")).write_bytes(raw)
                rows.append(dict(name=name, pin=pin, predicate=result["predicate"], commitment=result["report"],
                                 outcome=report["verdict"]["outcome"]))
                print("PASS", name, result["predicate"], report["verdict"]["outcome"], result["report"])
            s = p.ctl(OP, "status")
            assert s["attempts"] == s["reserved"] == len(s["receipts"]) == 5
            assert s["volume"] == sum(item["input_bytes"] for item in CAT.values())
            assert not s["remote_confirmed"] and not s["payment_verified"] and not s["tip_enabled"]
            send("3", "1")
            expect("Completed checks", "Report number", "Saved redacted report", "  WHAT WAS CHECKED", MENU)
            p.do(CU, "again")
            p.do(CU, "request", "--driver", "web", refuse=True)
            dump(out/"pins.json", done["pins"])
            dump(out/"browser.json", dict(source="guided terminal, test-only loopback pair", drivers=rows))
            print("PASS 5 signed receipts, saved report view, exhausted capacity, no tip or payment")
        send("X")
        assert op.wait(timeout=10) == 0 and not (root/OP/".pilot-session").exists()
        assert not (root/"unused").exists()
    if not cancel:
        replay(out)


def tty():
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        env = dict(os.environ, HOME=str(home))
        master, slave = pty.openpty()
        stack.callback(os.close, master)
        stack.callback(os.close, slave)
        port = unused()
        with subprocess.Popen([CLI, "serve", "--port", str(port)], env=env, cwd=home, stdin=slave,
                              stdout=subprocess.PIPE, bufsize=0) as op:
            try:
                read(op, "Start ")
                os.write(master, b"1\n")
                read(op, "Waiting for the customer")
                root = home/("AILEE Cases" if sys.platform=="linux" else "Library/Application Support")/"AILEE Private Pilot"
                assert len(list((root/OP).glob("case-*"))) == 1
                p = Pilot(home, SimpleNamespace(server_address=("127.0.0.1",port)))
                stack.callback(p.close)
                cu = p.launch(CU)
                assert read(op, "Pairing code ") == read(cu, "Pairing code ")
                os.write(master, b"MATCH\n")
                cu.stdin.write(b"MATCH\n")
                p.ready(CU, cu)
                read(op, MENU)
                os.write(master, b"1\n1\n\n\n\nENABLE\n")
                p.until(CU, "available")
                p.do(CU, "request", "--driver", "web")
                read(op, "Incoming request", timeout=15)
                os.write(master, b"X\n")
                assert op.wait(timeout=8) == 0
            finally:
                if op.poll() is None:
                    op.kill()
        resumed = subprocess.run([CLI, "serve", "--port", str(port)], input=b"1\n99\n1\nX\n", env=env,
                                 cwd=home, capture_output=True, timeout=18, check=True)
        assert b"Reopened saved case" in resumed.stdout and b"Incoming request" in resumed.stdout
        assert len(list((root/OP).glob("case-*"))) == 1
        print("PASS TTY automatic inbox update, guided case creation, invalid selection and numbered recovery")


if __name__ == "__main__":
    assert __debug__
    os.umask(0o077)
    dest = Path(sys.argv[1]).resolve()
    dest.mkdir()
    journey(dest, cancel=True)
    journey(dest)
    tty()
