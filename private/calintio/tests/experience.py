"""Browser request matrix plus private workspace recovery. No wallet or RPC."""

import json
import os
import subprocess
import sys
import tempfile
import threading
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from local_cases import Workspace
from premium import Case, HERE, init, parse
from preview import make_server, view


def run(dest):
    os.umask(0o077)
    dest.mkdir()
    with tempfile.TemporaryDirectory() as td, ExitStack() as stack:
        root = Path(td).resolve()
        catalog = parse((HERE / "catalog.json").read_bytes())
        cases = {}
        for driver in ("collective", "custody", "history", "reuse", "web"):
            folder = root / driver
            init(
                folder / "buyer",
                "buyer",
                "bcrt1qkdxkzy7s8n4y5fd0l7w9hq28s8q9uvxqyk4dk5",
                catalog[driver]["manifest"],
                HERE / "fixtures" / driver,
            )
            init(folder / "operator", "operator", "bcrt1q5j57m22pe6t3yqcutmmwyw2p02g4wm5674y3y8")
            cases[driver] = {"folder": str(folder)}
            for role in ("buyer", "operator"):
                base = folder / role
                srv = stack.enter_context(make_server(base))
                threading.Thread(target=srv.serve_forever, daemon=True, kwargs={"poll_interval": 0.05}).start()
                stack.callback(srv.lock.close)
                stack.callback(srv.shutdown)
                cases[driver][role] = srv.url
                cases[driver][role + "key"] = Case(base).s["key"]
        subprocess.run(
            ["node", HERE / "tests/experience.cjs"],
            input=json.dumps({"cases": cases, "dest": str(dest)}),
            text=True,
            check=True,
            timeout=150,
        )
        for role in ("buyer", "operator"):
            base = root / "web" / role
            ws = Workspace(base)
            active = Case(ws.root)
            assert ws.root != base
            assert ws.records[0]["audit"]["peer"] == Case(base).s["peer"] != active.s["peer"]
            assert Case(base).s["key"] != active.s["key"]
            assert (base / "case.json").read_bytes() == (base.parent / (role + "-before")).read_bytes()
            assert (base / "trust.json").read_bytes() == (base.parent / (role + "-trust")).read_bytes()
            assert not (ws.root / "01-request.zip").exists()
            assert not (ws.root / "invoice.json").exists()
            assert not (ws.root / "agreement.json").exists()
            assert not active.ex("inbox")["orders"]
            if role == "buyer":
                assert (
                    (base / "draft.json").read_bytes()
                    == (ws.root / "saved-request.json").read_bytes()
                    == (ws.root / "draft.json").read_bytes()
                )
                assert active.s["stage"] == "request"
            else:
                assert active.s["stage"] == "inquiry"
        print(
            "PASS reload from original workspace, original trust and decisions byte-exact, identical unsigned draft, zero new orders"
        )
        base = root / "history" / "buyer"
        ws = Workspace(base)
        case = Case(base)
        for kwargs in (dict(consent=False, revision=case.s["revision"]), dict(consent=True, revision=0)):
            try:
                ws.fresh(case, **kwargs, reason="lost", reuse=True)
            except ValueError:
                pass
            else:
                raise AssertionError("Missing fresh-case consent or stale revision accepted")
        original = (base / "draft.json").read_bytes()
        (base / "draft.json").write_bytes(original + b" ")
        try:
            ws.fresh(case, case.s["revision"], True, "lost", True)
        except ValueError as err:
            assert "Draft changed" in str(err)
        else:
            raise AssertionError("Changed saved draft")
        (base / "draft.json").write_bytes(original)
        from unittest.mock import patch

        with patch("local_cases.time.time", return_value=case.s["expires"]):
            try:
                ws.fresh(case, case.s["revision"], True, "lost", True)
            except ValueError as err:
                assert "expired" in str(err)
            else:
                raise AssertionError("Expired draft")
        assert ws.root == base and not ws.index.exists()
        for original in (base / "trust.json", base / "identity"):
            backup = base / "held"
            original.rename(backup)
            try:
                paused = view(Case(base), ws)
                assert (
                    paused["read_only"]
                    and not paused["fresh_allowed"]
                    and not paused["actions"]
                    and not paused["exports"]
                )
            finally:
                backup.rename(original)
        assert view(Case(base), ws)["actions"]
        ws.fresh(case, case.s["revision"], True, "lost", False)
        assert not (ws.root / "retained.json").exists() and not (ws.root / "trust.json").exists()
        print(
            "PASS stale / missing consent, modified / expired drafts refused, absent local trust or identity paused, fresh without carryover"
        )


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve())
