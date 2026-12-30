"""Local, private, wallet-free Calintio review. Run with python3 -B free.py."""

import argparse
from contextlib import contextmanager, ExitStack
import fcntl
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading
from urllib.parse import parse_qs, urlsplit
import webbrowser

from free_service import Endpoint, ROLES, provision
from premium import HERE, encode, parse, require
from preview import Handler
from relay import make_relay_server
import reporting


class FreeHandler(Handler):
    def do_GET(self):
        if not self.valid():
            return self.reply(b"{}", 403)
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        assets = {
            "/": ("free.html", "text/html; charset=utf-8"),
            "/free.css": ("free.css", "text/css"),
            "/free.js": ("free.js", "text/javascript"),
            "/report.css": ("report.css", "text/css"),
            "/report.js": ("report.js", "text/javascript"),
        }
        if path in assets:
            f, mime = assets[path]
            return self.reply((HERE / "ui" / f).read_bytes(), mime=mime)
        if path == "/favicon.ico":
            return self.reply(b"", 204)
        if not self.authorized():
            return self.reply(b"{}", 403)
        try:
            actor = self.server.actor
            if path == "/state":
                return self.reply(encode(actor.view()))
            if actor.role == "customer" and re.fullmatch("/receipt/[a-f0-9]{64}", path):
                return self.reply(encode(actor.receipt(path.split("/")[-1])))
            if actor.role == "customer" and re.fullmatch("/report/[a-f0-9]{64}", path):
                pin = path.split("/")[-1]
                fmt = qs.get("format", ["json"])[0]
                redaction = qs.get("redaction", ["shareable-redacted"])[0]
                inc_urls = qs.get("include_url_paths", ["0"])[0] == "1"
                inc_io = qs.get("include_io_values", ["0"])[0] == "1"
                dl = qs.get("download", ["0"])[0] == "1"
                out = actor.report(
                    pin,
                    fmt=fmt,
                    redaction=redaction,
                    include_url_paths=inc_urls,
                    include_io_values=inc_io,
                )
                raw = reporting.as_bytes(out, fmt)
                return self.send_report(raw, fmt, f"ailee-{pin[:12]}{reporting.report_ext(fmt)}", download=dl)
            return self.reply(b"{}", 404)
        except Exception:
            return self.reply(
                encode({"error": "Unable to replay. Preserve your original evidence and case."}), 400
            )

    def do_POST(self):
        if not (
            self.path == "/decision"
            and self.authorized()
            and self.headers.get("Origin") == "http://" + self.server.authority
            and self.headers.get("Content-Type") == "application/json"
            and "Transfer-Encoding" not in self.headers
        ):
            return self.reply(b"{}", 403)
        try:
            n = int(self.headers["Content-Length"])
            require(0 < n <= 4096, "Decision too large")
            raw = self.rfile.read(n)
            require(len(raw) == n, "Incomplete decision")
            response = self.server.actor.decide(parse(raw))
        except Exception as exc:
            msg = (
                str(exc)[:150]
                if isinstance(exc, ValueError)
                else "Check the decision and reload the original case."
            )
            return self.reply(encode({"error": msg}), 400)
        return self.reply(encode(response))


def serve(stack, server):
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    return server


def start_worker(actor, stop):
    while not stop.wait(0.48):
        try:
            actor.sync()
        except Exception:
            actor.problem = "Delivery paused. Retrying the saved message. Do not repeat your decision."


@contextmanager
def lab(root, custom=None):
    root = root.resolve()
    root.mkdir(mode=0o700, exist_ok=True)
    require(root.stat().st_mode & 0o077 == 0, "Use a private folder (mode 0700)")
    with ExitStack() as stack:
        lock = stack.enter_context((root / "lock").open("a"))
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        existing = (root / "paired").exists()
        require(not existing or (root / "relay.sqlite3").is_file(), "Restore the original relay database")
        relay = serve(stack, make_relay_server(root / "relay.sqlite3"))
        if not existing:
            provision(root, relay.url, custom)
        else:
            require(not custom, "Saved case already has its own inputs")
        servers = {}
        stop = threading.Event()
        for role in ROLES:
            actor = Endpoint(root / role, relay.url)
            require(
                actor.pins == parse((root / "paired").read_bytes()) and role == actor.role,
                "Wrong case or role",
            )
            server = ThreadingHTTPServer(("127.0.0.1", 0), FreeHandler)
            server.actor = actor
            server.authority = "127.0.0.1:" + str(server.server_port)
            server.token = secrets.token_hex(32)
            server.url = "http://" + server.authority + "/#" + server.token
            servers[role] = serve(stack, server)
            worker = threading.Thread(target=start_worker, args=(actor, stop), daemon=True)
            worker.start()
            stack.callback(worker.join)
            stack.callback(stop.set)
        yield servers


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--case", type=Path, help="new or prior dedicated private directory for restart")
    ap.add_argument(
        "--input", type=Path, help="customer folder with manifest.json and evidence/ for a new case"
    )
    ap.add_argument("--no-open", action="store_true")
    args = ap.parse_args()
    os.umask(0o077)
    with ExitStack() as stack:
        folder = args.case or Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="free-review-")))
        servers = stack.enter_context(lab(folder, args.input))
        print("Private loopback review. Keep both links private. Operator opt-in is off for new cases.")
        for role in ("operator", "customer"):
            print(role, servers[role].url, flush=True)
            if not args.no_open:
                webbrowser.open_new_tab(servers[role].url)
        print("Press Control-C to exit.", flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
