"""Optional operator surface for the private Free-First case. No new wire format."""

import argparse
import fcntl
import http.client
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit
import webbrowser
from contextlib import ExitStack, contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path

try:
    from free import FreeHandler, serve, start_worker
    from free_protocol import (
        PREDICATE,
        destination,
        exact,
        fingerprint,
        now,
        number,
        offer_body,
        validate,
    )
    from free_service import ROLES, Endpoint, provision
    from premium import BIN, HERE, atomic, call, digest, encode, parse, require, sha
    from relay import make_relay_server
    import reporting
except ModuleNotFoundError as exc:
    sys.exit(f"Missing {exc.name}. See CONTROL_CENTER.md for optional setup.")

ENGINE = "1508259ebf757bda9a749b73780e608001855b3576f19b86200cd4d3bf6bd6a7"
LIVE = ".control-session"
ACTIVE = ("review", "accepted", "ready")
ACTIONS = ("pause", "resume", "accept", "decline", "cancel", "run")


def check_engine():
    require(sha(BIN.read_bytes()) == ENGINE, "Restore the reviewed Rust verifier before continuing.")
    return subprocess.check_output([BIN, "--version"], env={}, timeout=5).decode().strip()


class Native:
    """Only fixed, offline native commands. External journals are read-only."""

    def __init__(self, root, home):
        self.root = root
        self.home = home or root / "native"
        self.external = home is not None
        self.next_read = 0

    def read(self, force=False):
        if force or time.monotonic() >= self.next_read:
            try:
                status = call(BIN, ["operator-status"], self.root, self.home)
                inbox = None
                if status["identity_initialized"]:
                    inbox = call(BIN, ["service", "exchange", "inbox"], self.root, self.home)
                    require(inbox["operator"] == status["operator_public_key"], "Identity changed")
                self.data = dict(status=status, inbox=inbox, external=self.external)
            except (ValueError, KeyError, OSError, subprocess.SubprocessError):
                self.data = dict(status=None, inbox=None, external=self.external)
            self.next_read = time.monotonic() + 2
        return self.data

    def change(self, action, params):
        require(not self.external, "Use the terminal for an external journal.")
        s = self.read(True)["status"]
        require(s, "Restore your original native identity.")
        self.next_read = 0
        if action == "initialize":
            exact(params, "name")
            require(not s["identity_initialized"], "Identity already initialized.")
            require(re.fullmatch("[a-z0-9-]{1,64}", params["name"]), "Use a lowercase operator name.")
            call(
                BIN,
                ["service", "init", "--network", "regtest", "--", params["name"]],
                self.root,
                self.home,
            )
        else:
            exact(params, "key address")
            require(
                s["identity_initialized"]
                and s["network"] == "regtest"
                and not s["registration_authenticated"]
                and s["operator_public_key"] == params["key"],
                "Review the identity again.",
            )
            address = destination(params["address"])
            # Public destination only. No rotation, spending, wallet discovery or RPC.
            r = subprocess.run(
                [BIN, "wallet", "register", "-"],
                cwd=self.root,
                check=False,
                input=(address + "\n").encode(),
                capture_output=True,
                timeout=10,
                env={"AILEE_HOME": str(self.home), "PATH": "", "HOME": str(self.root)},
            )
            require(
                r.returncode == 0 and parse(r.stdout)["registration_authenticated"],
                "Registration refused. Check native status before retrying.",
            )


class Operator(Endpoint):
    """Supplement existing atomic saves with display history. Never drive transitions."""

    def __init__(self, folder, url):
        self.last_poll = None
        self.last_message = None
        self.hits = 0
        self.checked = None
        self.cancelling = False
        super().__init__(folder, url)

    def sync(self):
        with self.mu:
            before = self.load()["received"]
            super().sync()
            if not self.problem:
                self.last_poll = now()
                self.hits += 1
                if self.load()["received"] > before:
                    self.last_message = now()

    def save(self, state, change=True):
        if change and state.get("chain") and state["stage"] not in ("available", "paused"):
            job = state["chain"][1]["body"]
            state.setdefault("display_history", {})[state["request"]] = dict(
                stage="cancelled" if self.cancelling else state["stage"],
                at=now(),
                driver=job["manifest"]["driver"],
                size=job["bytes"],
            )
        super().save(state, change)

    def check_scope(self, state):
        # Recheck the signed prefix on reopen or change, never trust a display label.
        mark = fingerprint(
            [state["offer"], state.get("address"), state["chain"], state.get("request"), state["stage"]]
        )
        if self.checked == mark:
            return
        if state["offer"]:
            offer = offer_body(state["offer"], self.pins, 0)
            addr = state.get("address")
            require(
                (fingerprint(destination(addr)) if addr is not None else None)
                == offer["destination_hash"],
                "Restore the signed destination.",
            )
        stage = state["stage"]
        if stage in ACTIVE or stage == "delivered":
            chain = state["chain"]
            validate(chain, self.pins, {"review": 2, "accepted": 3, "ready": 4, "delivered": 4}[stage])
            require(
                state["offer"] == chain[0] and fingerprint(chain[1]) == state["request"],
                "Request changed. Preserve the case.",
            )
        self.checked = mark


def observation(data, address, receipts):
    """Untrusted historical observation. A match never certifies a payment."""
    exact(data, "network request destination amount_sat txid output depth tip observed_at")
    require(
        address and data["destination"] == address and data["network"] == "regtest",
        "The observation must match this offer’s regtest address.",
    )
    require(digest(data["request"]) in receipts, "Select a replayed receipt from this session.")
    for field in ("tip", "txid"):
        digest(data[field])
    number(data["output"], 100000, 0)
    number(data["depth"], 2**31, 0)
    number(data["amount_sat"], 100000, 546)
    number(data["observed_at"], now())
    return data


class Center:
    def __init__(self, root, actors, home, version, stop):
        self.op = actors["operator"]
        self.customer = actors["customer"]
        self.native = Native(root, home)
        self.version = version
        self.stop = stop
        self.history = {}
        self.restored = False
        self.checked_at = now()

    def receipt(self, pin):
        # The same-host customer API replays against its originals. Never project
        # customer inputs, preferences, transport data, keys or pending decisions.
        require(pin in self.op.load()["archive"], "Unknown request.")
        chain = self.customer.receipt(pin)
        require(chain[0] == self.op.load()["offer"], "Receipt belongs to another offer.")
        return chain

    def report(
        self,
        pin,
        *,
        fmt="json",
        redaction="shareable-redacted",
        include_url_paths=False,
        include_io_values=False,
    ):
        state = self.op.load()
        require(pin in state["archive"], "Unknown request.")
        event = state.get("display_history", {}).get(pin)
        if event and event["stage"] in reporting.LIFECYCLES:
            return self.status_report(pin, event, fmt)
        chain = self.customer.receipt(pin)
        require(chain[0] == state["offer"], "Receipt belongs to another offer.")
        return self.customer.report(
            pin,
            fmt=fmt,
            redaction=redaction,
            include_url_paths=include_url_paths,
            include_io_values=include_io_values,
        )

    def receipts(self, state):
        with self.customer.mu:
            archive = self.customer.load()["archive"]
            for pin in list(self.history):
                if pin not in archive or pin not in state["archive"]:
                    del self.history[pin]
            for pin, chain in archive.items():
                if pin not in state["archive"]:
                    continue
                mark = fingerprint(chain)
                if self.history.get(pin, {}).get("digest") != mark:
                    records = self.receipt(pin)
                    job = records[1]["body"]
                    delivery = records[-1]["body"]
                    driver = job["manifest"]["driver"]
                    self.history[pin] = dict(
                        digest=mark,
                        report=delivery["report"],
                        at=delivery["at"],
                        size=job["bytes"],
                        driver=driver,
                        predicate=PREDICATE[driver],
                    )
        return dict(self.history)

    @staticmethod
    def status_report(pin, event, fmt):
        return reporting.render_lifecycle(event["driver"], event["stage"], fmt=fmt,
            execution_mode="derived-from-saved-report", receipt_format="calintio/free-check/1",
            request_pin=pin, declared_input_bytes=event["size"])

    def derived_reports(self, state, receipts):
        out = {}
        for pin in receipts:
            out[pin] = reporting.display(self.customer.report, pin, preview=True)
        for pin, event in state.get("display_history", {}).items():
            if pin in out:
                continue
            stage = event.get("stage")
            if stage in reporting.LIFECYCLES:
                out[pin] = reporting.display(self.status_report, pin, event, "json")
        return out

    def snapshot(self, force=False):
        op = self.op
        with op.mu:
            if force or now() - self.checked_at >= 60:
                self.version = check_engine()
                self.checked_at = now()
            state = op.load()
            op.check_scope(state)
            v = op.view()
            receipts = self.receipts(state)
            obs = state.get("display_observation")
            if obs:
                observation(obs, state.get("address"), receipts)
            activity = state.get("display_history", {})
            for pin, event in activity.items():
                require(
                    digest(pin) in state["archive"] and event["driver"] in PREDICATE,
                    "Restore the original activity log.",
                )
                exact(event, "stage at driver size")
                number(event["size"], 262144)
                number(event["at"], 2**53 - 1)
            v.update(
                native=self.native.read(force),
                engine=self.version,
                checked_at=self.checked_at,
                restored=self.restored,
                now=now(),
                relay_poll=op.last_poll,
                relay_samples=op.hits,
                peer_message=op.last_message,
                directory_checked=False,
                remote_confirmed=False,
                stop=self.stop.is_set(),
                observation=obs,
                payment_verified=False,
                earnings_verified=False,
                receipts=receipts,
                derived_reports=self.derived_reports(state, receipts),
                activity=activity,
                received=state["received"],
                tip_enabled=bool(state.get("address")),
            )
            return v

    def decide(self, data):
        op = self.op
        with op.mu:
            require(not self.stop.is_set(), "Session is stopping.")
            exact(data, "action revision consent params request")
            state = op.load()
            op.check_scope(state)
            require(
                type(data["revision"]) is int
                and data["revision"] == state["revision"]
                and data["request"] == state.get("request"),
                "State changed. Review again.",
            )
            require(data["consent"] is True, "Explicit confirmation required.")
            action, params = data["action"], data["params"]
            if action == "stop":
                exact(params, "")
                self.stop.set()
                return {"stop": True}
            if action in ("initialize", "register"):
                self.native.change(action, params)
            elif action == "observe":
                state["display_observation"] = observation(
                    params, state.get("address"), self.receipts(state)
                )
                op.save(state)
            elif action == "replay":
                exact(params, "pin")
                self.receipt(digest(params["pin"]))
            else:
                require(action in ACTIONS + ("enable",), "Unavailable action.")
                if action in ("accept", "run", "enable", "resume"):
                    check_engine()
                    require(
                        not op.problem and op.last_poll and 0 <= now() - op.last_poll <= 5,
                        "Wait for a fresh local relay response.",
                    )
                if action == "decline":
                    require(state["stage"] == "review", "Use cancel for a reservation.")
                if action == "cancel":
                    require(state["stage"] in ("accepted", "ready"), "Nothing to cancel.")
                    # The reviewed protocol closes an operator reservation as declined.
                    action = "decline"
                op.cancelling = data["action"] == "cancel"
                try:
                    op.decide(
                        dict(action=action, revision=data["revision"], consent=True, params=params)
                    )
                finally:
                    op.cancelling = False
            return self.snapshot(True)


class Dashboard(FreeHandler):
    def do_GET(self):
        if not self.valid():
            return self.reply(b"{}", 403)
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        assets = {
            "/": ("center.html", "text/html; charset=utf-8"),
            "/center.css": ("center.css", "text/css"),
            "/center.js": ("center.js", "text/javascript"),
            "/report.css": ("report.css", "text/css"),
            "/report.js": ("report.js", "text/javascript"),
        }
        if path in assets:
            name, mime = assets[path]
            return self.reply((HERE / "ui" / name).read_bytes(), mime=mime)
        if path == "/favicon.ico":
            return self.reply(b"", 204)
        if not self.authorized():
            return self.reply(b"{}", 403)
        try:
            center = self.server.center
            if path in ("/state", "/refresh"):
                return self.reply(encode(center.snapshot(path == "/refresh")))
            if re.fullmatch("/receipt/[a-f0-9]{64}", path):
                with center.op.mu:
                    return self.reply(encode(center.receipt(path.split("/")[-1])))
            if re.fullmatch("/report/[a-f0-9]{64}", path):
                pin = path.split("/")[-1]
                fmt = qs.get("format", ["json"])[0]
                redaction = qs.get("redaction", ["shareable-redacted"])[0]
                inc_urls = qs.get("include_url_paths", ["0"])[0] == "1"
                inc_io = qs.get("include_io_values", ["0"])[0] == "1"
                dl = qs.get("download", ["0"])[0] == "1"
                require(redaction == "shareable-redacted" and not inc_urls and not inc_io, "Use customer view for private export")
                with center.op.mu:
                    out = center.report(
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
                encode({"error": "Check failed. Preserve the original case and inputs."}), 409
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
            require(0 < n <= 4096, "Invalid decision size.")
            raw = self.rfile.read(n)
            require(len(raw) == n, "Incomplete decision.")
            result = self.server.center.decide(parse(raw))
        except Exception as exc:
            msg = "Unable to complete. Refresh and check saved state before retrying."
            if type(exc) is ValueError and str(exc) and len(str(exc)) < 160:
                msg = str(exc)
            return self.reply(encode({"error": msg}), 400)
        self.reply(encode(result))


class DrainingServer(ThreadingHTTPServer):
    # server_close joins in-flight decisions before releasing the case lock.
    daemon_threads = False
    block_on_close = True


def check_private(root):
    require(
        root.is_dir()
        and not root.is_symlink()
        and root.stat().st_uid == os.geteuid()
        and root.stat().st_mode & 0o077 == 0,
        "Use a dedicated owner-only directory (0700).",
    )


@contextmanager
def session(root, custom=None, home=None, stop=None):
    version = check_engine()
    stop = stop or threading.Event()
    if home is not None:
        require(home.is_absolute() and home.is_dir(), "Choose an existing absolute native home.")
    root.mkdir(mode=0o700, exist_ok=True)
    check_private(root)
    root = root.resolve()
    with ExitStack() as stack:
        require(not (root / "lock").is_symlink(), "Invalid lock.")
        if not (root / "paired").is_file():
            require(
                set(root.iterdir()) <= {root / "lock"}, "Use an empty folder or restore the full case."
            )
        lock = stack.enter_context((root / "lock").open("a"))
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        existing = (root / "paired").is_file()
        if existing:
            require(not custom, "Saved case already has inputs.")
            require((root / "relay.sqlite3").is_file(), "Restore the original relay database.")

        relay = serve(stack, make_relay_server(root / "relay.sqlite3"))
        if not existing:
            provision(root, relay.url, custom)
        actors = {
            "customer": Endpoint(root / "customer", relay.url),
            "operator": Operator(root / "operator", relay.url),
        }
        for role, actor in actors.items():
            require(
                actor.role == role and actor.pins == parse((root / "paired").read_bytes()),
                "Restore the original role folders.",
            )
        center = Center(root, actors, home, version, stop)
        center.restored = existing
        center.snapshot()
        servers = {}
        for role, actor in actors.items():
            worker = threading.Thread(target=start_worker, args=(actor, stop), daemon=True)
            worker.start()
            stack.callback(worker.join)
            stack.callback(stop.set)
        for role in ROLES:
            handler = Dashboard if role == "operator" else FreeHandler
            srv = DrainingServer(("127.0.0.1", 0), handler)
            srv.authority = "127.0.0.1:" + str(srv.server_port)
            srv.token = secrets.token_hex(32)
            srv.url = "http://" + srv.authority + "/#" + srv.token
            srv.actor = actors[role]
            srv.center = center
            servers[role] = serve(stack, srv)
        operator = servers["operator"]
        atomic(root / LIVE, encode(dict(port=operator.server_port, token=operator.token)))
        stack.callback((root / LIVE).unlink, missing_ok=True)
        stack.callback(stop.set)
        yield servers


def control(args):
    check_private(args.case)
    path = args.case / LIVE
    require(path.is_file() and not path.is_symlink(), "Open the case with window first.")
    live = parse(path.read_bytes())
    port = number(live["port"], 65535)
    headers = {
        "Origin": f"http://127.0.0.1:{port}",
        "Content-Type": "application/json",
        "X-Case": digest(live["token"]),
    }
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    if args.action == "status":
        client.request("GET", "/refresh", headers=headers)
    else:
        require(
            args.consent and args.revision is not None, "Supply --consent and --revision from status."
        )
        client.request(
            "POST",
            "/decision",
            encode(
                dict(
                    action=args.action,
                    request=args.request,
                    consent=True,
                    revision=args.revision,
                    params={},
                )
            ),
            headers,
        )
    r = client.getresponse()
    data = r.read()
    require(r.status == 200, parse(data).get("error", "Reopen the active case."))
    sys.stdout.buffer.write(data)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="ailee-verify")
    sub = parser.add_subparsers(dest="mode", required=True)
    win = sub.add_parser("window", help="Open the private operator center")
    win.add_argument("--case", type=Path, help="Dedicated 0700 folder. Reuse to recover.")
    win.add_argument("--input", type=Path, help="Initial customer manifest and evidence folder")
    win.add_argument(
        "--native-home", type=Path, help="Read an existing native journal instead of CASE/native"
    )
    win.add_argument("--customer", action="store_true", help="Also open Calintio’s paired customer")
    win.add_argument("--no-open", action="store_true", help="Print private links only")
    cli = sub.add_parser("control", help="Inspect or explicitly act on an open case")
    cli.add_argument("--case", required=True, type=Path)
    cli.add_argument("action", choices=("status", *ACTIONS))
    cli.add_argument("--revision", type=int)
    cli.add_argument("--request", help="Full current request pin from status, if present")
    cli.add_argument("--consent", action="store_true")
    args = parser.parse_args()
    if args.mode == "control":
        return control(args)
    root = args.case
    if not root:
        parent = Path.home() / "Library/Application Support/AILEE Control Center"
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        root = parent / (time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3))
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: stop.set())
    print("Private case retained at", root.absolute(), flush=True)
    with session(root, args.input, args.native_home, stop) as servers:
        print("Keep both links private. Control-C stops the session.", flush=True)
        for role in ("operator", "customer"):
            print(role, servers[role].url, flush=True)
        if not args.no_open:
            if args.customer:
                print("Two private tabs: Customer and Operator. Operator opens last so you can set up availability first.", flush=True)
                webbrowser.open_new_tab(servers["customer"].url)
            webbrowser.open_new_tab(servers["operator"].url)
        stop.wait()
    print("Stopped. Reopen with window --case and the same directory.")


if __name__ == "__main__":
    try:
        main()
    except BlockingIOError:
        sys.exit("This case is busy. Use the open window or control status.")
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        IndexError,
        subprocess.SubprocessError,
        http.client.HTTPException,
    ) as e:
        sys.exit(
            str(e)[:180]
            if type(e) is ValueError
            else "Cannot open or update the case. Check the path and preserve the original files."
        )
