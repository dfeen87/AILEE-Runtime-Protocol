"""Private paired pilot. Use only an approved loopback tunnel for another host."""
import argparse
import fcntl
import http.client
import os
import json
import listing_link
from platform_support import case_parent
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import threading
import webbrowser
import tempfile
import datetime
from contextlib import ExitStack, contextmanager

from connected_service import Customer, PrivateCenter, Provider
from control_center import ACTIONS, Dashboard, DrainingServer, check_engine, check_private
from free import FreeHandler, serve
from pilot_worker import run as start_worker
from free_protocol import number, fingerprint
from pairing import bootstrap, compare_prompt
from premium import atomic, digest, encode, parse, require
from reporting import FORMATS

LIVE = ".pilot-session"


@contextmanager
def session(root, role, port, custom=None, stop=None, confirm=compare_prompt, *, link=None, regtest_tips=False):
    version = check_engine()
    stop = stop or threading.Event()
    require(role in ("customer", "operator") and (not custom or role == "customer"), "Check role or input.")
    number(port, 65535, 1024)
    root.mkdir(mode=0o700, exist_ok=True)
    check_private(root)
    root = root.resolve()
    with ExitStack() as stack:
        require(not (root / "lock").is_symlink(), "Invalid lock.")
        lock = stack.enter_context((root / "lock").open("a"))
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        wake = threading.Event()
        folder, url, restored = bootstrap(root, role, port, custom, stack, stop, confirm, wake, link)
        operator = role == "operator"
        actor = (Provider if operator else Customer)(folder, url)
        actor.wake = wake
        require(actor.role == role, "Wrong endpoint.")
        server = DrainingServer(("127.0.0.1", 0), Dashboard if operator else FreeHandler)
        stack.callback(server.server_close)
        server.actor = actor
        if operator:
            server.center = PrivateCenter(root, actor, version, stop, regtest_tips=regtest_tips)
            server.center.restored = restored
            server.center.snapshot()
        else:
            actor.view()
        server.authority = f"127.0.0.1:{server.server_port}"
        server.token = secrets.token_hex(32)
        server.url = "http://" + server.authority + "/#" + server.token
        worker = threading.Thread(target=start_worker, args=(actor, stop), daemon=True)
        worker.start()
        stack.callback(worker.join)
        stack.callback(wake.set)
        stack.callback(stop.set)
        serve(stack, server)
        atomic(root / LIVE, encode(dict(port=server.server_port, token=server.token, role=role)))
        stack.callback((root / LIVE).unlink, missing_ok=True)
        stack.callback(stop.set)
        yield server


def terminal(args):
    check_private(args.case)
    path = args.case / LIVE
    require(path.is_file() and not path.is_symlink(), "Open the original pilot case first.")
    live = parse(path.read_bytes())
    port = number(live["port"], 65535)
    headers = {"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json",
               "X-Case": digest(live["token"])}
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    try:
        action = args.action
        if action == "compare":
            # Only authenticated local reads. Customer receipt() replays the original files.
            def read(route):
                conn.request("GET", route, headers=headers)
                response = conn.getresponse()
                data = response.read()
                require(response.status == 200, "Comparison unavailable. Review the local case.")
                return parse(data)
            state = read("/state")
            operator = live["role"] == "operator"
            pins = sorted(state["receipts"] if operator else state["saved"])
            require(pins, "No completed deliveries here. Check both roles.")
            rows = []
            for pin in pins:
                chain = read("/receipt/" + digest(pin))
                require(fingerprint(chain[1]) == pin, "Receipt does not match this request.")
                rows.append(dict(driver=chain[1]["body"]["manifest"]["driver"], sha256=fingerprint(chain)))
            require(read("/state")["revision"] == state["revision"], "Case changed. Compare again.")
            summary = dict(role=live["role"], checked="signed delivery" if operator else "local replay",
                           set_sha256=fingerprint(rows), receipts=rows)
            print(json.dumps(summary, indent=2))
            return
        if action == "status":
            conn.request("GET", "/state", headers=headers)
        elif action in ("report", "receipt"):
            url = "/" + action + "/" + digest(args.request)
            if action == "report":
                url += "?format=" + args.format
            conn.request("GET", url, headers=headers)
        else:
            require(args.consent and args.revision is not None, "Use --consent and the displayed --revision.")
            params = {}
            if action == "enable":
                params = dict(drivers=args.driver, jobs=args.jobs, budget=args.budget, limit=args.limit,
                              destination=None)
            if action == "request":
                require(args.driver and len(args.driver) == 1, "Choose one --driver.")
                params = dict(driver=args.driver[0])
            data = dict(action=action, request=args.request, params=params, consent=True, revision=args.revision)
            conn.request("POST", "/decision", encode(data), headers)
        reply = conn.getresponse()
        raw = reply.read()
        if reply.status != 200:
            raise ValueError(parse(raw).get("error", "Check the open case."))
        sys.stdout.buffer.write(raw)
    finally:
        conn.close()


def guided_case(role, choose=None):
    base = case_parent("AILEE Private Pilot")
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    check_private(base)
    parent = base / role
    parent.mkdir(mode=0o700, exist_ok=True)
    check_private(parent)
    cases = sorted(parent.glob("case-*"), reverse=True)
    if cases:
        print("Resume the original case after an interruption. Never repeat an uncertain job.")
        for i, path in enumerate(cases, 1):
            print(i, " Resume", ascii(path.name))
        print("N  Start a separate pair. Keep old cases for replay.")
        choice = choose(len(cases)) if choose else input("Enter a case number or N. Control-C stops setup.\n").strip()
        if choice.upper() != "N":
            require(choice.isdecimal() and 1 <= int(choice) <= len(cases), "No case selected.")
            path = cases[int(choice)-1]
            check_private(path)
            require((path / "endpoint/setup.json").is_file(), "Incomplete case. Preserve the original files.")
            return path
    prefix = datetime.datetime.now().strftime("case-%Y%m%d-%H%M%S-")
    return Path(tempfile.mkdtemp(dir=parent, prefix=prefix))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="ailee-verify pilot", description=__doc__)
    commands = parser.add_subparsers(dest="role", required=True)
    for role in ("customer", "operator"):
        cmd = commands.add_parser(role)
        cmd.add_argument("--case", type=Path, help="Private role folder. Omit for guided setup and recovery.")
        cmd.add_argument("--port", type=int, default=8787, help="Local relay or local tunnel port")
        cmd.add_argument("--no-open", action="store_true")
        if role == "operator":
            cmd.add_argument("--listing", type=Path, help="Link your exported free listing to this private case.")
            cmd.add_argument("--identity", type=Path, help="Original signing folder. Requires explicit LINK.")
            cmd.add_argument("--regtest-tips", action="store_true", help="Allow optional test-only details, no wallet.")
        if role == "customer":
            cmd.add_argument("--provider", help="Independent listing public key for an approved private route")
            cmd.add_argument("--published", action="store_true", help="Also check this issuer on GitHub Pages over HTTPS")
            cmd.add_argument("--feed", type=Path, help="Also require an exact match in a saved issuer feed")
            cmd.add_argument("--calintio", action="store_true", help="Select the private route in Calintio on this computer")
            cmd.add_argument("--input", type=Path, help="New case only. Folder with manifest.json and evidence/")
    guide = commands.add_parser("serve", help="Guided operator terminal for this computer")
    guide.add_argument("--case", type=Path)
    guide.add_argument("--port", type=int, default=8787)
    guide.add_argument("--regtest-tips", action="store_true")
    ctl = commands.add_parser("control")
    ctl.add_argument("--case", type=Path, required=True)
    ctl.add_argument("action", help="stop is operator-only. Use Control-C to end the customer.", choices=("status", "enable", *ACTIONS, "request", "release", "again",
                                        "receipt", "report", "compare", "stop"))
    ctl.add_argument("--revision", type=int)
    ctl.add_argument("--request", help="Current full pin from status, when present")
    ctl.add_argument("--consent", action="store_true")
    ctl.add_argument("--driver", action="append", choices=("web", "history", "custody", "reuse", "collective"))
    for field in ("jobs", "limit", "budget"):
        ctl.add_argument("--" + field, type=int)
    ctl.add_argument("--format", choices=FORMATS, default="json")
    args = parser.parse_args()
    if args.role == "serve":
        from guided import start
        return start(args, guided_case, session)
    if args.role == "control":
        return terminal(args)
    link = None
    if args.role == "operator":
        require(bool(args.listing) == bool(args.identity), "Provide both --listing and --identity.")
        if args.listing:
            link = listing_link.select_operator(args.listing, args.identity,
                lambda: input("Type LINK to sign this introduction or Enter to cancel.\n").strip() == "LINK")
    else:
        if args.calintio:
            from customer_start import select
            require(not (args.provider or args.published or args.feed), "Choose one source in Calintio.")
            args.port, args.provider, args.published = select(args.port)
        link = listing_link.select_customer(args.provider, args.published, args.feed)
    print("1 of 4   Private pilot  /  " + args.role.title())
    print("Only this role runs here. Keep this terminal open. Control-C stops it.")
    print("Loopback only on port", args.port, "· use only an approved private route.")
    choose, confirm = None, compare_prompt
    if sys.stdin.isatty():
        # Share the step controls without changing the pairing protocol.
        from guided import Back, Exit, choose_case, compare
        def interactive(fn):
            def step(value):
                try:
                    return fn(value)
                except (Back, Exit):
                    print("Setup stopped. Preserve existing cases for recovery.")
                    raise SystemExit(0)
            return step
        choose, confirm = interactive(choose_case), interactive(compare)
    if not args.case:
        require(not getattr(args, "input", None), "Specify a new --case for your own files.")
        check_engine()
        args.case = guided_case(args.role, choose)
    print("Private case folder", ascii(str(args.case))[1:-1], flush=True)
    print("2 of 4   Connect. Reopen the same folder and port after an interruption.", flush=True)
    stop = threading.Event()
    waiting = True

    def shutdown(*_):
        stop.set()
        if waiting:
            raise KeyboardInterrupt
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, shutdown)
    with session(args.case, args.role, args.port, getattr(args, "input", None), stop, confirm=confirm, link=link, regtest_tips=getattr(args, "regtest_tips", False)) as server:
        waiting = False
        view = server.actor.view()
        print("4 of 4   Local controls ready. Pairing alone never approves a job.")
        if view["connection"] == "expired":
            print("Session expired. Saved records only. Start a separate pair for new checks.")
        elif view["stage"] == "off":
            print("Operator · choose Services & limits, review and confirm an offer.")
        elif view["stage"] == "waiting":
            print("Customer · wait for the signed offer, then review a check before requesting it.")
        else:
            print("Review saved status before acting. Never repeat an uncertain decision.")
        print("To reopen a lost tab, stop this role and resume the same folder. Keep the entire case private.")
        print(args.role, "ready", flush=True)
        if args.no_open or not webbrowser.open_new_tab(server.url):
            print("Browser closed or unavailable. Keep this role open.\nFrom the kit, check status in another terminal with", flush=True)
            import shlex
            if all(c.isprintable() for c in str(args.case.resolve())):
                print("  ./ailee-verify pilot control status --case", shlex.quote(str(args.case.resolve())), flush=True)
        stop.wait()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Setup stopped. Keep the case to resume.")
    except OSError as exc:
        import errno
        if exc.errno == errno.EADDRINUSE:
            sys.exit("Port busy. Check for an open operator. For a new pair use the same unused --port on each side.")
        if isinstance(exc, BlockingIOError):
            sys.exit("This case is already open. Use the original window.")
        sys.exit("Offline or case unavailable. Check the private route and reopen the same folder and port.")
    except (ValueError, KeyError, TypeError, IndexError, EOFError,
            subprocess.SubprocessError, http.client.HTTPException) as exc:
        sys.exit(str(exc)[:180] if type(exc) is ValueError else
                 "Cannot open or use this case. Check the private route and preserve the original files.")
