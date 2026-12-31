"""Interactive presentation of the private pilot. No independent case or transport."""
from datetime import datetime
import errno
import listing_link
from platform_support import customer_launcher
import select
import shlex
import shutil
import textwrap
from pathlib import Path
import signal
import subprocess
import sys
import webbrowser

from control_center import check_engine
from free_protocol import MAX_BYTES, MAX_JOBS, MAX_TOTAL, PREDICATE, now, number

SERVICES = {
    "web": "Compare two archived pages. Differences are valid findings.",
    "history": "Replay recorded events under the supplied trust rules.",
    "custody": "Check a signed record chain, without proving physical custody.",
    "reuse": "Repeat a saved computation and compare its output.",
    "collective": "Check group evidence and historical regtest inclusion.",
}
STEPS = {
    "off": "Off duty. Choose 1 to review services and set limits.",
    "available": "Waiting for a private request. Each request needs your approval.",
    "review": "Incoming request. Choose 2 to inspect its scope before accepting or declining.",
    "accepted": "Reserved. Only the customer can release files. Choose 2 to review or cancel.",
    "ready": "Files released. Choose 2 to review evidence before running or cancelling.",
    "running": "Attempt in progress. Do not interrupt or repeat it.",
    "delivered": "Delivery signed. Choose 3 for receipts. Customer replay is unconfirmed.",
    "paused": "New requests paused. Choose 1 to review and resume.",
    "declined": "Closed as declined. Review activity in 3.",
    "cancelled": "Cancelled. Existing reservations stay used.",
    "interrupted": "Interrupted. Attempt consumed. Preserve the case and do not retry.",
    "failed": "Check failed. No verified delivery. Preserve both cases and review the inputs.",
    "expired": "Request expired. Preserve the case. Do not resubmit uncertain work.",
    "refused": "Request refused. Check remaining capacity in 1.",
}
HELP = """1 Set an offer. 2 Review a request, accept, then wait for the customer's release.
Review the evidence in 2 again. A successful run signs and queues delivery.
3 Shows saved outcomes. The customer checks the receipt against their originals.
Enter refreshes the overview. B or 0 leaves a step. X closes this role.
Keep both cases and reopen the same folder and port after interruption.
Never repeat uncertain work. A relay reply cannot confirm the customer's presence."""
TIPS = """Optional tips
Checks cost nothing. Tips are disabled by default. Only an explicitly enabled
regtest note can follow successful replay. Test sats have no monetary value.
No wallet or payment. Tipping never affects a check or its delivery."""


class Back(Exception):
    pass


class Exit(Exception):
    pass


def safe(value):
    return ascii(str(value))[1:-1]


def stamp(seconds):
    return datetime.fromtimestamp(seconds).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def ask(label, help_text=HELP, *, refresh=None, top=False, confirmation=None, default=False):
    while True:
        print(label, flush=True)
        if refresh and sys.stdin.isatty():
            while not select.select([sys.stdin], [], [], 2)[0]:
                if refresh():
                    return ""
        raw = sys.stdin.buffer.readline(258)
        if not raw:
            raise Exit
        if not raw.endswith(b"\n") or len(raw) > 257:
            raise ValueError("Incomplete or overlong line. Reopen the same case and check status.")
        line = raw[:-1].removesuffix(b"\r")
        if any(c < 32 or c > 126 for c in line):
            raise ValueError("Use plain text without control characters. Reopen the same case.")
        value = line.decode().strip()
        # Only the exact action being reviewed can override a navigation word.
        if value == confirmation:
            return value
        key = value.lower().removeprefix(":")
        if key in ("x", "exit", "quit", "q"):
            raise Exit
        if key in ("b", "back", "cancel") or (not top and (key == "0" or (not value and not default))):
            raise Back
        if key in ("h", "help", "?"):
            print(help_text)
            continue
        return value


def choose_case(count):
    while True:
        key = ask("Case number or N for a separate pair  |  B Back  H Help  X Exit",
                  "Use the original folder for recovery. N creates a different identity and case.")
        if key.upper() == "N" or key.isdecimal() and 1 <= int(key) <= count:
            return key
        print(f"Choose 1 through {count}, N or B.")


def compare(code):
    print("3 of 4   Compare all four groups directly. Keep the code private.")
    print("Each person confirms separately. Stop both roles if any group differs.")
    print("Pairing code", code, flush=True)
    return ask("Type MATCH only if all groups agree. B stops pairing. H Help  X Exit",
               "Pairing alone grants no work. On any doubt stop both roles.") == "MATCH"


def catalog():
    print("\nServices | free private checks on this computer")
    for i, (driver, explanation) in enumerate(SERVICES.items(), 1):
        print(f"{i}  {driver:<10} {explanation}")
    print(f"One at a time, up to {MAX_JOBS} checks per pair.\nLimits of {MAX_BYTES:,} bytes per check and {MAX_TOTAL:,} bytes in total.")
    print("Acceptance uses one check and the declared bytes even after cancellation.")
    print("A request lasts up to 15 minutes. The pair lasts up to two hours.")


def amount(title, maximum, default):
    while True:
        val = ask(f"{title} (1–{maximum}, Enter for {default})  |  B Back  H Help  X Exit",
                  "Use a whole number without commas. Both byte limits apply.", default=True)
        if not val:
            return default
        if val.isdecimal() and 1 <= int(val) <= maximum:
            return int(val)
        print(f"Enter a whole number from 1 to {maximum}.")


def confirm(center, view, action, consequence, **params):
    print("\n" + consequence)
    word = action.upper()
    reply = ask(f"Type {word} to confirm  |  Enter or B Back  H Help  X Exit",
                "Only the exact uppercase word submits this decision. B leaves it unchanged.",
                confirmation=word)
    if reply != word:
        print("No decision submitted. Review again to continue.")
        return
    # Keep the exact reviewed revision and full pin, even if another surface acted.
    try:
        result = center.decide(dict(action=action, consent=True, revision=view["revision"],
                                    request=view.get("request"), params=params))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        if type(exc) is ValueError:
            print(safe(exc)[:180])
        print("Check saved status before doing anything else. No automatic retry.")
        return
    print("Saved decision:", action, "| status:", result["stage"])
    if result["stage"] == "delivered":
        print("Signed delivery saved. Keep this role open for queued messages.")


def remaining(v):
    offer = v["offer"]
    return offer["jobs"] - v["reserved"], offer["budget"] - v["volume"]


def limits(v):
    o = v["offer"]
    jobs, size = remaining(v)
    print("Offered:", ", ".join(o["drivers"]))
    print(f"Reserved {v['reserved']}/{o['jobs']} checks and {v['volume']:,}/{o['budget']:,} bytes."
          f"  Attempts {v['attempts']}.")
    print(f"Remaining slots {jobs}  /  {size:,} bytes left  /  {o['limit']:,} per check")
    if not jobs or not size:
        print("Allowance exhausted. Existing reservations remain. No new requests.")


def services(center, v):
    if v["offer"]:
        print("\nPrivate offer  /  Ends", stamp(v["until"]))
        limits(v)
        print("The signed offer is fixed for this pair.")
        if min(remaining(v)) <= 0:
            print("Use 2 for any existing request or 3 for receipts.")
            return
        if v["connection"] == "expired" or v["stage"] in ("review", "accepted", "ready", "running"):
            print("No offer changes available. See 2 for any active request.")
            return
        action = "resume" if v["stage"] == "paused" else "pause"
        if ask(f"1 {action.title()} new requests  |  Enter / B Back  H Help  X Exit") == "1":
            confirm(center, v, action, f"{action.title()} this offer. Reservations remain used.")
        else:
            print("Offer unchanged. Choose 1 or B.")
        return
    if v["connection"] == "expired":
        print("This pair expired. Preserve both cases for review.")
        return
    catalog()
    allowed = v["directory"]["drivers"] if v.get("directory") else list(SERVICES)
    print("A  Review all eligible services with standard limits:", ", ".join(allowed))
    print("6  All eligible services with custom limits. Or choose numbers such as 1,3.")
    while True:
        raw = ask("Services by number, A or 6  |  Enter / B Back  H Help  X Exit",
                  "A sets five slots and both byte limits to 262144. Review before enabling.")
        ids = [s.strip() for s in raw.split(",")]
        if raw.upper() in ("A", "6"):
            drivers = allowed
            break
        if all(i in ("1", "2", "3", "4", "5") for i in ids) and len(ids) == len(set(ids)):
            drivers = [list(SERVICES)[int(i)-1] for i in ids]
            if set(drivers) <= set(allowed):
                break
            print("Select only listed services:", ", ".join(allowed))
            continue
        print("Choose distinct numbers 1 through 5, A or 6 alone.")
    if raw.upper() == "A":
        jobs, limit, budget = MAX_JOBS, MAX_BYTES, MAX_BYTES
    else:
        jobs = amount("Checks", MAX_JOBS, 1)
        limit = amount("Bytes per check", MAX_BYTES, MAX_BYTES)
        budget = amount("Total bytes", MAX_TOTAL, MAX_BYTES)
    address = None
    if v.get("regtest_tips"):
        address = ask("Optional regtest tip address · Enter disables · B Back  H Help  X Exit",
                      "Only a disposable public regtest P2WPKH address. Never enter a key.", default=True) or None
    print("Required fee 0 sat · Optional test tip", address or "disabled")
    print("\nReview free offer |", ", ".join(drivers))
    print(f"Slots {jobs}  /  {limit:,} bytes per check  /  {budget:,} bytes total")
    print("Ends", stamp(v["until"]))
    confirm(center, v, "enable", "Sign these fixed limits for the paired customer only.\nEach request still needs separate approval.",
            drivers=drivers, jobs=jobs, limit=limit, budget=budget, destination=address)


def inbox(center, v):
    stage = v["stage"]
    if stage not in ("review", "accepted", "ready"):
        print("No active decision.\n" + STEPS[stage])
        return
    job = v["job"]
    m = job["manifest"]
    driver = m["driver"]
    print("\n" + ("Released evidence" if stage == "ready" else "Request scope | metadata only"))
    print("Request", v["request"])
    print("Signed request checked against the paired key.")
    print("Paired customer key\n ", v["pins"]["customer"])
    print(driver, "·", SERVICES[driver])
    print(f"Requires {PREDICATE[driver]} = true.")
    print(f"Declared input {job['bytes']:,} bytes  /  Due {stamp(job['until'])}")
    for title, section in [("Files and SHA-256", "files"), ("Expected values and policy pins", "pins")]:
        print(title)
        for name, value in m[section].items():
            name, value = safe(name), safe(value)
            if len(name) <= 11 and len(value) <= 64:
                print(f"  {name:<11}  {value}")
            else:
                print(" ", name)
                print("    " + value)
    limits(v)
    if now() >= min(job["until"], v["until"]):
        print("Deadline passed. Refresh and preserve the case.")
        return
    if stage == "review":
        print("1 Accept and reserve     2 Decline")
        actions = {"1": ("accept", "Reserve this slot and its bytes even if cancelled. Wait for customer release."),
                   "2": ("decline", "Decline this request without reserving capacity.")}
    else:
        actions = {"2": ("cancel", "Close this job as declined for the customer. Reserved capacity stays used.")}
        if stage == "ready":
            print("1 Run once and deliver")
            actions["1"] = ("run", "Run once. Success signs and queues delivery.\nAn interrupted attempt stays used.")
        else:
            print("Waiting for the customer to authorize release. No files available yet.")
        print("2 Cancel reservation")
    while True:
        key = ask("Request choice  |  Enter / B Back  H Help  X Exit",
                  "Check the full request pin, file hashes, rules and deadline. B makes no decision.")
        if key in actions:
            break
        print("No decision submitted. Choose a listed action or B.")
    confirm(center, v, *actions[key])


def completed(center, v):
    print("\nCompleted checks | signed locally, customer replay unknown")
    receipts = v["receipts"]
    if not receipts:
        print("No signed deliveries yet. Review new requests in 2.")
    for i, (pin, receipt) in enumerate(receipts.items(), 1):
        print(f"{i}  {receipt['driver']:<10} {receipt['size']:>7,} bytes   {stamp(receipt['at'])}   {pin[:12]}")
    other = [(pin, ev) for pin, ev in v["activity"].items() if pin not in receipts]
    if other:
        print("Other activity | no signed delivery")
        for pin, event in other:
            print(event["driver"], event["stage"], stamp(event["at"]), pin[:12])
    if not receipts:
        return
    while True:
        value = ask("Report number for receipt details  |  Enter / B Back  H Help  X Exit",
                    "Rows show a short request ID. Select a number to check the full pin and digests.")
        if value.isdecimal() and 1 <= int(value) <= len(receipts):
            break
        print("Choose one of the listed delivery numbers.")
    pin = list(receipts)[int(value)-1]
    receipt = receipts[pin]
    print("\nSigned delivery  / ", receipt["driver"], " / ", stamp(receipt["at"]))
    print("Request", pin)
    print("Native criterion", receipt["predicate"], "= true")
    print("Report commitment\n ", receipt["report"])
    print("Receipt digest\n ", receipt["digest"])
    print("Keep the signed receipt and original inputs for independent replay.")
    if pin not in v["derived_reports"]:
        print("Report unavailable. Preserve the original signed receipt.")
        return
    if sys.stdin.isatty():
        while ask("1 Read redacted report  |  Enter / B Back  H Help  X Exit",
                  "The report summarizes a saved check. Opening it does not rerun verification.") != "1":
            print("Choose 1 to read or B to return.")
    columns, rows = shutil.get_terminal_size()
    width = max(40, min(96, columns - 3))
    height = max(8, rows - 5)
    lines = []
    for line in center.report(pin, fmt="text").decode().splitlines():
        clean = "".join(c if c.isprintable() else "?" for c in line)
        lines.extend(textwrap.wrap(clean, width, break_long_words=False,
                                   break_on_hyphens=False, subsequent_indent="  ") or [""])
    print("Saved redacted report | customer replay unknown")
    for start in range(0, len(lines), height):
        if start and sys.stdin.isatty():
            while ask("Enter Next page  |  B Back  H Help  X Exit",
                      "The replay commands are examples. Use your own original files and pins.",
                      default=True):
                print("Use Enter for more or B to finish reading.")
        for line in lines[start:start+height]:
            print("  " + line)
    print("End of saved report. Enter returns to the overview.")


def overview(v):
    print(f"\nPrivate operator  /  {v['stage']}    Local link {v['connection']}    Queued {v['queued']}")
    print("Operator readiness")
    for title, detail in v["readiness"]:
        print(" ", title, "·", safe(detail))
    if v.get("directory"):
        ad = v["directory"]
        print("Signed listing ·", ", ".join(ad["drivers"]), "· publication not checked here")
        print("Service key", ad["provider"])
    else:
        print("Private pair · no directory link")
    print("Relay status alone cannot confirm customer presence. Fee 0 sat · tips",
          "optional regtest only" if v.get("tip_enabled") else "off")
    if v["queued"]:
        print("Keep this case open for delivery. The customer confirms replay separately.")
    if v["stage"] in ("review", "accepted", "ready"):
        job = v["job"]
        print(f"{job['manifest']['driver']} · {job['bytes']:,} bytes · due {stamp(job['until'])} · {v['request'][:12]}")
    if v["connection"] == "expired":
        print("Expired. Saved records only. Preserve both cases.")
    elif v["stage"] == "available" and v["offer"] and min(remaining(v)) <= 0:
        print("Choose 3 to review saved outcomes.")
    else:
        print(STEPS[v["stage"]])
    for key in ("problem", "warning"):
        if v.get(key):
            print(safe(v[key]))
    print(f"1 Services & limits    2 Inbox    3 Completed & activity ({len(v['receipts'])} signed)")
    print("4 Optional tips        5 Open paired Control Center    6 Recovery")


def operate(server):
    center = server.center
    print("4 of 4   Paired controls")
    print("Operator ready. Keep this terminal private. Pairing never approves work.")
    if center.restored:
        print("Reopened saved case. Review current status before any decision.")
    previous = None
    def status(view):
        return tuple(view.get(k) for k in ("stage", "revision", "queued", "connection", "stop", "problem", "warning"))
    while True:
        v = center.snapshot()
        if v["stop"]:
            return
        if previous != status(v):
            overview(v)
            previous = status(v)
        def changed():
            return status(center.snapshot()) != previous
        try:
            key = ask("Choose 1–6  |  Enter Refresh  H Help  X Exit", refresh=changed, top=True)
            if not key:
                previous = None
            elif key == "1":
                services(center, center.snapshot())
            elif key == "2":
                inbox(center, center.snapshot())
            elif key == "3":
                completed(center, center.snapshot())
            elif key == "4":
                print(TIPS)
                if v.get("tip_enabled"):
                    print("This offer includes an optional regtest note after replay.")
                else:
                    print("This offer has tips switched off.")
            elif key == "5":
                if ask("Type OPEN for this case in your browser  |  Enter / B Back  H Help  X Exit") == "OPEN":
                    if not webbrowser.open_new_tab(server.url):
                        print("Browser unavailable. Continue in this terminal.")
                    else:
                        print("Browser requested. Both views use the same decisions and receipts.")
                else:
                    print("Browser left closed. Choose 5 and type OPEN to continue.")
            elif key == "6":
                print("\nRecovery  /  Preserve both private case folders, including database files.")
                print("Restart each role on the same port. Select the original case in each.")
                print("Check 2 for pending work and 3 for signed outcomes before acting.")
                print("An interrupted attempt stays used. Never repeat uncertain work.")
            elif key == "0":
                return
            elif key:
                print("Choose a listed number, Enter to refresh, H or X.")
        except Back:
            print("Back to overview. No new decision.")
            previous = None


def start(args, guided_case, session):
    def stop(*_):
        raise Exit
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, stop)
    root = None
    try:
        number(args.port, 65535, 1024)
        print("AILEE  /  Guided operator  /  Connected private review")
        print("0 or B backs out of a step. X exits. At the overview 0 exits.")
        print("Free checks only. No public dispatch, automatic acceptance or payments.")
        print("Pinned verifier for paired checks:", check_engine())
        print("Private pairing · no case selected yet. Local browser optional for the operator.")
        print("To begin choose 1. After both confirmations, choose 1 for services and limits.")
        print("Unlisted pairs need no registration. For a listed pair, first export a free listing with dashboard 7.")
        menu = "\n1  Open or resume operator\n2  Explore services and limits\n3  Recover a private case\n4  Link a signed free listing to a new operator case"
        link = None
        print(menu)
        while True:
            try:
                choice = ask("Start  |  1-4  Enter Menu  H Help  0 / X Exit", top=True)
                if not choice:
                    print(menu)
                    continue
                if choice == "2":
                    catalog()
                elif choice == "3":
                    print("\nRecovery  /  Choose 1 and select your original case and port.")
                    print("Ask the customer to reopen their own case. Keep both folders intact.")
                    print("Check saved status and receipts. Never repeat uncertain work.")
                elif choice in ("1", "4"):
                    link = None
                    if choice == "4":
                        try:
                            path = ask("Signed listing file from dashboard 7  |  B Back  H Help  X Exit",
                                       "Use the signed JSON file from 7 then 1. Do not select your key file.")
                            identity = ask("Absolute signing folder from option 2  |  B Back  H Help  X Exit",
                                           "Select the folder containing operator and book.sqlite. Never paste a key.")
                            link = listing_link.select_operator(path, identity, lambda:
                                ask("Type LINK to sign for this pair  |  B Back  H Help  X Exit",
                                    "This links the case keys to the listing for this pair only.") == "LINK")
                        except (ValueError, KeyError, TypeError, OSError):
                            print("Check your free listing, identity path and LINK confirmation. No case opened.")
                            print(menu)
                            continue
                    print("1 of 4   Select the private operator case")
                    root = args.case or guided_case("operator", choose_case)
                    break
                elif choice == "0":
                    return
                else:
                    print("Choose 1, 2, 3, 4 or X.")
            except Back:
                print(menu)
        print("Keep this private case\n ", safe(root.absolute()))
        print("2 of 4   Connect through loopback or an approved private forward")
        print("If needed, ask the customer to run this in a separate terminal")
        wrapper = Path(__file__).resolve().with_name("ailee-verify")
        if link:
            print("Open", customer_launcher(), "on the customer device. Verify the key separately.")
        elif all(c.isprintable() for c in str(wrapper)):
            print(f"  {shlex.quote(str(wrapper))} pilot customer --port {args.port}")
        else:
            print(f"  From the verified pilot folder run ./ailee-verify pilot customer --port {args.port}")
        print("Control-C stops setup. Keep both folders. Never repeat an uncertain job.", flush=True)
        with session(root, "operator", args.port, confirm=compare, link=link, regtest_tips=args.regtest_tips) as server:
            operate(server)
    except (Back, Exit, KeyboardInterrupt):
        if root is None:
            print("No case opened.")
            return
        print("Stopped. Keep the same case and port for recovery. Check saved status before acting.")
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            sys.exit("Port busy. Check for an open operator. Use another matching port only for a new pair.")
        if isinstance(exc, BlockingIOError):
            sys.exit("Case already open. Use the existing controls.")
        sys.exit("Case unavailable. Check the folder, permissions and port. Keep all original files.")
    except (ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as exc:
        if type(exc) is ValueError:
            print(safe(exc)[:180], file=sys.stderr)
        sys.exit("Stopped. Preserve both complete cases and review the original folder and port. Do not resubmit.")
