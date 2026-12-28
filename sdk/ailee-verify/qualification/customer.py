"""Interactive, disposable Web comparison using the local dashboard and native service commands."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

# Load only this crate's sibling fixture helper, also under python -I.
spec = importlib.util.spec_from_file_location("exercise", Path(__file__).with_name("exchange.py"))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


def ask(text, word):
    if input(f"{text}\nType {word} to continue or press Enter to stop > ") != word:
        raise SystemExit("Stopped. No further actions. Any committed test messages stay local.")


def run(binary, root, tmp):
    def now():
        return int(time.time())

    def call(role, *args, lines=None, discard=False):
        env = dict(PATH="", HOME=str(tmp), TMPDIR=str(tmp))
        if role:
            env["AILEE_HOME"] = str(tmp / role)
        data = None if lines is None else ("\n".join(map(str, lines)) + "\n").encode()
        result = subprocess.run([binary, *map(str, args)], env=env, cwd=tmp, input=data,
                                stdout=subprocess.DEVNULL if discard else subprocess.PIPE,
                                timeout=30, check=True)
        if discard:
            return None
        return result.stdout.decode() if lines else json.loads(result.stdout)

    def exchange(role, *args, **options):
        return call(role, "service", "exchange", *args, **options)

    print("Web publication integrity comparison | offline practice")
    print("You play both roles using two disposable service identities. No wallet or network.")
    ask("Use the two included synthetic archives and create a practice provider offer?", "start")
    root.mkdir()
    retained = root / "retained"
    retained.mkdir()
    buyer, worker = [call(role, "service", "init", role, "--network", "regtest")["key"]
                     for role in ("buyer", "worker")]
    lab.require(buyer != worker, "identities must be distinct")
    trust = lab.save(retained / "trust.json", dict(version="ailee-discovery-trust/1", network="regtest",
                                                   requesters=[buyer], providers=[worker]))
    worker_trust = shutil.copyfile(trust, tmp / "worker-trust.json")
    original = retained / "evidence"
    manifest = lab.prepare(call, "web", original)
    lab.save(retained / "manifest.json", manifest)
    ad = dict(provider_id=worker, opt_in=True, capacity=1, expires_at=now()+7200,
              offers=[dict(driver="web", quote_sat=120)])
    path = lab.save(tmp / "ad", dict(kind="provider", entry=ad))
    signed = lab.save(root / "provider.json", call("worker", "service", "sign-listing", path, "--issued-at", now()))
    print("Practice quote 120 sat. All prices are illustrative. Both archives must verify.")
    ceiling = input("Maximum price in whole sat (try 140) > ")
    minutes = input("Deadline in minutes (try 30) > ")
    criterion = input("1 reports any difference. 2 requires matching bodies. Choose 1 or 2 > ")
    if (not ceiling.isascii() or not ceiling.isdecimal() or not 1 <= len(ceiling) <= 16
            or not 120 <= int(ceiling) <= 2_100_000_000_000_000
            or not minutes.isascii() or not minutes.isdecimal() or not 1 <= len(minutes) <= 5
            or not 1 <= int(minutes) <= 119 or criterion not in ("1", "2")):
        raise SystemExit("Invalid terms. No request signed.")
    rule = "report any difference" if criterion == "1" else "require matching bodies"
    print(f"Two local synthetic packages | {rule} | ceiling {ceiling} sat | deadline {minutes} minutes")
    ask("Requester, prepare a signed proposal for this practice provider?", "prepare")
    folder = root / "request"
    preview = call("buyer", "dashboard", "--trust", trust, lines=[
        "C", "1", signed, ceiling, minutes, criterion, "approved", original / "origin",
        original / "mirror", original / "policies", folder, "prepare", "0"])
    lab.require("Prepared proposal.json" in preview, "preparation failed, check the offer and inputs")
    (root / "preparation.txt").write_text(preview)
    proposal = folder / "proposal.json"
    order = lab.read(proposal)["order"]
    pin = lab.sha(lab.encode(["ailee-service/2", "exchange-order/1", order]))
    lab.require(pin == (folder / "order.pin").read_text().strip() and order["manifest"] == manifest
                and order["requester_key"] == buyer and order["provider_id"] == worker
                and order["quote_sat"] == 120 and order["max_quote_sat"] == int(ceiling)
                and order["publication"] == ("compare_bodies" if criterion == "1" else "require_equal_bodies"),
                "approved terms changed")
    (retained / "order.pin").write_text(pin + "\n")
    local = ["--pin", pin, "--trust", worker_trust]
    customer = ["--pin", pin, "--trust", trust]
    view = exchange(None, "inspect", proposal, "--trust", worker_trust, "--at", now())
    lab.require(view["pin"] == pin and not view["work_authorized"], "inspection")
    inbound = shutil.copytree(folder / "evidence", tmp / "provider-input")
    ask("Provider, admit this proposal with a 100 sat floor and 1 MiB input limit?", "import")
    exchange("worker", "import", proposal, *local, "--at", now(),
             "--min-quote-sat", 100, "--max-input-bytes", 1048576)
    ask("Provider, countersign the reviewed terms?", "agree")
    agreement = lab.save(root / "agreement.json", exchange("worker", "agree", *local, "--at", now()))
    ask("Requester, authorize this one offline rehearsal?", "authorize")
    auth = lab.save(root / "authorization.json", exchange("buyer", "authorize", agreement, *customer, "--at", now()))
    ask("Provider, accept the authorized comparison?", "accept")
    exchange("worker", "accept", auth, *local, "--at", now())
    lab.require(call("worker", "service", "tick")["clock"] is None, "unexpected chain observation")
    ask("Provider, perform the comparison once? This exercise deliberately discards the first reply.", "deliver")
    exchange("worker", "deliver", *local, "--at", now(), "--evidence", inbound, discard=True)
    delivery = lab.save(root / "delivery.json", exchange("worker", "export", "--pin", pin))
    ask("Recipient, replay the recovered delivery against your retained archives?", "replay")
    verified = exchange(None, "verify", delivery, *customer, "--at", now(), "--evidence", original)
    direct = call(None, "verify-web-graph", "--graph", original / "graph", *lab.web_inputs(original),
                  "--expected-graph-sha256", manifest["pins"]["graph"])
    lab.require(verified["recipient_replay_verified"] and verified["native_report"] == direct
                and verified["report"] == lab.sha(lab.encode(["ailee-service/2", "native-report", direct]))
                and not verified["settlement_verified"] and verified["earned_sat"] == 0, "replay")
    lab.save(root / "verified.json", verified)
    lab.save(root / "direct-web.json", direct)
    summary = verified["publication_summary"]
    (root / "summary.txt").write_text(summary)
    print(summary)
    ask("Requester, replay and record the successful review locally?", "review")
    review = exchange("buyer", "review", delivery, *customer, "--at", now(), "--evidence", original)
    lab.require(review["local_review"]["state"] == "reviewed", "local review")
    lab.save(root / "review.json", review)
    for role, state in [("buyer", "reviewed"), ("worker", "completed")]:
        inbox = exchange(role, "inbox")
        lab.require(inbox["orders"][0]["state"] == state and inbox["last_bitcoin_observation"] is None, "state")
        lab.save(root / f"{role}-inbox.json", inbox)
        log = lab.save(root / f"{role}-journal.json", call(role, "service", "journal"))
        recorded = call(None, "service", "verify-journal", log, "--head", inbox["head"], "--key", inbox["operator"])
        lab.require(recorded["verified"], "journal")
    print("Practice complete. Read summary.txt alongside delivery.json and verified.json in", root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path, help="a new directory under a private parent")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory() as temp:
            run(args.binary.resolve(strict=True), args.output.absolute(), Path(temp).resolve())
    except (EOFError, KeyboardInterrupt):
        raise SystemExit("Stopped. No automatic retry.")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, RuntimeError) as error:
        raise SystemExit(f"Stopped. No automatic retry. {error}")
