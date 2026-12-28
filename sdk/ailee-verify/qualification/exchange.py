"""Offline Unix exercise for the unpacked research crate. No RPC or wallet."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests/fixtures"


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


def read(path):
    return json.loads(path.read_bytes())


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, obj):
    with path.open("xb") as f:
        f.write(encode(obj))
    return path


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def web_inputs(f):
    return ["--pins", f / "policies", "--package", f"origin={f / 'origin'}",
            "--package", f"mirror={f / 'mirror'}"]


def prepare(cli, driver, f):
    """Stage only the named native inputs from the standalone crate."""
    f.mkdir()
    if driver == "web":
        shutil.copyfile(FIX / "web-graph-v1/pins.json", f / "policies")
        for name, src in [("origin", "web-observation-v1/synthetic-snapshot.json"),
                          ("mirror", "web-graph-v1/mirror-snapshot.json")]:
            snapshot = FIX / src
            receipt = FIX / "web-observation-v1/byte-profile-256-receipt.json"
            cli(None, "export-web-package", "--snapshot", snapshot, "--receipt",
                receipt, "--chunk-bytes", 256, "--output", f / name)
        result = cli(None, "export-web-graph", *web_inputs(f), "--link", "origin:mirror",
                     "--output", f / "graph")
        graph = "bf53c3869aa59bf5f12f3dc823c36245f96efd6d3cf8aab3030f10d2ba114ece"
        require(result["graph_sha256"] == graph, "independent Web graph pin")
        pins = dict(graph=graph)
    elif driver == "reuse":
        source = FIX / "web-observation-v1"
        shutil.copyfile(source / "synthetic-snapshot.json", f / "snapshot")
        shutil.copyfile(source / "byte-profile-256-receipt.json", f / "receipt")
        pins = dict(body=read(f / "receipt")["request"]["body_sha256"], chunk="256")
    elif driver == "custody":
        source = FIX / "custody-v1"
        shutil.copyfile(source / "chain.json", f / "chain")
        pins = {k: str(v) for k, v in read(source / "fixture-pins.json").items()}
    elif driver == "history":
        source = FIX / "interchange-v1"
        shutil.copyfile(source / "catalog-two-witnessed.cbor", f / "history")
        shutil.copyfile(source / "catalog-trust.cbor", f / "trust")
        pins = dict(history_id="a1b2c3d4e5f60718293a4b5c6d7e8f90",
                    trust_sha256=sha((f / "trust").read_bytes()),
                    witness_key="64b3007f462bd72363961d75151428ddcab9ad04eced009cebd2396f2d59d198")
    elif driver == "collective":
        source = ROOT / "tests/collective/4"
        for name, file in [("plan", "plan.json"), ("package", "package.bin"), ("inclusion", "proof.json")]:
            shutil.copyfile(source / file, f / name)
        report = read(source / "report.json")
        pins = dict(policy=report["policy_pin"], commitment=report["commitment"],
                    review=report["review_pin"], tip=read(source / "core.json")["tip"])
    else:
        raise ValueError(driver)
    return dict(driver=driver, files={p.name: sha(p.read_bytes()) for p in f.iterdir()}, pins=pins)


def interrupt(binary, tmp, root, args, exchange, cli):
    """Only target this child, during the gap between durable commits."""
    import signal
    import sqlite3
    home = tmp / "worker"
    env = dict(PATH="", HOME=str(tmp), TMPDIR=str(tmp), AILEE_HOME=str(home))
    before = exchange("worker", "inbox")
    db = sqlite3.connect((home / "book.sqlite").as_uri() + "?mode=ro", uri=True, timeout=2)
    cmd = [binary, "service", "exchange", *map(str, args)]
    try:
        with subprocess.Popen(cmd, env=env, cwd=tmp, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL) as child:
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline and child.poll() is None:
                    seq, = db.execute("SELECT max(seq) FROM entries").fetchone()
                    if seq > before["tick"]:
                        child.kill()
                        break
                    time.sleep(0.0005)
                require(child.wait(timeout=5) == -signal.SIGKILL, "missed interruption window")
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        db.close()
    after = exchange("worker", "inbox")
    require(after["orders"][0]["state"] == "indeterminate"
            and after["tick"] == before["tick"] + 1, "missed attempt window")
    # Deliberate negative test on the disposable fixture, never a recovery action.
    refused = subprocess.run(cmd, env=env, cwd=tmp, timeout=15, capture_output=True, stdin=subprocess.DEVNULL)
    require(refused.returncode == 1 and not refused.stdout and b"duplicate transition" in refused.stderr
            and exchange("worker", "inbox") == after, "second dispatch not refused")
    save(root / "worker-inbox.json", after)
    log = save(root / "worker-journal.json", cli("worker", "service", "journal"))
    check = cli(None, "service", "verify-journal", log, "--key", after["operator"], "--head", after["head"])
    require(check["verified"], "recovered journal")
    return dict(driver="web", signal="SIGKILL", state="indeterminate", tick_before=before["tick"],
                tick_after=after["tick"], duplicate_refused=True, unchanged_head=after["head"])


def exercise(binary, root, driver, tmp, crash=False):
    root.mkdir()
    retained = root / "retained"
    retained.mkdir()

    def cli(role, *args, discard=False):
        env = dict(PATH="", HOME=str(tmp), TMPDIR=str(tmp))
        if role:
            env["AILEE_HOME"] = str(tmp / role)
        result = subprocess.run([binary, *map(str, args)], env=env, cwd=tmp, timeout=30,
                                stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL if discard else subprocess.PIPE, check=True)
        return None if discard else json.loads(result.stdout)

    def exchange(role, *args, **opts):
        return cli(role, "service", "exchange", *args, **opts)

    def identity(role):
        return cli(role, "service", "init", role, "--network", "regtest")["key"]

    buyer, worker = identity("buyer"), identity("worker")
    require(buyer != worker, "role collision")
    trust = save(retained / "trust.json", dict(version="ailee-discovery-trust/1", network="regtest",
                                                requesters=[buyer], providers=[worker]))
    worker_trust = shutil.copyfile(trust, tmp / "provider-trust.json")
    f = root / "evidence"
    approved = prepare(cli, driver, f)
    manifest = save(retained / "manifest.json", approved)
    evidence = sha(encode(approved))
    require(exchange(None, "manifest", manifest)["evidence_sha256"] == evidence, "manifest")
    request = dict(request_id=sha(("fixture/" + driver).encode()), opt_in=True, driver=driver,
                   evidence_sha256=evidence, max_quote_sat=140, expires_at=180)
    provider = dict(provider_id=worker, opt_in=True, capacity=1, expires_at=170,
                    offers=[dict(driver=driver, quote_sat=120)])

    def sign(role, kind, entry):
        path = save(tmp / kind, dict(kind=kind, entry=entry))
        return cli(role, "service", "sign-listing", path, "--issued-at", 95)

    feed = save(root / "feed.json", [sign("buyer", "request", request), sign("worker", "provider", provider)])
    proposal = exchange("buyer", "propose", "--feed", feed, "--trust", trust, "--manifest", manifest, "--at", 100)
    order_path = save(root / "proposal.json", proposal)
    order = proposal["order"]
    pin = sha(encode(["ailee-service/2", "exchange-order/1", order]))
    require(pin == proposal["pin"] and order["manifest"] == approved and order["requester_key"] == buyer
            and order["provider_id"] == worker and order["quote_sat"] == 120 and order["expires_at"] == 170
            and order["max_quote_sat"] == 140 and order["scope"] == "unpaid-offline-rehearsal", "order")
    (retained / "order.pin").write_text(pin + "\n")
    customer = ["--pin", pin, "--trust", trust]
    local = ["--pin", pin, "--trust", worker_trust]
    preview = exchange(None, "inspect", order_path, "--trust", worker_trust, "--at", 101)
    require(preview["pin"] == pin and not preview["work_authorized"], "inspection")
    byte_count = sum(p.stat().st_size for p in f.iterdir())
    inbound = shutil.copytree(f, tmp / "provider-input")
    exchange("worker", "import", order_path, *local, "--at", 101,
             "--min-quote-sat", 100, "--max-input-bytes", byte_count)
    agreement = save(root / "agreement.json", exchange("worker", "agree", *local, "--at", 102))
    auth = save(root / "authorization.json", exchange("buyer", "authorize", agreement, *customer, "--at", 103))
    exchange("worker", "accept", auth, *local, "--at", 104)
    require(cli("worker", "service", "tick")["clock"] is None, "unexpected Bitcoin observation")
    dispatch = ["deliver", *local, "--at", 105, "--evidence", inbound]
    if crash:
        return interrupt(binary, tmp, root, dispatch, exchange, cli)
    start = time.perf_counter_ns()
    # Lose stdout on purpose. Only the committed receipt is recoverable.
    exchange("worker", *dispatch, discard=True)
    delivered = time.perf_counter_ns()
    receipt = save(root / "delivery.json", exchange("worker", "export", "--pin", pin))
    start_verify = time.perf_counter_ns()
    verified = exchange(None, "verify", receipt, *customer, "--evidence", f, "--at", 200)
    stop_verify = time.perf_counter_ns()
    require(verified["recipient_replay_verified"] and not verified["funding_verified"]
            and verified["earned_sat"] == 0 and verified["evidence_sha256"] == evidence, "recipient")
    save(root / "verified.json", verified)
    if driver == "web":
        direct = cli(None, "verify-web-graph", "--graph", f / "graph", *web_inputs(f),
                     "--expected-graph-sha256", approved["pins"]["graph"])
        require(direct["graph_verified"] and direct["verified_node_count"] == 2
                and sha(encode(["ailee-service/2", "native-report", direct])) == verified["report"], "web replay")
        save(root / "direct-web.json", direct)
    reviewed = exchange("buyer", "review", receipt, *customer, "--evidence", f, "--at", 201)
    require(reviewed["local_review"]["state"] == "reviewed", "review")
    save(root / "review.json", reviewed)
    for role, expected in [("worker", "completed"), ("buyer", "reviewed")]:
        inbox = exchange(role, "inbox")
        require(inbox["orders"][0]["state"] == expected, "restart")
        save(root / (role + "-inbox.json"), inbox)
        journal = save(root / (role + "-journal.json"), cli(role, "service", "journal"))
        history = cli(None, "service", "verify-journal", journal, "--key", inbox["operator"], "--head", inbox["head"])
        require(history["verified"] and history["events"] == inbox["tick"], "journal")
        if role == "worker":
            claim = read(receipt)["delivery"]["claim"]
            marker = read(journal)[claim["attempt_tick"] - 1]
            require(sha(encode(["ailee-service/2", "link", marker])) == claim["attempt_head"], "attempt")
    return dict(driver=driver, bytes=byte_count, predicate=verified["predicate"],
                recovered_after_lost_output=True, recipient_replay=True, earned_sat=0,
                deliver_ms=round((delivered-start)/1e6, 3), verify_ms=round((stop_verify-start_verify)/1e6, 3))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path, help="fresh private directory")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--interrupt", action="store_true", help="interrupt this disposable Web worker (debug build)")
    mode.add_argument("--all", action="store_true", help="also exercise the four other fixtures")
    args = parser.parse_args()
    os.umask(0o077)
    output = args.output.resolve()
    output.mkdir()
    results = []
    for driver in (["web", "history", "custody", "reuse", "collective"] if args.all else ["web"]):
        with tempfile.TemporaryDirectory() as tmp:
            row = exercise(args.binary.resolve(strict=True), output / driver, driver, Path(tmp).resolve(), args.interrupt)
            results.append(row)
            print(json.dumps(row), flush=True)
    save(output / "results.json", results)


if __name__ == "__main__":
    main()
