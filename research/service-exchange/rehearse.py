"""One local, unpaid demonstration with disposable identities and a fixed offline fixture."""
import argparse
import hashlib
import json
import resource
import subprocess
import tempfile
import time
from pathlib import Path

from assemble_feed import assemble

GRAPH = "fcf7da459502eb6ebb60f0188447cd52af420e7ba51b05f67349d72694d485fe"
MANIFEST = "2bb15c084c6697cc2a84b41afe439477a0b8b552b86c12583cd132e3f157f614"
REPORT = "6f304948cc4cc5a542da24e7cdf8f0be90ea65f12b07bfaa1fd0337a8b438751"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sample():
    cpu = 0
    for who in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN):
        r = resource.getrusage(who)
        cpu += r.ru_utime + r.ru_stime
    return time.perf_counter_ns() / 1e6, cpu * 1e3


def run(binary, archive, out, base):
    metrics = []
    start = sample()

    def record(label, before):
        wall, cpu = (round(a - b, 3) for a, b in zip(sample(), before))
        metrics.append(dict(step=label, elapsed_ms=wall, cpu_ms=cpu))
        return wall

    def cli(role, *args, timeout=10):
        # No inherited identity, node, endpoint, user home or executable search path.
        env = {"AILEE_HOME": str(base / role), "HOME": str(base), "PATH": ""}
        before = sample()
        result = subprocess.run([binary, *args], env=env, cwd=base, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=timeout, check=True)
        wall = record(args[1] if args[0] == "service" else args[0], before)
        require(wall <= timeout * 1000, "elapsed limit exceeded")
        return result.stdout

    def service(role, *args):
        return json.loads(cli(role, "service", *args))

    def put(name, obj):
        path = out / name
        path.write_bytes(encode(obj))
        return path

    roles = ("customer", "worker", "alternate")
    keys = {r: service(r, "init", r, "--network", "regtest")["key"] for r in roles}
    trust = dict(version="ailee-discovery-trust/1", network="regtest",
                 requesters=[keys["customer"]], providers=[keys["worker"], keys["alternate"]])
    put("trust.json", trust)
    for role in roles:
        (base / role / "trust.json").write_bytes(encode(trust))

    # Two allowed research slots for the same fixture. The first deadline wins.
    agreement = dict(version="ailee-local-agreement/1", network="regtest",
                     scope="unpaid-offline-rehearsal", requester_key=keys["customer"],
                     provider_id=keys["worker"], driver="web", valid_from=100, expires_at=180,
                     slots=[dict(sha256=MANIFEST, input_bytes=6965)] * 2,
                     max_jobs=1, max_input_bytes=8192, timeout_ms=2000, min_quote_sat=100,
                     max_quote_sat=150, quote_budget_sat=150, operator_spend_sat=0)
    terms = put("agreement.json", agreement)
    pin = sha(encode(agreement))
    # Two simulated local decisions made before any listings are posted.
    # Neither decision is inferred from the other party's public advertisement.
    require(agreement["requester_key"] == keys["customer"]
            and agreement["provider_id"] == keys["worker"]
            and agreement["quote_budget_sat"] <= 150 and agreement["max_jobs"] == 1,
            "customer terms")
    (base / "customer" / "approval").write_text(pin)
    reviewed = json.loads(terms.read_bytes())
    require(reviewed["provider_id"] == keys["worker"] and reviewed["requester_key"] == keys["customer"]
            and reviewed["driver"] == "web" and reviewed["operator_spend_sat"] == 0
            and reviewed["min_quote_sat"] >= 100 and reviewed["max_jobs"] == 1
            and reviewed["timeout_ms"] <= 2000 and reviewed["max_input_bytes"] <= 8192
            and all(s["sha256"] == MANIFEST for s in reviewed["slots"]), "operator terms")
    (base / "worker" / "approval").write_text(sha(encode(reviewed)))
    listings = base / "listings"
    listings.mkdir()

    def announce(role, name, kind, entry):
        src = base / role / "listing.json"
        src.write_bytes(encode(dict(kind=kind, entry=entry)))
        signed = service(role, "sign-listing", src, "--issued-at", "100")
        (listings / (name + ".json")).write_bytes(encode(signed))

    for role, quote, drivers in (("worker", 120, ["web", "reuse"]),
                                  ("alternate", 75, ["web", "history", "custody", "collective"])):
        announce(role, role, "provider", dict(provider_id=keys[role], opt_in=True, capacity=2,
                 expires_at=190, offers=[dict(driver=d, quote_sat=quote) for d in drivers]))
    empty = out / "ads-only.json"
    empty.write_bytes(assemble(listings))
    customer_pin = (base / "customer" / "approval").read_text()
    ids = []
    for i, expiry in enumerate((150, 170)):
        request_id = sha(f"ailee-local-slot/1\n{customer_pin}\n{i}\n".encode())
        ids.append(request_id)
        announce("customer", f"job{i}", "request", dict(request_id=request_id, driver="web",
                 evidence_sha256=MANIFEST, max_quote_sat=140, expires_at=expiry, opt_in=True))

    before = sample()
    feed = assemble(listings)
    for r in roles:
        (base / r / "inbox.json").write_bytes(feed)
    record("assemble-and-fan-out", before)
    (out / "feed.json").write_bytes(feed)
    plans = [service(r, "discover-signed", "--feed", base / r / "inbox.json", "--trust",
                     base / r / "trust.json", "--at", "110") for r in roles]
    require(plans[0] == plans[1] == plans[2] and len(plans[0]["matches"]) == 2
            and all(m["provider_id"] == keys["alternate"] for m in plans[0]["matches"]),
            "generic planning disagreement")
    put("proposals.json", plans[0])
    worker = base / "worker"
    approval = (worker / "approval").read_text()

    def select(path, at):
        return service("worker", "select-local", "--feed", path, "--trust", worker / "trust.json",
                       "--agreement", terms, "--operator-pin", approval, "--at", str(at))

    for label, source, at in (("zero-demand", empty, 110), ("too-late", worker / "inbox.json", 169)):
        control = select(source, at)
        require(control["selected"] == [] and control["earned_sat"] == 0, "control")
        put(label + ".json", control)

    selected = select(worker / "inbox.json", 110)
    require(selected == select(worker / "inbox.json", 110), "unstable selection")
    put("selection.json", selected)
    job, = selected["selected"]
    require(job["request_id"] == ids[0] and job["driver"] == "web"
            and job["provider_id"] == keys["worker"] and job["requester_key"] == keys["customer"]
            and job["evidence_sha256"] == MANIFEST and selected["agreement_sha256"] == pin
            and selected["modeled_quote_total_sat"] == 120 and selected["earned_sat"] == 0
            and not any(selected[k] for k in ("funding_verified", "work_authorized",
                        "operational_authority", "operator_spend_sat")), "wrong rehearsal scope")

    # Only this explicitly started demo can replay the one preselected archive.
    # No paths, executables, arguments or URLs are obtained from a participant.
    before = sample()
    inputs = {}
    remaining = min(8192, selected["max_input_bytes"])
    for name in ("graph", "policies", "origin", "mirror"):
        path = archive / name
        require(path.is_file() and not path.is_symlink(), "regular fixture required")
        with path.open("rb") as source:
            data = source.read(remaining + 1)
        remaining -= len(data)
        require(remaining >= 0, "input limit")
        inputs[name] = data
    size = sum(map(len, inputs.values()))
    manifest = dict(driver="web", files={n: sha(b) for n, b in inputs.items()}, graph_pin=GRAPH)
    require(size == job["declared_input_bytes"] and sha(encode(manifest)) == MANIFEST, "fixture pin")
    put("manifest.json", manifest)
    for name, data in inputs.items():
        (worker / name).write_bytes(data)
    record("check-and-stage-inputs", before)
    (worker / "consumed").touch(exist_ok=False)
    service("worker", "tick")
    report = cli("worker", "verify-web-graph", "--graph", worker / "graph", "--pins",
                 worker / "policies", "--package", f"origin={worker / 'origin'}", "--package",
                 f"mirror={worker / 'mirror'}", "--expected-graph-sha256", GRAPH,
                 timeout=min(2, selected["timeout_ms"] / 1000))
    clock = service("worker", "tick")
    journal = put("journal.json", service("worker", "journal"))
    audit = service("customer", "verify-journal", journal, "--key", keys["worker"],
                    "--head", clock["head"])
    require(audit["verified"] and audit["events"] == 3 and clock["clock"] is None
            and clock["earned_sat"] == 0, "local journal")
    put("journal-check.json", audit)
    before = sample()
    delivery = base / "customer" / "report.json"
    delivery.write_bytes(report)
    received = delivery.read_bytes()
    result = json.loads(received)
    require(sha(received) == REPORT and result["graph_verified"]
            and result["verified_node_count"] == 2 and result["verified_link_count"] == 1,
            "archived report mismatch")
    (out / "report.json").write_bytes(received)
    record("deliver-and-compare", before)
    lengths = dict(signed_outbox=sum(p.stat().st_size for p in listings.iterdir()),
                   feed=len(feed), three_inboxes=3 * len(feed), agreement=terms.stat().st_size,
                   manifest=len(encode(manifest)), archive=size, report=len(report))
    record("session", start)
    put("measurements.json", metrics)
    put("result.json", dict(network="regtest", scope=agreement["scope"], request_id=ids[0],
        agreement_sha256=pin, evidence_sha256=MANIFEST, report_sha256=REPORT,
        signed_listings=4, local_inboxes=3, proposed=2, selected=1, delivered=1,
        comparison="byte-identical to retained report", payload_bytes=lengths,
        authorized_paid_work=False, earned_sat=0, operator_spend_sat=0, funding_verified=False,
        modeled_quote_sat=120, chain_observations=0, independent_administration_verified=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verifier", type=Path, help="trusted local ailee-verify executable")
    parser.add_argument("archive", type=Path, help="retained offline inputs directory")
    parser.add_argument("output", type=Path, help="fresh results directory")
    args = parser.parse_args()
    args.output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as scratch:
        run(args.verifier.resolve(strict=True), args.archive.resolve(strict=True),
            args.output.resolve(), Path(scratch).resolve())
    print("One fixed archived report delivered locally. Zero BTC spent or earned.")
