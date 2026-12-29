"""Offline acceptance checks for the exact two extracted verifier crates.
All operator and exchange state is synthetic and scoped to a temporary directory.
No service connectivity or wallet configuration is needed.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

NOW = 1798503900
POLICY = "32fe001025416ba70e9133d554abe12dc0400e41269010db33de3c291a6ac001"
EVIDENCE = "fadcfd60137f283139329f43cb8db1247edd5198f3f61b189b517cdf2a80e318"
WEB = "bf53c3869aa59bf5f12f3dc823c36245f96efd6d3cf8aab3030f10d2ba114ece"
LINK = "9b52ace8bab428eb386921a5373b4ef32ee77d7348c2346fefb69dea2d9c5cd1"
SCRIPT = Path(__file__).resolve().with_name("observe.py")


def check(ok, label):
    if not ok:
        raise RuntimeError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


def read(path):
    return json.loads(path.read_bytes())


def call(binary, *args, code=0, home=None, stdin=b"", timeout=30):
    env = dict(PATH="", HOME=str(tmp), TMPDIR=str(tmp), AILEE_HOME=str(home or tmp / "unused"))
    proc = subprocess.run([binary, *map(str, args)], input=stdin, cwd=tmp, timeout=timeout,
                          env=env, capture_output=True)
    check(proc.returncode == code, f"{Path(binary).name} {args[0]} unexpected exit {proc.returncode}")
    return proc.stdout


def cli(binary, *args, **options):
    return json.loads(call(binary, *args, **options))


def view(v, file, pins, at, code, pin=None):
    result = cli(sys.executable, "-IB", SCRIPT, "--binary", v, "--evidence", file,
                 "--policy", pins, "--policy-sha256", pin or sha(pins.read_bytes()),
                 "--at", at, code=code)
    check(not result["authority"] and not result["live_verified"], "overclaim")
    if code == 1:
        check(result["comparison"] == "unavailable" and result["integrity"] is None
              and result["historical_inclusion"] is None and result["heartbeat_link"] is None
              and result["directory_fresh"] is None, "partial success")
    else:
        check(result["heartbeat_link"] and result["historical_inclusion"]
              and result["synthetic"] and result["ignite_runs"] == [40, 41], "component history")
    return result


def matrix():
    out = {}
    policy = read(pins)
    # All changes below are deliberate local fixture policies.
    for name, at, update, code, holds, fresh in [
        ("comparison", NOW, {}, 0, [], (True, True, True)),
        ("status_limit", NOW, {"max_status_age": 23444}, 0, [], (True, True, True)),
        ("strict_status", NOW, {"max_status_age": 7200}, 3, ["stale_status"], (True, False, True)),
        ("site_only", NOW, {"max_capture_age": 130}, 3, ["stale_site"], (False, True, True)),
        ("future_tip", 1798503841, {}, 3, ["future_tip"], (True, True, False)),
        ("rollback", NOW, {"selected": policy["checkpoint"]}, 3, ["rollback"], (True, True, False)),
        ("conflict", NOW, {"selected": dict(height=982080, hash="1"*64)}, 3, ["conflicting_tip"], (True, True, False)),
        ("newer", NOW, {"selected": dict(height=982081, hash="1"*64)}, 3, ["superseded_tip"], (True, True, False)),
        ("depth", NOW, {"minimum_confirmations": 190}, 3, ["insufficient_confirmations"], (True, True, False)),
        ("expiry", 1798563489, {}, 3, ["stale_site", "stale_feed", "stale_status_capture",
                                      "stale_status", "expired_listing", "stale_tip"], (False, False, False)),
    ]:
        path = tmp / name
        path.write_bytes(encode({**policy, **update}))
        result = view(new, evidence, path, at, code)
        check(result["holds"] == holds and tuple(result[k] for k in (
            "site_fresh", "directory_fresh", "inclusion_at_selected_tip")) == fresh, name)
        out[name] = result
    partial = tmp / "partial"
    partial.write_bytes(evidence.read_bytes()[:256])
    issuer = tmp / "issuer"
    issuer.write_bytes(encode(dict(policy, provider="1"*64)))
    for name, binary, source, selected, retained in [
        ("truncated", new, partial, pins, POLICY),
        ("missing", new, tmp/"absent", pins, POLICY),
        ("untrusted_provider", new, evidence, issuer, sha(issuer.read_bytes())),
        ("unexpected_policy", new, evidence, pins, "0"*64),
        ("legacy_without_command", old, evidence, pins, POLICY),
        ("binary_unavailable", tmp/"no-binary", evidence, pins, POLICY),
    ]:
        out[name] = view(binary, source, selected, NOW, 1, retained)
    check(view(new, evidence, pins, NOW, 0, POLICY) == out["comparison"], "restored inputs")
    return out


def operators(first, second, label):
    home = tmp / label
    check(not cli(first, "operator-status", home=home)["identity_initialized"], "initial state")
    call(first, "onboard", home=home, stdin=b"demo\nregtest\ncancel\n")
    check(not home.exists(), "cancelled setup created state")
    call(first, "onboard", home=home, stdin=b"demo\nregtest\ncreate\nregister\n")
    start = cli(first, "operator-status", home=home)
    check(start["identity_initialized"] and not start["registration_authenticated"]
          and start["network"] == "regtest", "interrupted setup")
    call(second, "onboard", home=home, stdin=b"\n")
    check(cli(second, "operator-status", home=home) == start, "resume changed identity")
    graph = cli(first, "service", "graph", home=home)
    check(len(graph["edges"]) == 1, "expected one init")
    for i, (v, file, path, at, code) in enumerate([
        (second, tmp/"no-external-input", pins, NOW, 1),
        (first, evidence, pins, 1798563489, 3),
        (second, evidence, tmp/"rollback", NOW, 3),
        (first, evidence, pins, NOW, 0),
    ]):
        # The actual installed continuity command has access only to this
        # disposable home. Even when inputs fail, no service event may appear.
        raw = call(new, "service", "verify-continuity", "--evidence", file,
                   "--policy", path, "--at", at, home=home, code=code)
        check((code != 1 or raw == b"") and cli(v, "service", "graph", home=home) == graph,
              "read-only verification mutated local progress")
        before = graph
        graph = cli(v, "service", "tick", home=home)
        check(graph["clock"] is None and graph["earned_sat"] == 0
              and graph["edges"][:-1] == before["edges"]
              and graph["edges"][-1]["parent"] == before["head"]
              and graph["edges"][-1]["kind"] == "tick" and len(graph["edges"]) == i+2, "tick")
    end = cli(second, "operator-status", home=home)
    check(end == start and not end["funding_verified"] and not end["work_authorized"]
          and not end["mainnet_broadcast_enabled"] and end["bitcoin_wallet_balance_sat"] is None,
          "operator boundary")
    journal = tmp / (label + ".json")
    journal.write_bytes(call(first, "service", "journal", home=home))
    for v in (first, second):
        replay = cli(v, "service", "verify-journal", journal, "--key", end["operator_public_key"],
                     "--head", graph["head"])
        check(replay["verified"] and replay["events"] == 5, "journal")
    return dict(resumed_same_identity=True, explicit_ticks=4, signed_events=5,
                both_replays=True, verification_added_events=0, external_clock=None, earned_sat=0)


def reorganization(binary):
    root = candidate / "tests/fixtures/bridge-regtest-v1"
    tips = dict(original="f7c0cece7c0635b6a4575c93c9ac26adf4128fba34a8635d3111ea67c5b0bbeb",
                fork="3215964b939cc44a55fb8a6e7f798a43c1d012024c118e05e35d58873765570b",
                requalified="6fefbd35d7fc440ce86fedb1ba8926bb6c81fc0ccac1d3ae1b52b1827905f2cd")
    a = "0e4a987cf84fc686040405134c65768dac73c5624ea5a7919e63f23ae2f1a536"
    b = "7d7ea8a0a6c28c05de04735a934ef3d7d196472622b0745c8a729038ea17700e"

    def single(name, commitment, tip, code=0):
        raw = call(binary, "verify-bridge-anchor", "--attachment", root / (name+".json"),
                   "--commitment", commitment, "--tip", root / (tip+"-tip.json"),
                   "--tip-sha256", tips[tip], "--minimum-confirmations", 3, code=code)
        if code:
            check(not raw, "orphan output")
            return None
        return json.loads(raw)

    prior = single("original-b", b, "original")
    survivor = single("fork-a", a, "fork")
    check(survivor["anchor_block_hash"] == single("original-a", a, "original")["anchor_block_hash"], "survivor")
    single("original-b", b, "fork", 1)
    after = single("requalified-b", b, "requalified")
    check(after["txid"] == prior["txid"] and prior["anchor_block_hash"] != after["anchor_block_hash"]
          and prior == single("original-b", b, "original"), "historical replay")
    return dict(heights=[read(root/(n+"-tip.json"))["height"] for n in tips], surviving_a=True,
                original_b_refused_on_fork=True, same_b_transaction_new_block=True,
                original_still_replays=True, network="archived_regtest")


def collective(binary):
    root = candidate / "tests/collective/4"
    report, chain = read(root/"report.json"), read(root/"core.json")
    args = ["verify-collective-package", "--package", root/"package.bin", "--plan", root/"plan.json",
            "--policy-pin", report["policy_pin"], "--commitment-pin", report["commitment"],
            "--review-pin", report["review_pin"], "--regtest-proof", root/"proof.json",
            "--trusted-regtest-tip"]
    v = cli(binary, *args, chain["tip"])
    check(v["bitcoin_inclusion_verified"] and v["regtest"]["confirmations"] == 3
          and not v["regtest"]["mainnet_anchored"] and not v["operational_authority"], "collective")
    check(not call(binary, *args, "a"*64, code=1), "wrong collective tip")
    return sha(encode(v))


def detached(web):
    # Independent historical Ignite graph verification during missing directory.
    # The Web comparison is a completely separate synthetic graph.
    args = ["--web-node", "origin", "--pins", web/"policies", "--graph", web/"graph",
            "--expected-graph-sha256", WEB, "--package", f"origin={web/'origin'}",
            "--package", f"mirror={web/'mirror'}"]
    for role, raw, pin in zip(("previous", "current"), read(evidence)["beacons"],
                              read(pins)["ignite"], strict=True):
        (tmp/role).write_bytes(base64.b64decode(raw, validate=True))
        (tmp/(role+".pin")).write_bytes(encode(pin))
        args.extend(["--"+role, role, "--"+role+"-pin", role+".pin"])
    call(old, "export-ignite-graph", *args, "--output", "links")
    check(sha(b"ailee-ignite-graph/1\0" + (tmp/"links").read_bytes()) == LINK, "graph pin")
    view(new, tmp/"absent", pins, NOW, 1, POLICY)
    parsed = [cli(v, "verify-ignite-graph", *args, "--connection", "links",
                  "--expected-connection-sha256", LINK) for v in (old, new)]
    g = parsed[0]
    check(parsed[0] == parsed[1] and g["predecessor_link_verified"] and g["graph_verified"]
          and not g["latest_run_verified"] and not g["operational_authority"]
          and not g["physical_execution_verified"] and not g["bitcoin_anchor_verified"]
          and not g["web_associations_asserted_by_ci"], "detached continuity")
    return dict(graph_pin=WEB, connection_pin=LINK, both_replayed=True, synthetic=True,
                directory_required=False, signed_association=False, physical_execution=False)


def exchanges():
    results = {}
    for name, path, author, reader in [
        ("published_to_candidate", baseline, old, new),
        ("candidate_to_published", candidate, new, old),
    ]:
        output = tmp / name
        call(sys.executable, "-IB", path/"qualification/exchange.py", author, output, "--all", timeout=120)
        rows = {item["driver"]: item for item in read(output/"results.json")}
        check(set(rows) == {"web", "history", "custody", "reuse", "collective"}, "five drivers")
        results[name] = {}
        for driver, row in rows.items():
            d = output/driver
            retained = d/"retained"
            pin = (retained/"order.pin").read_text().strip()
            verify = cli(reader, "service", "exchange", "verify", d/"delivery.json",
                         "--pin", pin, "--trust", retained/"trust.json",
                         "--evidence", d/"evidence", "--at", 200)
            check(row["recovered_after_lost_output"] and row["recipient_replay"]
                  and verify == read(d/"verified.json") and verify["recipient_replay_verified"]
                  and not verify["funding_verified"] and verify["earned_sat"] == 0, driver)
            results[name][driver] = dict(predicate=row["predicate"], same_report=True,
                                         recovered=True, earned_sat=0)
    return results, detached(tmp/"published_to_candidate/web/evidence")


def run():
    check(sha(evidence.read_bytes()) == EVIDENCE and sha(pins.read_bytes()) == POLICY, "fixture")
    check(call(old, "--help") == call(new, "--help"), "top-level help")
    check(call(new, "--version") == b"ailee-verify 2.3.0\n", "candidate CLI version")
    check(call(old, "--version") == b"ailee-verify 2.2.0\n", "published CLI version")
    check(b"verify-continuity" in call(new, "service", "--help")
          and b"verify-continuity" not in call(old, "service", "--help"), "service inventory")
    report = dict(views=matrix(), onboarding=dict(
        published_to_candidate=operators(old, new, "first"),
        candidate_to_published=operators(new, old, "second")))
    prior, current = reorganization(old), reorganization(new)
    check(prior == current, "regtest interoperability")
    a, b = collective(old), collective(new)
    check(a == b, "collective mismatch")
    report["regtest"] = current
    report["collective"] = dict(canonical_report_sha256=a, both_replayed=True, wrong_tip_refused=True)
    report["exchange"], report["detached_ignite"] = exchanges()
    check(not (tmp/"unused").exists(), "unrequested state")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for opt in ("native", "published", "crate", "published-crate"):
        parser.add_argument("--"+opt, type=Path, required=True)
    options = parser.parse_args()
    new, old = options.native.resolve(strict=True), options.published.resolve(strict=True)
    candidate, baseline = options.crate.resolve(strict=True), options.published_crate.resolve(strict=True)
    fixtures = candidate / "tests/fixtures/continuity-v1"
    evidence, pins = fixtures/"evidence.json", fixtures/"policy.json"
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temporary:
        tmp = Path(temporary).resolve()
        print(json.dumps(run(), sort_keys=True, indent=2))
