"""Offline oracle for the exact public/synthetic fixture. Python 3.11+, OpenSSL 3+.
Supply --native and --published to compare both CLIs. No signing or networking.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1] / "tests/fixtures/continuity-v1"
AT = 1798503900
EVIDENCE = "fadcfd60137f283139329f43cb8db1247edd5198f3f61b189b517cdf2a80e318"
POLICY = "32fe001025416ba70e9133d554abe12dc0400e41269010db33de3c291a6ac001"


def check(ok, what):
    if not ok:
        raise ValueError(what)


def compact(obj, sort=True):
    return json.dumps(obj, separators=(",", ":"), sort_keys=sort).encode()


def canon(obj):
    return compact(obj) + b"\n"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def dbl(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def decoded(s):
    return base64.b64decode(s, validate=True)


def fixture(name, expected, bound):
    with (ROOT / (name + ".json")).open("rb") as f:
        raw = f.read(bound + 1)
    check(len(raw) <= bound and sha(raw) == expected, "fixture pin")
    obj = json.loads(raw)
    check(canon(obj) == raw, "canonical fixture")
    return obj


def verify_signature(tmp, pk, msg, sig):
    # DER SubjectPublicKeyInfo prefix for Ed25519. All keys are public.
    data = (bytes.fromhex("302a300506032b6570032100" + pk), msg, bytes.fromhex(sig))
    for name, raw in zip(("public.der", "message", "signature"), data):
        (tmp / name).write_bytes(raw)
    subprocess.run([shutil.which("openssl"), "pkeyutl", "-verify", "-pubin", "-inkey",
                    "public.der", "-keyform", "DER", "-rawin", "-in", "message",
                    "-sigfile", "signature"], cwd=tmp, check=True, capture_output=True,
                   env={"HOME": str(tmp), "PATH": ""}, timeout=10)


def observation(o):
    keys = ("profile url observed_at_unix_seconds remote_ip status_code media_type "
            "body_bytes body_sha256 tls_leaf_certificate_sha256 redirect_not_followed").split()
    check(set(keys) == set(o) and o["status_code"] == 200, "observation")
    return sha(b"ailee-web-observation/1\0" + compact({k: o[k] for k in keys}, False))


def snapshot(s):
    o = s["observation"]
    body = decoded(s["body_base64"])
    check(len(body) == o["body_bytes"] and sha(body) == o["body_sha256"]
          and observation(o) == s["observation_sha256"], "snapshot")
    return body


def txid_and_commitment(raw, target):
    # This oracle parses only the hash-pinned, retained SegWit transaction.
    check(raw[4:6] == b"\x00\x01", "fixture witness marker")
    pos = 6

    def take(n):
        nonlocal pos
        check(pos + n <= len(raw), "short transaction")
        pos += n
        return raw[pos-n:pos]

    def size():
        first = take(1)[0]
        return first if first < 253 else int.from_bytes(take(1 << (first-252)), "little")

    count = size()
    for _ in range(count):
        take(36)
        take(size())
        take(4)
    outputs = []
    for _ in range(size()):
        take(8)
        outputs.append(take(size()))
    end = pos
    for _ in range(count):
        for _ in range(size()):
            take(size())
    check(len(raw) == pos + 4 and b"\x6a\x20" + bytes.fromhex(target) in outputs,
          "archived commitment")
    return dbl(raw[:4] + raw[6:end] + raw[pos:])


def bitcoin(e, p):
    proof = e["proof"]
    check(sha(canon(proof)) == "e4173ec7e434d8e3e684dd149801fcfb3172e07cf37e5a5aa53c8828ccea0c13",
          "retained proof")
    headers = [bytes.fromhex(s) for s in proof["headers_hex"]]
    first = proof["start_height"]
    check(first == 981892 and len(headers) == 189 and proof["anchor_header_index"] == 0
          and proof["enforce_retarget"] and first // 2016 == (first + len(headers) - 1) // 2016,
          "single difficulty interval")
    times, work = [], 0
    for i, header in enumerate(headers):
        bits = int.from_bytes(header[72:76], "little")
        target = (bits & 0x7fffff) << (8 * ((bits >> 24) - 3))
        check(len(header) == 80 and header[72:76] == headers[0][72:76]
              and int.from_bytes(dbl(header), "little") <= target <= (65535 << 208), "proof of work")
        if i:
            check(header[4:36] == dbl(headers[i-1]), "link")
        stamp = int.from_bytes(header[68:72], "little")
        if i >= 11:
            check(stamp > sorted(times[-11:])[5], "median time")
        times.append(stamp)
        work += (1 << 256) // (target + 1)
    for tip in (p["checkpoint"], p["observed"]):
        check(dbl(headers[tip["height"] - first])[::-1].hex() == tip["hash"], "header pin")
    check(p["selected"] == p["observed"] and p["observed"]["height"] == first + len(headers)-1
          and all(snapshot(s).decode() == p["observed"]["hash"] for s in e["tips"]), "tips")
    check(proof["commitment_hex"] == p["commitment_hex"], "association")
    node = txid_and_commitment(bytes.fromhex(proof["anchor_tx_hex"]), p["commitment_hex"])
    check(node[::-1].hex() == p["txid"], "txid")
    index = proof["tx_index"]
    for sibling in proof["merkle_branch_hex"]:
        other = bytes.fromhex(sibling)
        node = dbl(other + node if index & 1 else node + other)
        index >>= 1
    check(index == 0 and node == headers[0][36:68], "Merkle inclusion")
    return dict(segment_work=f"0x{work:064x}", headers=len(headers), mtp_windows=len(headers)-11,
                txid=p["txid"], archived_commitment=p["commitment_hex"])


def oracle(e, p, tmp):
    check(sha(b"ailee-continuity/1\0" + canon(e)) == p["evidence_id"], "comparison ID")
    check(e["site"]["body_sha256"] == p["site_body_sha256"]
          and e["site"]["url"] == "https://calintio.com/", "homepage metadata")
    feed, status = snapshot(e["feed"]), snapshot(e["status"])
    s = json.loads(status)
    listing, = json.loads(feed)
    body = listing["body"]
    item = body["listing"]["entry"]
    check(s["source_commit"] == p["source_commit"] and sha(feed) == s["public_feed_sha256"]
          and s["active_provider_listings"] == 1 and s["active_request_listings"] == 0
          and not any(s[k] for k in ("work_authorized", "funding_verified",
                                     "independent_administration_verified")), "status")
    check(p["provider"] == body["issuer_key"] == item["provider_id"]
          and body["listing"]["kind"] == "provider" and body["network"] == "mainnet"
          and item["opt_in"] and item["capacity"] > 0 and item["offers"][0]["driver"] == "web"
          and body["issued_at"] <= s["generated_at"] <= AT < item["expires_at"], "provider")
    verify_signature(tmp, p["provider"], canon(["ailee-service/2", "discovery-listing/1", body]),
                     listing["signature"])
    ids, runs = [], []
    for b64, pin in zip(e["beacons"], p["ignite"], strict=True):
        beacon = json.loads(decoded(b64))
        record = beacon["record"]
        h = sha(b"ailee-ignite-beacon/1\0" + compact(record, False))
        c = record["context"]
        check(c == pin["context"] and c["event"] == "synthetic" and h == pin["record_sha256"]
              and c["predecessor_sha256"] == (ids[-1] if ids else None), "predecessor")
        for kind in ("heartbeat", "qualification"):
            check(sha(decoded(beacon[kind + "_base64"])) == record[kind + "_sha256"], kind)
        verify_signature(tmp, pin["public_key"], b"ailee-ignite-provenance/1\0" + h.encode(),
                         beacon["signature"])
        ids.append(h)
        runs.append(c["run_number"])
    check(runs == [40, 41] and len({p["provider"], *(x["public_key"] for x in p["ignite"])}) == 3,
          "roles")
    captures = [e["site"]] + [x["observation"] for x in (e["feed"], e["status"], *e["tips"])]
    times = [x["observed_at_unix_seconds"] for x in captures]
    check(all(0 <= AT-t <= p["max_capture_age"] for t in times)
          and AT-s["generated_at"] <= p["max_status_age"], "fixture time")
    return dict(evidence_id=p["evidence_id"], site_observation=observation(e["site"]),
                feed_sha256=sha(feed), status_sha256=sha(status), expires_at=item["expires_at"],
                records=ids, signatures=3, span=max(times)-min(times), bitcoin=bitcoin(e, p),
                continuity_anchored=False, independence_verified=False, earned_sat=0)


def run(binary, tmp, *args, code=0):
    result = subprocess.run([binary, *map(str, args)], cwd=tmp, timeout=30, capture_output=True,
                            env=dict(PATH="", HOME=str(tmp), AILEE_HOME=str(tmp / "unused")))
    check(result.returncode == code and (code != 1 or not result.stdout), "CLI exit")
    return result


def native(binary, tmp, e, p, oracle_result):
    def case(data, policy, at=AT, code=0):
        (tmp / "input").write_bytes(data)
        (tmp / "pins").write_bytes(canon(policy))
        return run(binary, tmp, "service", "verify-continuity", "--evidence", "input",
                   "--policy", "pins", "--at", at, code=code)

    raw = canon(e)
    first = case(raw, p).stdout
    v = json.loads(first)
    check(v["eligible"] and v["bitcoin"]["segment_work"] == oracle_result["bitcoin"]["segment_work"]
          and v["heartbeat"]["records"] == oracle_result["records"]
          and v["site"]["observation_sha256"] == oracle_result["site_observation"]
          and v["directory"]["status_sha256"] == oracle_result["status_sha256"]
          and v["evidence_id"] == oracle_result["evidence_id"] and not v["continuity_anchored"],
          "native/oracle disagreement")
    controls = {}
    for name, policy, at in [
        ("stale_status", dict(p, max_status_age=7200), AT),
        ("rollback", dict(p, selected=p["checkpoint"]), AT),
        ("conflicting_tip", dict(p, selected=dict(p["selected"], hash="1"*64)), AT),
        ("superseded_tip", dict(p, selected=dict(height=982081, hash="1"*64)), AT),
        ("expired_listing", p, oracle_result["expires_at"]),
        ("future_tip", p, 1798503841),
    ]:
        answer = case(raw, policy, at, 3).stdout
        report = json.loads(answer)
        check(name in report["holds"] and not report["eligible"]
              and report["heartbeat"]["predecessor_verified"] and report["bitcoin"]["historical_inclusion_verified"]
              and not report["work_authorized"], name)
        controls[name] = dict(exit=3, sha256=sha(answer), holds=report["holds"])
    wrong = dict(e, proof=dict(e["proof"], commitment_hex=p["site_body_sha256"]))
    for name, data, pins in [
        ("partial", raw[:400], p),
        ("unauthorized_issuer", raw, dict(p, provider="1"*64)),
        ("substitution", canon(wrong), dict(p, commitment_hex=p["site_body_sha256"],
                                            evidence_id=sha(b"ailee-continuity/1\0" + canon(wrong)))),
    ]:
        controls[name] = dict(exit=1, reason=case(data, pins, code=1).stderr.decode().strip())
    check(case(raw, p).stdout == first, "recovery is not deterministic")
    return dict(report_sha256=sha(first), controls=controls, recovered_identical=True)


def legacy(binary, tmp, e, p):
    def cli(*args):
        return json.loads(run(binary, tmp, *args).stdout)

    check(run(binary, tmp, "--version").stdout.strip() == b"ailee-verify 2.2.0", "baseline")
    for data, pin in zip(e["beacons"], p["ignite"], strict=True):
        (tmp / "beacon").write_bytes(decoded(data))
        (tmp / "pin").write_bytes(canon(pin))
        check(cli("verify-ignite-beacon", "--beacon", "beacon", "--pin", "pin")["pinned_publisher_signature_verified"],
              "legacy Ignite")
    for name, s in zip(("feed", "status", "tip-a", "tip-b"), (e["feed"], e["status"], *e["tips"])):
        (tmp / name).write_bytes(canon(s))
        check(cli("inspect-web-snapshot", "--snapshot", name, "--expected-sha256", sha(snapshot(s)))["body_digest_matched"],
              "legacy snapshot")
    trust = dict(version="ailee-discovery-trust/1", network="mainnet", requesters=[], providers=[p["provider"]])
    (tmp / "trust").write_bytes(canon(trust))
    r = cli("service", "discover-snapshot", "--snapshot", "feed", "--expected-sha256",
            sha(snapshot(e["feed"])), "--trust", "trust", "--at", AT)
    check(r["catalog_authenticity_verified"] and not r["work_authorized"] and r["matches"] == [], "legacy directory")
    (tmp / "proof").write_bytes(canon(e["proof"]))
    proof = cli("verify-bitcoin-anchor", "--bundle", "proof", "--trusted-mainnet-tip",
                p["observed"]["hash"], "--minimum-confirmations", 189)
    check(proof["txid"] == p["txid"] and proof["commitment_hex"] == p["commitment_hex"], "legacy proof")
    return dict(beacons=2, snapshots=4, listing_count=r["authenticated_listing_count"],
                confirmations=proof["confirmations"], work_authorized=False)


def reconstruct(archive, e):
    """Recombine the exact public archive and the two retained signed fixture bytes."""
    with archive.open("rb") as f:
        raw = f.read(100000)
    check(sha(raw) == "84b92910121ac872ff721de882b0d16af15ee6e2e5cb1fffa5b5298c93b08927",
          "qualification archive digest")
    import io
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        def get(name):
            return z.read("Calintio-mainnet-evidence-2026-12-29/" + name)

        def read(name):
            return json.loads(get(name))

        proof = read("bundle.json")
        span = get("interval/span.bin")
        proof["headers_hex"].extend(span[i:i+80].hex() for i in range(0, len(span), 80))
        for h in range(982069, 982081):
            a, b = [decoded(read(f"headers/{site}-{h}.json")["body_base64"]).decode().strip()
                    for site in ("blockstream", "mempool")]
            check(a == b, "header source mismatch")
            proof["headers_hex"].append(a)
        rebuilt = dict(version="ailee-continuity/1", site=read("site.json")["index.html"]["observation"],
                       status=read("status-snapshot.json"), feed=read("feed-snapshot.json"),
                       tips=[read(f"headers/{site}-tip.json") for site in ("blockstream", "mempool")],
                       proof=proof, beacons=e["beacons"])
        check(sha(canon(rebuilt)) == EVIDENCE, "reconstruction mismatch")
        return sha(canon(rebuilt))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--published", type=Path)
    parser.add_argument("--archive", type=Path, help="optional pinned ASTRA evidence ZIP")
    args = parser.parse_args()
    os.umask(0o077)
    e = fixture("evidence", EVIDENCE, 524288)
    p = fixture("policy", POLICY, 16384)
    check(shutil.which("openssl"), "OpenSSL 3+ on PATH required")
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work).resolve()
        out = dict(oracle=oracle(e, p, tmp))
        if args.archive:
            out["reconstructed_sha256"] = reconstruct(args.archive, e)
        if args.native:
            out["native"] = native(args.native.resolve(), tmp, e, p, out["oracle"])
        if args.published:
            out["published"] = legacy(args.published.resolve(), tmp, e, p)
    print(json.dumps(out, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
