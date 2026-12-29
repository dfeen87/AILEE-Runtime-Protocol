"""Rebuild the isolated directory and replay the retained, expired signed test data."""

import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
ver20, ver23, records, out = [Path(x).resolve() for x in sys.argv[1:]]
at = 1798490000
drivers = ["web", "history", "custody", "reuse", "collective"]
assert not out.exists() and sys.flags.optimize == 0
out.mkdir()
# Stand-in only. No published commit exists for these local records.
marker = "0" * 40


def read(f):
    return json.loads(f.read_bytes())


def sha(f):
    return hashlib.sha256(f.read_bytes()).hexdigest()


def dump(f, data):
    f.write_text(json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n")


def run(*args, refusal=False, stdin=None):
    p = subprocess.run(
        args,
        env=dict(PATH="/usr/bin:/bin", HOME=str(temp), AILEE_HOME=str(temp / "unused")),
        input=stdin,
        capture_output=True,
        timeout=45,
        cwd=temp,
    )
    if refusal:
        assert p.returncode != 0
        return
    if p.returncode:
        raise RuntimeError(p.stderr.decode()[:1200])
    return p.stdout


def build(repo, name, t=at, refusal=False):
    target = out / name
    run(
        sys.executable,
        "-B",
        repo / "scripts/build_directory.py",
        "--verify",
        ver20,
        "--output",
        target,
        "--commit",
        marker,
        "--at",
        str(t),
        refusal=refusal,
    )
    if refusal:
        assert not target.exists()
        return
    report = read(target / "status.json")
    assert report["public_feed_sha256"] == sha(target / "feed.json")
    assert all(
        report[k] is False
        for k in [
            "funding_verified",
            "work_authorized",
            "independent_administration_verified",
        ]
    )
    return report


def discover(feed, name, t=at, refusal=False):
    data = run(
        ver23,
        "service",
        "discover-signed",
        "--feed",
        feed,
        "--trust",
        records / "pins.json",
        "--at",
        str(t),
        refusal=refusal,
    )
    if refusal:
        return
    r = json.loads(data)
    assert all(
        r[k] is False
        for k in [
            "funding_verified",
            "work_authorized",
            "operational_authority",
            "independent_administration_verified",
            "pin_source_independence_verified",
            "listing_freshness_independently_verified",
        ]
    )
    assert (
        r["earned_sat"] == 0
        and r["catalog_authenticity_verified"] is True
        and r["as_of"] == t
    )
    assert all(
        x["earned_sat"] == 0 and not x["work_authorized"] and not x["funding_verified"]
        for x in r["matches"]
    )
    (out / name).write_bytes(data)
    return r


with tempfile.TemporaryDirectory() as td:
    temp = Path(td).resolve()
    assert run(ver20, "--version").strip() == b"ailee-verify 2.0.0"
    assert run(ver23, "--version").strip() == b"ailee-verify 2.4.0"
    base = root / "directory"
    original = sha(base / "listings/initial-provider.json")
    approved = temp / "approved"
    shutil.copytree(base, approved)
    pins = read(records / "pins.json")
    provider = pins["providers"][0]
    buyer = pins["requesters"][0]
    assert buyer != provider and len(pins["providers"]) == len(pins["requesters"]) == 1
    assert read(records / "provider.json")["body"]["issuer_key"] == provider
    shutil.copyfile(
        records / "provider.json", approved / "listings/disposable-provider.json"
    )
    assert build(approved, "start")["active_provider_listings"] == 2
    log = []
    for i, driver in enumerate(drivers, 1):
        fixture = read(root / "fixtures.json")[driver]
        dump(temp / "manifest.json", fixture["manifest"])
        manifest = json.loads(
            run(ver23, "service", "exchange", "manifest", temp / "manifest.json")
        )
        assert manifest == read(records / f"{driver}-commitment.json")
        assert (
            manifest["evidence_sha256"] == fixture["manifest_sha256"]
            and not manifest["evidence_verified"]
        )
        assert manifest["required_true"] == fixture["predicate"]
        unsigned = read(records / f"{driver}-unsigned.json")
        e = unsigned["entry"]
        assert e == dict(
            driver=driver,
            request_id=e["request_id"],
            evidence_sha256=manifest["evidence_sha256"],
            max_quote_sat=140,
            expires_at=at + 3600,
            opt_in=True,
        )
        path = "listings/request-" + e["request_id"] + ".json"
        signed = records / path
        body = read(signed)["body"]
        assert (
            body["listing"] == unsigned
            and body["issuer_key"] == buyer
            and body["issued_at"] == at
        )
        # Emulate one-file PR and a separate reviewer promotion in two throwaway copies.
        pr = temp / driver
        shutil.copytree(approved, pr)
        assert not (pr / path).exists()
        shutil.copyfile(signed, pr / path)
        if i == 1:
            bad = read(signed)
            bad["body"]["listing"]["entry"]["max_quote_sat"] = 139
            dump(pr / path, bad)
            build(pr, "rejected", refusal=True)
            shutil.copyfile(signed, pr / path)
        a = build(pr, "pr-" + driver)
        assert a["active_request_listings"] == i and a["active_provider_listings"] == 2
        assert sha(pr / path) == sha(signed)
        shutil.copyfile(pr / path, approved / path)
        assert sha(approved / path) == sha(signed)
        log.append(
            dict(
                added=path,
                driver=driver,
                approved_locally=True,
                sha256=sha(signed),
                request_count=i,
            )
        )
    a = build(approved, "assembled")
    assert a["active_request_listings"] == 5 and a["active_provider_listings"] == 2
    assert sha(out / "pr-collective/feed.json") == sha(out / "assembled/feed.json")
    discover(out / "assembled/feed.json", "refusal", refusal=True)
    subset = out / "selected.json"
    issuers = out / "assembled/issuers"
    dump(
        subset, read(issuers / (buyer + ".json")) + read(issuers / (provider + ".json"))
    )
    r = discover(subset, "plan.json")
    assert (
        len(r["matches"]) == 5
        and not r["unmatched"]
        and r["authenticated_listing_count"] == 6
    )
    for x in r["matches"]:
        assert (
            x["provider_id"] == provider
            and x["requester_key"] == buyer
            and x["proposed_quote_sat"] == 120
        )
        assert (
            x["evidence_sha256"]
            == read(root / "fixtures.json")[x["driver"]]["manifest_sha256"]
        )
        assert (
            x["request_id"]
            == read(records / (x["driver"] + "-unsigned.json"))["entry"]["request_id"]
        )
    dashboard = run(
        ver23,
        "dashboard",
        "--trust",
        records / "pins.json",
        stdin=f"5\n{subset}\n{at}\n0\n".encode(),
    )
    assert b"Authenticated listings (including expired): 6" in dashboard
    assert (
        b"Catalog proposals at reference time: 5 | Unmatched requests: 0" in dashboard
    )
    assert b"No work authorized, funding unverified" in dashboard
    for item in r["matches"]:
        assert item["request_id"].encode() in dashboard
    (out / "dashboard.log").write_bytes(dashboard)
    empty = discover(issuers / (buyer + ".json"), "without-provider.json")
    assert not empty["matches"] and len(empty["unmatched"]) == 5
    old = discover(subset, "expired-plan.json", at + 3600)
    assert (
        not old["matches"]
        and [x["reason"] for x in old["unmatched"]] == ["expired"] * 5
    )
    end = build(approved, "expired", at + 3600)
    assert (
        end["expired_or_opted_out"] == 6 and len(read(out / "expired/feed.json")) == 1
    )
    assert not (out / "expired/issuers" / (buyer + ".json")).exists()
    (approved / log[-1]["added"]).unlink()
    assert build(approved, "withdrawn")["active_request_listings"] == 4
    assert read(records / log[-1]["added"]) not in read(out / "withdrawn/feed.json")
    assert (
        sha(approved / "listings/initial-provider.json")
        == original
        == sha(base / "listings/initial-provider.json")
    )
    dump(
        out / "review-log.json",
        dict(
            simulation=True,
            at=at,
            one_file_reviews=log,
            refused_modified_request=True,
            refused_untrusted_full_feed=True,
            original_provider_sha256=original,
            external_submissions=0,
        ),
    )
    print(
        "PASS 5 single-file reviews, 7 active records, 6 pinned records, 5 proposed matches, 0 authorizations, 0 earnings, 2 refusals, withdrawal and expiry"
    )
