#!/usr/bin/env python3
"""Strict main-CI artifact promotion checks; no credentials or deploy calls."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
from urllib.request import Request, urlopen

try:
    from . import observatory_publication as publication
    from . import observatory_site as site
except ImportError:
    import observatory_publication as publication
    import observatory_site as site

PROJECT = "calintio-ailee-observatory"
TARGET = "ailee-observatory"
ORIGIN = f"https://{PROJECT}.web.app"
FILES = {"index.html", "public-loader.js", "public.css", "qualification.json"} | {
    "evidence/" + name for name in site.EVIDENCE
}
BROWSER_FLAGS = {
    "desktop_rendered_graph", "mobile_no_horizontal_overflow",
    "domain_filter_and_relationship_inspection", "mutated_graph_rejected",
}
MAX_BYTES = 4_000_000


def need(ok, message):
    if not ok:
        raise ValueError(message)


def envelope(raw):
    obj = publication.canonical_bundle(raw)
    need(set(obj) == {"payload", "integrity_sha256"}, "Unexpected envelope fields")
    need(obj["integrity_sha256"] == publication.digest(publication.canonical(obj["payload"])),
         "Envelope digest mismatch")
    return obj


def inspect_site(directory, expected_digest=None):
    directory = Path(directory)
    need(directory.is_dir() and not directory.is_symlink(), "Missing regular static directory")
    raw = publication.regular_bytes(directory / "site-manifest.json")
    m = envelope(raw)
    p = m["payload"]
    need(p["schema"] == "ailee-observatory-site-v1" and p["mode"] == "QUALIFIED_STATIC_CANDIDATE",
         "Not a qualified static candidate")
    need(p["same_workflow_context_checked"] is True and p["boundary"] == site.BOUNDARY,
         "Invalid qualification boundary")
    need(set(p["files"]) == FILES, "Unexpected manifest inventory")
    if expected_digest is not None:
        need(m["integrity_sha256"] == expected_digest, "Promotion digest changed")
    expected = {"site-manifest.json": raw}
    for name in FILES:
        data = publication.regular_bytes(directory / name)
        need(p["files"][name] == {"bytes": len(data), "sha256": publication.digest(data)},
             "File digest mismatch: " + name)
        expected[name] = data
    site.verify(directory, expected)
    em = envelope(expected["evidence/manifest.json"])
    need(em["integrity_sha256"] == p["snapshot_digest"]
         and em["payload"]["snapshot_id"] == p["snapshot_id"], "Manifest correspondence mismatch")
    return m, em, expected


def validate_browser(browser, digest):
    need(browser["schema"] == "ailee-observatory-browser-smoke-v1"
         and browser["scope"] == "LOCALHOST_CHROME_SMOKE_NOT_PUBLIC_DEPLOYMENT",
         "Invalid browser scope")
    need(isinstance(browser["browser"], str) and re.fullmatch(r"(?:Chrome|Chromium)/[0-9.]+", browser["browser"]),
         "Missing actual browser version")
    need(browser["site_integrity_sha256"] == digest, "Browser report/site digest mismatch")
    need(all(browser[k] is True for k in BROWSER_FLAGS), "Browser assertions not all successful")
    for k in ("external_or_mutating_page_requests", "uncaught_browser_exceptions"):
        need(type(browser[k]) is int and browser[k] == 0, "Browser negative count: " + k)


def verify_bundle(directory, package, qualification, regtest, context, browser,
                  commit, run, attempt):
    rebuilt, m = site.files(package, qualification, regtest, context, False)
    site.verify(directory, rebuilt)
    actual, em, _ = inspect_site(directory, m["integrity_sha256"])
    need(em["payload"]["source"] == publication.coordinates(commit, run, attempt),
         "Candidate does not match current main CI checkout/run/attempt")
    validate_browser(publication.parse_json(publication.regular_bytes(browser)),
                     actual["integrity_sha256"])
    return actual["integrity_sha256"]


def remote_bytes(name):
    need(name in FILES | {"site-manifest.json"}, "Unexpected remote file")
    url = ORIGIN + "/" + name
    req = Request(url, headers={"Cache-Control": "no-cache", "Accept-Encoding": "identity"})
    with urlopen(req, timeout=20) as response:
        need(response.status == 200 and response.geturl() == url, "Unexpected HTTP response")
        raw = response.read(MAX_BYTES + 1)
        need(len(raw) <= MAX_BYTES, "Oversized remote file")
        need("no-store" in response.headers.get("Cache-Control", "").lower(),
             "Hosted cache policy not no-store")
        return raw


def remote_manifest():
    m = envelope(remote_bytes("site-manifest.json"))
    p = m["payload"]
    need(p["schema"] == "ailee-observatory-site-v1" and p["mode"] == "QUALIFIED_STATIC_CANDIDATE"
         and p["same_workflow_context_checked"] is True and p["boundary"] == site.BOUNDARY
         and set(p["files"]) == FILES, "Invalid current live site manifest")
    raw = None
    for name in sorted(FILES):
        data = remote_bytes(name)
        need(p["files"][name] == {"bytes":len(data),"sha256":publication.digest(data)},
             "Live file hash mismatch: " + name)
        if name == "evidence/manifest.json":
            raw = data
    need(raw is not None, "Missing live evidence manifest")
    em = envelope(raw)
    need(em["integrity_sha256"] == p["snapshot_digest"] and em["payload"]["snapshot_id"] == p["snapshot_id"],
         "Current live evidence/site correspondence mismatch")
    return m, em


def promotion_decision(candidate, old, candidate_evidence, old_evidence, now):
    if candidate["integrity_sha256"] == old["integrity_sha256"]:
        return "ALREADY_PUBLISHED"
    new_time = publication.read_utc(candidate_evidence["payload"]["summary"]["recorded_at_utc"])
    old_time = publication.read_utc(old_evidence["payload"]["summary"]["recorded_at_utc"])
    need(new_time > old_time, "Refusing stale or equal-time replacement")
    elapsed = (now-new_time).total_seconds()
    need(0 <= elapsed <= 48*3600, "Candidate outside 48-hour freshness window")
    return "PROMOTE"


def remote_compare(directory, expected_digest):
    candidate, evidence, _ = inspect_site(directory, expected_digest)
    old, old_evidence = remote_manifest()
    return promotion_decision(candidate, old, evidence, old_evidence, datetime.now(timezone.utc))


def verify_remote(directory, expected_digest):
    _, _, files = inspect_site(directory, expected_digest)
    for name, raw in files.items():
        need(remote_bytes(name) == raw, "Deployed bytes differ: " + name)
    return "VERIFIED_12_FILES"


def write_config(directory):
    directory = Path(directory)
    need((directory / "site").is_dir(), "Missing site staging folder")
    config = {"hosting": [{"target": TARGET, "public": "site",
               "ignore": ["firebase.json", "**/.*", "**/node_modules/**"],
               "headers": [{"source": "**", "headers": [
                   {"key": "Cache-Control", "value": "no-store"},
                   {"key": "X-Content-Type-Options", "value": "nosniff"},
                   {"key": "Referrer-Policy", "value": "no-referrer"},
                   {"key": "X-Frame-Options", "value": "DENY"}]}]}]}
    rc = {"projects": {"default": PROJECT}, "targets": {PROJECT: {"hosting": {TARGET: [PROJECT]}}}}
    for name, obj in (("firebase.json", config), (".firebaserc", rc)):
        with (directory / name).open("x") as f:
            json.dump(obj, f, indent=2)
            f.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    verify = sub.add_parser("verify-bundle")
    for key in ("directory", "package", "qualification", "regtest", "context", "browser",
                "commit", "run", "attempt"):
        verify.add_argument("--"+key, required=True)
    for cmd in ("compare-live", "verify-live"):
        p = sub.add_parser(cmd)
        p.add_argument("--directory", required=True)
        p.add_argument("--digest", required=True)
    sub.add_parser("live-digest")
    p = sub.add_parser("write-config")
    p.add_argument("--directory", required=True)
    a = parser.parse_args()
    try:
        if a.mode == "verify-bundle":
            print(verify_bundle(a.directory, a.package, a.qualification, a.regtest, a.context,
                                a.browser, a.commit, a.run, a.attempt))
        elif a.mode == "compare-live":
            print(remote_compare(a.directory, a.digest))
        elif a.mode == "verify-live":
            print(verify_remote(a.directory, a.digest))
        elif a.mode == "live-digest":
            print(remote_manifest()[0]["integrity_sha256"])
        else:
            write_config(a.directory)
        return 0
    except (ValueError, KeyError, TypeError, OSError, AttributeError, IndexError, RecursionError) as e:
        print("Promotion rejected: " + str(e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
