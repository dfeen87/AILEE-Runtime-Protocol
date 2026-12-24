#!/usr/bin/env python3
"""H.4: assemble/verify a finite, static evidence package, not a deployer.

The caller supplies the checked-out commit and CI run coordinates. These values
bind separate inputs to the same *declared* workflow, not a signed attestation.
The package creates no cross-run graph chain, live freshness, or settlement.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from shutil import rmtree

try:
    from .observatory import canonical, digest, parse_json, read_bounded, read_utc
    from .observatory import verify as verify_heartbeat
    from .governed_graph import verify as verify_graph
except ImportError:
    from observatory import canonical, digest, parse_json, read_bounded, read_utc
    from observatory import verify as verify_heartbeat
    from governed_graph import verify as verify_graph

SCHEMA = "ailee-observatory-publication-v1"
VIEWER = Path(__file__).resolve().parents[1] / "web" / "observatory"
VIEWER_FILES = ("index.html", "observatory.css", "observatory.js")
FILES = frozenset((*VIEWER_FILES, "observatory.json", "governed-graph.json", "snapshot.html"))
MAX_PACKAGE_DELAY_SECONDS = 3600
BOUNDARY = {
    "publication_mode": "STATIC_SIMULATED_RESEARCH_SNAPSHOT",
    "producer_authenticated": False,
    "live_network": False,
    "authority_independently_verified": False,
    "on_chain_settled": False,
    "previous_snapshot_digest": None,
}


def need(condition, message):
    if not condition:
        raise ValueError(message)


def regular_bytes(path):
    path = Path(path)
    need(not path.is_symlink() and path.is_file(), f"Expected regular file: {path.name}")
    return read_bounded(path)


def canonical_bundle(raw):
    obj = parse_json(raw)
    need(canonical(obj) + b"\n" == raw, "Noncanonical evidence bytes")
    return obj


def coordinates(commit, run_id, run_attempt):
    need(isinstance(commit,str) and re.fullmatch(r"[0-9a-f]{40}",commit), "Invalid checkout SHA")
    for label,value in (("run ID",run_id),("run attempt",run_attempt)):
        need(isinstance(value,str) and re.fullmatch(r"[1-9][0-9]{0,23}",value), f"Invalid {label}")
    return {"checkout_sha":commit,"run_id":run_id,"run_attempt":run_attempt,
            "provenance":"DECLARED_CI_COORDINATES_NOT_AUTHENTICATED"}


def evidence(heartbeat_raw, graph_raw, source, packaged_at):
    heartbeat = canonical_bundle(heartbeat_raw)
    graph = canonical_bundle(graph_raw)
    heartbeat_result = verify_heartbeat(heartbeat)
    graph_result = verify_graph(graph)
    hb_source = heartbeat["payload"]["source"]
    fixture_source = graph["payload"]["fixture_source"]
    need(canonical(graph["payload"]["inputs"]["heartbeat"]) + b"\n" == heartbeat_raw, "Embedded heartbeat differs from separate bundle")
    for reported in (hb_source, fixture_source):
        need(reported["commit"] == source["checkout_sha"] and reported["run_id"] == source["run_id"],
             "Evidence source does not match declared checkout/run")
    recorded_at = hb_source["recorded_at_utc"]
    elapsed = (read_utc(packaged_at) - read_utc(recorded_at)).total_seconds()
    need(0 <= elapsed <= MAX_PACKAGE_DELAY_SECONDS, "Reported packaging time outside 0-3600s generation window")
    # None of the timestamps is an externally attested freshness observation.
    return {"recorded_at_utc":recorded_at,"packaged_at_utc":packaged_at,
            "reported_packaging_delay_seconds":int(elapsed),
            "heartbeat_digest":heartbeat["integrity_sha256"],
            "graph_digest":graph["integrity_sha256"],
            "ticks":heartbeat_result["ticks"],"epochs":heartbeat_result["epochs"],
            "vertices":graph_result["vertices"],"edges":graph_result["edges"]}


def snapshot_id(source, summary, viewer):
    # Identity covers all independent inputs, including the copy of the static
    # viewer and both timestamps. Landing and manifest are derived from them.
    address = digest(canonical({"schema":SCHEMA,"source":source,"summary":summary,"boundary":BOUNDARY,
                                "viewer_sha256":{name:digest(raw) for name,raw in viewer.items()},
                                "landing_template_sha256":digest(landing(source,summary,"SNAPSHOT_ID"))}))
    return (summary["recorded_at_utc"].replace("-","").replace(":","") +
            "-run-" + source["run_id"] + "-attempt-" + source["run_attempt"] + "-" + address)


def landing(source, summary, sid):
    # Interpolated fields already validated as digits, UTC, or hex. No script,
    # network resource, wallet/endpoint instructions or arbitrary journal text.
    return (f'''<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'">
<title>AILEE Research Snapshot</title><link rel="stylesheet" href="observatory.css"></head>
<body><main><header><p class="eyebrow">AILEE / BOUNDED RESEARCH SNAPSHOT</p>
<h1>Execution evidence, preserved.</h1><p>Inspect a completed synthetic heartbeat run and separately reconstructed governance graph.</p></header>
<aside><strong>SIMULATED · NOT LIVE</strong><br>Recorded and packaged times and workflow identifiers are producer-reported. The package is internally consistent, not an authenticated source, Bitcoin settlement attestation, or proof of current availability.</aside>
<div class="cards"><article><span>Logical ticks</span><strong>{summary["ticks"]}</strong></article><article><span>Model epochs</span><strong>{summary["epochs"]}</strong></article><article><span>Graph vertices</span><strong>{summary["vertices"]}</strong></article><article><span>Graph edges</span><strong>{summary["edges"]}</strong></article></div>
<section class="panel"><h2>Inspect this snapshot</h2><p><a href="governed-graph.json" download>Download governed graph</a> · <a href="observatory.json" download>Download heartbeat evidence</a> · <a href="manifest.json" download>Download manifest</a></p><p><a href="index.html">Open the offline graph explorer</a> and select either downloaded JSON bundle. For complete semantic replay, use the repository Python verifiers.</p></section>
<section class="panel"><h2>Reported provenance</h2><dl>
<dt>Snapshot identifier</dt><dd>{sid}</dd><dt>Recorded UTC</dt><dd>{summary["recorded_at_utc"]}</dd><dt>Packaged UTC</dt><dd>{summary["packaged_at_utc"]}</dd>
<dt>Evidence checkout commit</dt><dd>{source["checkout_sha"]}</dd><dt>Workflow run / attempt</dt><dd>{source["run_id"]} / {source["run_attempt"]}</dd>
<dt>Graph payload digest</dt><dd>{summary["graph_digest"]}</dd><dt>Heartbeat payload digest</dt><dd>{summary["heartbeat_digest"]}</dd></dl></section>
<footer>Read-only research evidence. No login, keys, RPC, or transaction submission.</footer></main></body></html>
''').encode("utf-8")


def build_files(heartbeat_raw, graph_raw, source, packaged_at):
    summary = evidence(heartbeat_raw, graph_raw, source, packaged_at)
    viewer = {name:regular_bytes(VIEWER / name) for name in VIEWER_FILES}
    sid = snapshot_id(source,summary,viewer)
    files = {"observatory.json":heartbeat_raw,"governed-graph.json":graph_raw,
             "snapshot.html":landing(source,summary,sid),**viewer}
    payload = {"schema":SCHEMA,"snapshot_id":sid,"source":source,"summary":summary,
               "boundary":BOUNDARY,"files":{name:{"sha256":digest(raw),"bytes":len(raw)} for name,raw in files.items()}}
    manifest = {"payload":payload,"integrity_sha256":digest(canonical(payload))}
    return files | {"manifest.json":canonical(manifest)+b"\n"}, manifest


def verify_package(directory, expected_source=None):
    directory=Path(directory)
    need(directory.is_dir() and not directory.is_symlink(), "Expected regular package directory")
    need({p.name for p in directory.iterdir()} == FILES | {"manifest.json"}, "Package file allowlist mismatch")
    raw={name:regular_bytes(directory/name) for name in FILES | {"manifest.json"}}
    manifest=canonical_bundle(raw["manifest.json"])
    payload=manifest["payload"]
    source=coordinates(payload["source"]["checkout_sha"],payload["source"]["run_id"],payload["source"]["run_attempt"])
    if expected_source is not None:
        need(source==expected_source,"Package coordinates mismatch")
    rebuilt, expected=build_files(raw["observatory.json"],raw["governed-graph.json"],source,payload["summary"]["packaged_at_utc"])
    need(raw==rebuilt,"Package bytes, manifest, or trusted viewer assets differ from reconstruction")
    return expected


def build_package(heartbeat, graph, directory, source, packaged_at):
    directory=Path(directory)
    need(not directory.exists() and not directory.is_symlink(),"Output already exists; snapshots are not overwritten")
    files, manifest=build_files(regular_bytes(heartbeat),regular_bytes(graph),source,packaged_at)
    # Validate the whole allowlisted staging directory before moving it into place.
    temp=Path(tempfile.mkdtemp(prefix=".observatory-",dir=directory.parent))
    try:
        for name,raw in files.items():
            (temp/name).write_bytes(raw)
        verify_package(temp,source)
        need(not directory.exists() and not directory.is_symlink(),"Output already exists")
        temp.rename(directory)
    finally:
        if temp.exists():
            rmtree(temp)
    return manifest


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest="command",required=True)
    create=commands.add_parser("build")
    for opt in ("heartbeat","graph","out","source-commit","run-id","run-attempt","packaged-at"):
        create.add_argument("--"+opt,required=True)
    check=commands.add_parser("verify")
    check.add_argument("--directory",required=True)
    for opt in ("source-commit","run-id","run-attempt"):
        check.add_argument("--"+opt)
    args=parser.parse_args()
    try:
        vals=(args.source_commit,args.run_id,args.run_attempt)
        need(all(v is not None for v in vals) or all(v is None for v in vals),"Provide all expected coordinates or none")
        source=coordinates(*vals) if vals[0] is not None else None
        if args.command=="build":
            manifest=build_package(args.heartbeat,args.graph,args.out,source,args.packaged_at)
        else:
            manifest=verify_package(args.directory,source)
        print(json.dumps({"snapshot_id":manifest["payload"]["snapshot_id"],"integrity_sha256":manifest["integrity_sha256"],
                          "files":len(manifest["payload"]["files"]),"boundary":manifest["payload"]["boundary"]},sort_keys=True))
        return 0
    except (ValueError,KeyError,TypeError,AttributeError,IndexError,OverflowError,OSError,RecursionError) as exc:
        print(f"Publication rejected: {exc}",file=sys.stderr);return 1


if __name__=="__main__":
    sys.exit(main())
