#!/usr/bin/env python3
"""H.6 static, host-neutral site preparation. Never deploys or changes DNS."""
from __future__ import annotations
import argparse
from pathlib import Path
import shutil
import tempfile
import sys
import json

try:
    from . import observatory_publication as publication
    from . import observatory_qualification as qualification
except ImportError:
    import observatory_publication as publication
    import observatory_qualification as qualification

ROOT=Path(__file__).resolve().parents[1]
PUBLIC=ROOT/"web"/"observatory_public"
EVIDENCE=publication.FILES|{"manifest.json"}
PUBLIC_FILES={"public-loader.js","public.css"}
BOUNDARY={"live_network":False,"producer_authenticated":False,
          "on_chain_settled":False,"authority_independently_verified":False}

def require(ok,msg):
    if not ok:raise ValueError(msg)

def page(raw):
    html=raw.decode("utf-8")
    replacements={
      "connect-src 'none'":"connect-src 'self'",
      'href="observatory.css"':'href="evidence/observatory.css"><link rel="stylesheet" href="public.css"',
      'src="observatory.js"':'src="evidence/observatory.js"',
      '</head>':'  <script defer src="public-loader.js"></script>\n</head>',
      'AILEE · PHASE 39H / READ-ONLY RESEARCH':'AILEE · NETWORK OBSERVATORY / RESEARCH SNAPSHOT',
      '<label class="upload">Open a heartbeat or governed graph bundle <input id="file" type="file" accept=".json,application/json"></label>':
      '''<label hidden><input id="file" type="file" accept=".json,application/json"></label>
      <section class="public-intro"><h2>Beyond the Blockchain Clock</h2>
      <p>See what a completed, governed distributed computation reveals: its execution graph, evidence commitments, and the limits of its authority.</p>
      <p class="public-state" id="public-state" role="status">No verified snapshot loaded.</p>
      <div id="public-meta" class="public-meta" hidden>
      <div><span>Recorded UTC (reported)</span><strong id="public-recorded"></strong></div>
      <div><span>Reported freshness</span><strong id="public-age"></strong></div>
      <div><span>Workflow run / attempt (reported)</span><strong id="public-run"></strong></div>
      <div><span>Adversarial qualification</span><strong id="public-tests"></strong></div>
      <div><span>Snapshot identity</span><strong id="public-snapshot"></strong></div>
      </div>
      <div class="public-links"><a href="evidence/governed-graph.json" download>Graph JSON</a>
      <a href="evidence/manifest.json" download>Evidence manifest</a><a href="qualification.json" download>Scientific qualification</a>
      <a href="site-manifest.json" download>Site manifest</a><a href="evidence/index.html">Offline viewer</a>
      <a href="https://github.com/dfeen87/AILEE-Runtime-Protocol" rel="noopener noreferrer">Research repository</a></div>
      <p>Only fixed static files from this website are retrieved. The underlying evidence is synthetic; published digests are not proof of producer identity or live Bitcoin settlement.</p></section>''',
      'No evidence loaded. Select a locally generated or CI-produced bundle.':'Waiting for a verified static snapshot.',
      'Offline snapshot viewer. No data is transmitted. Never enter keys or financial credentials.':'Read-only research observatory. No login, wallet, transaction submission, or live node connection. Server access logs may record ordinary page requests.'
    }
    for a,b in replacements.items():
        require(html.count(a)==1,"Unexpected trusted viewer template: "+a[:45])
        html=html.replace(a,b,1)
    # Stronger referrer minimization for outbound repository link.
    html=html.replace('<meta name="viewport"', '<meta name="referrer" content="no-referrer">\n  <meta name="viewport"',1)
    return html.encode("utf-8")

def files(package,report,regtest,context,preview=False):
    package=Path(package);manifest=publication.verify_package(package)
    raw=qualification.read(report,200_000);q=qualification.decode(raw)
    require(raw==qualification.wire(q)+b"\n","Qualification report is not canonical")
    # The H.5 report is not trusted merely because it claims success. Re-run
    # the target, separate reference and actual mutation campaign; reconcile
    # the actual JUnit bytes and CI context before making a site candidate.
    rebuilt=qualification.qualify(package,regtest,context,not preview)
    require(raw==qualification.wire(rebuilt)+b"\n","Qualification report differs from independent reconstruction")
    same=q["regtest"]["declared_same_workflow_context_checked"]
    require(same is not preview,"Preview/context mode mismatch")
    out={"evidence/"+n:publication.regular_bytes(package/n) for n in EVIDENCE}
    out.update({"index.html":page(out["evidence/index.html"]),"qualification.json":raw})
    out.update({n:publication.regular_bytes(PUBLIC/n) for n in PUBLIC_FILES})
    p={"schema":"ailee-observatory-site-v1","mode":"RETROSPECTIVE_PREVIEW_ONLY" if preview else "QUALIFIED_STATIC_CANDIDATE",
       "same_workflow_context_checked":same,"boundary":BOUNDARY,"snapshot_id":manifest["payload"]["snapshot_id"],
       "snapshot_digest":manifest["integrity_sha256"],
       "files":{n:{"bytes":len(v),"sha256":publication.digest(v)} for n,v in out.items()}}
    m={"payload":p,"integrity_sha256":publication.digest(publication.canonical(p))}
    out["site-manifest.json"]=publication.canonical(m)+b"\n"
    return out,m

def verify(directory,expected):
    directory=Path(directory);require(directory.is_dir() and not directory.is_symlink(),"Expected regular site directory")
    entries=set()
    for p in directory.rglob("*"):
        name=p.relative_to(directory).as_posix()
        require(not p.is_symlink(),"Unexpected symbolic link")
        if p.is_dir():require(name=="evidence","Unexpected site directory")
        else:entries.add(name)
    require(entries==set(expected),"Site inventory mismatch")
    for name,raw in expected.items():require(publication.regular_bytes(directory/name)==raw,"Site file mismatch: "+name)

def build(package,report,regtest,context,directory,preview=False):
    directory=Path(directory);require(not directory.exists() and not directory.is_symlink(),"Site destination exists")
    out,m=files(package,report,regtest,context,preview)
    temp=Path(tempfile.mkdtemp(prefix=".observatory-site-",dir=directory.parent))
    try:
        (temp/"evidence").mkdir()
        for n,v in out.items():(temp/n).write_bytes(v)
        verify(temp,out)
        require(not directory.exists() and not directory.is_symlink(),"Site destination exists")
        temp.rename(directory)
    finally:
        if temp.exists():shutil.rmtree(temp)
    return m

def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="cmd",required=True)
    for cmd in ("build","verify"):
        p=sub.add_parser(cmd)
        for opt in ("package","qualification","regtest-report","directory"):p.add_argument("--"+opt,required=True)
        p.add_argument("--regtest-context");p.add_argument("--preview",action="store_true")
    a=parser.parse_args()
    try:
        if a.cmd=="build":m=build(a.package,a.qualification,a.regtest_report,a.regtest_context,a.directory,a.preview)
        else:
            out,m=files(a.package,a.qualification,a.regtest_report,a.regtest_context,a.preview);verify(a.directory,out)
        print(json.dumps({"mode":m["payload"]["mode"],"snapshot_id":m["payload"]["snapshot_id"],
              "site_integrity_sha256":m["integrity_sha256"],"content_files":len(m["payload"]["files"])},sort_keys=True))
        return 0
    except (ValueError,KeyError,TypeError,AttributeError,IndexError,OverflowError,OSError,RecursionError) as exc:
        print("Site preparation rejected: "+str(exc),file=sys.stderr);return 1

if __name__=="__main__":sys.exit(main())
