"""Run from the root of the trusted repository. No remote comparisons."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import sys

root = Path.cwd().resolve()
sys.path[:0] = [str(root), str(root/"tests")]
from test_observatory_site import SiteTests as fixture
from scripts import observatory_site as site

fixture.setUpClass()
try:
    sandbox = fixture.root / "detached"
    site.build(fixture.pkg, fixture.q, fixture.reg, fixture.ctx, sandbox)
    expected, manifest = site.files(fixture.pkg, fixture.q, fixture.reg, fixture.ctx)
    site.verify(sandbox, expected)
    if len(expected) != 12 or any(manifest["payload"]["boundary"].values()):
        raise RuntimeError("unexpected site boundary")
    env = dict(PATH=os.environ["PATH"], AILEE_OBSERVATORY_SITE_DIR=str(sandbox),
               HOME=str(fixture.root), TMPDIR=str(fixture.root))
    subprocess.run(["node", "--test", "tests/test_observatory_public_loader.cjs",
                    "tests/test_observatory_v50.cjs", "tests/test_observatory_viewer.cjs"],
                   env=env, timeout=60, check=True, stdout=sys.stderr)
    # A separately pinned continuity report must never be imported as a v50 snapshot.
    js = r"""
    const {verifySnapshot}=require("./web/observatory_v50/continuity.js");
    const {createHash}=require("node:crypto");
    const text=require("node:fs").readFileSync(0,"utf8");
    const pin=createHash("sha256").update(text).digest("hex");
    verifySnapshot(text,pin).then(()=>{process.exitCode=1},e=>{
        if (!e.message.includes("Closed snapshot schema")) throw e;
    });
    """
    exercise = json.loads(Path(sys.argv[1]).read_bytes())
    payload = json.dumps(exercise["views"]["comparison"], sort_keys=True, separators=(",", ":")).encode()
    subprocess.run(["node", "-e", js], env=env, timeout=15, check=True, input=payload)
    # Detached outputs stay outside the inventory. An extra file fails the same gate.
    extra = sandbox / "observation.json"
    with extra.open("xb") as f:
        f.write(payload)
    try:
        site.verify(sandbox, expected)
    except ValueError as error:
        if "inventory mismatch" not in str(error):
            raise
    else:
        raise RuntimeError("unexpected site file accepted")
    extra.unlink()
    site.verify(sandbox, expected)
    print(json.dumps(dict(fixture_only=True, site_files=len(expected),
                          manifest_sha256=hashlib.sha256(expected["site-manifest.json"]).hexdigest(),
                          v50_rejected_projection=True, extra_file_refused=True,
                          original_inventory_restored=True, deployment=False), indent=2, sort_keys=True))
finally:
    fixture.tearDownClass()
