"""Compare reference and candidate binaries directly on archived, wallet-free inputs."""

import sys, json, subprocess
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from premium import HERE, BIN, sha, parse
from free_protocol import verify_native, collect, native_manifest

base = Path(sys.argv[1]).resolve()
dest = Path(sys.argv[2]).resolve()
dest.mkdir()
vectors = HERE / "native/conformance/v1"
data = parse((vectors / "FIXTURES_MANIFEST.json").read_bytes())
assert len(data["fixtures"]) == 43
for row in data["fixtures"]:
    assert sha((vectors / row["path"]).read_bytes()) == row["sha256"]
out = {}
inputs = parse((HERE / "catalog.json").read_bytes())
baseline = subprocess.check_output([base,"--version"]).decode().strip().split()[-1]
assert baseline in ("2.4.0","2.5.0")
for ver, binary in [(baseline, base), ("2.6.0", BIN)]:
    assert subprocess.check_output([binary, "--version"]).decode().strip() == "ailee-verify " + ver
    f = dest / (ver + ".json")
    subprocess.run([binary, "conformance", "--conformance-dir", vectors, "--output", f], check=True)
    assert parse(f.read_bytes())["passed"] == 43
    summary = {"binary_sha256": sha(binary.read_bytes()), "vectors": sha(f.read_bytes()), "drivers": {}}
    for driver, rec in inputs.items():
        m = rec["manifest"]
        files, n = collect(HERE / "fixtures" / driver, m)
        result = verify_native(dict(manifest=m, bytes=n), files, binary)
        assert n == rec["input_bytes"] and result == rec["native_report_commitment"]
        assert native_manifest(m) == rec["manifest_sha256"]
        summary["drivers"][driver] = result
    out[ver] = summary
assert out[baseline]["vectors"] == out["2.6.0"]["vectors"]
(dest / "crosscheck.json").write_text(json.dumps(out, indent=2) + "\n")
print("PASS 43 identical vector outcomes and 5 native report commitments per binary")
