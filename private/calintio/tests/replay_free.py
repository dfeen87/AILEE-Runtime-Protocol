"""Recheck each downloaded receipt in a fresh process without a service home or wallet."""

import sys, json, subprocess, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
root = Path(sys.argv[1]).resolve()
assert __debug__
total = 0
for group in ["desktop", "mobile", "tip-desktop", "tip-mobile"]:
    folder = root / group
    meta = json.loads((folder / "audit.json").read_bytes())
    for result in meta["results"]:
        d = result["driver"]
        cmd = [
            sys.executable,
            "-B",
            HERE / "free_protocol.py",
            folder / (d + ".json"),
            HERE / "fixtures" / d,
            "--request",
            result["request"],
        ]
        for name, value in meta["pins"].items():
            cmd.extend(["--" + name, value])
        with tempfile.TemporaryDirectory() as td:
            r = subprocess.run(
                cmd, env={"PATH": "", "HOME": td}, cwd=td, capture_output=True, check=True, timeout=30
            )
        assert json.loads(r.stdout) == result
        print(group, d, "reproduced", result["report"])
        total += 1
assert total == 14
print("PASS 14 independently replayed verification receipts")
