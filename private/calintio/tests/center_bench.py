"""Wall-clock samples for the bundled macOS executable and optional private service."""

import json
import math
import os
import platform
import statistics
import subprocess
import tempfile
import time
from http.client import HTTPConnection
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
CLI = BASE / "ailee-verify"
samples = {}


def elapsed(key, start):
    samples.setdefault(key, []).append(round(1000 * (time.perf_counter() - start), 3))


def measure(root, mode, requests):
    start = time.perf_counter()
    proc = subprocess.Popen(
        [CLI, "window", "--no-open", "--case", root], stdout=subprocess.PIPE, text=True
    )
    try:
        for line in proc.stdout:
            if line.startswith("customer "):
                break
        else:
            raise RuntimeError("Did not start")
        elapsed(mode, start)
        info = json.loads((root / ".control-session").read_bytes())
        for _ in range(requests):
            start = time.perf_counter()
            conn = HTTPConnection("127.0.0.1", info["port"], timeout=5)
            conn.request("GET", "/state", headers={"X-Case": info["token"]})
            r = conn.getresponse()
            assert r.status == 200 and json.loads(r.read())["stage"] == "off"
            conn.close()
            elapsed("http_state", start)
        if requests:
            for _ in range(4):
                start = time.perf_counter()
                subprocess.run(
                    [CLI, "control", "status", "--case", root], capture_output=True, check=True
                )
                elapsed("control_status", start)
            for _ in range(3):
                time.sleep(0.53)
                samples.setdefault("service_rss_KiB", []).append(
                    int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(proc.pid)]))
                )
    finally:
        start = time.perf_counter()
        proc.terminate()
        assert proc.wait(timeout=20) == 0
        elapsed("sigterm_exit", start)


def main():
    assert __debug__
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(20):
            for key, prog in [("bare_version", BASE / "bin/ailee-verify"), ("launcher_version", CLI)]:
                start = time.perf_counter()
                subprocess.run([prog, "--version"], capture_output=True, check=True)
                elapsed(key, start)
        for i in range(5):
            root = Path(tmp) / str(i)
            measure(root, "new_case_links", 20)
            measure(root, "reopen_links", 0)
    summary = {
        k: dict(
            n=len(v),
            median=round(statistics.median(v), 3),
            p95=sorted(v)[math.ceil(0.95 * len(v)) - 1],
            minimum=min(v),
            maximum=max(v),
        )
        for k, v in samples.items()
    }
    print(
        json.dumps(
            dict(
                platform=platform.platform(),
                chip=subprocess.check_output(
                    ["sysctl", "-n", "machdep.cpu.brand_string"], text=True
                ).strip(),
                units="ms except service_rss_KiB, browser excluded",
                summary=summary,
                raw=samples,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
