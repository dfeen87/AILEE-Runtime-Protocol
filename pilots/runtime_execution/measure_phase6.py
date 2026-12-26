"""Bounded loopback observation using qualification helpers, not a production benchmark."""
import contextlib
import os
import platform
import statistics
import tempfile
import time
from pathlib import Path

from pilots.execution_history import profile as h
from pilots.runtime_execution import profile as catalog
from pilots.runtime_execution.tests.test_api_e2e import ROOT, post, server, verify
from pilots.runtime_execution.tests.test_catalog_api_e2e import CatalogOperator, issue


def summary(label, values):
    samples = ", ".join(f"{v:.3f}" for v in values)
    print(f"{label}: n={len(values)} min={min(values):.3f} "
          f"median={statistics.median(values):.3f} max={max(values):.3f} ms")
    print(f"  samples_ms: {samples}")


def main():
    # Qualification helpers use assertions; never run them with optimization.
    if not __debug__:
        raise RuntimeError("run without Python -O")
    binary = Path(os.environ["AILEE_VERIFY_BIN"]).resolve(strict=True)
    if not binary.is_file() or binary.is_relative_to(ROOT):
        raise RuntimeError("AILEE_VERIFY_BIN must be an independently installed CLI")
    new = {"add": [], "multiply": []}
    duplicate = []
    replay = []
    with tempfile.TemporaryDirectory(prefix="ailee-measure-") as temp:
        folder = Path(temp)
        journal = folder / "journal"
        journal.mkdir(mode=0o700)
        op = CatalogOperator(journal)
        with contextlib.ExitStack() as stack:
            servers = [stack.enter_context(server(op, folder, f"measure-{i}")) for i in range(2)]
            if servers[0][0].pid == servers[1][0].pid:
                raise RuntimeError("expected independent server processes")
            ports = [s[1] for s in servers]
            for i in range(16):
                module, label, expected = ((catalog.ADD, "add", bytes.fromhex("2a000000"))
                                           if i % 2 == 0 else
                                           (catalog.MUL, "multiply", bytes.fromhex("a9010000")))
                signed = issue(op, f"{i:032x}", module)
                server_index = (i // 2) % 2
                start = time.perf_counter_ns()
                status, raw = post(ports[server_index], signed)
                elapsed = (time.perf_counter_ns() - start) / 1_000_000
                if status != 200:
                    raise RuntimeError(f"new request {i} returned {status}")
                history = h.canonical(raw)
                events = history["events"]
                if (len(events) != i + 1 or events[-1]["receipt"]["output"] != expected
                        or events[-1]["receipt"]["module_sha256"] != module.digest):
                    raise RuntimeError(f"unexpected receipt {i}")
                new[label].append(elapsed)
                start = time.perf_counter_ns()
                retry_status, retry = post(ports[1 - server_index], signed)
                elapsed = (time.perf_counter_ns() - start) / 1_000_000
                if retry_status != 200 or retry != raw:
                    raise RuntimeError(f"duplicate request {i} did not return identical evidence")
                duplicate.append(elapsed)
            for i in range(5):
                start = time.perf_counter_ns()
                report = verify(op, folder, raw, f"replay-{i}.cbor")
                elapsed = (time.perf_counter_ns() - start) / 1_000_000
                if report.get("replay_verified") is not True:
                    raise RuntimeError("independent replay was not verified")
                replay.append(elapsed)
            node_version = events[-1]["receipt"]["node_version"]
    print(f"Platform: {platform.platform()} Python {platform.python_version()} Node {node_version}")
    print("Loopback; 16 sequential fresh commits, balanced across two servers; setup/signing excluded")
    print("Final 16-event history independently replayed five times; output includes file/CLI startup")
    for label in ("add", "multiply"):
        summary(f"new {label}", new[label])
    summary("duplicate", duplicate)
    summary("Rust replay", replay)
    print("Disposable state and servers cleaned on normal exit")


if __name__ == "__main__":
    main()
