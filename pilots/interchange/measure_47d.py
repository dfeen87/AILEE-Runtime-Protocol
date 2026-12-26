"""Bounded local Phase 47D transfer and replay measurements (not production throughput)."""

from __future__ import annotations

import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from pilots.interchange.tests.test_transport import _make_tls_domain, _start_serve_proc, _stop_proc
from pilots.interchange.transport import fetch_https_package, stage_package


def _stats(samples: list[float]) -> dict[str, float]:
    return {
        "n": len(samples),
        "min_ms": round(min(samples), 3),
        "median_ms": round(statistics.median(samples), 3),
        "max_ms": round(max(samples), 3),
    }


def _run_cli(*args: str, env: dict[str, str]) -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "pilots.interchange", *args],
        capture_output=True,
        timeout=30,
        check=True,
        env=env,
    )
    return json.loads(proc.stdout.decode("utf-8"))


def main() -> None:
    if not __debug__:
        raise RuntimeError("run without Python -O")
    verifier = Path(os.environ["AILEE_VERIFY_BIN"]).resolve()
    assert verifier.is_file(), f"missing verifier binary: {verifier}"
    repo_root = Path(__file__).resolve().parents[2]
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join((str(repo_root), str(repo_root / "sdk/ailee-interop"))),
        "AILEE_VERIFY_BIN": str(verifier),
    }

    with tempfile.TemporaryDirectory(prefix="ailee-47d-measure-") as tmp_name:
        root = Path(tmp_name)
        op_a = root / "op-a"
        op_b = root / "op-b"
        hid_a, hid_b = "aa" * 16, "bb" * 16
        info_a = _run_cli("operator-provision", "--directory", str(op_a), "--history-id", hid_a, env=env)
        _run_cli("operator-provision", "--directory", str(op_b), "--history-id", hid_b, env=env)
        pin_a, wit_a = info_a["trust_sha256"], info_a["witness_key"]
        _run_cli(
            "pin-peer", "--directory", str(op_b / "peer_store"), "--trust", str(op_a / "roles/trust.cbor"),
            "--trust-sha256", pin_a, "--witness-key", wit_a, "--require-witness", env=env,
        )

        package_sizes: dict[str, int] = {}
        last_bundle = None
        last_wit = None
        for idx in range(1, 17):
            mod = "add" if idx % 2 == 1 else "mul"
            b_path = op_a / f"b{idx}.cbor"
            w_path = op_a / f"w{idx}.sig"
            _run_cli(
                "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
                "--nonce", f"{idx:032x}", "--input-hex", f"{idx:08x}03000000", "--module", mod,
                "--bundle-out", str(b_path), "--witness-out", str(w_path), env=env,
            )
            last_bundle, last_wit = b_path, w_path
            if idx in (1, 2, 16):
                p_out = op_a / f"pkg_{idx}.cbor"
                meta = _run_cli(
                    "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
                    "--state", str(op_a / "local_state.db"), "--witness", str(w_path),
                    "--witness-key", wit_a, "--out", str(p_out), env=env,
                )
                package_sizes[f"{idx}_events_witnessed_bytes"] = meta["package_bytes"]

        # Export latency (5 samples of 16-event witnessed history)
        export_ms: list[float] = []
        pkg16_sha = ""
        for i in range(5):
            out = op_a / f"exp16_{i}.cbor"
            t0 = time.perf_counter()
            meta = _run_cli(
                "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
                "--state", str(op_a / "local_state.db"), "--witness", str(last_wit),
                "--witness-key", wit_a, "--out", str(out), env=env,
            )
            export_ms.append((time.perf_counter() - t0) * 1000.0)
            pkg16_sha = meta["package_sha256"]
        stage_package(outbox_dir=op_a / "outbox", package_path=op_a / "exp16_0.cbor")

        # TLS 1.3 mTLS + SPKI + bearer HTTPS fetch latency (5 samples of 16-event max package)
        tls_a = _make_tls_domain(root / "tls-a", "m-a")
        tls_b = _make_tls_domain(root / "tls-b", "m-b")
        proc, port = _start_serve_proc(op_a / "outbox", tls_a, tls_b.ca_cert, tls_b.client_spki, tls_a.bearer_file)
        fetch_ms: list[float] = []
        try:
            for i in range(5):
                dst = op_b / f"got16_{i}.cbor"
                t0 = time.perf_counter()
                fetch_https_package(
                    endpoint=f"https://127.0.0.1:{port}", package_sha256=pkg16_sha, out_path=dst,
                    ca_cert=tls_a.ca_cert, server_spki_sha256=tls_a.server_spki,
                    client_cert=tls_b.client_cert, client_key=tls_b.client_key,
                    bearer_token_file=tls_a.bearer_file,
                )
                fetch_ms.append((time.perf_counter() - t0) * 1000.0)
        finally:
            _stop_proc(proc)

        # Offline import (1 initial + 5 duplicate re-auth/replay calls)
        t0 = time.perf_counter()
        _run_cli(
            "import", "--directory", str(op_b / "peer_store"), "--package", str(op_b / "got16_0.cbor"),
            "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env,
        )
        import_initial_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        import_dup_ms: list[float] = []
        for _ in range(5):
            t0 = time.perf_counter()
            _run_cli(
                "import", "--directory", str(op_b / "peer_store"), "--package", str(op_b / "got16_0.cbor"),
                "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env,
            )
            import_dup_ms.append((time.perf_counter() - t0) * 1000.0)

        # Direct standalone ailee-verify 16-event catalog replay latency (5 samples)
        assert last_bundle is not None and last_wit is not None
        replay_ms: list[float] = []
        for _ in range(5):
            t0 = time.perf_counter()
            subprocess.run(
                [
                    str(verifier), "verify-operator-history",
                    "--history-id", hid_a,
                    "--trust", str(op_a / "roles/trust.cbor"),
                    "--trust-sha256", pin_a,
                    "--bundle", str(last_bundle),
                    "--witness", str(last_wit),
                    "--witness-key", wit_a,
                ],
                env={"PATH": ""},
                cwd=root,
                capture_output=True,
                check=True,
                timeout=15,
            )
            replay_ms.append((time.perf_counter() - t0) * 1000.0)

    print(
        json.dumps(
            {
                "scope": "bounded_local_loopback_samples_not_production_throughput",
                "platform": platform.platform(),
                "python": platform.python_version(),
                "package_sizes": package_sizes,
                "export_16_events_cli_ms": _stats(export_ms),
                "https_mtls_fetch_16_events_ms": _stats(fetch_ms),
                "offline_import_16_events_initial_cli_ms": import_initial_ms,
                "offline_import_16_events_duplicate_cli_ms": _stats(import_dup_ms),
                "standalone_ailee_verify_16_events_ms": _stats(replay_ms),
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
