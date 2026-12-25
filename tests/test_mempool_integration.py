"""Signed Python API to C++ node integration on loopback with synthetic keys."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import pytest
import requests

from test_transactions import _signed_payload, address, ORDER


def _loopback_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_for_json(url, process, logfile, predicate=lambda _: True):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and process.poll() is None:
        try:
            response = requests.get(url, timeout=0.5)
            if response.ok and predicate(response.json()):
                return response.json()
        except requests.ConnectionError:
            pass
        time.sleep(0.05)
    pytest.fail(f"Timed out waiting for {url}\n{logfile.read_text()}")


@pytest.mark.integration
def test_signed_transaction_through_api_and_block_producer(tmp_path, auth_headers):
    root = Path(__file__).resolve().parents[1]
    node = (root / "build" / "ailee_node").resolve()
    if not node.is_file():
        pytest.skip("Build ailee_node before running the integration test")

    node_port, api_port = _loopback_port(), _loopback_port()
    node_url = f"http://127.0.0.1:{node_port}"
    api_url = f"http://127.0.0.1:{api_port}"
    test_key = auth_headers["Authorization"].split(" ", 1)[1]
    isolated_env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "AILEE_NETWORK": "bitcoin-regtest",
        "AILEE_ENV": "testnet",
        "AILEE_NETFLOW_ENABLE": "0",
        "AILEE_ORCHESTRATION_ENABLE": "0",
        "AILEE_BITCOIN_ZMQ_ENDPOINT": "tcp://127.0.0.1:1",
        "AILEE_WEB_SERVER_HOST": "127.0.0.1",
        "AILEE_WEB_SERVER_PORT": str(node_port),
        "AILEE_LOG_PATH": str(tmp_path / "node.log"),
        "AILEE_NODE_URL": node_url,
        "AILEE_DB_PATH": str(tmp_path / "api.sqlite3"),
        "AILEE_AUDIT_LOG_PATH": str(tmp_path / "audit.jsonl"),
        "AILEE_API_KEY": test_key,
        "PYTHONPATH": str(root),
        "NO_PROXY": "127.0.0.1",
    }
    node_log, api_log = tmp_path / "node.stdout", tmp_path / "api.stdout"
    commands = [
        ([str(node)], node_log),
        ([sys.executable, "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1",
          "--port", str(api_port)], api_log),
    ]
    processes = []
    try:
        for command, log in commands:
            with log.open("w") as output:
                processes.append(subprocess.Popen(
                    command, cwd=tmp_path, env=isolated_env, stdout=output, stderr=subprocess.STDOUT,
                ))
        state_url = f"{node_url}/api/l2/state"
        before = _wait_for_json(state_url, processes[0], node_log)["total_transactions"]
        node_status = _wait_for_json(f"{node_url}/api/status", processes[0], node_log)
        assert node_status["version"] == "45.0.0"
        fallback_info = _wait_for_json(f"{node_url}/", processes[0], node_log)
        assert fallback_info["version"] == "45.0.0"
        api_info = _wait_for_json(f"{api_url}/openapi.json", processes[1], api_log)["info"]
        assert api_info["version"] == "45.0.0"

        payload, digest = _signed_payload("sender", "recipient", 1000, "memo 🚀\u0000")
        node_submit = f"{node_url}/api/transactions/submit"
        api_submit = f"{api_url}/transactions/submit"
        high_s = ORDER - int(payload["signature"][64:], 16)
        for invalid in (
            {**payload, "from_address": address("other")},
            {**payload, "amount": 1000.0},
            {**payload, "amount": 1001},
            {**payload, "timestamp_ms": payload["timestamp_ms"] + 1},
            {**payload, "tx_hash": digest},
            {**payload, "signature": payload["signature"][:64] + f"{high_s:064x}"},
            _signed_payload("sender", "recipient", 1000, ts_offset_ms=-301_000)[0],
        ):
            assert requests.post(node_submit, json=invalid, timeout=3).status_code == 400

        duplicate_json = json.dumps(payload)[:-1] + ',"amount":1000}'
        assert requests.post(node_submit, data=duplicate_json, timeout=3).status_code == 400
        response = requests.post(api_submit, json=payload, headers=auth_headers, timeout=3)
        assert response.status_code == 200, response.text
        assert response.json()["tx_hash"] == digest
        assert requests.post(node_submit, json=payload, timeout=3).status_code == 409
        _wait_for_json(state_url, processes[0], node_log,
                       lambda state: state["total_transactions"] == before + 1)
        assert requests.post(node_submit, json=payload, timeout=3).status_code == 409
        assert requests.post(api_submit, json=payload, headers=auth_headers, timeout=3).status_code == 409
        lookup = requests.get(f"{api_url}/transactions/hash/{digest}", timeout=3)
        assert lookup.ok and lookup.json()["data"] == payload["data"]
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
