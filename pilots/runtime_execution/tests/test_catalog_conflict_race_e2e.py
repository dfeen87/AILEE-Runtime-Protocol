"""Opposite module grants racing for one nonce through two ARP processes."""

import contextlib
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from pilots.execution_history import producer, profile as h
from pilots.runtime_execution import journal, profile as catalog
from pilots.runtime_execution.tests.test_api_e2e import post, server, verify
from pilots.runtime_execution.tests.test_catalog_api_e2e import CatalogOperator, issue


@pytest.mark.parametrize("swap", [False, True])
def test_conflicting_modules_race_and_restart(tmp_path, swap):
    folder = tmp_path / "journal"
    folder.mkdir(mode=0o700)
    op = CatalogOperator(folder)
    modules = [catalog.ADD, catalog.MUL]
    if swap:
        modules.reverse()
    grants = [issue(op, "77" * 16, module, bytes.fromhex("0200000003000000")) for module in modules]
    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(server(op, tmp_path, f"conflict-{i}")) for i in range(2)]
        assert servers[0][0].pid != servers[1][0].pid
        barrier = Barrier(2)
        def send(index):
            barrier.wait(timeout=5)
            return post(servers[index][1], grants[index])
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(send, range(2)))
        assert sorted(status for status, _ in results) == [200, 409]
        winner = next(i for i, (status, _) in enumerate(results) if status == 200)
        loser = 1 - winner
        raw = results[winner][1]
        events = h.canonical(raw)["events"]
        assert len(events) == 1
        assert events[0]["grant"] == h.canonical(grants[winner])
        assert events[0]["receipt"]["module_sha256"] == modules[winner].digest
        assert verify(op, tmp_path, raw, "race.cbor")["replay_verified"] is True
        for _, port in servers:
            assert post(port, grants[winner]) == (200, raw)
            assert post(port, grants[loser])[0] == 409
        with producer._transaction(op.state) as db:
            _, history, pending = journal._load(db, op.scope.history_id, op.scope)
        assert pending is None and h.encode_cbor(history) == raw
    with server(op, tmp_path, "conflict-restart") as (_, port):
        assert post(port, grants[winner]) == (200, raw)
        assert post(port, grants[loser])[0] == 409
