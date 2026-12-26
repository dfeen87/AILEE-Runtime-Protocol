"""Real mixed catalog API history at its bounded capacity."""

import contextlib

from pilots.execution_history import producer, profile as h
from pilots.runtime_execution import journal, profile as catalog
from pilots.runtime_execution.tests.test_api_e2e import post, server, verify
from pilots.runtime_execution.tests.test_catalog_api_e2e import CatalogOperator, issue


def test_mixed_capacity_and_duplicate_after_restart(tmp_path):
    folder = tmp_path / "journal"
    folder.mkdir(mode=0o700)
    op = CatalogOperator(folder)
    grants = []
    receipts = []
    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(server(op, tmp_path, f"capacity-{i}")) for i in range(2)]
        assert servers[0][0].pid != servers[1][0].pid
        ports = [item[1] for item in servers]
        for i in range(16):
            module = catalog.ADD if i % 2 == 0 else catalog.MUL
            signed = issue(op, f"{i + 1:032x}", module)
            status, raw = post(ports[i % 2], signed)
            assert status == 200
            events = h.canonical(raw)["events"]
            assert len(events) == i + 1 and events[-1]["receipt"]["module_sha256"] == module.digest
            grants.append(signed)
            receipts.append(raw)
        full = receipts[-1]
        assert verify(op, tmp_path, full, "capacity.cbor")["replay_verified"] is True
        extra = issue(op, f"{17:032x}", catalog.ADD)
        assert post(ports[0], extra)[0] == 409
        assert post(ports[1], grants[0]) == (200, receipts[0])
        assert post(ports[0], grants[-1]) == (200, full)
        with producer._transaction(op.state) as db:
            _, history, pending = journal._load(db, op.scope.history_id, op.scope)
        assert len(history["events"]) == 16 and pending is None
    with server(op, tmp_path, "capacity-restart") as (_, port):
        assert post(port, extra)[0] == 409
        assert post(port, grants[0]) == (200, receipts[0])
        assert post(port, grants[-1]) == (200, full)
