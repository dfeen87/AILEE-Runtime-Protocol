"""Real ARP request-body boundary checks for both fixed operator profiles."""

import pytest

from pilots.execution_history import producer, profile as h
from pilots.execution_history.tests.operator_support import LocalOperator
from pilots.runtime_execution import journal
from pilots.runtime_execution.tests.test_api_e2e import issue, post, server, verify
from pilots.runtime_execution.tests.test_catalog_api_e2e import CatalogOperator, issue as catalog_issue


@pytest.mark.parametrize("catalog", [False, True], ids=["single-add", "catalog"])
def test_chunked_body_cap_before_reservation(tmp_path, catalog):
    folder = tmp_path / "journal"
    folder.mkdir(mode=0o700)
    op = CatalogOperator(folder) if catalog else LocalOperator(folder)
    with server(op, tmp_path, "body-limit") as (_, port):
        # Iterables are sent using HTTP chunked transfer, with no Content-Length.
        # At the cap the invalid CBOR reaches grant validation; one byte over
        # is rejected at the router before dispatch.
        assert post(port, iter([bytes(16384), bytes(16384)]))[0] == 403
        assert post(port, iter([bytes(16384), bytes(16384), b"\x00"]))[0] == 413
        with producer._transaction(op.state) as db:
            loader = journal._load if catalog else producer._load
            _, history, pending = loader(db, op.scope.history_id, op.scope)
        assert history["events"] == [] and pending is None
        signed = catalog_issue(op, "11" * 16) if catalog else issue(op, "11" * 16)
        status, raw = post(port, signed)
        assert status == 200 and len(h.canonical(raw)["events"]) == 1
        assert verify(op, tmp_path, raw, "after-limit.cbor")["replay_verified"] is True
