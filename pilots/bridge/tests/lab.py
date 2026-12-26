"""Disposable v48 two-peer qualification. Only public evidence leaves the lab."""
from contextlib import contextmanager
from pathlib import Path
import secrets
import socket
import threading

import pytest

from pilots.interchange import exporter, transport
from pilots.network import components as op, custodian, custodian_transport as rpc, handoff
from pilots.network.tests.test_custodian_transport_48e import (
    _client_cfg, _make_custodian_pki, _start_server_cfg, _stop_server,
)
from pilots.network.tests.test_custody_48d import CustodyLab, _run_op
from pilots.bridge import contract as b, evidence
from pilots.bridge.boundary import Boundary
from pilots.bridge.native import compact, sha


@contextmanager
def listeners(root, source, lab):
    """Same real loopback mTLS and RPC/2 route as 48F, exclusively A."""
    material = source["edge_pki"]["a"]
    edge = transport.ExchangeServer(transport.ExchangeConfig(
        enabled=True, host="127.0.0.1", port=0, outbox_dir=source["dirs"]["server_a"] / "outbox",
        server_cert=material["server_cert"], server_key=material["server_key"],
        client_ca=material["client_ca"], bearer_token_file=material["bearer_token_file"],
        allowed_client_spki_sha256=(material["client_spki_sha256"],)))
    thread = threading.Thread(target=edge.serve_forever, daemon=True)
    pki = _make_custodian_pki(root)
    lease = root / "lease"
    lease.mkdir(mode=0o700)
    server, worker, endpoint = _start_server_cfg(lab.c_dir, pki, lab.run_id, listener_state_dir=lease)

    def client(role):
        config = _client_cfg(pki, endpoint, role, lab.pin.custodian_pub_hex)
        return rpc.RemoteCustodianClient(config, lab.pin, state_dir=root / role, create_state=True)

    connect = socket.create_connection
    requests = []

    def route(addr, **options):
        assert addr == op._check_private_endpoint(material["endpoint"])
        requests.append(addr)
        return connect(edge.server_address, **options)

    thread.start()
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(socket, "create_connection", route)
            yield client("witness_a"), client("relying")
            assert len(requests) == 2
    finally:
        _stop_server(server, worker)
        edge.shutdown()
        edge.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


def qualify(root: Path, source, binaries):
    dirs = source["dirs"]
    for role in ("producer_a", "witness_a", "server_a"):
        op.set_enabled(dirs[role], enabled=True, expected_generation=1, reason="disposable bridge")
    lab = CustodyLab(root / "custody", source, start_gen_witness=True)
    enrollment = compact(lab.pin.to_dict())
    trust_a, trust_b = ((lab.w / "trust" / (pid + ".cbor")).read_bytes() for pid in ("a", "b"))
    challenge = secrets.token_hex(32)
    boundary = Boundary(enrollment, trust_a, trust_b, challenge, binaries)
    op.atomic_write_new_mode(root / "opening", compact(boundary.scope))
    producer = dirs["producer_a"]
    trust_sha = lab.pin.trust_sha256s["a"]

    def execute(index, digest):
        module, data = b.CALLS[index]
        bundle = root / f"event-{index + 1}.cbor"
        _run_op(source["bins"], producer, trust_sha, digest[:32], data, module, bundle)
        return bundle

    first = execute(0, boundary.open_digest)
    clock, close = boundary.rollover(first.read_bytes())
    op.atomic_write_new_mode(root / "close", close.encode())
    final = execute(1, close)
    hand, response = root / "handoff", root / "response"
    prepared = handoff.prepare_handoff(producer, bundle_path=final, out_dir=hand)
    selected = boundary.select((hand / "bundle.cbor").read_bytes(), close)
    assert selected == b.selection(close, prepared["checkpoint_digest"])
    op.atomic_write_new_mode(root / "selection", selected.encode())
    package = root / "package.cbor"
    with listeners(root, source, lab) as (signer, relying):
        handoff.sign_handoff(dirs["witness_a"], handoff_dir=hand, out_dir=response,
                             custodian=signer, custodian_pin=lab.pin)
        verified = handoff.verify_handoff_response(
            producer, handoff_dir=hand, response_dir=response, expected_witness_key=lab.pin.witness_keys["a"])
        assert verified["response_valid"] and not verified["local_execution_authorized"]
        for path in (package, root / "second-export.cbor"):
            exporter.export_package(trust_path=producer / "roles/trust.cbor", trust_sha256=trust_sha,
                                    out_path=path, bundle_path=hand / "bundle.cbor",
                                    witness_path=response / "witness.sig", witness_key_hex=lab.pin.witness_keys["a"])
        assert package.read_bytes() == (root / "second-export.cbor").read_bytes()
        transport.stage_package(outbox_dir=dirs["server_a"] / "outbox", package_path=package)
        with pytest.raises(op.OperatorError, match="ERR_SYNC_AUTHORIZATION"):
            lab.open(client=relying, create=True, authorize=False)
        run = lab.open(client=relying, create=True)
        prior_b = relying.retained_head("b")
        result = run.step("a")
        assert result["status"] == "new" and result["local_execution_authorized"] is False, result
        assert lab.row("b")["count"] == 0 and prior_b == relying.retained_head("b")
        seq, digest = relying.retained_head("a")
        assert lab.row("a")["checkpoint_digest"] == prepared["checkpoint_digest"]
    approval = compact(dict(version="ailee-bridge-approval/1", challenge=challenge,
                            enrollment_sha256=sha(enrollment), selection=selected, head_seq=seq, head_digest=digest))
    pins = evidence.Pins(enrollment, trust_a, trust_b, approval, sha(approval))
    anchor = lab.pin.initial_receipts["a"]
    proof = lab.custodian.fresh_read_extended(run_id=lab.run_id, peer_id="a", challenge=secrets.token_hex(32),
                                             from_seq=1, from_record_digest=anchor["record_digest"])
    chain = compact([anchor, *proof["extension_receipts"]])
    sources = evidence.Sources(clock, package.read_bytes(), chain)
    return sources, pins, lab
