"""Real two-edge disposable lab. Only public evidence is retained."""
from contextlib import contextmanager, ExitStack
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading

import pytest

from pilots.bridge import boundary, contract as b, evidence, pair, single_add, settlement as s
from pilots.bridge.native import compact, sha
from pilots.bridge.tests import regtest
from pilots.interchange import exporter, transport
from pilots.network import components as op, custodian_transport as rpc, handoff
from pilots.network.tests.test_operators_48b import full_lab, edge_pki
from pilots.network.tests.test_custody_48d import CustodyLab, _run_op
from pilots.network.tests.test_custodian_transport_48e import (
    _client_cfg, _make_custodian_pki, _start_server_cfg, _stop_server,
)


def put(path, data):
    op.atomic_write_new_mode(path, data, 0o400)


@contextmanager
def listeners(root, lab):
    # Same enrolled-route substitution as test_network_48f_smoke. TLS, RPC/2,
    # bearer when configured, handoff, one-shot guards and custody are real.
    connect = socket.create_connection
    routes, requests = {}, []

    def route(address, **kwargs):
        pid, endpoint = routes[address]
        assert endpoint[0] == "127.0.0.1"
        requests.append(pid)
        return connect(endpoint, **kwargs)

    with ExitStack() as stack:
        for pid in pair.PEERS:
            m = lab.source["edge_pki"][pid]
            edge = transport.ExchangeServer(transport.ExchangeConfig(
                enabled=True, host="127.0.0.1", port=0,
                outbox_dir=lab.source["dirs"]["server_" + pid] / "outbox",
                server_cert=m["server_cert"], server_key=m["server_key"], client_ca=m["client_ca"],
                bearer_token_file=m.get("bearer_token_file"),
                allowed_client_spki_sha256=(m["client_spki_sha256"],)))
            thread = threading.Thread(target=edge.serve_forever, daemon=True)
            routes[op._check_private_endpoint(m["endpoint"])] = pid, edge.server_address
            thread.start()
            stack.callback(thread.join, timeout=5)
            stack.callback(edge.server_close)
            stack.callback(edge.shutdown)
        pki = _make_custodian_pki(root)
        lease = root / "lease"
        lease.mkdir(mode=0o700)
        server, worker, endpoint = _start_server_cfg(lab.c_dir, pki, lab.run_id, listener_state_dir=lease)
        stack.callback(_stop_server, server, worker)
        stack.enter_context(pytest.MonkeyPatch.context()).setattr(socket, "create_connection", route)

        def client(role):
            cfg = _client_cfg(pki, endpoint, role, lab.pin.custodian_pub_hex)
            return rpc.RemoteCustodianClient(cfg, lab.pin, state_dir=root / role, create_state=True)

        yield {pid: client("witness_" + pid) for pid in pair.PEERS}, client("relying")
        assert sorted(requests) == ["a", "a", "b", "b"]


def _produce(root, lab, pid, reader, signer):
    dirs = lab.source["dirs"]
    producer = dirs["producer_" + pid]
    trust = lab.pin.trust_sha256s[pid]
    key = lab.pin.witness_keys[pid]
    jobs = b.CALLS if pid == "a" else single_add.CALLS

    def execute(index, digest):
        module, data = jobs[index]
        path = root / f"event-{index}.cbor"
        _run_op(lab.source["bins"], producer, trust, digest[:32], data, module, path)
        return path

    first = execute(0, reader.open_digest)
    clock, close = reader.rollover(first.read_bytes())
    put(root / "close", close.encode())
    final = execute(1, close)
    hand, response = root / "hand", root / "response"
    handoff.prepare_handoff(producer, bundle_path=final, out_dir=hand)
    selected = reader.select((hand / "bundle.cbor").read_bytes(), close)
    put(root / "selection", selected.encode())
    handoff.sign_handoff(dirs["witness_" + pid], handoff_dir=hand, out_dir=response,
                         custodian=signer, custodian_pin=lab.pin)
    result = handoff.verify_handoff_response(producer, handoff_dir=hand, response_dir=response,
                                             expected_witness_key=key)
    assert result["response_valid"] and not result["local_execution_authorized"]
    package = root / "package.cbor"
    exporter.export_package(trust_path=producer / "roles/trust.cbor", trust_sha256=trust,
                            out_path=package, bundle_path=hand / "bundle.cbor",
                            witness_path=response / "witness.sig", witness_key_hex=key)
    transport.stage_package(outbox_dir=dirs["server_" + pid] / "outbox", package_path=package)
    return clock, package.read_bytes(), selected


def qualify(public, bins, binaries):
    with tempfile.TemporaryDirectory(prefix="pair-roles-") as temp:
        root = Path(temp).resolve()
        source = full_lab.__wrapped__(root, bins, edge_pki.__wrapped__(root))
        for pid in pair.PEERS:
            for role in ("producer_", "witness_", "server_"):
                op.set_enabled(source["dirs"][role + pid], enabled=True, expected_generation=1,
                               reason="disposable paired closure")
        lab = CustodyLab(root / "custody", source, start_gen_witness=True)
        enrollment = compact(lab.pin.to_dict())
        trust = [(lab.w / "trust" / (pid + ".cbor")).read_bytes() for pid in pair.PEERS]
        openings, prepared, approvals = {}, {}, {}
        for pid, adapter in zip(pair.PEERS, (boundary.Boundary, single_add.SingleAdd), strict=True):
            (root / pid).mkdir(mode=0o700)
            reader = adapter(enrollment, *trust, secrets.token_hex(32), binaries)
            put(root / pid / "opening", compact(reader.scope))
            openings[pid] = reader
        assert openings["a"].scope["challenge"] != openings["b"].scope["challenge"]
        for name in ("views", "pair"):
            (public / name).mkdir(mode=0o700)
        with listeners(root, lab) as (signers, relying):
            for pid in pair.PEERS:
                prepared[pid] = _produce(root / pid, lab, pid, openings[pid], signers[pid])
            with pytest.raises(op.OperatorError, match="ERR_SYNC_AUTHORIZATION"):
                lab.open(client=relying, create=True, authorize=False)
            run = lab.open(client=relying, create=True)
            for pid in pair.PEERS:
                result = run.step(pid)
                assert result["status"] == "new" and not result["local_execution_authorized"], result
                assert lab.row(pid)["package"] == sha(prepared[pid][1])
            heads = {pid: relying.retained_head(pid) for pid in pair.PEERS}
        for pid in pair.PEERS:
            clock, package, selected = prepared[pid]
            seq, digest = heads[pid]
            anchor = lab.pin.initial_receipts[pid]
            proof = lab.custodian.fresh_read_extended(run_id=lab.run_id, peer_id=pid,
                        challenge=secrets.token_hex(32), from_seq=1, from_record_digest=anchor["record_digest"])
            chain = compact([anchor, *proof["extension_receipts"]])
            version = "ailee-bridge-approval/1" if pid == "a" else single_add.APPROVAL
            approval = compact(dict(version=version, challenge=openings[pid].scope["challenge"],
                                    enrollment_sha256=sha(enrollment), selection=selected,
                                    head_seq=seq, head_digest=digest))
            approvals[pid] = sha(approval)
            pins = evidence.Pins(enrollment, *trust, approval, approvals[pid])
            folder = public / pid
            for path in (folder, folder / "pins", folder / "store", public / "views" / pid):
                path.mkdir(mode=0o700)
            for name, raw in zip(("enrollment.json", "a.cbor", "b.cbor", "approval.json"),
                                 (enrollment, *trust, approval), strict=True):
                put(folder / "pins" / name, raw)
            publish = evidence.stage if pid == "a" else single_add.publish
            publish(folder / "store", evidence.Sources(clock, package, chain), pins, binaries)
        return approvals


def cli(root, approvals, action, selection=None, pin=None, *, fail=False):
    reader = regtest.reader()
    args = regtest.reader_args(reader)
    args[1], args[3] = str(root), approvals["a"]
    cmd = [sys.executable, "-B", "-m", "pilots.bridge.pair", action, *args,
           "--b-approval-sha256", approvals["b"]]
    if selection:
        cmd.extend(["--selection", str(selection), "--selection-sha256", pin])
    ret = subprocess.run(cmd, capture_output=True, timeout=90)
    if fail:
        assert ret.returncode == 1 and not ret.stdout and not json.loads(ret.stderr)["operational_authority"]
        return
    assert ret.returncode == 0 and not ret.stderr, ret.stderr
    result = json.loads(ret.stdout)
    assert all(result[k] is False for k in regtest.inc.NONCLAIMS)
    return result


class Observation:
    def __init__(self, root, approvals, pair_report):
        self.root, self.approvals, self.report = root, approvals, pair_report
        self.heads = dict.fromkeys(pair.PEERS, s.START)
        self.n = 0
        self.readers = pair.readers(root, approvals, regtest.reader().binaries, 3)

    def record(self, core, anchors):
        from .test_settlement import _observe
        active = _observe(core)
        self.n += 1
        selection = dict(version=pair.SELECTION, network="regtest", pair_digest=self.report["pair_digest"],
                         minimum_confirmations=3, tip=active["tip"], tip_sha256=active["tip_sha256"])
        pending = {}
        for pid, reader in zip(pair.PEERS, self.readers, strict=True):
            digest, stage = reader.verify_bridge()
            assert digest == self.report["commitments"][pid]
            raw = regtest.export(core, digest, *anchors[pid]) if pid in anchors else None
            obs = compact(dict(version=s.OBSERVATION, network="regtest", commitment=digest,
                               stage_sha256=stage, minimum_confirmations=3, generation=self.n,
                               previous=self.heads[pid], attachment_sha256=sha(raw) if raw else None, **active))
            selection[pid] = sha(obs)
            pending[pid] = reader, obs, raw
        data = compact(selection)
        pin = sha(data)
        path = self.root / f"{self.n:02}.selection"
        put(path, data)
        put(self.root / f"{self.n:02}.pin", pin.encode())
        for pid, (reader, obs, raw) in pending.items():
            view = s.reconcile(reader, self.root / "views" / pid, selection[pid], obs, raw)
            self.heads[pid] = view["selection_sha256"]
        result = cli(self.root, self.approvals, "status", path, pin)
        put(self.root / f"{self.n:02}.result", compact(result))
        return result
