"""Integrated 48F single-host network smoke; never independent-host qualification.

Real operator, export, stage, mTLS index/package fetch, guarded witness,
RPC/2 custody and native replay/CAS. Only TCP routing to disposable loopback
endpoints is substituted. Poll intervals and rate limits use real monotonic
time so accelerated bursts cannot distort runner-dependent admission. The original
private destination SANs and pinned client/server certificates are checked.
"""
from __future__ import annotations

import json
import socket
import subprocess
import threading
import time

from pilots.interchange import transport
from pilots.network import components as c, custodian_transport as ct, handoff, sync
from pilots.network.tests.test_operators_48b import bins, edge_pki, full_lab
from pilots.network.tests.test_custody_48d import CustodyLab, _run_op
from pilots.network.tests.test_custodian_transport_48e import (
    _client_cfg, _make_custodian_pki, _start_server_cfg, _stop_server,
)


def test_v48_two_history_real_transport_custody_extension_and_restart(full_lab, tmp_path, monkeypatch):
    lab = full_lab
    dirs = lab["dirs"]
    for role in ("producer_a", "producer_b", "witness_a", "witness_b", "server_a", "server_b"):
        c.set_enabled(dirs[role], enabled=True, expected_generation=1, reason="disposable 48F smoke")
    clab = CustodyLab(tmp_path / "smoke-custody", lab, start_gen_witness=True)
    pki_root = tmp_path / "smoke-rpc-pki"
    pki_root.mkdir(mode=0o700)
    pki = _make_custodian_pki(pki_root)
    custody_lease = tmp_path / "smoke-c-lease"
    custody_lease.mkdir(mode=0o700)
    c_srv, c_thread, c_ep = _start_server_cfg(
        clab.c_dir, pki, clab.run_id, listener_state_dir=custody_lease,
    )
    edges = {}
    addresses = {}
    network_calls = []
    records = {}
    original_connect = socket.create_connection

    def route_to_loopback(addr, **kwargs):
        # Only these exact two enrolled private routes may open real sockets.
        assert addr in addresses, f"unexpected network route: {addr}"
        endpoint, peer = addresses[addr]
        network_calls.append(peer)
        assert endpoint[0] == "127.0.0.1"
        return original_connect(endpoint, **kwargs)

    monkeypatch.setattr(socket, "create_connection", route_to_loopback)

    def start_edge(pid):
        material = lab["edge_pki"][pid]
        outbox = dirs["server_" + pid] / "outbox"
        server = transport.ExchangeServer(transport.ExchangeConfig(
            enabled=True, host="127.0.0.1", port=0, outbox_dir=outbox,
            server_cert=material["server_cert"], server_key=material["server_key"],
            client_ca=material["client_ca"], bearer_token_file=material.get("bearer_token_file"),
            allowed_client_spki_sha256=(material["client_spki_sha256"],),
        ))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        addresses[c._check_private_endpoint(material["endpoint"])] = (server.server_address, pid)
        edges[pid] = (server, thread)
        thread.start()

    def stop_edge(pid):
        server, thread = edges.pop(pid)
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()

    def remote(name, endpoint, *, create):
        return ct.RemoteCustodianClient(
            _client_cfg(pki, endpoint, name, clab.pin.custodian_pub_hex),
            clab.pin, state_dir=tmp_path / ("smoke-pin-" + name), create_state=create,
        )

    def run_open(client, *, create):
        return sync.open_run(
            clab.w, run_id=clab.run_id,
            expected_config_sha256=clab.approval["config_sha256"],
            expected_generation=clab.approval["generation"], authorize=True,
            create=create, reference=client, disposable_test=False, custodian_pin=clab.pin,
        )

    def cli(*args):
        with c.executable_snapshot(
            lab["bins"]["interop_bin"], lab["bins"]["interop_sha256"], kind="interop",
        ) as (prefix, _):
            proc = subprocess.run(
                [*prefix, *map(str, args)], env={"PATH": "/usr/bin:/bin"},
                capture_output=True, text=True, timeout=30, check=False,
            )
        assert proc.returncode == 0, proc.stderr
        return json.loads(proc.stdout)

    def publish(pid, n, signer):
        label = f"{pid}{n}"
        producer = dirs["producer_" + pid]
        meta = lab["meta_" + pid]
        bundle = tmp_path / (label + ".bundle")
        hand = tmp_path / ("hand-" + label)
        response = tmp_path / ("response-" + label)
        package = tmp_path / (label + ".cbor")
        # Both producers execute their own pinned trust/program, not a fake
        # replay bundle. A uses catalog add/mul; B's single-add remains add.
        module = "mul" if (pid == "a" and n == 2) else "add"
        nonce = f"{(1 if pid == 'a' else 100) + n:032x}"
        _run_op(lab["bins"], producer, meta["trust_sha256"], nonce,
                "0200000003000000" if n == 2 else "1100000019000000", module, bundle)
        request = handoff.prepare_handoff(producer, bundle_path=bundle, out_dir=hand)
        assert request["event_count"] == n
        prior = {} if n == 1 else {
            "previous_checkpoint": records[f"{pid}{n-1}"]["response"] / "checkpoint.cbor",
            "previous_digest": records[f"{pid}{n-1}"]["checkpoint_digest"],
        }
        signed = handoff.sign_handoff(
            dirs["witness_" + pid], handoff_dir=hand, out_dir=response,
            custodian=signer, custodian_pin=clab.pin, **prior,
        )
        assert signed["signed"] is True and signed["event_count"] == n
        verified = handoff.verify_handoff_response(
            producer, handoff_dir=hand, response_dir=response,
            expected_witness_key=lab["w_" + pid]["witness_key"],
        )
        assert verified["response_valid"] is True and verified["local_execution_authorized"] is False
        cli("history", "export", "--trust", producer / "roles/trust.cbor",
            "--trust-sha256", meta["trust_sha256"], "--bundle", hand / "bundle.cbor",
            "--witness", response / "witness.sig", "--witness-key", lab["w_" + pid]["witness_key"],
            "--out", package)
        cli("history", "transport-stage", "--outbox-dir", dirs["server_" + pid] / "outbox",
            "--package", package)
        records[label] = {
            "response": response,
            "checkpoint_digest": signed["checkpoint_digest"],
            "package_sha256": sync.io.sha(package.read_bytes()),
        }

    def tick_and_report(run, stage):
        started = time.monotonic()
        result = run.tick()
        print("V48_SMOKE_STAGE " + json.dumps({
            "stage": stage,
            "elapsed_s": round(time.monotonic() - started, 3),
            "peers": {pid: {"status": r.get("status"), "error": r.get("error")}
                      for pid, r in result.items()},
        }, sort_keys=True), flush=True)
        return result

    def wait_for_poll():
        # Each peer's due time was established before the preceding tick
        # returned. Honor the actual configured interval (30s), including C's
        # real 10s rate window, rather than compress multiple rounds into one
        # runner-dependent burst. No production timeout is changed.
        time.sleep(clab.approval["topology"]["poll_interval_s"] + 0.05)

    def assert_accepted(result, pid, n):
        assert result["status"] == "new", (
            f"peer={pid} expected_count={n} status={result.get('status')} error={result.get('error')}"
        )
        assert result["custody_independence_proven"] is False
        assert result["cross_host_custody"] == "blocked_48e2"
        assert result["operational_authority"] is False
        assert result["local_execution_authorized"] is False
        verdict = result["receipt"]["verdict"]
        assert verdict["replay"] == "matched"
        assert verdict["witness_verification"] == "pinned_signature_matched"
        assert verdict["trust_policy_modified"] is False
        row = clab.row(pid)
        assert row["version"] == n and row["count"] == n
        assert row["package"] == records[f"{pid}{n}"]["package_sha256"]
        assert row["checkpoint_digest"] == records[f"{pid}{n}"]["checkpoint_digest"]

    try:
        for pid in ("a", "b"):
            start_edge(pid)
        witness = {pid: remote("witness_" + pid, c_ep, create=True) for pid in ("a", "b")}
        relying = remote("relying", c_ep, create=True)
        publish("a", 1, witness["a"])
        publish("b", 1, witness["b"])
        run = run_open(relying, create=True)
        first = tick_and_report(run, "initial")
        for pid in ("a", "b"):
            assert_accepted(first[pid], pid, 1)
        assert network_calls.count("a") == network_calls.count("b") == 2
        # Same package, real TLS again: idempotent recipient rows.
        wait_for_poll()
        duplicate = tick_and_report(run, "duplicate")
        assert all(duplicate[pid]["status"] == "duplicate" for pid in ("a", "b")), duplicate
        assert all(clab.row(pid)["version"] == 1 for pid in ("a", "b"))
        # Publish extensions from both producers. B's HTTP/TLS server now
        # actually stops; the only route to B points at its closed socket.
        publish("a", 2, witness["a"])
        publish("b", 2, witness["b"])
        stop_edge("b")
        wait_for_poll()
        partition = tick_and_report(run, "partition")
        assert_accepted(partition["a"], "a", 2)
        assert partition["b"]["status"] == "refused", partition
        assert partition["b"]["error"] == "ERR_TRANSPORT_UNAVAILABLE"
        assert clab.row("b")["version"] == 1
        assert run.disable_peer("a", expected_generation=2, reason="smoke isolate completed A")["status"] == "disabled"
        # Restart the custodian listener and the W client with the same
        # protected state; new listener epoch, no genesis re-enrollment.
        retained = {pid: relying.retained_head(pid) for pid in ("a", "b")}
        old_epoch = c_srv.owner_epoch
        _stop_server(c_srv, c_thread)
        c_srv, c_thread, c_ep = _start_server_cfg(
            clab.c_dir, pki, clab.run_id, listener_state_dir=custody_lease,
        )
        assert c_srv.owner_epoch == old_epoch + 1
        start_edge("b")
        reopened = remote("relying", c_ep, create=False)
        assert {pid: reopened.retained_head(pid) for pid in ("a", "b")} == retained
        resumed = run_open(reopened, create=False)
        wait_for_poll()
        recovered = tick_and_report(resumed, "restart")
        assert recovered["a"]["status"] == "disabled", recovered
        assert_accepted(recovered["b"], "b", 2)
        chains = {pid: clab.custodian.verify_chain(run_id=clab.run_id, peer_id=pid) for pid in ("a", "b")}
        for pid, chain in chains.items():
            assert chain["chain_valid"] is True and chain["accepted_count"] == chain["signed_count"] == 2
            assert reopened.retained_head(pid) == (chain["head_seq"], chain["head_record_digest"])
        report = {
            "qualification": "single_host_synthetic_loopback_not_independent_hosts",
            "rpc_version": ct.RPC_VERSION,
            "first": {pid: first[pid]["status"] for pid in ("a", "b")},
            "duplicate": {pid: duplicate[pid]["status"] for pid in ("a", "b")},
            "partition": {pid: partition[pid]["status"] for pid in ("a", "b")},
            "restart": {pid: recovered[pid]["status"] for pid in ("a", "b")},
            "outbox_connection_attempts": {pid: network_calls.count(pid) for pid in ("a", "b")},
            "accepted": {pid: clab.row(pid)["count"] for pid in ("a", "b")},
            "custodian_heads": {pid: {"seq": chains[pid]["head_seq"],
                                  "digest": chains[pid]["head_record_digest"]} for pid in ("a", "b")},
            "new_custodian_owner_epoch": c_srv.owner_epoch,
            "independent_administration_proven": False,
            "bitcoin_anchor_proven": False,
        }
        print("V48_LOCAL_SMOKE " + json.dumps(report, sort_keys=True))
    finally:
        for pid in list(edges):
            stop_edge(pid)
        _stop_server(c_srv, c_thread)
