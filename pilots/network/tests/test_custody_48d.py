"""Phase 48D deterministic tests for authenticated external continuity custody.

Covers Gate 0 (`..` artifact path rejection), Gate 1/2 custodian protocol,
Gate 3 cooperating fences in sync and handoff, and Gate 4 recovery scenarios.

All tests run on a single host with disposable separate directories and keys.
They prove the mechanism only — NOT independent administration, separate hosts,
rollback resistance against joint compromise, physical execution, exact time,
global non-equivocation, or Bitcoin finality.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pilots.execution_history import profile as h
from pilots.interchange import contract, importer, transport, vectors
from pilots.network import _sync_io as io, components as c, custodian as cust, handoff, sync
from pilots.network._disposable import DisposableReference
from pilots.network.tests.test_operators_48b import bins, edge_pki, full_lab
from pilots.network.tests.test_sync_48c import Clock, index, package


def _run_op(bins, directory, trust_sha256, nonce, input_hex, module, bundle_out):
    with c.executable_snapshot(bins["interop_bin"], bins["interop_sha256"], kind="interop") as (prefix, _):
        proc = subprocess.run(
            [
                *prefix, "history", "operator-run",
                "--directory", str(directory), "--trust-sha256", trust_sha256,
                "--nonce", nonce, "--input-hex", input_hex, "--module", module,
                "--bundle-out", str(bundle_out),
            ],
            env={"PATH": str(Path(bins["node_bin"]).parent)},
            capture_output=True, text=True, timeout=30, check=False,
        )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def _signed_bundle(lab, pid, calls, *, false=None, wrong=False):
    roles = lab["dirs"]["producer_" + pid] / "roles"
    trust = (roles / "trust.cbor").read_bytes()
    scope, catalog, *_ = contract.load_v46_trust_bytes(trust, io.sha(trust))
    keys = {k: Ed25519PrivateKey.from_private_bytes((roles / (k + ".key")).read_bytes())
            for k in ("issuer", "executor")}
    raw, bundle = vectors._build_bundle(scope, keys, h.canonical(trust)["policy_signature"], calls,
                                        catalog_mode=catalog, false_output_at=false)
    key = lab["dirs"]["witness_" + pid] / "signer/witness.key"
    signer = Ed25519PrivateKey.generate() if wrong else Ed25519PrivateKey.from_private_bytes(key.read_bytes())
    wit = vectors._witness_bytes(scope, signer, bundle, catalog_mode=catalog)
    pkg = contract.build_package(raw, trust, io.sha(trust), witness_raw=wit)[0]
    return raw, wit, pkg


@pytest.fixture(scope="module")
def base_source(tmp_path_factory, bins):
    root = tmp_path_factory.mktemp("cust48d")
    lab = full_lab.__wrapped__(root, bins, edge_pki.__wrapped__(root))
    b1_a, w1_a, p1_a = _signed_bundle(lab, "a", [("add", 17, 25, 1)])
    b2_a, w2_a, p2_a = _signed_bundle(lab, "a", [("add", 17, 25, 1), ("mul", 2, 3, 2)])
    b3_a, w3_a, p3_a = _signed_bundle(lab, "a", [("add", 17, 25, 1), ("mul", 2, 3, 2), ("add", 5, 7, 3)])
    bf_a, wf_a, pf_a = _signed_bundle(lab, "a", [("add", 3, 4, 1)])
    bf2_a, wf2_a, pf2_a = _signed_bundle(lab, "a", [("add", 3, 4, 1), ("mul", 2, 3, 2)])
    b_false, w_false, p_false = _signed_bundle(lab, "a", [("add", 17, 25, 1), ("mul", 2, 3, 2)], false=2)
    b1_b, w1_b, p1_b = _signed_bundle(lab, "b", [("add", 17, 25, 1)])
    b2_b, w2_b, p2_b = _signed_bundle(lab, "b", [("add", 17, 25, 1), ("mul", 2, 3, 2)])
    lab["bundles"] = dict(
        a1=(b1_a, w1_a, p1_a), a2=(b2_a, w2_a, p2_a), a3=(b3_a, w3_a, p3_a),
        fork=(bf_a, wf_a, pf_a), fork2=(bf2_a, wf2_a, pf2_a), false=(b_false, w_false, p_false),
        b1=(b1_b, w1_b, p1_b), b2=(b2_b, w2_b, p2_b),
    )
    return lab


class CustodyLab:
    def __init__(self, root, source, *, retries=1, start_gen_witness=False):
        self.root = root
        self.source = source
        self.w = shutil.copytree(source["dirs"]["relying"], root / "w")
        self.c_dir = root / "custodian"
        self.clock = Clock()
        self.gets = []
        self.active = {"a": "a1", "b": "b1"}
        self.run_id = "d" * 64

        topo = json.loads((self.w / "topology.json").read_bytes())
        topo.update(max_retries=retries, poll_interval_s=30)
        for peer in topo["peers"]:
            peer.update(enabled=True, generation=2)
        topo_raw = c.encode_canonical_json(topo)
        cfg, _ = c.load_component_config(self.w)
        c.atomic_replace_private(self.w / "topology.json", topo_raw)
        c.atomic_replace_private(self.w / "config.json", c.encode_canonical_json(
            dict(cfg, topology_sha256=io.sha(topo_raw), enabled=True, generation=2)))
        self.peers = {p["peer_id"]: p for p in topo["peers"]}
        self.approval = sync.inventory(self.w)

        c_meta = cust.Custodian.init(
            self.c_dir, custodian_id="cust-c",
            verifier_bin=source["bins"]["verifier_bin"],
            verifier_sha256=source["bins"]["verifier_sha256"],
        )
        assert c_meta["enabled"] is False and c_meta["generation"] == 1
        assert c_meta["remote_listener"] is False and c_meta["custody_independence_proven"] is False
        assert c_meta["cross_host_custody"] == "blocked_48e"
        self.custodian = cust.Custodian(self.c_dir)
        self.custodian.set_enabled(enabled=True, expected_generation=1, reason="enable custodian")
        self.trust_files = {
            pid: (source["dirs"]["producer_" + pid] / "roles/trust.cbor").read_bytes()
            for pid in ("a", "b")
        }
        if start_gen_witness:
            # Start from genesis signed envelopes (count=0) for real handoff tests.
            init_signed = {}
            for pid in ("a", "b"):
                with c.journal_transaction(source["dirs"]["witness_" + pid] / "signer/witness.db") as db:
                    init_signed[pid] = bytes(db.execute("SELECT snapshot FROM journal WHERE id=1").fetchone()[0])
            self.init_signed = init_signed
        else:
            self.init_signed = {
                "a": source["bundles"]["a1"][1],
                "b": source["bundles"]["b1"][1],
            }
        self.pin = self.custodian.enroll(
            inventory=self.approval,
            trust_files=self.trust_files,
            run_id=self.run_id,
            signed=self.init_signed,
        )
        self.client = cust.LocalCustodianClient(self.c_dir, self.pin)
        self.open_args = dict(
            run_id=self.run_id,
            expected_config_sha256=self.approval["config_sha256"],
            expected_generation=2,
            authorize=True,
            disposable_test=False,
            reference=self.client,
            custodian_pin=self.pin,
        )

    def open(self, *, client=None, **kw):
        args = {**self.open_args, **kw}
        if client is not None:
            args["reference"] = client
        self.run = sync.open_run(self.w, **args)
        return self.run

    def get(self, peer, files, digest, budget):
        pid = peer["peer_id"]
        self.gets.append((pid, digest))
        raw = self.source["bundles"][self.active[pid]][2]
        return index(io.sha(raw)) if digest is None else raw

    def row(self, pid="a"):
        return io.row(io.snapshot(self.w, self.peers[pid]))

    def state(self, pid="a"):
        return json.loads((self.w / "sync" / pid / "state.json").read_bytes())

    def advance_w(self, name="a1", pid="a"):
        self.active[pid] = name
        self.clock.sleep(30)
        return self.run.step(pid)


@pytest.fixture
def clab(tmp_path, base_source, monkeypatch):
    instance = CustodyLab(tmp_path, base_source)
    monkeypatch.setattr(sync, "time", instance.clock)
    monkeypatch.setattr(io, "fetch", instance.get)
    return instance


# --- Gate 0: dotdot artifact path rejection BEFORE creating state ---

def test_gate0_dotdot_artifact_path_rejected_before_state_creation(tmp_path, bins):
    vbin = Path(bins["verifier_bin"])
    dotdot = f"{vbin.parent}/../{vbin.parent.name}/{vbin.name}"
    assert Path(dotdot).is_absolute() and ".." in Path(dotdot).parts
    with pytest.raises(c.OperatorError, match="ERR_OP_BINARY"):
        c.verify_artifacts(verifier_bin=dotdot, verifier_sha256=bins["verifier_sha256"])

    target = tmp_path / "cust-dotdot"
    with pytest.raises(c.OperatorError, match="ERR_OP_BINARY"):
        cust.Custodian.init(target, custodian_id="cust-bad", verifier_bin=dotdot, verifier_sha256=bins["verifier_sha256"])
    assert not target.exists()

    wit_dir = tmp_path / "wit-dotdot"
    op_dir = tmp_path / "op-src"
    from pilots.runtime_execution import catalog_operator
    meta = catalog_operator.provision(op_dir, "e" * 32)
    with pytest.raises(c.OperatorError, match="ERR_OP_BINARY"):
        c.init_witness(
            directory=wit_dir, node_id="witness-e", peer_id="e",
            trust_path=op_dir / "trust.cbor", trust_sha256=meta["trust_sha256"],
            verifier_bin=dotdot, verifier_sha256=bins["verifier_sha256"],
        )
    assert not wit_dir.exists()

    # Normal canonical absolute path still succeeds.
    assert c.verify_artifacts(verifier_bin=bins["verifier_bin"], verifier_sha256=bins["verifier_sha256"])["network_calls"] == 0


# --- Gate 1/2: custodian receipts, fresh reads, CAS, idempotency, separation ---

def test_receipts_tamper_wrong_key_scope_stale_and_conflict(clab, tmp_path):
    # Genuine receipt verifies.
    orig_receipt = clab.pin.initial_receipts["a"]
    rec = cust.verify_receipt(orig_receipt, expected_pub_hex=clab.pin.custodian_pub_hex)
    assert rec["seq"] == 1 and rec["transition"] == "enroll"

    # Wrong key fails.
    other_pub = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    with pytest.raises(c.OperatorError, match=cust.ERR_AUTH):
        cust.verify_receipt(orig_receipt, expected_pub_hex=other_pub)

    # Altered record field fails.
    tampered = json.loads(json.dumps(orig_receipt))
    tampered["record"]["round"] = 1
    with pytest.raises(c.OperatorError, match=cust.ERR_RECEIPT):
        cust.verify_receipt(tampered, expected_pub_hex=clab.pin.custodian_pub_hex)

    # Altered signature fails.
    bad_sig = json.loads(json.dumps(orig_receipt))
    bad_sig["signature"] = ("0" if bad_sig["signature"][0] != "0" else "1") + bad_sig["signature"][1:]
    with pytest.raises(c.OperatorError, match=cust.ERR_AUTH):
        cust.verify_receipt(bad_sig, expected_pub_hex=clab.pin.custodian_pub_hex)

    # Extra field fails.
    extra = {**orig_receipt, "extra": True}
    with pytest.raises(c.OperatorError, match=cust.ERR_RECEIPT):
        cust.verify_receipt(extra, expected_pub_hex=clab.pin.custodian_pub_hex)

    # Challenge-bound fresh read works; replaying old signed read fails.
    ch1 = secrets.token_hex(32)
    ch2 = secrets.token_hex(32)
    resp1 = clab.custodian.fresh_read(run_id=clab.run_id, peer_id="a", challenge=ch1)
    cust.verify_fresh_read(
        resp1, expected_pub_hex=clab.pin.custodian_pub_hex,
        expected_run_id=clab.run_id, expected_peer_id="a",
        expected_enrollment_digest=clab.pin.enrollment_digest,
        expected_challenge=ch1, retained_seq=1, retained_record_digest=orig_receipt["record_digest"],
    )
    with pytest.raises(c.OperatorError, match=cust.ERR_STALE):
        cust.verify_fresh_read(
            resp1, expected_pub_hex=clab.pin.custodian_pub_hex,
            expected_run_id=clab.run_id, expected_peer_id="a",
            expected_enrollment_digest=clab.pin.enrollment_digest,
            expected_challenge=ch2,
        )
    # Wrong scope rejected.
    for kw in (dict(expected_run_id="f" * 64), dict(expected_peer_id="b"), dict(expected_enrollment_digest="f" * 64)):
        base = dict(
            expected_pub_hex=clab.pin.custodian_pub_hex,
            expected_run_id=clab.run_id, expected_peer_id="a",
            expected_enrollment_digest=clab.pin.enrollment_digest,
            expected_challenge=ch1,
        )
        base.update(kw)
        with pytest.raises(c.OperatorError, match=cust.ERR_SCOPE):
            cust.verify_fresh_read(resp1, **base)
    # Stale behind retained_seq rejected.
    with pytest.raises(c.OperatorError, match=cust.ERR_STALE):
        cust.verify_fresh_read(
            resp1, expected_pub_hex=clab.pin.custodian_pub_hex,
            expected_run_id=clab.run_id, expected_peer_id="a",
            expected_enrollment_digest=clab.pin.enrollment_digest,
            expected_challenge=ch1, retained_seq=2, retained_record_digest="a" * 64,
        )
    # Conflicting receipt at same retained_seq rejected.
    with pytest.raises(c.OperatorError, match=cust.ERR_CHAIN):
        cust.verify_fresh_read(
            resp1, expected_pub_hex=clab.pin.custodian_pub_hex,
            expected_run_id=clab.run_id, expected_peer_id="a",
            expected_enrollment_digest=clab.pin.enrollment_digest,
            expected_challenge=ch1, retained_seq=1, retained_record_digest="b" * 64,
        )

    # Pin save/load roundtrip and CLI verify-receipt.
    pin_path = tmp_path / "cust-pin.json"
    clab.pin.save(pin_path)
    assert cust.CustodianPin.load(pin_path) == clab.pin
    rec_path = tmp_path / "receipt.json"
    c.atomic_write_new_mode(rec_path, c.encode_canonical_json(orig_receipt), 0o400)
    cli_ok = subprocess.run(
        [sys.executable, "-B", "-m", "pilots.network.custodian", "verify-receipt",
         "--receipt", str(rec_path), "--custodian-pub-hex", clab.pin.custodian_pub_hex],
        capture_output=True, text=True, timeout=15, check=False,
    )
    assert cli_ok.returncode == 0 and json.loads(cli_ok.stdout)["receipt_valid"] is True
    assert json.loads(cli_ok.stdout)["local_execution_authorized"] is False


def test_refuses_missing_disposable_fallback_root_and_remote_spec(clab, tmp_path):
    # Cannot run without independent custody; cannot fall back to DisposableReference.
    with pytest.raises(c.OperatorError, match=cust.ERR_REQUIRED):
        sync.open_run(
            clab.w, create=True, run_id=clab.run_id,
            expected_config_sha256=clab.approval["config_sha256"],
            expected_generation=2, authorize=True, disposable_test=False,
            reference=None,
        )
    disp = DisposableReference.provision(
        tmp_path / "disp", inventory=clab.approval, run_id=clab.run_id, signed=clab.init_signed,
    )
    with pytest.raises(c.OperatorError, match=cust.ERR_REQUIRED):
        sync.open_run(
            clab.w, create=True, run_id=clab.run_id,
            expected_config_sha256=clab.approval["config_sha256"],
            expected_generation=2, authorize=True, disposable_test=False,
            reference=disp,
        )
    # Cross-host adapter is spec-only and explicitly unimplemented.
    spec = cust.RemoteCustodianSpec(
        endpoint="https://10.48.0.99:8443",
        server_ca_sha256="11" * 32, client_ca_sha256="22" * 32,
        server_spki_sha256="33" * 32, client_spki_sha256="44" * 32,
        custodian_pub_hex=clab.pin.custodian_pub_hex,
    )
    with pytest.raises(c.OperatorError, match=cust.ERR_UNIMPLEMENTED):
        spec.open_client()
    # Non-root check enforced.
    missing = tmp_path / "missing-cust"
    with pytest.raises(c.OperatorError, match=cust.ERR_MISSING):
        cust.Custodian(missing).status()
    assert not missing.exists()


def test_concurrent_cas_idempotency_and_conflicting_request_id(clab):
    # First move A through initialize so we have a valid state JSON blob.
    run = clab.open(create=True)
    _, init_blob, seq, digest = clab.custodian.get_slot_state(run_id=clab.run_id, peer_id="a")
    assert init_blob is not None
    base_state = json.loads(init_blob)
    cand1 = {**base_state, "revision": base_state["revision"] + 1, "round": 1, "attempts": 1}
    cand2 = {**base_state, "revision": base_state["revision"] + 1, "round": 1, "attempts": 2}
    raw1, raw2 = c.encode_canonical_json(cand1), c.encode_canonical_json(cand2)
    req1, req2 = secrets.token_hex(32), secrets.token_hex(32)
    barrier = threading.Barrier(2)

    def contend(req_id, payload):
        barrier.wait()
        try:
            res = clab.custodian.commit_state_transition(
                run_id=clab.run_id, peer_id="a", transition="reserve_attempt",
                expected_seq=seq, expected_record_digest=digest,
                request_id=req_id, old_state_raw=init_blob, new_state_raw=payload,
            )
            return ("ok", res)
        except c.OperatorError as exc:
            return ("err", exc.code)

    with ThreadPoolExecutor(2) as pool:
        f1 = pool.submit(contend, req1, raw1)
        f2 = pool.submit(contend, req2, raw2)
        outcomes = [f1.result(), f2.result()]
    winners = [o for o in outcomes if o[0] == "ok"]
    losers = [o for o in outcomes if o[0] == "err"]
    assert len(winners) == 1 and len(losers) == 1 and losers[0][1] == cust.ERR_CAS
    win_req = req1 if outcomes[0][0] == "ok" else req2
    win_raw = raw1 if outcomes[0][0] == "ok" else raw2
    alt_raw = raw2 if outcomes[0][0] == "ok" else raw1
    win_receipt = winners[0][1]

    # Exact duplicate request_id + bytes returns identical signed receipt with no seq advance.
    replay = clab.custodian.commit_state_transition(
        run_id=clab.run_id, peer_id="a", transition="reserve_attempt",
        expected_seq=seq, expected_record_digest=digest,
        request_id=win_req, old_state_raw=init_blob, new_state_raw=win_raw,
    )
    assert replay == win_receipt
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["head_seq"] == seq + 1

    # Same request_id with conflicting bytes fails closed.
    with pytest.raises(c.OperatorError, match=cust.ERR_CONFLICT):
        clab.custodian.commit_state_transition(
            run_id=clab.run_id, peer_id="a", transition="reserve_attempt",
            expected_seq=seq, expected_record_digest=digest,
            request_id=win_req, old_state_raw=init_blob, new_state_raw=alt_raw,
        )


def test_continuity_a1_a2_a3_stale_fork_false_and_witness_ahead(clab):
    run = clab.open(create=True)
    r1 = run.step("a")
    assert r1["status"] == "new" and r1["disposable_test_only"] is False
    assert r1["custody_mode"] == "local_custodian_single_host"
    assert r1["cross_host_custody"] == "blocked_48e"
    assert r1["custody_independence_proven"] is False
    assert clab.row()["version"] == 1

    # Before advancing past A1: conflicting same-count envelope fails continuity,
    # valid signed alternative branch extending a divergent event 1 fails ERR_HISTORY_FORK,
    # and signed false output fails native replay before mutating C.
    bf, wf, _ = clab.source["bundles"]["fork"]
    with pytest.raises(c.OperatorError, match=cust.ERR_CONTINUITY):
        clab.client.record_signed(clab.peers["a"], wf, bundle_raw=bf)
    bf2, wf2, _ = clab.source["bundles"]["fork2"]
    with pytest.raises(c.OperatorError, match="ERR_HISTORY_FORK"):
        clab.client.record_signed(clab.peers["a"], wf2, bundle_raw=bf2)
    b_bad, w_bad, _ = clab.source["bundles"]["false"]
    with pytest.raises(c.OperatorError, match="ERR_REPLAY_OUTPUT_MISMATCH"):
        clab.client.record_signed(clab.peers["a"], w_bad, bundle_raw=b_bad)

    # Witness ahead of accepted head: record A2 in C before W pulls A2.
    b2, w2, _ = clab.source["bundles"]["a2"]
    w_req_id = secrets.token_hex(32)
    r_w2 = clab.client.record_signed(clab.peers["a"], w2, bundle_raw=b2, request_id=w_req_id)
    assert r_w2["record"]["new_witness_head"]["count"] == 2
    assert r_w2["record"]["new_accepted_head"]["count"] == 1
    # Exact idempotent retry of record_signed (lost response after commit) returns identical receipt.
    r_w2_retry = clab.custodian.record_witness_signed(
        run_id=clab.run_id, peer_id="a", witness_envelope=w2, bundle_raw=b2,
        expected_seq=r_w2["record"]["seq"] - 1,
        expected_record_digest=r_w2["record"]["predecessor_digest"],
        request_id=w_req_id,
    )
    assert r_w2_retry == r_w2
    # Same request_id with different bundle bytes fails closed.
    with pytest.raises(c.OperatorError, match=cust.ERR_CONFLICT):
        clab.custodian.record_witness_signed(
            run_id=clab.run_id, peer_id="a", witness_envelope=w2, bundle_raw=bf2,
            expected_seq=r_w2["record"]["seq"] - 1,
            expected_record_digest=r_w2["record"]["predecessor_digest"],
            request_id=w_req_id,
        )
    # Stale A1 envelope after A2 refused with rollback.
    b1, w1, _ = clab.source["bundles"]["a1"]
    with pytest.raises(c.OperatorError, match=cust.ERR_ROLLBACK):
        clab.client.record_signed(clab.peers["a"], w1, bundle_raw=b1)

    # Pull A2, then advance witness to A3 and pull A3.
    r2 = clab.advance_w("a2")
    assert r2["status"] == "new" and clab.row()["version"] == 2
    b3, w3, _ = clab.source["bundles"]["a3"]
    clab.client.record_signed(clab.peers["a"], w3, bundle_raw=b3)
    r3 = clab.advance_w("a3")
    assert r3["status"] == "new" and clab.row()["version"] == 3
    # Stale A1 after A3 refused.
    assert clab.advance_w("a1")["error"] == "ERR_HISTORY_ROLLBACK"
    assert clab.row()["version"] == 3
    # Entire custodian hash chain verifies cleanly.
    chain = clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")
    assert chain["chain_valid"] is True and chain["signed_count"] == 3 and chain["accepted_count"] == 3


def test_crash_boundaries_lost_response_split_write_and_recovery(clab, monkeypatch):
    run = clab.open(create=True)
    # Crash after reserve_attempt commit in C, before W receives response -> split write HOLD.
    real_replace = c.atomic_replace_private
    first_state_write = {"armed": True}
    def drop_after_c_commit(path, raw):
        if first_state_write["armed"] and path == clab.w / "sync/a/state.json":
            first_state_write["armed"] = False
            raise OSError("crash before flushing W state.json")
        real_replace(path, raw)
    with monkeypatch.context() as m:
        m.setattr(c, "atomic_replace_private", drop_after_c_commit)
        res = run.step("a")
        assert res["status"] == "blocked"
    # On reopen, W's stale state.json disagrees with C's committed head -> ERR_CUSTODY_SPLIT_WRITE!
    fresh_client = cust.LocalCustodianClient(clab.c_dir, clab.pin)
    with pytest.raises(c.OperatorError, match=cust.ERR_SPLIT):
        clab.open(client=fresh_client)


def test_lost_import_and_commit_complete_reconciliation(clab, monkeypatch):
    run = clab.open(create=True)
    original = importer.import_package
    # Interrupt immediately after local CAS (before commit_complete reaches C).
    def crash_after_cas(**kw):
        assert clab.state()["phase"] == "commit"
        original(**kw)
        raise OSError("interrupted after local CAS")
    with monkeypatch.context() as m:
        m.setattr(importer, "import_package", crash_after_cas)
        assert run.step("a")["status"] == "blocked"
    assert clab.row()["version"] == 1
    attempts_spent = clab.state()["attempts"]
    # Reopen marks interrupted round without refunding attempts, waits full interval, then reconciles once.
    reopened = clab.open(client=cust.LocalCustodianClient(clab.c_dir, clab.pin))
    assert reopened.step("a")["status"] == "interrupted"
    assert reopened.step("a")["status"] == "waiting"
    rec = clab.advance_w("a1")
    assert rec["recovered"] is True and rec["status"] == "duplicate"
    assert clab.row()["version"] == 1 and clab.state()["intent"] is None
    assert clab.state()["attempts"] == attempts_spent  # zero extra attempts refunded or charged for GET
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["chain_valid"] is True


def test_whole_w_rollback_backup_recovery_and_joint_rollback_honesty(clab):
    run = clab.open(create=True)
    assert run.step("a")["status"] == "new"
    # Save whole-W snapshot at A1 (includes store.key, peer_store.db, config, topology, sync, tls).
    w_a1 = shutil.copytree(clab.w, clab.root / "w-a1-backup")
    b2, w2, _ = clab.source["bundles"]["a2"]
    clab.client.record_signed(clab.peers["a"], w2, bundle_raw=b2)
    assert clab.advance_w("a2")["status"] == "new"
    # Save verified W backup at A2 and C backup at A1 (for joint rollback honesty test).
    w_a2 = shutil.copytree(clab.w, clab.root / "w-a2-backup")
    saved_seq, saved_digest = clab.client.retained_head("a")
    assert clab.row()["version"] == 2

    # Roll back whole W to A1 while C retains A2 -> MUST refuse!
    clab.w.rename(clab.root / "w-a2-orig")
    w_a1.rename(clab.w)
    with pytest.raises(c.OperatorError, match=cust.ERR_SPLIT):
        clab.open(client=cust.LocalCustodianClient(clab.c_dir, clab.pin))
    assert run.step("a")["status"] == "blocked"

    # Restore verified W backup at A2 -> succeeds and A2 duplicates cleanly.
    clab.w.rename(clab.root / "w-a1-quarantine")
    w_a2.rename(clab.w)
    reopened = clab.open(client=cust.LocalCustodianClient(clab.c_dir, clab.pin))
    assert reopened.step("a")["status"] == "waiting"
    assert clab.advance_w("a2")["status"] == "duplicate"
    assert clab.row()["version"] == 2

    # Missing or corrupted custodian DB produces explicit HOLD with zero fallback.
    c_db = clab.c_dir / "custodian.db"
    c_db_bytes = c_db.read_bytes()
    c_db.unlink()
    with pytest.raises(c.OperatorError, match=cust.ERR_MISSING):
        clab.open(client=cust.LocalCustodianClient(clab.c_dir, clab.pin))
    assert not c_db.exists()
    os.close(os.open(c_db, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    c_db.write_bytes(b"corrupt" * 1000)
    os.chmod(c_db, 0o600)
    with pytest.raises(c.OperatorError, match=cust.ERR_CORRUPT):
        clab.open(client=cust.LocalCustodianClient(clab.c_dir, clab.pin))
    c_db.write_bytes(c_db_bytes)
    os.chmod(c_db, 0o600)

    # Honesty check: if a retained reference pin (seq, digest) survives outside the
    # restore domain, rolling C back fails ERR_CUSTODY_STALE_READ.
    old_c = shutil.copytree(clab.c_dir, clab.root / "c-old")
    # Advance C once more so saved_seq < new_seq, then roll C back to old_c.
    b3, w3, _ = clab.source["bundles"]["a3"]
    clab.client.record_signed(clab.peers["a"], w3, bundle_raw=b3)
    higher_seq, higher_digest = clab.client.retained_head("a")
    assert higher_seq > saved_seq
    stale_client = cust.LocalCustodianClient(old_c, clab.pin)
    stale_client._retained["a"] = (higher_seq, higher_digest)
    with pytest.raises(c.OperatorError, match=cust.ERR_STALE):
        stale_client.fresh_read("a")


def test_guarded_handoff_blocks_release_on_custodian_failure_and_witness_rollback(tmp_path, bins, monkeypatch):
    root = tmp_path / "gh"
    root.mkdir(mode=0o700)
    lab = full_lab.__wrapped__(root, bins, edge_pki.__wrapped__(root))
    for name in ("producer_a", "producer_b", "witness_a", "witness_b"):
        c.set_enabled(lab["dirs"][name], enabled=True, expected_generation=1, reason="handoff48d")
    clab = CustodyLab(tmp_path / "clab", {**lab, "bundles": {}}, start_gen_witness=True)
    d = lab["dirs"]

    # Commit A1 locally and prepare immutable handoff.
    b_a1 = root / "a1.bundle"
    _run_op(bins, d["producer_a"], lab["meta_a"]["trust_sha256"], "1" * 32, "1100000019000000", "add", b_a1)
    h_a1 = root / "h-a1"
    handoff.prepare_handoff(d["producer_a"], bundle_path=b_a1, out_dir=h_a1)

    # Save genesis witness DB for rollback test later.
    gen_w_db = (d["witness_a"] / "signer/witness.db").read_bytes()

    # Inject custodian failure during record_signed -> output directory MUST NOT be released!
    real_rec = clab.client.record_signed
    with monkeypatch.context() as m:
        m.setattr(clab.client, "record_signed", lambda *a, **kw: (_ for _ in ()).throw(c.OperatorError(cust.ERR_CORRUPT, "down")))
        with pytest.raises(c.OperatorError, match="ERR_OP_WITNESS_COMMITTED"):
            handoff.sign_handoff(
                d["witness_a"], handoff_dir=h_a1, out_dir=root / "r-withheld",
                custodian=clab.client, custodian_pin=clab.pin,
            )
    assert not (root / "r-withheld").exists()

    # Exact retry with fresh out_dir succeeds deterministically and records in C.
    r_a1 = root / "r-a1"
    signed = handoff.sign_handoff(
        d["witness_a"], handoff_dir=h_a1, out_dir=r_a1,
        custodian=clab.client, custodian_pin=clab.pin,
    )
    assert signed["signed"] is True
    assert clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")["signed_count"] == 1

    # Roll back witness.db to genesis while C retains A1 -> MUST refuse with ERR_CUSTODY_ROLLBACK!
    w_db = d["witness_a"] / "signer/witness.db"
    saved_w_db = w_db.read_bytes()
    w_db.write_bytes(gen_w_db)
    os.chmod(w_db, 0o600)
    with pytest.raises(c.OperatorError, match=cust.ERR_ROLLBACK):
        handoff.sign_handoff(
            d["witness_a"], handoff_dir=h_a1, out_dir=root / "r-after-rollback",
            custodian=clab.client, custodian_pin=clab.pin,
        )
    w_db.write_bytes(saved_w_db)
    os.chmod(w_db, 0o600)

    # Producer rollback: restore producer DB to genesis and issue conflicting A1 -> WITNESS_FORK.
    p_a_fork = root / "producer-a-rolled-back"
    shutil.copytree(d["producer_a"], p_a_fork)
    os.chmod(p_a_fork, 0o700)
    # Initialize fresh genesis DB matching producer A's exact scope/trust.
    trust_raw = (p_a_fork / "roles/trust.cbor").read_bytes()
    scope, _, _, _, _ = contract.load_v46_trust_bytes(trust_raw, lab["meta_a"]["trust_sha256"])
    from pilots.execution_history import operator as op_mod, producer as prod_mod
    from pilots.runtime_execution import journal as j_mod
    (p_a_fork / "local_state.db").unlink()
    executor = prod_mod.Executor(scope, op_mod.load_key(p_a_fork / "roles/executor.key", scope.executor))
    j_mod.initialize(p_a_fork / "local_state.db", scope, executor, h.canonical(trust_raw)["policy_signature"])
    os.chmod(p_a_fork / "local_state.db", 0o600)
    b_fork = root / "a1-fork.bundle"
    _run_op(bins, p_a_fork, lab["meta_a"]["trust_sha256"], "1" * 32, "0200000003000000", "mul", b_fork)
    h_fork = root / "h-fork"
    handoff.prepare_handoff(p_a_fork, bundle_path=b_fork, out_dir=h_fork)
    with pytest.raises(c.OperatorError, match="WITNESS_FORK"):
        handoff.sign_handoff(
            d["witness_a"], handoff_dir=h_fork, out_dir=root / "r-fork",
            custodian=clab.client, custodian_pin=clab.pin,
        )


def test_disable_reenable_fences_and_peer_isolation(clab, monkeypatch):
    run = clab.open(create=True)
    # Outage on A's custodian read blocks A while B still progresses cleanly.
    real_signed = clab.client.signed
    def outage_a(peer):
        if peer["peer_id"] == "a":
            raise c.OperatorError(cust.ERR_CORRUPT, "custodian read unavailable for A")
        return real_signed(peer)
    with monkeypatch.context() as m:
        m.setattr(clab.client, "signed", outage_a)
        res = run.tick()
    assert res["a"]["status"] == "blocked" and res["b"]["status"] == "new"
    assert clab.row("b")["version"] == 1 and clab.row("a")["version"] == 0

    # Disable A, verify stale handle fenced, re-enable A, verify chain & continuity.
    dis = run.disable_peer("a", expected_generation=2, reason="review")
    assert dis["generation"] == 3 and dis["status"] == "disabled"
    current = clab.open(client=cust.LocalCustodianClient(clab.c_dir, clab.pin))
    assert current.step("a")["status"] == "disabled"
    ren = current.resume_peer("a", expected_generation=3, authorize=True, reason="cleared")
    assert ren["generation"] == 4
    assert run.step("a")["error"] == "ERR_SYNC_FENCED"
    assert clab.advance_w("a1")["status"] == "new"
    chain = clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")
    assert chain["chain_valid"] is True and chain["accepted_count"] == 1

    # Tampering directly with a committed journal_records row breaks verify_chain and fresh_read.
    db_path = clab.c_dir / "custodian.db"
    with c.journal_transaction(db_path) as db:
        db.execute(
            "UPDATE journal_records SET request_digest=? WHERE run_id=? AND peer_id=? AND seq=1",
            ("f" * 64, clab.run_id, "a"),
        )
    with pytest.raises(c.OperatorError, match=cust.ERR_CHAIN):
        clab.custodian.verify_chain(run_id=clab.run_id, peer_id="a")
    with pytest.raises(c.OperatorError, match=cust.ERR_CHAIN):
        clab.client.fresh_read("a")


def test_custodian_enrollment_guards_and_cli(tmp_path, base_source, bins):
    c_dir = tmp_path / "c-cli"
    # CLI init -> status -> set-enabled -> verify error format.
    r_init = subprocess.run(
        [sys.executable, "-B", "-m", "pilots.network.custodian", "init",
         "--directory", str(c_dir), "--custodian-id", "cust-cli",
         "--verifier-bin", bins["verifier_bin"], "--verifier-sha256", bins["verifier_sha256"]],
        capture_output=True, text=True, timeout=15, check=False,
    )
    assert r_init.returncode == 0 and json.loads(r_init.stdout)["enabled"] is False
    r_en = subprocess.run(
        [sys.executable, "-B", "-m", "pilots.network.custodian", "set-enabled",
         "--directory", str(c_dir), "--enabled", "true", "--expected-generation", "1", "--reason", "cli"],
        capture_output=True, text=True, timeout=15, check=False,
    )
    assert r_en.returncode == 0 and json.loads(r_en.stdout)["generation"] == 2
    r_err = subprocess.run(
        [sys.executable, "-B", "-m", "pilots.network.custodian", "status",
         "--directory", str(tmp_path / "missing")],
        capture_output=True, text=True, timeout=15, check=False,
    )
    assert r_err.returncode == 1 and not r_err.stdout and json.loads(r_err.stderr)["error"] == cust.ERR_MISSING

    # Re-enrolling same run_id and overlapping custodian key refused.
    clab = CustodyLab(tmp_path / "sub", base_source)
    with pytest.raises(c.OperatorError, match=cust.ERR_CONFLICT):
        clab.custodian.enroll(
            inventory=clab.approval, trust_files=clab.trust_files,
            run_id=clab.run_id, signed=clab.init_signed,
        )
    # Disabled custodian refuses mutations.
    clab.custodian.set_enabled(enabled=False, expected_generation=2, reason="pause")
    with pytest.raises(c.OperatorError, match=cust.ERR_DISABLED):
        clab.client.check(clab.approval, clab.run_id)
    # Forbidden file inside custodian dir fails closed.
    rogue = clab.c_dir / "root.key"
    c.atomic_write_new_mode(rogue, b"x" * 32, 0o600)
    with pytest.raises(c.OperatorError, match="ERR_OP_SEPARATION"):
        clab.custodian.status(check_binaries=False)
    rogue.unlink()
