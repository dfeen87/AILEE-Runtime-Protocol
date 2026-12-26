"""Local lifecycle, publication and concurrent signer recovery exercises."""

import json
import socket
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from pilots.network import components as c, handoff as h, lifecycle as life
from pilots.network.tests.test_review_48b import (
    _sign, _update, _write, bins, chain, edge_pki, full_lab,
)


def test_concurrent_sign_and_replay_even_with_signed_claim(chain, tmp_path, monkeypatch):
    p, w, (one, two, _), key = chain
    a, b = tmp_path / "a", tmp_path / "b"
    with ThreadPoolExecutor(2) as workers:
        results = list(workers.map(lambda out: _sign(w, one, out), [a, b]))
    assert results[0] == results[1]
    for name in ("handoff-response.json", "witness.sig", "checkpoint.cbor"):
        assert (a / name).read_bytes() == (b / name).read_bytes()
    assert c.validate_component(w)["signed_count"] == 1
    with pytest.raises(c.OperatorError, match="PRIOR"):
        h.sign_handoff(w, handoff_dir=two, out_dir=tmp_path / "bad",
                       previous_checkpoint=a / "checkpoint.cbor", previous_digest="44"*32)
    def verify():
        h.verify_handoff_response(p, handoff_dir=one, response_dir=a, expected_witness_key=key)
    real = h._verify_bundle_offline
    def replace_during_replay(**kw):
        result = real(**kw)
        path = a / "checkpoint.cbor"
        _write(path, path.read_bytes())
        return result
    with monkeypatch.context() as m:
        m.setattr(h, "_verify_bundle_offline", replace_during_replay)
        with pytest.raises(c.OperatorError, match="MUTATED"):
            verify()
    # Even a properly signed offline assertion cannot replace recipient replay.
    other = (two / "bundle.cbor").read_bytes()
    digest = h.sha256_bytes(other).hex()
    _write(one / "bundle.cbor", other)
    _update(one / "handoff.json", bundle_sha256=digest, bundle_bytes=len(other))
    path = a / "handoff-response.json"
    body = json.loads(path.read_bytes())
    body.pop("response_signature")
    body.update(bundle_sha256=digest, request_sha256=h.sha256_bytes((one / "handoff.json").read_bytes()).hex())
    signer = h.operator.load_key(w / "signer/witness.key", bytes.fromhex(key))
    body["response_signature"] = signer.sign(h._RESPONSE_DOMAIN + c.encode_canonical_json(body)).hex()
    _write(path, c.encode_canonical_json(body))
    with pytest.raises(c.OperatorError, match="HANDOFF_MISMATCH"):
        verify()


def test_guarded_loopback_listener_ownership_and_revocation(full_lab, monkeypatch):
    d = full_lab["dirs"]["server_a"]
    with pytest.raises(c.OperatorError, match="CONFIG_CHANGED"):
        c.set_enabled(d, enabled=True, expected_generation=1, expected_config_sha256="11"*32, reason="old")
    c.set_enabled(d, enabled=True, expected_generation=1, reason="test")
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        endpoint = sock.getsockname()
    # Only the bind address and readiness check are redirected. No LAN traffic.
    monkeypatch.setattr(life, "_check_private_endpoint", lambda _: endpoint)
    start = lambda: life.start_component(d, authorize_start=True, expected_generation=2)
    path = life._pid_path(d)
    def assert_closed():
        with closing(socket.socket()) as client:
            assert client.connect_ex(endpoint) != 0
    with c.directory_lock(d / "run"):
        assert life.status_component(d, check_binaries=False)["running"] is None
        with pytest.raises(c.OperatorError, match="IDENTITY"):
            life.stop_component(d)
        with pytest.raises(c.OperatorError, match="IDENTITY"):
            c.set_enabled(d, enabled=False, expected_generation=2, reason="ambiguous")
    with monkeypatch.context() as m:
        def interrupted(*args, **kwargs):
            raise OSError("simulated publication failure")
        m.setattr(life, "atomic_write_new_mode", interrupted)
        with pytest.raises(OSError):
            start()
        assert_closed()
    try:
        assert start()["started"]
        assert life.is_server_running(d)
        with closing(socket.create_connection(endpoint, timeout=2)):
            pass
        path.unlink()
        with c.directory_lock(d / "run", timeout=3):
            assert_closed()
        assert start()["started"]
        assert life.stop_component(d)["stopped"]
        assert_closed()
    finally:
        if path.exists():
            path.unlink()
        with c.directory_lock(d / "run", timeout=3):
            assert_closed()
    c.set_enabled(d, enabled=False, expected_generation=2, reason="finished")
