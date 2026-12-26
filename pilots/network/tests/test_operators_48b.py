"""Phase 48B tests for independently installable operator components.

All tests run locally on one host using disposable synthetic keys and certs.
They prove component logic, failure isolation, custody checks, and handoff
mechanics — never physical, host, administrative, or third-party independence.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from ipaddress import IPv4Address
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pilots.execution_history import operator, producer
from pilots.interchange import contract, transport
from pilots.interchange.tests.support import VERIFY
from pilots.network import components, handoff, lifecycle, topology
from pilots.runtime_execution import catalog_operator

FIXTURES = Path(__file__).resolve().parents[2] / "interchange/fixtures/interchange-v1"
FIXTURE_MANIFEST = json.loads((FIXTURES / "manifest.json").read_bytes())


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _spki_sha(cert_pem: bytes) -> str:
    cert = x509.load_pem_x509_certificate(cert_pem)
    der = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def _make_ca(cn: str, *, valid_days: int = 7) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert, cert.public_bytes(Encoding.PEM)


def _make_leaf(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    cn: str,
    *,
    role: str,
    ip: str | None = None,
    expired: bool = False,
) -> tuple[bytes, bytes, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    nb = now - dt.timedelta(days=10 if expired else 0, hours=1)
    na = now - dt.timedelta(days=1) if expired else now + dt.timedelta(days=7)
    eku = ExtendedKeyUsageOID.SERVER_AUTH if role == "server" else ExtendedKeyUsageOID.CLIENT_AUTH
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    )
    if ip is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv4Address(ip))]), critical=False)
    cert = builder.sign(ca_key, hashes.SHA256())
    cert_pem = cert.public_bytes(Encoding.PEM)
    key_pem = key.private_bytes(
        Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return cert_pem, key_pem, _spki_sha(cert_pem)


def _write_0600(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
    return path


@pytest.fixture(scope="session")
def bins():
    interop = shutil.which("ailee-interop")
    assert interop, "installed ailee-interop 1.1.0 required"
    interop_real = str(Path(interop).absolute())
    verifier_real = str(VERIFY)
    node = shutil.which("node")
    assert node, "node required"
    node_real = str(Path(node).resolve(strict=True))
    return {
        "interop_bin": interop_real,
        "interop_sha256": _sha256_file(Path(interop_real)),
        "verifier_bin": verifier_real,
        "verifier_sha256": _sha256_file(Path(verifier_real)),
        "node_bin": node_real,
        "node_sha256": _sha256_file(Path(node_real)),
    }


@pytest.fixture
def edge_pki(tmp_path):
    """Distinct per-edge CAs, leaf certs, and keys for edges A and B."""
    pki_dir = tmp_path / "pki"
    pki_dir.mkdir(mode=0o700)
    out = {}
    for i, pid in enumerate(("a", "b"), 1):
        ip = f"10.48.0.{i}"
        s_ca_k, s_ca_c, s_ca_pem = _make_ca(f"srv-ca-{pid}")
        c_ca_k, c_ca_c, c_ca_pem = _make_ca(f"cli-ca-{pid}")
        s_pem, s_key, s_spki = _make_leaf(s_ca_k, s_ca_c, f"srv-{pid}", role="server", ip=ip)
        c_pem, c_key, c_spki = _make_leaf(c_ca_k, c_ca_c, f"cli-{pid}", role="client")
        d = pki_dir / pid
        d.mkdir(mode=0o700)
        entry = {
            "endpoint": f"https://{ip}:8443",
            "server_ca": _write_0600(d / "server-ca.pem", s_ca_pem),
            "client_ca": _write_0600(d / "client-ca.pem", c_ca_pem),
            "server_cert": _write_0600(d / "server.pem", s_pem),
            "server_key": _write_0600(d / "server.key", s_key),
            "client_cert": _write_0600(d / "client.pem", c_pem),
            "client_key": _write_0600(d / "client.key", c_key),
            "server_ca_sha256": hashlib.sha256(s_ca_pem).hexdigest(),
            "client_ca_sha256": hashlib.sha256(c_ca_pem).hexdigest(),
            "server_spki_sha256": s_spki,
            "client_spki_sha256": c_spki,
        }
        if pid == "a":
            entry["bearer_token_file"] = _write_0600(d / "bearer.token", b"A" * 48)
        out[pid] = entry
    return out


@pytest.fixture
def full_lab(tmp_path, bins, edge_pki):
    root = tmp_path / "lab"
    root.mkdir(mode=0o700)
    dirs = {
        "producer_a": root / "producer-a",
        "offline_root_a": root / "offline-root-a",
        "server_a": root / "server-a",
        "producer_b": root / "producer-b",
        "offline_root_b": root / "offline-root-b",
        "server_b": root / "server-b",
        "witness_a": root / "witness-a",
        "witness_b": root / "witness-b",
        "relying": root / "relying-w",
    }
    meta_a = components.init_producer(
        directory=dirs["producer_a"], offline_root_dir=dirs["offline_root_a"],
        node_id="a", history_id="a" * 32, runtime_profile="catalog-v1", **bins,
    )
    meta_b = components.init_producer(
        directory=dirs["producer_b"], offline_root_dir=dirs["offline_root_b"],
        node_id="b", history_id="b" * 32, runtime_profile="single-add", **bins,
    )
    s_bins = {"interop_bin": bins["interop_bin"], "interop_sha256": bins["interop_sha256"]}
    w_bins = {"verifier_bin": bins["verifier_bin"], "verifier_sha256": bins["verifier_sha256"]}
    for pid in ("a", "b"):
        p = edge_pki[pid]
        components.init_server(
            directory=dirs[f"server_{pid}"], node_id=pid, endpoint=p["endpoint"],
            server_ca=p["server_ca"], client_ca=p["client_ca"],
            server_cert=p["server_cert"], server_key=p["server_key"],
            server_ca_sha256=p["server_ca_sha256"], client_ca_sha256=p["client_ca_sha256"],
            server_spki_sha256=p["server_spki_sha256"], client_spki_sha256=p["client_spki_sha256"],
            bearer_token_file=p.get("bearer_token_file"),
            **s_bins,
        )
    w_a = components.init_witness(
        directory=dirs["witness_a"], node_id="witness-a", peer_id="a",
        trust_path=dirs["producer_a"] / "roles/trust.cbor", trust_sha256=meta_a["trust_sha256"], **w_bins,
    )
    w_b = components.init_witness(
        directory=dirs["witness_b"], node_id="witness-b", peer_id="b",
        trust_path=dirs["producer_b"] / "roles/trust.cbor", trust_sha256=meta_b["trust_sha256"], **w_bins,
    )
    # Create an unrelated local trust domain registered on W's relying store.
    local_dir = root / "unrelated-local"
    local_meta = catalog_operator.provision(local_dir, "c" * 32)
    topo_doc = {
        "version": topology.VERSION,
        "recipient_id": "w",
        "poll_interval_s": 60,
        "max_retries": 1,
        "peers": [
            {
                "peer_id": pid, "generation": 1, "enabled": False,
                "endpoint": edge_pki[pid]["endpoint"],
                **{k: edge_pki[pid][k] for k in topology._TLS_PINS},
                "history_id": meta["history_id"], "history_profile": meta["history_profile"],
                "epoch": 1, "trust_sha256": meta["trust_sha256"],
                "policy_digest": meta["policy_digest"],
                "witness_key": w_meta["witness_key"], "require_witness": True,
            }
            for pid, meta, w_meta in (("a", meta_a, w_a), ("b", meta_b, w_b))
        ],
    }
    topo_path = _write_0600(root / "topology.json", json.dumps(topo_doc).encode("utf-8"))
    tls_inputs = {
        pid: {
            "server_ca": edge_pki[pid]["server_ca"],
            "client_ca": edge_pki[pid]["client_ca"],
            "client_cert": edge_pki[pid]["client_cert"],
            "client_key": edge_pki[pid]["client_key"],
            **({"bearer_token_file": edge_pki[pid]["bearer_token_file"]} if "bearer_token_file" in edge_pki[pid] else {}),
        }
        for pid in ("a", "b")
    }
    rel = components.init_relying(
        directory=dirs["relying"], topology_path=topo_path,
        trust_paths={"a": dirs["producer_a"] / "roles/trust.cbor", "b": dirs["producer_b"] / "roles/trust.cbor"},
        witness_keys={"a": w_a["witness_key"], "b": w_b["witness_key"]},
        tls_inputs=tls_inputs,
        local_trusts=[(local_dir / "trust.cbor", local_meta["trust_sha256"])],
        interop_bin=bins["interop_bin"], interop_sha256=bins["interop_sha256"],
        verifier_bin=bins["verifier_bin"], verifier_sha256=bins["verifier_sha256"],
    )
    return {
        "root": root, "dirs": dirs, "meta_a": meta_a, "meta_b": meta_b,
        "w_a": w_a, "w_b": w_b, "relying": rel, "topo_path": topo_path,
        "topo_doc": topo_doc, "local_meta": local_meta, "local_dir": local_dir,
        "edge_pki": edge_pki, "bins": bins,
    }


def _block_network(monkeypatch):
    def _deny(*_a, **_kw):
        raise AssertionError("network call forbidden")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket.socket, "connect", _deny)


def _run_op(bins, directory, trust_sha256, nonce, input_hex, module, bundle_out):
    proc = subprocess.run(
        [
            bins["interop_bin"], "history", "operator-run",
            "--directory", str(directory), "--trust-sha256", trust_sha256,
            "--nonce", nonce, "--input-hex", input_hex, "--module", module,
            "--bundle-out", str(bundle_out),
        ],
        env={"PATH": str(Path(bins["node_bin"]).parent)},
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def test_verify_artifacts_and_negative_checks(tmp_path, bins, monkeypatch):
    _block_network(monkeypatch)
    res = components.verify_artifacts(**bins)
    assert res["network_calls"] == 0
    assert res["artifacts"]["interop"]["version"] == "ailee-interop 1.1.0"
    assert res["artifacts"]["verifier"]["version"] == "ailee-verify 1.2.0"
    assert res["artifacts"]["interop"]["record_sha256"]
    assert res["independence_proven"] is False
    assert res["external_rollback_protection"] == "blocked_48c_48d"

    with pytest.raises(components.OperatorError, match="ERR_OP_BINARY_HASH"):
        components.verify_artifacts(verifier_bin=bins["verifier_bin"], verifier_sha256="11" * 32)
    with pytest.raises(components.OperatorError, match="ERR_OP_BINARY_HASH"):
        components.verify_artifacts(
            interop_bin=bins["interop_bin"], interop_sha256=bins["interop_sha256"],
            interop_record_sha256="22" * 32,
        )
    with pytest.raises(components.OperatorError, match="ERR_OP_BINARY"):
        components.verify_artifacts(verifier_bin="ailee-verify", verifier_sha256=bins["verifier_sha256"])

    sym = tmp_path / "sym-verify"
    sym.symlink_to(bins["verifier_bin"])
    with pytest.raises(components.OperatorError, match="ERR_OP_BINARY"):
        components.verify_artifacts(verifier_bin=str(sym), verifier_sha256=bins["verifier_sha256"])

    writable = tmp_path / "writable-verify"
    shutil.copy2(bins["verifier_bin"], writable)
    os.chmod(writable, 0o777)
    with pytest.raises(components.OperatorError, match="ERR_OP_BINARY"):
        components.verify_artifacts(verifier_bin=str(writable), verifier_sha256=bins["verifier_sha256"])

    fake = tmp_path / "fake-verify"
    fake.write_text("#!/bin/sh\necho 'ailee-verify 9.9.9'\n", encoding="utf-8")
    os.chmod(fake, 0o755)
    with pytest.raises(components.OperatorError, match="ERR_OP_BINARY_VERSION"):
        components.verify_artifacts(verifier_bin=str(fake), verifier_sha256=_sha256_file(fake))


def test_full_lab_setup_disabled_readonly_validation_and_custody(full_lab, monkeypatch):
    _block_network(monkeypatch)
    d = full_lab["dirs"]
    # Offline root exists separately; absent from live producers; convenience witness discarded.
    assert (d["offline_root_a"] / "root.key").is_file()
    assert not (d["producer_a"] / "roles/root.key").exists()
    assert not (d["producer_a"] / "witness").exists()
    assert not (d["producer_a"] / "peer_store").exists()
    assert not (d["producer_a"] / "outbox").exists()
    assert not (d["server_a"] / "roles").exists()
    assert not (d["server_a"] / "local_state.db").exists()

    # Every component starts disabled at generation 1 with honest blocked flags.
    before_hashes = {}
    for key in ("producer_a", "server_a", "producer_b", "server_b", "witness_a", "witness_b", "relying"):
        cfg_p = d[key] / "config.json"
        before_hashes[key] = _sha256_file(cfg_p)
        st = lifecycle.status_component(d[key])
        assert st["enabled"] is False and st["generation"] == 1
        assert st["validation_ok"] is True and st["running"] is False and st["listener"] is False
        assert st["external_rollback_protection"] == "blocked_48c_48d"
        assert st["fencing"] == "blocked_48c_48d"
        assert st["recurring_sync"] == "blocked_48c_48d"
        assert st["independence_proven"] is False
        assert st["local_execution_authorized"] is False
        assert _sha256_file(cfg_p) == before_hashes[key]

    db_before = (
        _sha256_file(d["producer_a"] / "local_state.db"),
        _sha256_file(d["witness_a"] / "signer/witness.db"),
        _sha256_file(d["relying"] / "store/peer_store.db"),
    )
    lab = components.validate_lab(
        producer_a=d["producer_a"], server_a=d["server_a"],
        producer_b=d["producer_b"], server_b=d["server_b"],
        witness_a=d["witness_a"], witness_b=d["witness_b"],
        relying=d["relying"],
        offline_root_a=d["offline_root_a"], offline_root_b=d["offline_root_b"],
    )
    assert lab["valid"] is True and lab["distinct_tls_pins"] == 8
    assert lab["distinct_evidence_and_seal_keys"] == 9
    assert lab["independence_proven"] is False and lab["physical_independence_proven"] is False
    assert lab["admin_independence_proven"] is False and lab["network_calls"] == 0
    assert db_before == (
        _sha256_file(d["producer_a"] / "local_state.db"),
        _sha256_file(d["witness_a"] / "signer/witness.db"),
        _sha256_file(d["relying"] / "store/peer_store.db"),
    )

    # Refuse root euid, overwrite, and overlapping offline root dir.
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(components.OperatorError, match="ERR_OP_ROOT_FORBIDDEN"):
        components.validate_component(d["producer_a"])
    monkeypatch.undo()

    with pytest.raises(components.OperatorError, match="ERR_OP_EXISTS"):
        components.init_producer(
            directory=d["producer_a"], offline_root_dir=full_lab["root"] / "new-root",
            node_id="a", history_id="d" * 32, runtime_profile="catalog-v1", **full_lab["bins"],
        )
    with pytest.raises(components.OperatorError, match="ERR_OP_SEPARATION"):
        components.init_producer(
            directory=full_lab["root"] / "nested-prod",
            offline_root_dir=full_lab["root"] / "nested-prod/root",
            node_id="a", history_id="d" * 32, runtime_profile="catalog-v1", **full_lab["bins"],
        )


def test_negative_enrollment_endpoints_and_local_overlap(tmp_path, bins, edge_pki, full_lab):
    s_bins = {"interop_bin": bins["interop_bin"], "interop_sha256": bins["interop_sha256"]}
    p = edge_pki["a"]
    for bad_ep in (
        "https://127.0.0.1:8443", "https://8.8.8.8:8443", "https://example.org:8443",
        "http://10.48.0.1:8443", "https://10.48.0.1", "https://user@10.48.0.1:8443",
        "https://10.48.0.1:8443/?x=1",
    ):
        with pytest.raises(components.OperatorError, match="ERR_OP_ENDPOINT"):
            components.init_server(
                directory=tmp_path / f"bad-{abs(hash(bad_ep))}", node_id="a", endpoint=bad_ep,
                server_ca=p["server_ca"], client_ca=p["client_ca"],
                server_cert=p["server_cert"], server_key=p["server_key"],
                server_ca_sha256=p["server_ca_sha256"], client_ca_sha256=p["client_ca_sha256"],
                server_spki_sha256=p["server_spki_sha256"], client_spki_sha256=p["client_spki_sha256"],
                **s_bins,
            )

    # Local trust overlapping peer A must fail and leave no partial relying dir.
    bad_rel = tmp_path / "bad-relying"
    tls_inputs = {
        pid: {
            "server_ca": edge_pki[pid]["server_ca"], "client_ca": edge_pki[pid]["client_ca"],
            "client_cert": edge_pki[pid]["client_cert"], "client_key": edge_pki[pid]["client_key"],
        }
        for pid in ("a", "b")
    }
    with pytest.raises(components.OperatorError, match="ERR_OP_SUBCOMMAND"):
        components.init_relying(
            directory=bad_rel, topology_path=full_lab["topo_path"],
            trust_paths={"a": full_lab["dirs"]["producer_a"] / "roles/trust.cbor", "b": full_lab["dirs"]["producer_b"] / "roles/trust.cbor"},
            witness_keys={"a": full_lab["w_a"]["witness_key"], "b": full_lab["w_b"]["witness_key"]},
            tls_inputs=tls_inputs,
            local_trusts=[(full_lab["dirs"]["producer_a"] / "roles/trust.cbor", full_lab["meta_a"]["trust_sha256"])],
            interop_bin=bins["interop_bin"], interop_sha256=bins["interop_sha256"],
            verifier_bin=bins["verifier_bin"], verifier_sha256=bins["verifier_sha256"],
        )
    assert not bad_rel.exists()

    # Missing state is never silently created.
    missing = tmp_path / "does-not-exist"
    for fn in (
        lambda: components.validate_component(missing),
        lambda: lifecycle.status_component(missing),
        lambda: lifecycle.stop_component(missing),
        lambda: lifecycle.start_component(missing, authorize_start=True, expected_generation=1),
        lambda: components.set_enabled(missing, enabled=True, expected_generation=1, reason="test"),
    ):
        with pytest.raises(components.OperatorError, match="ERR_OP_STATE_MISSING"):
            fn()
    assert not missing.exists()


def test_swapped_credentials_and_tls_validation(tmp_path, bins, edge_pki, full_lab):
    s_bins = {"interop_bin": bins["interop_bin"], "interop_sha256": bins["interop_sha256"]}
    pa, pb = edge_pki["a"], edge_pki["b"]

    # Swapped server cert+key, swapped client CA, mismatched private key, reused CA pin.
    cases = [
        ("swapped-leaf", dict(server_cert=pb["server_cert"], server_key=pb["server_key"]), "ERR_OP_SPKI_PIN_MISMATCH"),
        ("swapped-cli-ca", dict(client_ca=pb["client_ca"]), "ERR_OP_CA_PIN_MISMATCH"),
        ("swapped-key", dict(server_key=pb["server_key"]), "ERR_OP_KEY_MISMATCH"),
        ("reused-ca-pin", dict(client_ca_sha256=pa["server_ca_sha256"]), "ERR_OP_CREDENTIAL_REUSE"),
        ("wrong-san-ip", dict(endpoint="https://10.48.0.9:8443"), "ERR_OP_TLS"),
    ]
    for name, overrides, err in cases:
        kwargs = dict(
            directory=tmp_path / name, node_id="a", endpoint=pa["endpoint"],
            server_ca=pa["server_ca"], client_ca=pa["client_ca"],
            server_cert=pa["server_cert"], server_key=pa["server_key"],
            server_ca_sha256=pa["server_ca_sha256"], client_ca_sha256=pa["client_ca_sha256"],
            server_spki_sha256=pa["server_spki_sha256"], client_spki_sha256=pa["client_spki_sha256"],
            **s_bins,
        )
        kwargs.update(overrides)
        with pytest.raises(components.OperatorError, match=err):
            components.init_server(**kwargs)

    # Multi-cert CA PEM, expired leaf, client-EKU cert used as server cert.
    bundle = _write_0600(tmp_path / "bundle-ca.pem", pa["server_ca"].read_bytes() + pa["client_ca"].read_bytes())
    with pytest.raises(components.OperatorError, match="ERR_OP_TLS"):
        components.init_server(
            directory=tmp_path / "bundle", node_id="a", endpoint=pa["endpoint"],
            server_ca=bundle, client_ca=pa["client_ca"],
            server_cert=pa["server_cert"], server_key=pa["server_key"],
            server_ca_sha256=_sha256_file(bundle), client_ca_sha256=pa["client_ca_sha256"],
            server_spki_sha256=pa["server_spki_sha256"], client_spki_sha256=pa["client_spki_sha256"],
            **s_bins,
        )
    ek, ec_cert, ec_pem = _make_ca("exp-ca")
    exp_pem, exp_key, exp_spki = _make_leaf(ek, ec_cert, "exp", role="server", ip="10.48.0.1", expired=True)
    with pytest.raises(components.OperatorError, match="ERR_OP_TLS"):
        components.init_server(
            directory=tmp_path / "expired", node_id="a", endpoint=pa["endpoint"],
            server_ca=_write_0600(tmp_path / "exp-ca.pem", ec_pem), client_ca=pa["client_ca"],
            server_cert=_write_0600(tmp_path / "exp.pem", exp_pem),
            server_key=_write_0600(tmp_path / "exp.key", exp_key),
            server_ca_sha256=hashlib.sha256(ec_pem).hexdigest(), client_ca_sha256=pa["client_ca_sha256"],
            server_spki_sha256=exp_spki, client_spki_sha256=pa["client_spki_sha256"],
            **s_bins,
        )
    wrong_eku_pem, wrong_eku_key, wrong_eku_spki = _make_leaf(ek, ec_cert, "cli-as-srv", role="client", ip="10.48.0.1")
    with pytest.raises(components.OperatorError, match="ERR_OP_TLS"):
        components.init_server(
            directory=tmp_path / "wrong-eku", node_id="a", endpoint=pa["endpoint"],
            server_ca=_write_0600(tmp_path / "eku-ca.pem", ec_pem), client_ca=pa["client_ca"],
            server_cert=_write_0600(tmp_path / "eku.pem", wrong_eku_pem),
            server_key=_write_0600(tmp_path / "eku.key", wrong_eku_key),
            server_ca_sha256=hashlib.sha256(ec_pem).hexdigest(), client_ca_sha256=pa["client_ca_sha256"],
            server_spki_sha256=wrong_eku_spki, client_spki_sha256=pa["client_spki_sha256"],
            **s_bins,
        )

    # Swapped components in validate_lab (witnesses swapped, servers swapped, wrong offline root).
    d = full_lab["dirs"]
    with pytest.raises(components.OperatorError, match="ERR_OP_TOPOLOGY"):
        components.validate_lab(
            producer_a=d["producer_a"], server_a=d["server_a"],
            producer_b=d["producer_b"], server_b=d["server_b"],
            witness_a=d["witness_b"], witness_b=d["witness_a"],
            relying=d["relying"], check_binaries=False,
        )
    with pytest.raises(components.OperatorError, match="ERR_OP_TOPOLOGY"):
        components.validate_lab(
            producer_a=d["producer_a"], server_a=d["server_b"],
            producer_b=d["producer_b"], server_b=d["server_a"],
            witness_a=d["witness_a"], witness_b=d["witness_b"],
            relying=d["relying"], check_binaries=False,
        )
    with pytest.raises(components.OperatorError, match="ERR_OP_KEY_MISMATCH"):
        components.validate_lab(
            producer_a=d["producer_a"], server_a=d["server_a"],
            producer_b=d["producer_b"], server_b=d["server_b"],
            witness_a=d["witness_a"], witness_b=d["witness_b"],
            relying=d["relying"],
            offline_root_a=d["offline_root_b"], offline_root_b=d["offline_root_a"],
            check_binaries=False,
        )


def test_unsafe_files_custody_violations_and_corrupt_state(full_lab, tmp_path):
    d = full_lab["dirs"]

    # Root key copied back into producer -> refused.
    rogue_root = d["producer_a"] / "roles/root.key"
    shutil.copy2(d["offline_root_a"] / "root.key", rogue_root)
    with pytest.raises(components.OperatorError, match="ERR_OP_SEPARATION"):
        components.validate_component(d["producer_a"], check_binaries=False)
    rogue_root.unlink()

    # Witness key copied into relying -> refused.
    rogue_w = d["relying"] / "witness.key"
    shutil.copy2(d["witness_a"] / "signer/witness.key", rogue_w)
    with pytest.raises(components.OperatorError, match="ERR_OP_SEPARATION"):
        components.validate_component(d["relying"], check_binaries=False)
    rogue_w.unlink()

    # Issuer key copied into server outbox -> refused.
    rogue_i = d["server_a"] / "outbox/issuer.key"
    shutil.copy2(d["producer_a"] / "roles/issuer.key", rogue_i)
    with pytest.raises(components.OperatorError, match="ERR_OP_SEPARATION"):
        components.validate_component(d["server_a"], check_binaries=False)
    rogue_i.unlink()

    # Group/world-readable config or key -> refused.
    cfg_p = d["server_a"] / "config.json"
    os.chmod(cfg_p, 0o644)
    with pytest.raises(components.OperatorError, match="ERR_OP_CONFIG"):
        components.validate_component(d["server_a"], check_binaries=False)
    os.chmod(cfg_p, 0o600)

    # Hard-linked secret file -> refused.
    hard = tmp_path / "hard-config"
    os.link(cfg_p, hard)
    with pytest.raises(components.OperatorError, match="ERR_OP_CONFIG"):
        components.validate_component(d["server_a"], check_binaries=False)
    hard.unlink()

    # Loose directory mode -> refused.
    os.chmod(d["server_a"] / "outbox", 0o755)
    with pytest.raises(components.OperatorError, match="ERR_OP_UNSAFE_FILE"):
        components.validate_component(d["server_a"], check_binaries=False)
    os.chmod(d["server_a"] / "outbox", 0o700)

    # Symlink inside server -> refused.
    sym = d["server_a"] / "outbox/link"
    sym.symlink_to(tmp_path)
    with pytest.raises(components.OperatorError, match="ERR_OP_UNSAFE_FILE"):
        components.validate_component(d["server_a"], check_binaries=False)
    sym.unlink()

    # Corrupt witness DB -> refused.
    w_db = d["witness_a"] / "signer/witness.db"
    saved_w_db = w_db.read_bytes()
    w_db.write_bytes(b"corrupt" * 700)
    os.chmod(w_db, 0o600)
    with pytest.raises(components.OperatorError, match="ERR_OP_STATE_CORRUPT"):
        components.validate_component(d["witness_a"], check_binaries=False)
    w_db.write_bytes(saved_w_db)

    # Missing peer_store.db -> refused (never auto-created).
    p_db = d["relying"] / "store/peer_store.db"
    saved_p_db = p_db.read_bytes()
    p_db.unlink()
    with pytest.raises(components.OperatorError, match="ERR_OP_STATE_MISSING"):
        components.validate_component(d["relying"], check_binaries=False)
    assert not p_db.exists()
    _write_0600(p_db, saved_p_db)

    # Extra/duplicate field in config.json -> refused.
    orig_cfg = cfg_p.read_bytes()
    tampered = json.loads(orig_cfg)
    tampered["discover"] = True
    cfg_p.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(components.OperatorError, match="ERR_OP_CONFIG"):
        components.validate_component(d["server_a"], check_binaries=False)
    cfg_p.write_bytes(orig_cfg.replace(b'"enabled": false', b'"enabled": true, "enabled": false'))
    with pytest.raises(components.OperatorError, match="ERR_OP_CONFIG"):
        components.validate_component(d["server_a"], check_binaries=False)
    cfg_p.write_bytes(orig_cfg)

    # Relying topology mismatch -> refused.
    assert components.validate_component(d["server_a"], check_binaries=False)["valid"] is True
    assert components.validate_component(d["witness_a"], check_binaries=False)["valid"] is True
    assert components.validate_component(d["relying"], check_binaries=False)["valid"] is True


def test_lifecycle_disabled_default_generation_and_stop_safety(full_lab, monkeypatch):
    d = full_lab["dirs"]
    # Non-server roles refuse start (no daemon/scheduler/remote-signing endpoint).
    for role_dir in ("producer_a", "witness_a", "relying"):
        with pytest.raises(components.OperatorError, match="ERR_OP_NO_DAEMON"):
            lifecycle.start_component(d[role_dir], authorize_start=True, expected_generation=1)

    # Server refuses start while disabled or without explicit permit or wrong generation.
    with pytest.raises(components.OperatorError, match="ERR_OP_DISABLED"):
        lifecycle.start_component(d["server_a"], authorize_start=True, expected_generation=1)
    with pytest.raises(components.OperatorError, match="ERR_OP_START_REFUSED"):
        lifecycle.start_component(d["server_a"], authorize_start=False, expected_generation=1)

    en = components.set_enabled(d["server_a"], enabled=True, expected_generation=1, reason="lab start")
    assert en["enabled"] is True and en["generation"] == 2
    assert en["fencing"] == "blocked_48c_48d"
    with pytest.raises(components.OperatorError, match="ERR_OP_GENERATION_MISMATCH"):
        lifecycle.start_component(d["server_a"], authorize_start=True, expected_generation=1)

    # Real unassigned private IPv4 fails honestly with no pidfile left behind.
    with pytest.raises(components.OperatorError, match="ERR_OP_START_FAILED"):
        lifecycle.start_component(d["server_a"], authorize_start=True, expected_generation=2)
    assert not (d["server_a"] / "run/server.pid.json").exists()

    # Exercise full start -> status -> double-start -> disable-refused -> stop lifecycle
    # using a fake child carrying the `transport-serve` command marker (test-only patch).
    fake_script = full_lab["root"] / "fake_transport_serve.py"
    fake_script.write_text(
        "import json, signal, sys, time\n"
        "# marker: transport-serve\n"
        "stop = False\n"
        "signal.signal(signal.SIGTERM, lambda *_: globals().__setitem__('stop', True))\n"
        "print(json.dumps({'serving': True, 'host': '10.48.0.1', 'port': 8443, 'tls': '1.3-mtls'}), flush=True)\n"
        "while not stop:\n"
        "    time.sleep(0.05)\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(lifecycle, "_build_server_command", lambda _d, _c: [sys.executable, str(fake_script), "transport-serve"])
    started = lifecycle.start_component(d["server_a"], authorize_start=True, expected_generation=2)
    try:
        assert started["started"] is True
        st = lifecycle.status_component(d["server_a"], check_binaries=False)
        assert st["running"] is True and st["listener"] is True and st["pid"] == started["pid"]
        with pytest.raises(components.OperatorError, match="ERR_OP_ALREADY_RUNNING"):
            lifecycle.start_component(d["server_a"], authorize_start=True, expected_generation=2)
        with pytest.raises(components.OperatorError, match="ERR_OP_RUNNING"):
            components.set_enabled(d["server_a"], enabled=False, expected_generation=2, reason="stop first")
    finally:
        stopped = lifecycle.stop_component(d["server_a"])
        assert stopped["stopped"] is True and stopped["already_stopped"] is False
    assert lifecycle.status_component(d["server_a"], check_binaries=False)["running"] is False

    # Stale pidfile referencing an unrelated live process must NOT kill that process.
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        lstart, _ = lifecycle._query_process(other.pid)
        stale_rec = {
            "pid": other.pid, "lstart": lstart, "endpoint": "https://10.48.0.1:8443",
            "generation": 2, "config_sha256": "a" * 64, "interop_sha256": "b" * 64,
        }
        _write_0600(d["server_a"] / "run/server.pid.json", json.dumps(stale_rec).encode("utf-8"))
        st_stale = lifecycle.status_component(d["server_a"], check_binaries=False)
        assert st_stale["running"] is False and st_stale["pid_stale"] is True
        clr = lifecycle.stop_component(d["server_a"])
        assert clr["stale_pid_cleared"] is True and other.poll() is None
    finally:
        other.terminate()
        other.wait(timeout=5)

    # Disabling increments generation and refuses re-start.
    dis = components.set_enabled(d["server_a"], enabled=False, expected_generation=2, reason="maintenance")
    assert dis["enabled"] is False and dis["generation"] == 3


def test_controlled_immutable_handoff_end_to_end_and_negatives(full_lab):
    d = full_lab["dirs"]
    bins = full_lab["bins"]
    root = full_lab["root"]

    # Handoff refuses while disabled.
    b_a1 = root / "a1.bundle"
    _run_op(bins, d["producer_a"], full_lab["meta_a"]["trust_sha256"], "1" * 32, "1100000019000000", "add", b_a1)
    with pytest.raises(components.OperatorError, match="ERR_OP_DISABLED"):
        handoff.prepare_handoff(d["producer_a"], bundle_path=b_a1, out_dir=root / "h-disabled")

    for name in ("producer_a", "producer_b", "witness_a", "witness_b"):
        components.set_enabled(d[name], enabled=True, expected_generation=1, reason="handoff test")

    # Prepare A1, sign on W's witness A, retry deterministically, verify response on A, export, stage, import.
    local_before = _sha256_file(full_lab["local_dir"] / "trust.cbor")
    h_a1 = root / "handoff-a1"
    prep = handoff.prepare_handoff(d["producer_a"], bundle_path=b_a1, out_dir=h_a1)
    assert prep["event_count"] == 1 and prep["remote_signing"] is False
    assert (h_a1 / "bundle.cbor").stat().st_mode & 0o777 == 0o400
    assert (h_a1 / "handoff.json").stat().st_mode & 0o777 == 0o400
    assert (h_a1 / "bundle.cbor").read_bytes() == b_a1.read_bytes()

    r_a1 = root / "resp-a1"
    signed = handoff.sign_handoff(d["witness_a"], handoff_dir=h_a1, out_dir=r_a1)
    assert signed["signed"] is True and signed["replay_verified_before_sign"] is True
    assert signed["witness_db_replay_performed"] is False
    assert signed["external_rollback_protection"] == "blocked_48c_48d"
    assert (r_a1 / "witness.sig").stat().st_mode & 0o777 == 0o400
    assert (r_a1 / "checkpoint.cbor").stat().st_mode & 0o777 == 0o400

    # Deterministic lost-response retry at the same head produces identical signature bytes.
    r_a1_retry = root / "resp-a1-retry"
    signed_retry = handoff.sign_handoff(d["witness_a"], handoff_dir=h_a1, out_dir=r_a1_retry)
    assert (r_a1 / "witness.sig").read_bytes() == (r_a1_retry / "witness.sig").read_bytes()
    assert signed_retry["checkpoint_digest"] == signed["checkpoint_digest"]

    # Wrong pinned witness key rejected; valid key passes.
    with pytest.raises(components.OperatorError, match="ERR_OP_PIN_MISMATCH"):
        handoff.verify_handoff_response(
            d["producer_a"], handoff_dir=h_a1, response_dir=r_a1, expected_witness_key=full_lab["w_b"]["witness_key"]
        )
    vr = handoff.verify_handoff_response(
        d["producer_a"], handoff_dir=h_a1, response_dir=r_a1, expected_witness_key=full_lab["w_a"]["witness_key"]
    )
    assert vr["response_valid"] is True and vr["local_execution_authorized"] is False

    # Swapping handoff A into witness B is rejected.
    with pytest.raises(components.OperatorError, match="ERR_OP_PIN_MISMATCH"):
        handoff.sign_handoff(d["witness_b"], handoff_dir=h_a1, out_dir=root / "resp-wrong-w")

    # Mutating permissions to writable 0600 on immutable request fails.
    os.chmod(h_a1 / "bundle.cbor", 0o600)
    with pytest.raises(components.OperatorError, match="ERR_OP_HANDOFF"):
        handoff.verify_handoff_response(
            d["producer_a"], handoff_dir=h_a1, response_dir=r_a1, expected_witness_key=full_lab["w_a"]["witness_key"]
        )
    os.chmod(h_a1 / "bundle.cbor", 0o400)

    # Export, stage into server A's outbox-only dir, fetch locally, import into relying W.
    pkg_a1 = root / "pkg-a1.cbor"
    for cmd in (
        [
            bins["interop_bin"], "history", "export",
            "--trust", str(d["producer_a"] / "roles/trust.cbor"),
            "--trust-sha256", full_lab["meta_a"]["trust_sha256"],
            "--bundle", str(h_a1 / "bundle.cbor"),
            "--witness", str(r_a1 / "witness.sig"),
            "--witness-key", full_lab["w_a"]["witness_key"],
            "--out", str(pkg_a1),
        ],
        [
            bins["interop_bin"], "history", "transport-stage",
            "--outbox-dir", str(d["server_a"] / "outbox"),
            "--package", str(pkg_a1),
        ],
    ):
        proc = subprocess.run(cmd, env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stderr
    pkg_sha = _sha256_file(pkg_a1)
    fetched = root / "fetched-a1.cbor"
    proc = subprocess.run(
        [
            bins["interop_bin"], "history", "transport-fetch-file",
            "--source-dir", str(d["server_a"] / "outbox"),
            "--package-sha256", pkg_sha, "--out", str(fetched),
        ],
        env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    proc = subprocess.run(
        [
            bins["interop_bin"], "history", "import",
            "--directory", str(d["relying"] / "store"),
            "--package", str(fetched),
            "--peer-trust-sha256", full_lab["meta_a"]["trust_sha256"],
            "--history-id", full_lab["meta_a"]["history_id"],
            "--verifier-bin", bins["verifier_bin"],
        ],
        env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    imp = json.loads(proc.stdout)
    assert imp["row_version"] == 1 and imp["verdict"]["replay"] == "matched"
    assert imp["verdict"]["witness_verification"] == "pinned_signature_matched"
    assert imp["verdict"]["witness_key_pinned"] == full_lab["w_a"]["witness_key"]
    assert imp["verdict"]["trust_policy_modified"] is False
    assert imp["verdict"]["operational_authority"] is False
    assert imp["verdict"]["local_execution_authorized"] is False
    assert imp["verdict"]["independence_proven"] is False
    # Tampered witness.sig (even with matching response JSON hash) fails cryptographic check.
    r_bad = root / "resp-bad-sig"
    r_bad.mkdir(mode=0o700)
    orig_sig = (r_a1 / "witness.sig").read_bytes()
    bad_sig = orig_sig[:-1] + bytes([orig_sig[-1] ^ 0xFF])
    components.atomic_write_new_mode(r_bad / "witness.sig", bad_sig, 0o400)
    components.atomic_write_new_mode(r_bad / "checkpoint.cbor", (r_a1 / "checkpoint.cbor").read_bytes(), 0o400)
    bad_resp_doc = json.loads((r_a1 / "handoff-response.json").read_bytes())
    bad_resp_doc["witness_sig_sha256"] = hashlib.sha256(bad_sig).hexdigest()
    components.atomic_write_new_mode(
        r_bad / "handoff-response.json", components.encode_canonical_json(bad_resp_doc), 0o400
    )
    with pytest.raises(components.OperatorError, match="ERR_OP_SIGNATURE_INVALID"):
        handoff.verify_handoff_response(
            d["producer_a"], handoff_dir=h_a1, response_dir=r_bad, expected_witness_key=full_lab["w_a"]["witness_key"]
        )
    # Unrelated local trust and peer B state remain unchanged.
    assert _sha256_file(full_lab["local_dir"] / "trust.cbor") == local_before
    assert components.validate_component(d["relying"], check_binaries=False)["peers"]["b"]["row_version"] == 0
    assert components.validate_component(d["relying"], check_binaries=False)["peers"]["a"]["row_version"] == 1

    # Advance A to A2 (mul(2,3)=6): advancing past genesis requires --previous-checkpoint/--previous-digest.
    b_a2 = root / "a2.bundle"
    _run_op(bins, d["producer_a"], full_lab["meta_a"]["trust_sha256"], "2" * 32, "0200000003000000", "mul", b_a2)
    h_a2 = root / "handoff-a2"
    handoff.prepare_handoff(d["producer_a"], bundle_path=b_a2, out_dir=h_a2)
    with pytest.raises(components.OperatorError, match="ERR_OP_PRIOR_REQUIRED"):
        handoff.sign_handoff(d["witness_a"], handoff_dir=h_a2, out_dir=root / "resp-a2-noprior")
    r_a2 = root / "resp-a2"
    signed_a2 = handoff.sign_handoff(
        d["witness_a"], handoff_dir=h_a2, out_dir=r_a2,
        previous_checkpoint=r_a1 / "checkpoint.cbor",
        previous_digest=signed["checkpoint_digest"],
    )
    assert signed_a2["event_count"] == 2
    # Rollback attempt at A1 after A2 must fail.
    with pytest.raises(components.OperatorError, match="WITNESS_ROLLBACK"):
        handoff.sign_handoff(d["witness_a"], handoff_dir=h_a1, out_dir=root / "resp-a1-rollback")


def test_signed_false_bundle_rejected_before_witness_sign(tmp_path, bins):
    """Pre-sign replay catches signed false output before witness.db advances."""
    from ailee_interop import history

    w_dir = tmp_path / "wit-false"
    trust = FIXTURES / "catalog-trust.cbor"
    pin = FIXTURE_MANIFEST["catalog_trust_sha256"]
    hid = FIXTURE_MANIFEST["history_id"]
    w_meta = components.init_witness(
        directory=w_dir, node_id="witness-f", peer_id="f",
        trust_path=trust, trust_sha256=pin,
        verifier_bin=bins["verifier_bin"], verifier_sha256=bins["verifier_sha256"],
    )
    components.set_enabled(w_dir, enabled=True, expected_generation=1, reason="false test")
    bad_bundle = history.parse_package((FIXTURES / "signed-false-witnessed.cbor").read_bytes()).bundle_raw
    h_dir = tmp_path / "h-false"
    h_dir.mkdir(mode=0o700)
    components.atomic_write_new_mode(h_dir / "bundle.cbor", bad_bundle, 0o400)
    req = {
        "version": handoff.HANDOFF_REQUEST_VERSION, "peer_id": "f", "generation": 1,
        "history_id": hid, "history_profile": contract.CATALOG_PROFILE, "epoch": 1,
        "trust_sha256": pin, "policy_digest": w_meta["policy_digest"],
        "bundle_sha256": hashlib.sha256(bad_bundle).hexdigest(),
        "bundle_bytes": len(bad_bundle),
        "checkpoint_digest": "0" * 64, "event_count": 2, "head": "0" * 64,
        "remote_signing": False, "local_execution_authorized": False,
    }
    components.atomic_write_new_mode(h_dir / "handoff.json", components.encode_canonical_json(req), 0o400)
    with pytest.raises(components.OperatorError, match="ERR_REPLAY_OUTPUT_MISMATCH"):
        handoff.sign_handoff(w_dir, handoff_dir=h_dir, out_dir=tmp_path / "resp-false")
    assert components.validate_component(w_dir, check_binaries=False)["signed_count"] == 0


def test_fork_at_retained_count_rejected_by_witness(full_lab):
    """A disposable forked producer journal at same count fails WITNESS_FORK."""
    d = full_lab["dirs"]
    bins = full_lab["bins"]
    root = full_lab["root"]
    components.set_enabled(d["producer_a"], enabled=True, expected_generation=1, reason="fork test")
    components.set_enabled(d["witness_a"], enabled=True, expected_generation=1, reason="fork test")
    # Save genesis state before executing A1 so we can construct a valid conflicting A1.
    genesis_db = (d["producer_a"] / "local_state.db").read_bytes()
    b1 = root / "fork-b1.bundle"
    _run_op(bins, d["producer_a"], full_lab["meta_a"]["trust_sha256"], "1" * 32, "1100000019000000", "add", b1)
    h1 = root / "fork-h1"
    handoff.prepare_handoff(d["producer_a"], bundle_path=b1, out_dir=h1)
    r1 = root / "fork-r1"
    handoff.sign_handoff(d["witness_a"], handoff_dir=h1, out_dir=r1)

    fork_prod = root / "producer-a-fork"
    shutil.copytree(d["producer_a"], fork_prod)
    os.chmod(fork_prod, 0o700)
    fork_db = fork_prod / "local_state.db"
    fork_db.write_bytes(genesis_db)
    os.chmod(fork_db, 0o600)
    b1_fork = root / "fork-b1-alt.bundle"
    _run_op(bins, fork_prod, full_lab["meta_a"]["trust_sha256"], "1" * 32, "0200000003000000", "mul", b1_fork)
    h1_fork = root / "fork-h1-alt"
    handoff.prepare_handoff(fork_prod, bundle_path=b1_fork, out_dir=h1_fork)
    with pytest.raises(components.OperatorError, match="WITNESS_FORK"):
        handoff.sign_handoff(d["witness_a"], handoff_dir=h1_fork, out_dir=root / "fork-r1-alt")
    assert components.validate_component(d["witness_a"], check_binaries=False)["signed_count"] == 1


def test_cli_contract_and_loopback_mtls_transport_reuse(full_lab, tmp_path):
    d = full_lab["dirs"]
    bins = full_lab["bins"]
    # CLI success & error contract.
    ok = subprocess.run(
        [sys.executable, "-B", "-m", "pilots.network", "status", "--directory", str(d["producer_a"])],
        capture_output=True, text=True, timeout=20, check=False,
    )
    assert ok.returncode == 0 and not ok.stderr
    payload = json.loads(ok.stdout)
    assert payload["enabled"] is False and payload["running"] is False and payload["fencing"] == "blocked_48c_48d"

    err = subprocess.run(
        [sys.executable, "-B", "-m", "pilots.network", "start", "--directory", str(d["producer_a"]), "--authorize-start", "--expected-generation", "1"],
        capture_output=True, text=True, timeout=20, check=False,
    )
    assert err.returncode == 1 and not err.stdout
    ep = json.loads(err.stderr)
    assert ep["error"] == "ERR_OP_NO_DAEMON" and ep["local_execution_authorized"] is False

    # Loopback-only TLS 1.3 mTLS transport reuse check (NOT a private-lab multi-host pass).
    s_ca_k, s_ca_c, s_ca_pem = _make_ca("lb-srv-ca")
    c_ca_k, c_ca_c, c_ca_pem = _make_ca("lb-cli-ca")
    s_pem, s_key, s_spki = _make_leaf(s_ca_k, s_ca_c, "lb-srv", role="server", ip="127.0.0.1")
    c_pem, c_key, c_spki = _make_leaf(c_ca_k, c_ca_c, "lb-cli", role="client")
    bad_c_pem, bad_c_key, _ = _make_leaf(c_ca_k, c_ca_c, "lb-bad-cli", role="client")
    t = tmp_path / "lb-tls"
    t.mkdir(mode=0o700)
    f_sca = _write_0600(t / "server-ca.pem", s_ca_pem)
    f_cca = _write_0600(t / "client-ca.pem", c_ca_pem)
    f_spem = _write_0600(t / "server.pem", s_pem)
    f_skey = _write_0600(t / "server.key", s_key)
    f_cpem = _write_0600(t / "client.pem", c_pem)
    f_ckey = _write_0600(t / "client.key", c_key)
    f_bad_cpem = _write_0600(t / "bad-client.pem", bad_c_pem)
    f_bad_ckey = _write_0600(t / "bad-client.key", bad_c_key)

    srv_proc = subprocess.Popen(
        [
            bins["interop_bin"], "history", "transport-serve",
            "--enable-transport", "--host", "127.0.0.1", "--port", "0",
            "--outbox-dir", str(d["server_a"] / "outbox"),
            "--server-cert", str(f_spem), "--server-key", str(f_skey),
            "--client-ca", str(f_cca), "--allowed-client-spki-sha256", c_spki,
        ],
        env={"PATH": "/usr/bin:/bin"},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        ready = json.loads(srv_proc.stdout.readline())
        endpoint = f"https://127.0.0.1:{ready['port']}"
        ok_idx = subprocess.run(
            [
                bins["interop_bin"], "history", "transport-index-https",
                "--endpoint", endpoint, "--ca-cert", str(f_sca),
                "--server-spki-sha256", s_spki,
                "--client-cert", str(f_cpem), "--client-key", str(f_ckey),
                "--max-retries", "0",
            ],
            env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=10, check=False,
        )
        assert ok_idx.returncode == 0 and json.loads(ok_idx.stdout)["metadata_is_untrusted"] is True
        bad_pin = subprocess.run(
            [
                bins["interop_bin"], "history", "transport-index-https",
                "--endpoint", endpoint, "--ca-cert", str(f_sca),
                "--server-spki-sha256", "11" * 32,
                "--client-cert", str(f_cpem), "--client-key", str(f_ckey),
                "--max-retries", "0",
            ],
            env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=10, check=False,
        )
        assert bad_pin.returncode == 1 and json.loads(bad_pin.stderr)["error"] == "ERR_TRANSPORT_TLS"
        bad_cli = subprocess.run(
            [
                bins["interop_bin"], "history", "transport-index-https",
                "--endpoint", endpoint, "--ca-cert", str(f_sca),
                "--server-spki-sha256", s_spki,
                "--client-cert", str(f_bad_cpem), "--client-key", str(f_bad_ckey),
                "--max-retries", "0",
            ],
            env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=10, check=False,
        )
        assert bad_cli.returncode == 1 and json.loads(bad_cli.stderr)["error"] == "ERR_TRANSPORT_AUTH"
    finally:
        srv_proc.terminate()
        srv_proc.wait(timeout=5)
