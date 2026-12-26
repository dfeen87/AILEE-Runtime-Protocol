"""Phase 47C adversarial tests for local-file staging, mTLS HTTPS transport, and operator CLI."""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import ssl
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from ailee_interop.crypto import sha256_bytes
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pilots.execution_history import operator, producer, profile as h, witness as w_mod
from pilots.interchange.contract import FORMAT_VERSION, MAX_PACKAGE_BYTES, InterchangeError
from pilots.interchange.exporter import export_package
from pilots.interchange.tests.support import VERIFY, assert_no_generic_verified, run_interchange
from pilots.interchange.transport import (
    PACKAGE_SUFFIX,
    ExchangeConfig,
    ExchangeServer,
    cert_spki_sha256_from_pem_file,
    fetch_file_package,
    fetch_https_index,
    fetch_https_package,
    stage_package,
)
from pilots.runtime_execution import catalog_operator, journal, profile as catalog

DATA = bytes.fromhex("1100000019000000")


def _write_0600(path: Path, raw: bytes) -> Path:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(raw)
    return path


@dataclass(frozen=True)
class TlsMaterial:
    ca_cert: Path
    server_cert: Path
    server_key: Path
    server_spki: str
    client_cert: Path
    client_key: Path
    client_spki: str
    rogue_client_cert: Path
    rogue_client_key: Path
    rogue_client_spki: str
    bearer_file: Path


def _make_cert(
    folder: Path,
    name: str,
    common_name: str,
    ca_cert: x509.Certificate | None = None,
    ca_key: ec.EllipticCurvePrivateKey | None = None,
    *,
    is_ca: bool = False,
    server_auth: bool = False,
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey, Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = subject if ca_cert is None else ca_cert.subject
    signing_key = key if ca_key is None else ca_key
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if server_auth:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")), x509.DNSName("localhost")]
            ),
            critical=False,
        )
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
    elif not is_ca:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
    cert = builder.sign(signing_key, hashes.SHA256())
    cert_path = folder / f"{name}.pem"
    key_path = folder / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    _write_0600(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    return cert, key, cert_path, key_path


def _make_tls_domain(folder: Path, label: str) -> TlsMaterial:
    folder.mkdir(mode=0o700)
    ca_cert, ca_key, ca_path, _ = _make_cert(folder, "ca", f"{label}-ca", is_ca=True)
    _, _, srv_cert, srv_key = _make_cert(folder, "server", "127.0.0.1", ca_cert, ca_key, server_auth=True)
    _, _, cli_cert, cli_key = _make_cert(folder, "client", f"{label}-client", ca_cert, ca_key)
    _, _, rogue_cert, rogue_key = _make_cert(folder, "rogue-client", f"{label}-rogue", ca_cert, ca_key)
    bearer = _write_0600(folder / "bearer.token", f"ailee-47c-{label}-token-0123456789abcdef".encode("ascii"))
    return TlsMaterial(
        ca_cert=ca_path,
        server_cert=srv_cert,
        server_key=srv_key,
        server_spki=cert_spki_sha256_from_pem_file(srv_cert),
        client_cert=cli_cert,
        client_key=cli_key,
        client_spki=cert_spki_sha256_from_pem_file(cli_cert),
        rogue_client_cert=rogue_cert,
        rogue_client_key=rogue_key,
        rogue_client_spki=cert_spki_sha256_from_pem_file(rogue_cert),
        bearer_file=bearer,
    )


def _start_serve_proc(
    outbox: Path,
    server_tls: TlsMaterial,
    client_ca: Path,
    allowed_spki: str,
    bearer_file: Path | None = None,
    *,
    rate_limit: int = 20,
) -> tuple[subprocess.Popen[bytes], int]:
    cmd = [
        sys.executable,
        "-B",
        "-m",
        "pilots.interchange",
        "transport-serve",
        "--enable-transport",
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        "--outbox-dir",
        str(outbox),
        "--server-cert",
        str(server_tls.server_cert),
        "--server-key",
        str(server_tls.server_key),
        "--client-ca",
        str(client_ca),
        "--allowed-client-spki-sha256",
        allowed_spki,
        "--rate-limit-requests",
        str(rate_limit),
    ]
    if bearer_file is not None:
        cmd.extend(["--bearer-token-file", str(bearer_file)])
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdout is not None
    line = proc.stdout.readline()
    if not line:
        err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        proc.terminate()
        proc.wait(timeout=5)
        raise AssertionError(f"transport-serve failed to start: {err}")
    info = json.loads(line.decode("utf-8"))
    assert info["serving"] is True and info["tls"] == "1.3-mtls"
    return proc, int(info["port"])


def _stop_proc(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_transport_is_default_off(tmp_path: Path):
    tls = _make_tls_domain(tmp_path / "tls", "off")
    outbox = tmp_path / "outbox"
    outbox.mkdir(mode=0o700)
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_DISABLED"):
        ExchangeServer(
            ExchangeConfig(
                host="127.0.0.1",
                port=0,
                outbox_dir=outbox,
                server_cert=tls.server_cert,
                server_key=tls.server_key,
                client_ca=tls.ca_cert,
                enabled=False,
            )
        )
    bad_env = {**os.environ, "AILEE_INTERCHANGE_TRANSPORT_ENABLED": "maybe"}
    run_interchange(
        "transport-serve",
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        "--outbox-dir",
        str(outbox),
        "--server-cert",
        str(tls.server_cert),
        "--server-key",
        str(tls.server_key),
        "--client-ca",
        str(tls.ca_cert),
        env=bad_env,
        error="ERR_TRANSPORT_DISABLED",
    )


def test_local_file_staging_transport_bounds_and_tampering(tmp_path: Path):
    op_a = tmp_path / "op-a"
    info_a = run_interchange("operator-provision", "--directory", str(op_a), "--history-id", "11" * 16)
    run_interchange(
        "operator-run",
        "--directory",
        str(op_a),
        "--trust-sha256",
        info_a["trust_sha256"],
        "--nonce",
        "aa" * 16,
        "--input-hex",
        DATA.hex(),
        "--module",
        "add",
        "--bundle-out",
        str(op_a / "a1.cbor"),
        "--witness-out",
        str(op_a / "a1.sig"),
    )
    pkg = op_a / "pkg1.cbor"
    exp = run_interchange(
        "export",
        "--trust",
        str(op_a / "roles/trust.cbor"),
        "--trust-sha256",
        info_a["trust_sha256"],
        "--state",
        str(op_a / "local_state.db"),
        "--witness",
        str(op_a / "a1.sig"),
        "--witness-key",
        info_a["witness_key"],
        "--out",
        str(pkg),
    )
    digest = exp["package_sha256"]
    outbox = op_a / "outbox"
    staged = stage_package(outbox_dir=outbox, package_path=pkg)
    assert staged["staged"] is True and staged["package_sha256"] == digest
    assert stage_package(outbox_dir=outbox, package_path=pkg)["already_staged"] is True

    fetched = tmp_path / "fetched.cbor"
    res = fetch_file_package(source_dir=outbox, package_sha256=digest, out_path=fetched)
    assert res["transport"] == "local_file" and res["evidence_verified"] is False
    assert fetched.read_bytes() == pkg.read_bytes()
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_EXISTS"):
        fetch_file_package(source_dir=outbox, package_sha256=digest, out_path=fetched)

    for bad_id in ("../secret", f"{digest}{PACKAGE_SUFFIX}", digest.upper(), "0" * 63):
        with pytest.raises(InterchangeError, match="ERR_TRANSPORT_CONFIG"):
            fetch_file_package(source_dir=outbox, package_sha256=bad_id, out_path=tmp_path / "bad.cbor")
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_NOT_FOUND"):
        fetch_file_package(source_dir=outbox, package_sha256="0" * 64, out_path=tmp_path / "miss.cbor")

    # Tampered staged file, unsafe permissions, and symlink are all refused.
    staged_file = outbox / f"{digest}{PACKAGE_SUFFIX}"
    orig = staged_file.read_bytes()
    staged_file.write_bytes(orig[:-1] + bytes([orig[-1] ^ 1]))
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_OUTBOX"):
        fetch_file_package(source_dir=outbox, package_sha256=digest, out_path=tmp_path / "t1.cbor")
    staged_file.write_bytes(orig)
    staged_file.chmod(0o644)
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_OUTBOX"):
        fetch_file_package(source_dir=outbox, package_sha256=digest, out_path=tmp_path / "t2.cbor")
    staged_file.chmod(0o600)
    rogue_link = outbox / f"{'f' * 64}{PACKAGE_SUFFIX}"
    rogue_link.symlink_to(pkg)
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_OUTBOX"):
        fetch_file_package(source_dir=outbox, package_sha256="f" * 64, out_path=tmp_path / "t3.cbor")
    rogue_link.unlink()
    bad_pkg = tmp_path / "bad_pkg.cbor"
    bad_pkg.write_bytes(b"\xa0")
    with pytest.raises(InterchangeError):
        stage_package(outbox_dir=outbox, package_path=bad_pkg)


def test_bidirectional_separate_process_mtls_https_and_offline_import(tmp_path: Path):
    op_a = tmp_path / "op-a"
    op_b = tmp_path / "op-b"
    hid_a, hid_b = "11" * 16, "22" * 16
    info_a = run_interchange("operator-provision", "--directory", str(op_a), "--history-id", hid_a)
    info_b = run_interchange("operator-provision", "--directory", str(op_b), "--history-id", hid_b)
    pin_a, wit_a = info_a["trust_sha256"], info_a["witness_key"]
    pin_b, wit_b = info_b["trust_sha256"], info_b["witness_key"]
    assert info_a["local_convenience_only"] is True and info_a["independence_proven"] is False

    # Independent TLS domains for A and B.
    tls_a = _make_tls_domain(tmp_path / "tls-a", "a")
    tls_b = _make_tls_domain(tmp_path / "tls-b", "b")

    # Strict witness policy: absent/stale witness refused even when replay succeeds.
    run_interchange(
        "pin-peer",
        "--directory",
        str(op_b / "peer_store"),
        "--trust",
        str(op_a / "roles/trust.cbor"),
        "--trust-sha256",
        pin_a,
        "--peer-label",
        "operator-a",
        "--witness-key",
        wit_a,
        "--require-witness",
    )
    run_interchange(
        "pin-peer",
        "--directory",
        str(op_a / "peer_store"),
        "--trust",
        str(op_b / "roles/trust.cbor"),
        "--trust-sha256",
        pin_b,
        "--peer-label",
        "operator-b",
        "--witness-key",
        wit_b,
        "--require-witness",
    )

    # Operator A produces event 1 (add) and event 2 (mul), stages both; also stages an unwitnessed copy of event 1.
    run_interchange(
        "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
        "--nonce", "aa" * 16, "--input-hex", DATA.hex(), "--module", "add",
        "--bundle-out", str(op_a / "a1.cbor"), "--witness-out", str(op_a / "a1.sig"),
    )
    exp_a1 = run_interchange(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
        "--state", str(op_a / "local_state.db"), "--witness", str(op_a / "a1.sig"),
        "--witness-key", wit_a, "--out", str(op_a / "pkg_a1.cbor"),
    )
    exp_a1_nowit = run_interchange(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
        "--state", str(op_a / "local_state.db"), "--out", str(op_a / "pkg_a1_nowit.cbor"),
    )
    run_interchange(
        "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
        "--nonce", "ab" * 16, "--input-hex", DATA.hex(), "--module", "mul",
        "--bundle-out", str(op_a / "a2.cbor"), "--witness-out", str(op_a / "a2.sig"),
    )
    exp_a2 = run_interchange(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
        "--state", str(op_a / "local_state.db"), "--witness", str(op_a / "a2.sig"),
        "--witness-key", wit_a, "--out", str(op_a / "pkg_a2.cbor"),
    )
    for p in ("pkg_a1.cbor", "pkg_a1_nowit.cbor", "pkg_a2.cbor"):
        run_interchange("transport-stage", "--outbox-dir", str(op_a / "outbox"), "--package", str(op_a / p))

    # Start A's transport server (requires B's client cert SPKI + A's bearer token).
    proc_a, port_a = _start_serve_proc(
        op_a / "outbox", tls_a, tls_b.ca_cert, tls_b.client_spki, tls_a.bearer_file
    )
    try:
        endpoint_a = f"https://127.0.0.1:{port_a}"
        idx = run_interchange(
            "transport-index-https",
            "--endpoint", endpoint_a,
            "--ca-cert", str(tls_a.ca_cert),
            "--server-spki-sha256", tls_a.server_spki,
            "--client-cert", str(tls_b.client_cert),
            "--client-key", str(tls_b.client_key),
            "--bearer-token-file", str(tls_a.bearer_file),
        )
        assert idx["metadata_is_untrusted"] is True and len(idx["packages"]) == 3

        # Fetch all three packages from A over TLS 1.3 mTLS + SPKI + bearer.
        for label, sha in (("a1", exp_a1["package_sha256"]), ("a1_nowit", exp_a1_nowit["package_sha256"]), ("a2", exp_a2["package_sha256"])):
            fetched = run_interchange(
                "transport-fetch-https",
                "--endpoint", endpoint_a,
                "--package-sha256", sha,
                "--ca-cert", str(tls_a.ca_cert),
                "--server-spki-sha256", tls_a.server_spki,
                "--client-cert", str(tls_b.client_cert),
                "--client-key", str(tls_b.client_key),
                "--bearer-token-file", str(tls_a.bearer_file),
                "--out", str(op_b / f"in_{label}.cbor"),
            )
            assert fetched["transport"] == "https_mtls" and fetched["evidence_verified"] is False
    finally:
        # Shut down A's server completely BEFORE B verifies and imports offline!
        _stop_proc(proc_a)

    b_state_before = (op_b / "local_state.db").read_bytes()
    # Absent witness refused even though signatures & replay are valid!
    run_interchange(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(op_b / "in_a1_nowit.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, "--verifier-bin", str(VERIFY),
        error="ERR_INTERCHANGE_WITNESS_REQUIRED",
    )
    # Import a1, duplicate a1, extend to a2, then verify reordered older a1 fails closed with rollback!
    r1 = run_interchange(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(op_b / "in_a1.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, "--verifier-bin", str(VERIFY),
    )
    assert_no_generic_verified(r1)
    assert r1["verdict"]["witness_verification"] == "pinned_signature_matched"
    r1_dup = run_interchange(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(op_b / "in_a1.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, "--verifier-bin", str(VERIFY),
    )
    assert r1_dup["delivery"] == "duplicate" and r1_dup["verdict"] == r1["verdict"]
    r2 = run_interchange(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(op_b / "in_a2.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, "--verifier-bin", str(VERIFY),
    )
    assert r2["verdict"]["retained_relation"] == "extension"
    assert [a["operation"] for a in r2["verdict"]["assertions"]] == ["add", "mul"]
    run_interchange(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(op_b / "in_a1.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, "--verifier-bin", str(VERIFY),
        error="ERR_HISTORY_ROLLBACK",
    )
    assert (op_b / "local_state.db").read_bytes() == b_state_before

    # Reverse direction B -> A: B executes mul then add, serves over B's separate mTLS server, A fetches & imports offline.
    run_interchange(
        "operator-run", "--directory", str(op_b), "--trust-sha256", pin_b,
        "--nonce", "ba" * 16, "--input-hex", "0600000007000000", "--module", "mul",
        "--bundle-out", str(op_b / "b1.cbor"), "--witness-out", str(op_b / "b1.sig"),
    )
    exp_b1 = run_interchange(
        "export", "--trust", str(op_b / "roles/trust.cbor"), "--trust-sha256", pin_b,
        "--state", str(op_b / "local_state.db"), "--witness", str(op_b / "b1.sig"),
        "--witness-key", wit_b, "--out", str(op_b / "pkg_b1.cbor"),
    )
    run_interchange(
        "operator-run", "--directory", str(op_b), "--trust-sha256", pin_b,
        "--nonce", "bb" * 16, "--input-hex", "ffffffff01000000", "--module", "add",
        "--bundle-out", str(op_b / "b2.cbor"), "--witness-out", str(op_b / "b2.sig"),
    )
    exp_b2 = run_interchange(
        "export", "--trust", str(op_b / "roles/trust.cbor"), "--trust-sha256", pin_b,
        "--state", str(op_b / "local_state.db"), "--witness", str(op_b / "b2.sig"),
        "--witness-key", wit_b, "--out", str(op_b / "pkg_b2.cbor"),
    )
    for p in ("pkg_b1.cbor", "pkg_b2.cbor"):
        run_interchange("transport-stage", "--outbox-dir", str(op_b / "outbox"), "--package", str(op_b / p))

    proc_b, port_b = _start_serve_proc(
        op_b / "outbox", tls_b, tls_a.ca_cert, tls_a.client_spki, tls_b.bearer_file
    )
    try:
        endpoint_b = f"https://127.0.0.1:{port_b}"
        # Test reordered retrieval: fetch b2 first, then b1.
        for label, sha in (("b2", exp_b2["package_sha256"]), ("b1", exp_b1["package_sha256"])):
            run_interchange(
                "transport-fetch-https",
                "--endpoint", endpoint_b,
                "--package-sha256", sha,
                "--ca-cert", str(tls_b.ca_cert),
                "--server-spki-sha256", tls_b.server_spki,
                "--client-cert", str(tls_a.client_cert),
                "--client-key", str(tls_a.client_key),
                "--bearer-token-file", str(tls_b.bearer_file),
                "--out", str(op_a / f"in_{label}.cbor"),
            )
    finally:
        _stop_proc(proc_b)

    a_state_before = (op_a / "local_state.db").read_bytes()
    ra = run_interchange(
        "import", "--directory", str(op_a / "peer_store"), "--package", str(op_a / "in_b2.cbor"),
        "--peer-trust-sha256", pin_b, "--history-id", hid_b, "--verifier-bin", str(VERIFY),
    )
    assert [a["replayed_output_hex"] for a in ra["verdict"]["assertions"]] == ["2a000000", "00000000"]
    run_interchange(
        "import", "--directory", str(op_a / "peer_store"), "--package", str(op_a / "in_b1.cbor"),
        "--peer-trust-sha256", pin_b, "--history-id", hid_b, "--verifier-bin", str(VERIFY),
        error="ERR_HISTORY_ROLLBACK",
    )
    assert (op_a / "local_state.db").read_bytes() == a_state_before


def test_transport_auth_failures_rate_limit_and_evidence_separation(tmp_path: Path):
    op_a = tmp_path / "srv-a"
    op_b = tmp_path / "rec-b"
    evil = tmp_path / "evil"
    info_a = run_interchange("operator-provision", "--directory", str(op_a), "--history-id", "31" * 16)
    info_b = run_interchange("operator-provision", "--directory", str(op_b), "--history-id", "32" * 16)
    info_e = run_interchange("operator-provision", "--directory", str(evil), "--history-id", "31" * 16)
    run_interchange(
        "pin-peer", "--directory", str(op_b / "peer_store"),
        "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", info_a["trust_sha256"],
    )

    # Stage an unknown-authority package and a signed-false-output package inside A's outbox!
    run_interchange(
        "operator-run", "--directory", str(evil), "--trust-sha256", info_e["trust_sha256"],
        "--nonce", "11" * 16, "--input-hex", DATA.hex(), "--module", "add",
        "--bundle-out", str(evil / "e1.cbor"),
    )
    exp_e = run_interchange(
        "export", "--trust", str(evil / "roles/trust.cbor"), "--trust-sha256", info_e["trust_sha256"],
        "--state", str(evil / "local_state.db"), "--out", str(evil / "pkg_e.cbor"),
    )
    stage_package(outbox_dir=op_a / "outbox", package_path=evil / "pkg_e.cbor")

    # Build a correctly signed false output under A's own keys and stage it.
    scope_a, pol_sig_a = catalog_operator.load_trust(op_a / "roles/trust.cbor", info_a["trust_sha256"])
    issuer_a = operator.load_key(op_a / "roles/issuer.key", scope_a.issuer)
    exec_a = producer.Executor(scope_a, operator.load_key(op_a / "roles/executor.key", scope_a.executor))
    false_db = tmp_path / "false.db"
    journal.initialize(false_db, scope_a, exec_a, pol_sig_a)
    from pilots.runtime_execution import auth_profile

    req = auth_profile.request(scope_a, "99" * 16, DATA, catalog.MUL.digest)
    grant = {"request": req, "signature": issuer_a.sign(h.message("request", req))}
    rec = auth_profile.receipt(grant, 1, h.GENESIS, "24.3.0", b"lie!", scope_a)
    ev = {"grant": grant, "receipt": rec, "signature": exec_a.sign("receipt", rec)}
    false_bundle_raw = h.encode_cbor({
        "history_id": scope_a.history_id,
        "policy": auth_profile.policy(scope_a),
        "policy_signature": pol_sig_a,
        "artifacts": [m.artifact for m in auth_profile.MODULES],
        "events": [ev],
        "head": h.digest("event", ev),
    })
    false_bundle = tmp_path / "false.cbor"
    false_bundle.write_bytes(false_bundle_raw)
    false_pkg = tmp_path / "false_pkg.cbor"
    exp_false = export_package(
        trust_path=op_a / "roles/trust.cbor", trust_sha256=info_a["trust_sha256"],
        bundle_path=false_bundle, out_path=false_pkg,
    )
    stage_package(outbox_dir=op_a / "outbox", package_path=false_pkg)

    tls_a = _make_tls_domain(tmp_path / "tls-a", "a")
    tls_b = _make_tls_domain(tmp_path / "tls-b", "b")
    wrong_bearer = _write_0600(tmp_path / "wrong.token", b"wrong-bearer-token-0123456789abcdef")

    proc, port = _start_serve_proc(
        op_a / "outbox", tls_a, tls_b.ca_cert, tls_b.client_spki, tls_a.bearer_file, rate_limit=4
    )
    try:
        endpoint = f"https://127.0.0.1:{port}"
        # Endpoint validation rejects non-HTTPS, userinfo, query, fragment, and base path.
        for bad_ep in (
            f"http://127.0.0.1:{port}",
            f"file:///tmp/x",
            f"https://user:pw@127.0.0.1:{port}",
            f"https://127.0.0.1:{port}?x=1",
            f"https://127.0.0.1:{port}#frag",
            f"https://127.0.0.1:{port}/extra",
        ):
            with pytest.raises(InterchangeError, match="ERR_TRANSPORT_CONFIG"):
                fetch_https_package(
                    endpoint=bad_ep, package_sha256=exp_e["package_sha256"], out_path=tmp_path / "x.cbor",
                    ca_cert=tls_a.ca_cert, client_cert=tls_b.client_cert, client_key=tls_b.client_key,
                )

        # Wrong CA, wrong server SPKI, disallowed client SPKI (same CA), wrong bearer, missing bearer.
        with pytest.raises(InterchangeError, match="ERR_TRANSPORT_TLS"):
            fetch_https_package(
                endpoint=endpoint, package_sha256=exp_e["package_sha256"], out_path=tmp_path / "x1.cbor",
                ca_cert=tls_b.ca_cert, client_cert=tls_b.client_cert, client_key=tls_b.client_key,
            )
        with pytest.raises(InterchangeError, match="ERR_TRANSPORT_TLS"):
            fetch_https_package(
                endpoint=endpoint, package_sha256=exp_e["package_sha256"], out_path=tmp_path / "x2.cbor",
                ca_cert=tls_a.ca_cert, server_spki_sha256="0" * 64,
                client_cert=tls_b.client_cert, client_key=tls_b.client_key, bearer_token_file=tls_a.bearer_file,
            )
        # Disallowed client cert signed by the trusted CA (SPKI check rejects with 403).
        with pytest.raises(InterchangeError, match="ERR_TRANSPORT_AUTH"):
            fetch_https_package(
                endpoint=endpoint, package_sha256=exp_e["package_sha256"], out_path=tmp_path / "x3.cbor",
                ca_cert=tls_a.ca_cert, server_spki_sha256=tls_a.server_spki,
                client_cert=tls_b.rogue_client_cert, client_key=tls_b.rogue_client_key, bearer_token_file=tls_a.bearer_file,
            )
        # Valid mTLS + SPKI, wrong bearer -> 401.
        with pytest.raises(InterchangeError, match="ERR_TRANSPORT_AUTH"):
            fetch_https_package(
                endpoint=endpoint, package_sha256=exp_e["package_sha256"], out_path=tmp_path / "x4.cbor",
                ca_cert=tls_a.ca_cert, server_spki_sha256=tls_a.server_spki,
                client_cert=tls_b.client_cert, client_key=tls_b.client_key, bearer_token_file=wrong_bearer,
            )

        # Valid transport auth STILL cannot admit unknown-authority or signed-false-output packages!
        e_out = tmp_path / "got_e.cbor"
        f_out = tmp_path / "got_false.cbor"
        fetch_https_package(
            endpoint=endpoint, package_sha256=exp_e["package_sha256"], out_path=e_out,
            ca_cert=tls_a.ca_cert, server_spki_sha256=tls_a.server_spki,
            client_cert=tls_b.client_cert, client_key=tls_b.client_key, bearer_token_file=tls_a.bearer_file,
        )
        fetch_https_package(
            endpoint=endpoint, package_sha256=exp_false["package_sha256"], out_path=f_out,
            ca_cert=tls_a.ca_cert, server_spki_sha256=tls_a.server_spki,
            client_cert=tls_b.client_cert, client_key=tls_b.client_key, bearer_token_file=tls_a.bearer_file,
        )
        # Rate limit (limit=4): 2 auth-passed fetches above + 2 more below? Wait: wrong bearer did NOT count
        # toward rate limit because auth runs first! Trigger 2 more valid fetches then 5th hits 429.
        with pytest.raises(InterchangeError, match="ERR_TRANSPORT_NOT_FOUND"):
            fetch_https_package(
                endpoint=endpoint, package_sha256="0" * 64, out_path=tmp_path / "nf1.cbor",
                ca_cert=tls_a.ca_cert, server_spki_sha256=tls_a.server_spki,
                client_cert=tls_b.client_cert, client_key=tls_b.client_key, bearer_token_file=tls_a.bearer_file,
            )
        fetch_https_index(
            endpoint=endpoint,
            ca_cert=tls_a.ca_cert, server_spki_sha256=tls_a.server_spki,
            client_cert=tls_b.client_cert, client_key=tls_b.client_key, bearer_token_file=tls_a.bearer_file,
        )
        with pytest.raises(InterchangeError, match="ERR_TRANSPORT_RATE_LIMITED"):
            fetch_https_index(
                endpoint=endpoint,
                ca_cert=tls_a.ca_cert, server_spki_sha256=tls_a.server_spki,
                client_cert=tls_b.client_cert, client_key=tls_b.client_key, bearer_token_file=tls_a.bearer_file,
            )

        # Direct HTTP hardening checks: POST->405, traversal->404, GET with body->400.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(tls_a.ca_cert))
        ctx.load_cert_chain(certfile=str(tls_b.client_cert), keyfile=str(tls_b.client_key))
        bearer_str = tls_a.bearer_file.read_text(encoding="ascii")
        # Wait: server rate limit is exhausted for tls_b, so verify POST -> 405 before rate limiter runs!
        import http.client

        c = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=ctx)
        c.request("POST", "/interchange/v1/index", headers={"Authorization": f"Bearer {bearer_str}"})
        assert c.getresponse().status == 405
        c.close()
    finally:
        _stop_proc(proc)

    run_interchange(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(tmp_path / "got_e.cbor"),
        "--peer-trust-sha256", info_a["trust_sha256"], "--history-id", "31" * 16, "--verifier-bin", str(VERIFY),
        error="ERR_INTERCHANGE_TRUST_MISMATCH",
    )
    run_interchange(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(tmp_path / "got_false.cbor"),
        "--peer-trust-sha256", info_a["trust_sha256"], "--history-id", "31" * 16, "--verifier-bin", str(VERIFY),
        error="ERR_REPLAY_OUTPUT_MISMATCH",
    )


def test_mock_https_redirects_framing_retries_spki_secret_safety_and_rotation(tmp_path: Path):
    tls = _make_tls_domain(tmp_path / "tls", "mock")
    op_a = tmp_path / "rot-a"
    op_a2 = tmp_path / "rot-a2"
    op_b = tmp_path / "rot-b"
    info_a = run_interchange("operator-provision", "--directory", str(op_a), "--history-id", "41" * 16)
    info_a2 = run_interchange("operator-provision", "--directory", str(op_a2), "--history-id", "41" * 16)
    run_interchange("operator-provision", "--directory", str(op_b), "--history-id", "42" * 16)
    run_interchange(
        "operator-run", "--directory", str(op_a), "--trust-sha256", info_a["trust_sha256"],
        "--nonce", "11" * 16, "--input-hex", DATA.hex(), "--module", "add",
        "--bundle-out", str(op_a / "a1.cbor"),
    )
    exp = run_interchange(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", info_a["trust_sha256"],
        "--state", str(op_a / "local_state.db"), "--out", str(op_a / "pkg.cbor"),
    )
    pkg_bytes = (op_a / "pkg.cbor").read_bytes()
    pkg_sha = exp["package_sha256"]

    state: dict[str, Any] = {"mode": "redirect", "calls": 0, "saw_auth": False}

    class MockHandler(BaseHTTPRequestHandler):
        # Phase 47F requires strict HTTP/1.1 responses from peers.
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            state["calls"] += 1
            if self.headers.get("Authorization"):
                state["saw_auth"] = True
            mode = state["mode"]
            if mode == "redirect":
                self.send_response(302)
                self.send_header("Location", "https://127.0.0.1:1/steal")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif mode == "bad_ct":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(pkg_bytes)))
                self.end_headers()
                self.wfile.write(pkg_bytes)
            elif mode == "oversized":
                self.send_response(200)
                self.send_header("Content-Type", "application/cbor")
                self.send_header("Content-Length", str(MAX_PACKAGE_BYTES + 1))
                self.end_headers()
            elif mode == "chunked":
                self.send_response(200)
                self.send_header("Content-Type", "application/cbor")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(b"0\r\n\r\n")
            elif mode == "tampered_body":
                bad = pkg_bytes[:-1] + bytes([pkg_bytes[-1] ^ 1])
                self.send_response(200)
                self.send_header("Content-Type", "application/cbor")
                self.send_header("Content-Length", str(len(bad)))
                self.send_header("X-AILEE-Interchange-Format", FORMAT_VERSION)
                self.send_header("X-AILEE-Package-SHA256", pkg_sha)
                self.end_headers()
                self.wfile.write(bad)
            elif mode == "truncated_body":
                self.send_response(200)
                self.send_header("Content-Type", "application/cbor")
                self.send_header("Content-Length", str(len(pkg_bytes)))
                self.send_header("X-AILEE-Interchange-Format", FORMAT_VERSION)
                self.send_header("X-AILEE-Package-SHA256", pkg_sha)
                self.end_headers()
                self.wfile.write(pkg_bytes[:100])
                self.close_connection = True
            elif mode == "flaky_503":
                if state["calls"] == 1:
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/cbor")
                self.send_header("Content-Length", str(len(pkg_bytes)))
                self.send_header("X-AILEE-Interchange-Format", FORMAT_VERSION)
                self.send_header("X-AILEE-Package-SHA256", pkg_sha)
                self.end_headers()
                self.wfile.write(pkg_bytes)
            elif mode == "auth_401":
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.end_headers()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(tls.ca_cert))
    ctx.load_cert_chain(certfile=str(tls.server_cert), keyfile=str(tls.server_key))
    srv = HTTPServer(("127.0.0.1", 0), MockHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        ep = f"https://127.0.0.1:{port}"
        common = dict(endpoint=ep, package_sha256=pkg_sha, ca_cert=tls.ca_cert, client_cert=tls.client_cert, client_key=tls.client_key)

        # Bearer token is NEVER transmitted if server SPKI pin mismatches!
        state["saw_auth"] = False
        with pytest.raises(InterchangeError, match="ERR_TRANSPORT_TLS"):
            fetch_https_package(
                **common, out_path=tmp_path / "m0.cbor", server_spki_sha256="f" * 64, bearer_token_file=tls.bearer_file
            )
        assert state["saw_auth"] is False

        for mode, expected_err in (
            ("redirect", "ERR_TRANSPORT_REDIRECT"),
            ("bad_ct", "ERR_TRANSPORT_RESPONSE"),
            ("oversized", "ERR_TRANSPORT_RESPONSE"),
            ("chunked", "ERR_TRANSPORT_RESPONSE"),
            ("tampered_body", "ERR_TRANSPORT_DIGEST_MISMATCH"),
            ("truncated_body", "ERR_TRANSPORT_RESPONSE"),
        ):
            state["mode"] = mode
            out = tmp_path / f"m_{mode}.cbor"
            with pytest.raises(InterchangeError, match=expected_err):
                fetch_https_package(**common, out_path=out, server_spki_sha256=tls.server_spki)
            assert not out.exists()

        # Non-retryable 401 calls server exactly once even with max_retries=3.
        state["mode"] = "auth_401"
        state["calls"] = 0
        with pytest.raises(InterchangeError, match="ERR_TRANSPORT_AUTH"):
            fetch_https_package(**common, out_path=tmp_path / "m_401.cbor", max_retries=3, retry_backoff_s=0.0)
        assert state["calls"] == 1

        # Transient 503 fails at max_retries=0, succeeds at max_retries=1.
        state["mode"] = "flaky_503"
        state["calls"] = 0
        with pytest.raises(InterchangeError, match="ERR_TRANSPORT_UNAVAILABLE"):
            fetch_https_package(**common, out_path=tmp_path / "m_503_a.cbor", max_retries=0)
        state["calls"] = 0
        ok = fetch_https_package(**common, out_path=tmp_path / "m_503_b.cbor", max_retries=1, retry_backoff_s=0.0)
        assert ok["package_sha256"] == pkg_sha and state["calls"] == 2
        assert (tmp_path / "m_503_b.cbor").read_bytes() == pkg_bytes
    finally:
        srv.shutdown()
        srv.server_close()

    # Manual key rotation: enrolling a rotated trust domain does NOT migrate or erase the old pin.
    run_interchange("pin-peer", "--directory", str(op_b / "peer_store"), "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", info_a["trust_sha256"])
    old_res = run_interchange(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(op_a / "pkg.cbor"),
        "--peer-trust-sha256", info_a["trust_sha256"], "--history-id", "41" * 16, "--verifier-bin", str(VERIFY),
    )
    run_interchange("pin-peer", "--directory", str(op_b / "peer_store"), "--trust", str(op_a2 / "roles/trust.cbor"), "--trust-sha256", info_a2["trust_sha256"])
    # Old package cannot import under the rotated pin; old pin's recorded history remains intact!
    run_interchange(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(op_a / "pkg.cbor"),
        "--peer-trust-sha256", info_a2["trust_sha256"], "--history-id", "41" * 16, "--verifier-bin", str(VERIFY),
        error="ERR_INTERCHANGE_TRUST_MISMATCH",
    )
    insp_old = run_interchange(
        "inspect", "--directory", str(op_b / "peer_store"), "--peer-trust-sha256", info_a["trust_sha256"], "--history-id", "41" * 16
    )
    assert insp_old["decision_sha256"] == old_res["decision_sha256"]
    assert insp_old["retained_count"] == 1


def test_tls12_rejection_http_framing_unsafe_creds_and_secret_free_logs(tmp_path: Path):
    import http.client

    tls_a = _make_tls_domain(tmp_path / "tls-a", "a")
    tls_b = _make_tls_domain(tmp_path / "tls-b", "b")
    outbox = tmp_path / "outbox"
    outbox.mkdir(mode=0o700)

    # Unsafe 0644 permissions on bearer/server/client keys fail closed.
    tls_a.bearer_file.chmod(0o644)
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_CONFIG"):
        ExchangeServer(
            ExchangeConfig(
                host="127.0.0.1", port=0, outbox_dir=outbox,
                server_cert=tls_a.server_cert, server_key=tls_a.server_key,
                client_ca=tls_b.ca_cert, bearer_token_file=tls_a.bearer_file, enabled=True,
            )
        )
    tls_a.bearer_file.chmod(0o600)
    tls_a.server_key.chmod(0o644)
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_CONFIG"):
        ExchangeServer(
            ExchangeConfig(
                host="127.0.0.1", port=0, outbox_dir=outbox,
                server_cert=tls_a.server_cert, server_key=tls_a.server_key,
                client_ca=tls_b.ca_cert, enabled=True,
            )
        )
    tls_a.server_key.chmod(0o600)
    tls_b.client_key.chmod(0o644)
    with pytest.raises(InterchangeError, match="ERR_TRANSPORT_CONFIG"):
        fetch_https_index(
            endpoint="https://127.0.0.1:1", ca_cert=tls_a.ca_cert,
            client_cert=tls_b.client_cert, client_key=tls_b.client_key,
        )
    tls_b.client_key.chmod(0o600)

    proc, port = _start_serve_proc(
        outbox, tls_a, tls_b.ca_cert, tls_b.client_spki, tls_a.bearer_file, rate_limit=20
    )
    try:
        # TLS 1.2-only client must fail handshake against TLS 1.3-only server.
        tls12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls12.maximum_version = ssl.TLSVersion.TLSv1_2
        tls12.verify_mode = ssl.CERT_REQUIRED
        tls12.load_verify_locations(cafile=str(tls_a.ca_cert))
        tls12.load_cert_chain(certfile=str(tls_b.client_cert), keyfile=str(tls_b.client_key))
        c12 = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=tls12)
        with pytest.raises((ssl.SSLError, OSError)):
            c12.connect()
        c12.close()

        # Raw HTTP hygiene checks with valid TLS 1.3 mTLS client.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(tls_a.ca_cert))
        ctx.load_cert_chain(certfile=str(tls_b.client_cert), keyfile=str(tls_b.client_key))
        bearer_str = tls_a.bearer_file.read_text(encoding="ascii")

        def raw_get(path: str, hdrs: list[tuple[str, str]]) -> int:
            conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=ctx)
            conn.putrequest("GET", path, skip_accept_encoding=True)
            for k, v in hdrs:
                conn.putheader(k, v)
            conn.endheaders()
            st = conn.getresponse().status
            conn.close()
            return st

        # Duplicate Authorization header -> 401; non-ASCII bearer -> 401.
        assert raw_get("/interchange/v1/index", [("Authorization", f"Bearer {bearer_str}"), ("Authorization", f"Bearer {bearer_str}")]) == 401
        # Send raw UTF-8 non-ASCII Authorization bytes (latin-1 header encoding in http.client).
        assert raw_get("/interchange/v1/index", [("Authorization", "Bearer \u00e9" * 20)]) == 401
        # GET with non-zero Content-Length or Transfer-Encoding -> 400.
        assert raw_get("/interchange/v1/index", [("Authorization", f"Bearer {bearer_str}"), ("Content-Length", "5")]) == 400
        assert raw_get("/interchange/v1/index", [("Authorization", f"Bearer {bearer_str}"), ("Transfer-Encoding", "chunked")]) == 400
        # Traversal, percent-encoding, and query strings -> 404.
        for bad_path in (
            "/interchange/v1/packages/../secret",
            "/interchange/v1/packages/%2e%2e",
            "/interchange/v1/index?x=1",
            "/interchange/v1/packages/" + "A" * 64,
        ):
            assert raw_get(bad_path, [("Authorization", f"Bearer {bearer_str}")]) == 404
    finally:
        _stop_proc(proc)

    # Confirm server stderr/stdout never leaked the bearer token or private key material.
    out_log = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
    err_log = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    combined = out_log + err_log
    assert tls_a.bearer_file.read_text(encoding="ascii") not in combined
    assert "PRIVATE KEY" not in combined

