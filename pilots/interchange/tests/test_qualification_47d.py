"""Phase 47D adversarial qualification with two isolated operator environments.

Note: both operators run as separate OS processes with separate HOME, TMPDIR,
keys, databases, persistent witnesses, outboxes, TLS domains, and separately
copied/installed verifier binaries on the SAME host and UID. This is a
qualification stepping stone, NOT proof of independent human/org custody.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes

from pilots.execution_history import operator, producer, profile as h, witness as w_mod
from pilots.interchange.contract import (
    MAX_PACKAGE_BYTES,
    InterchangeError,
    decode_strict_cbor,
    encode_strict_cbor,
    manifest_digest,
)
from pilots.interchange.exporter import export_package
from pilots.interchange.tests.support import VERIFY, assert_no_generic_verified, run_interchange
from pilots.interchange.tests.test_transport import _make_tls_domain, _start_serve_proc, _stop_proc
from pilots.interchange.transport import fetch_https_package, stage_package
from pilots.runtime_execution import auth_profile, catalog_operator, journal, profile as catalog

DATA = bytes.fromhex("1100000019000000")


def _isolated_env(home_dir: Path, tmp_dir: Path, verifier_bin: Path, *, extra: dict[str, str] | None = None) -> dict[str, str]:
    home_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    repo_root = Path(__file__).resolve().parents[3]
    env = {
        "HOME": str(home_dir),
        "TMPDIR": str(tmp_dir),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": os.pathsep.join((str(repo_root), str(repo_root / "sdk/ailee-interop"))),
        "AILEE_VERIFY_BIN": str(verifier_bin),
    }
    if extra:
        env.update(extra)
    return env


def _install_separate_verifier(dest_dir: Path) -> Path:
    dest_dir.mkdir(mode=0o700, parents=True)
    target = dest_dir / "ailee-verify"
    shutil.copy2(VERIFY, target)
    target.chmod(0o755)
    return target


def _start_serve_with_port(
    outbox: Path,
    server_tls,
    client_ca: Path,
    allowed_spki: str,
    bearer_file: Path,
    *,
    port: int,
    env: dict[str, str],
) -> tuple[subprocess.Popen[bytes], int]:
    cmd = [
        sys.executable, "-B", "-m", "pilots.interchange", "transport-serve",
        "--enable-transport", "--host", "127.0.0.1", "--port", str(port),
        "--outbox-dir", str(outbox),
        "--server-cert", str(server_tls.server_cert),
        "--server-key", str(server_tls.server_key),
        "--client-ca", str(client_ca),
        "--allowed-client-spki-sha256", allowed_spki,
        "--bearer-token-file", str(bearer_file),
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    assert proc.stdout is not None
    line = proc.stdout.readline()
    if not line:
        err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        _stop_proc(proc)
        raise AssertionError(f"server failed to start on port {port}: {err}")
    info = json.loads(line.decode("utf-8"))
    assert info["serving"] is True
    return proc, int(info["port"])


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_two_isolated_environments_separate_verifiers_bidirectional(tmp_path: Path):
    ver_a = _install_separate_verifier(tmp_path / "install-a/bin")
    ver_b = _install_separate_verifier(tmp_path / "install-b/bin")
    op_a = tmp_path / "env-a/operator"
    op_b = tmp_path / "env-b/operator"
    env_a = _isolated_env(tmp_path / "env-a/home", tmp_path / "env-a/tmp", ver_a)
    env_b = _isolated_env(tmp_path / "env-b/home", tmp_path / "env-b/tmp", ver_b)
    hid_a, hid_b = "a0" * 16, "b0" * 16

    info_a = run_interchange("operator-provision", "--directory", str(op_a), "--history-id", hid_a, env=env_a)
    info_b = run_interchange("operator-provision", "--directory", str(op_b), "--history-id", hid_b, env=env_b)
    pin_a, wit_a = info_a["trust_sha256"], info_a["witness_key"]
    pin_b, wit_b = info_b["trust_sha256"], info_b["witness_key"]
    assert info_a["independence_proven"] is False and info_b["independence_proven"] is False

    tls_a = _make_tls_domain(tmp_path / "env-a/tls", "47d-a")
    tls_b = _make_tls_domain(tmp_path / "env-b/tls", "47d-b")

    run_interchange(
        "pin-peer", "--directory", str(op_b / "peer_store"), "--trust", str(op_a / "roles/trust.cbor"),
        "--trust-sha256", pin_a, "--peer-label", "env-a", "--witness-key", wit_a, "--require-witness", env=env_b,
    )
    run_interchange(
        "pin-peer", "--directory", str(op_a / "peer_store"), "--trust", str(op_b / "roles/trust.cbor"),
        "--trust-sha256", pin_b, "--peer-label", "env-b", "--witness-key", wit_b, "--require-witness", env=env_a,
    )

    run_interchange(
        "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
        "--nonce", "01" * 16, "--input-hex", DATA.hex(), "--module", "add",
        "--bundle-out", str(op_a / "a1.cbor"), "--witness-out", str(op_a / "a1.sig"), env=env_a,
    )
    run_interchange(
        "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
        "--nonce", "02" * 16, "--input-hex", DATA.hex(), "--module", "mul",
        "--bundle-out", str(op_a / "a2.cbor"), "--witness-out", str(op_a / "a2.sig"), env=env_a,
    )
    exp_a = run_interchange(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
        "--state", str(op_a / "local_state.db"), "--witness", str(op_a / "a2.sig"),
        "--witness-key", wit_a, "--out", str(op_a / "pkg_a2.cbor"), env=env_a,
    )
    run_interchange("transport-stage", "--outbox-dir", str(op_a / "outbox"), "--package", str(op_a / "pkg_a2.cbor"), env=env_a)

    proc_a, port_a = _start_serve_with_port(
        op_a / "outbox", tls_a, tls_b.ca_cert, tls_b.client_spki, tls_a.bearer_file, port=0, env=env_a
    )
    try:
        run_interchange(
            "transport-fetch-https", "--endpoint", f"https://127.0.0.1:{port_a}",
            "--package-sha256", exp_a["package_sha256"], "--ca-cert", str(tls_a.ca_cert),
            "--server-spki-sha256", tls_a.server_spki, "--client-cert", str(tls_b.client_cert),
            "--client-key", str(tls_b.client_key), "--bearer-token-file", str(tls_a.bearer_file),
            "--out", str(op_b / "in_a2.cbor"), env=env_b,
        )
    finally:
        _stop_proc(proc_a)

    # Verify completely offline using B's own separate verifier binary.
    rb = run_interchange(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(op_b / "in_a2.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env_b,
    )
    assert_no_generic_verified(rb)
    assert [a["operation"] for a in rb["verdict"]["assertions"]] == ["add", "mul"]
    assert [a["replayed_output_hex"] for a in rb["verdict"]["assertions"]] == ["2a000000", "a9010000"]
    assert rb["verdict"]["local_execution_authorized"] is False
    assert rb["verdict"]["independence_proven"] is False

    # Reverse direction B -> A using A's own separate verifier binary.
    run_interchange(
        "operator-run", "--directory", str(op_b), "--trust-sha256", pin_b,
        "--nonce", "10" * 16, "--input-hex", "0700000006000000", "--module", "mul",
        "--bundle-out", str(op_b / "b1.cbor"), "--witness-out", str(op_b / "b1.sig"), env=env_b,
    )
    exp_b = run_interchange(
        "export", "--trust", str(op_b / "roles/trust.cbor"), "--trust-sha256", pin_b,
        "--state", str(op_b / "local_state.db"), "--witness", str(op_b / "b1.sig"),
        "--witness-key", wit_b, "--out", str(op_b / "pkg_b1.cbor"), env=env_b,
    )
    run_interchange("transport-stage", "--outbox-dir", str(op_b / "outbox"), "--package", str(op_b / "pkg_b1.cbor"), env=env_b)
    proc_b, port_b = _start_serve_with_port(
        op_b / "outbox", tls_b, tls_a.ca_cert, tls_a.client_spki, tls_b.bearer_file, port=0, env=env_b
    )
    try:
        run_interchange(
            "transport-fetch-https", "--endpoint", f"https://127.0.0.1:{port_b}",
            "--package-sha256", exp_b["package_sha256"], "--ca-cert", str(tls_b.ca_cert),
            "--server-spki-sha256", tls_b.server_spki, "--client-cert", str(tls_a.client_cert),
            "--client-key", str(tls_a.client_key), "--bearer-token-file", str(tls_b.bearer_file),
            "--out", str(op_a / "in_b1.cbor"), env=env_a,
        )
    finally:
        _stop_proc(proc_b)
    ra = run_interchange(
        "import", "--directory", str(op_a / "peer_store"), "--package", str(op_a / "in_b1.cbor"),
        "--peer-trust-sha256", pin_b, "--history-id", hid_b, env=env_a,
    )
    assert ra["verdict"]["assertions"][0]["replayed_output_hex"] == "2a000000"
    assert ra["verdict"]["witness_verification"] == "pinned_signature_matched"


def test_equivocating_peer_retained_vs_fresh_vs_shared_witness(tmp_path: Path):
    """PDF 47D key invariant: retained/witnessed recipients catch forks; fresh unwitnessed recipients cannot."""
    op_a = tmp_path / "eq-a"
    hid_a = "e0" * 16
    info_a = run_interchange("operator-provision", "--directory", str(op_a), "--history-id", hid_a)
    pin_a, wit_a = info_a["trust_sha256"], info_a["witness_key"]
    scope_a, pol_sig_a = catalog_operator.load_trust(op_a / "roles/trust.cbor", pin_a)
    exec_a = producer.Executor(scope_a, operator.load_key(op_a / "roles/executor.key", scope_a.executor))

    # Build H_alpha (add(17, 25)) and sign with A's persistent witness W.
    run_interchange(
        "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
        "--nonce", "11" * 16, "--input-hex", DATA.hex(), "--module", "add",
        "--bundle-out", str(op_a / "alpha.cbor"), "--witness-out", str(op_a / "alpha.sig"),
    )
    exp_alpha = run_interchange(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
        "--state", str(op_a / "local_state.db"), "--witness", str(op_a / "alpha.sig"),
        "--witness-key", wit_a, "--out", str(op_a / "pkg_alpha.cbor"),
    )

    # Build H_beta (add(0, 0), same history/trust/nonce -> valid divergent fork!).
    beta_db = tmp_path / "beta.db"
    journal.initialize(beta_db, scope_a, exec_a, pol_sig_a)
    beta_grant = catalog_operator.issue(scope_a, op_a / "roles/issuer.key", "11" * 16, bytes(8), catalog.ADD.digest)
    beta_raw = journal.dispatch(beta_db, beta_grant, exec_a)
    beta_bundle = tmp_path / "beta.cbor"
    beta_bundle.write_bytes(beta_raw)
    exp_beta = run_interchange(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
        "--bundle", str(beta_bundle), "--out", str(tmp_path / "pkg_beta.cbor"),
    )
    # Persistent witness W MUST refuse to witness H_beta after witnessing H_alpha!
    wit_proc = subprocess.run(
        [
            sys.executable, "-B", "-m", "pilots.execution_history.witness", "sign",
            "--directory", str(op_a / "witness"), "--trust", str(op_a / "roles/trust.cbor"),
            "--trust-sha256", pin_a, "--witness-key", wit_a,
            "--bundle", str(beta_bundle), "--out", str(tmp_path / "beta.sig"),
        ],
        capture_output=True, text=True, timeout=10, check=False,
    )
    assert wit_proc.returncode == 1 and json.loads(wit_proc.stderr)["error"] == "WITNESS_FORK"
    assert not (tmp_path / "beta.sig").exists()

    # Serve both valid packages over mTLS HTTPS.
    stage_package(outbox_dir=op_a / "outbox", package_path=op_a / "pkg_alpha.cbor")
    stage_package(outbox_dir=op_a / "outbox", package_path=tmp_path / "pkg_beta.cbor")
    tls_a = _make_tls_domain(tmp_path / "tls-a", "eq-a")
    tls_r = _make_tls_domain(tmp_path / "tls-r", "eq-r")
    proc_a, port_a = _start_serve_proc(op_a / "outbox", tls_a, tls_r.ca_cert, tls_r.client_spki, tls_a.bearer_file)
    try:
        ep = f"https://127.0.0.1:{port_a}"
        for name, sha in (("alpha", exp_alpha["package_sha256"]), ("beta", exp_beta["package_sha256"])):
            fetch_https_package(
                endpoint=ep, package_sha256=sha, out_path=tmp_path / f"got_{name}.cbor",
                ca_cert=tls_a.ca_cert, server_spki_sha256=tls_a.server_spki,
                client_cert=tls_r.client_cert, client_key=tls_r.client_key, bearer_token_file=tls_a.bearer_file,
            )
    finally:
        _stop_proc(proc_a)

    # 1) Recipient B (retained H_alpha) catches H_beta fork!
    rec_b = tmp_path / "rec-b"
    run_interchange("init-recipient", "--directory", str(rec_b))
    run_interchange("pin-peer", "--directory", str(rec_b), "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a)
    run_interchange(
        "import", "--directory", str(rec_b), "--package", str(tmp_path / "got_alpha.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, "--verifier-bin", str(VERIFY),
    )
    run_interchange(
        "import", "--directory", str(rec_b), "--package", str(tmp_path / "got_beta.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, "--verifier-bin", str(VERIFY),
        error="ERR_HISTORY_FORK",
    )

    # 2) Fresh Recipient C (no retained head, no witness policy) CANNOT detect unseen fork!
    rec_c = tmp_path / "rec-c"
    run_interchange("init-recipient", "--directory", str(rec_c))
    run_interchange("pin-peer", "--directory", str(rec_c), "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a)
    res_c = run_interchange(
        "import", "--directory", str(rec_c), "--package", str(tmp_path / "got_beta.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, "--verifier-bin", str(VERIFY),
    )
    assert res_c["verdict"]["retained_relation"] == "unpinned"
    assert res_c["verdict"]["complete_through_retained_head"] is False
    assert res_c["verdict"]["history_complete"] is False
    assert res_c["verdict"]["global_non_equivocation"] is False

    # 3) Fresh Recipient D (no retained head, requires witness W) refuses unwitnessed H_beta
    #    AND refuses H_beta carrying H_alpha's witness signature!
    rec_d = tmp_path / "rec-d"
    run_interchange("init-recipient", "--directory", str(rec_d))
    run_interchange(
        "pin-peer", "--directory", str(rec_d), "--trust", str(op_a / "roles/trust.cbor"),
        "--trust-sha256", pin_a, "--witness-key", wit_a, "--require-witness",
    )
    run_interchange(
        "import", "--directory", str(rec_d), "--package", str(tmp_path / "got_beta.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, "--verifier-bin", str(VERIFY),
        error="ERR_INTERCHANGE_WITNESS_REQUIRED",
    )
    beta_wrong_wit = tmp_path / "beta_with_alpha_wit.cbor"
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_WITNESS_INVALID"):
        export_package(
            trust_path=op_a / "roles/trust.cbor", trust_sha256=pin_a,
            bundle_path=beta_bundle, witness_path=op_a / "alpha.sig", out_path=beta_wrong_wit,
        )


def test_truncation_with_corrected_head_and_cross_profile_over_https(tmp_path: Path):
    op_a = tmp_path / "tr-a"
    single_a = tmp_path / "tr-single"
    rec_b = tmp_path / "tr-b"
    hid = "c1" * 16
    info_a = run_interchange("operator-provision", "--directory", str(op_a), "--history-id", hid)
    info_s = run_interchange("operator-provision", "--directory", str(single_a), "--history-id", hid, "--profile", "single-add")
    pin_a, wit_a = info_a["trust_sha256"], info_a["witness_key"]

    run_interchange("init-recipient", "--directory", str(rec_b))
    run_interchange("pin-peer", "--directory", str(rec_b), "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a)

    run_interchange(
        "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
        "--nonce", "11" * 16, "--input-hex", DATA.hex(), "--module", "add",
        "--bundle-out", str(op_a / "a1.cbor"), "--witness-out", str(op_a / "a1.sig"),
    )
    run_interchange(
        "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
        "--nonce", "22" * 16, "--input-hex", DATA.hex(), "--module", "mul",
        "--bundle-out", str(op_a / "a2.cbor"), "--witness-out", str(op_a / "a2.sig"),
    )
    exp2 = run_interchange(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
        "--state", str(op_a / "local_state.db"), "--witness", str(op_a / "a2.sig"),
        "--witness-key", wit_a, "--out", str(op_a / "pkg2.cbor"),
    )
    # Truncation with corrected head (drop event 1, keep event 2, recompute head + manifest + checkpoint!).
    two = h.canonical((op_a / "a2.cbor").read_bytes())
    dropped = dict(two)
    dropped["events"] = [two["events"][1]]
    dropped["head"] = h.digest("event", dropped["events"][0])
    dropped_raw = encode_cbor(dropped)
    # Wrap manually into an envelope with matching manifest & checkpoint (simulating malicious publisher).
    base_env = decode_strict_cbor((op_a / "pkg2.cbor").read_bytes(), max_bytes=MAX_PACKAGE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=32)
    from pilots.interchange.contract import make_checkpoint

    _, cp_raw, cp_dig = make_checkpoint(hid, base_env["manifest"]["policy_digest"], 1, dropped["head"])
    trunc_env = {
        **base_env,
        "bundle": dropped_raw,
        "checkpoint": cp_raw,
        "witness": None,
        "manifest": {
            **base_env["manifest"],
            "bundle_sha256": sha256_bytes(dropped_raw),
            "bundle_bytes": len(dropped_raw),
            "event_count": 1,
            "head": dropped["head"],
            "checkpoint_digest": cp_dig,
            "checkpoint_sha256": sha256_bytes(cp_raw),
            "checkpoint_bytes": len(cp_raw),
            "witness_sha256": None,
            "witness_bytes": None,
        },
    }
    trunc_env["manifest_digest"] = manifest_digest(trunc_env["manifest"])
    trunc_pkg = tmp_path / "trunc.cbor"
    trunc_pkg.write_bytes(encode_strict_cbor(trunc_env, max_bytes=MAX_PACKAGE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=32))
    trunc_sha = sha256_bytes(trunc_pkg.read_bytes()).hex()
    stage_package(outbox_dir=op_a / "outbox", package_path=trunc_pkg)
    stage_package(outbox_dir=op_a / "outbox", package_path=op_a / "pkg2.cbor")

    # Cross-profile single-add package claiming A's catalog pin.
    run_interchange(
        "operator-run", "--directory", str(single_a), "--trust-sha256", info_s["trust_sha256"],
        "--nonce", "11" * 16, "--input-hex", DATA.hex(), "--module", "add",
        "--bundle-out", str(single_a / "s1.cbor"),
    )
    run_interchange(
        "export", "--trust", str(single_a / "roles/trust.cbor"), "--trust-sha256", info_s["trust_sha256"],
        "--state", str(single_a / "local_state.db"), "--out", str(single_a / "s1_pkg.cbor"),
    )
    s_env = decode_strict_cbor((single_a / "s1_pkg.cbor").read_bytes(), max_bytes=MAX_PACKAGE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=32)
    s_env["manifest"]["declared_trust_sha256"] = bytes.fromhex(pin_a)
    s_env["manifest_digest"] = manifest_digest(s_env["manifest"])
    cross_pkg = tmp_path / "cross.cbor"
    cross_pkg.write_bytes(encode_strict_cbor(s_env, max_bytes=MAX_PACKAGE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=32))
    cross_sha = sha256_bytes(cross_pkg.read_bytes()).hex()
    stage_package(outbox_dir=op_a / "outbox", package_path=cross_pkg)

    # Also build a valid 1-event history re-sequenced with only event 2's call (rollback/fork test).
    scope_a, pol_sig_a = catalog_operator.load_trust(op_a / "roles/trust.cbor", pin_a)
    exec_a = producer.Executor(scope_a, operator.load_key(op_a / "roles/executor.key", scope_a.executor))
    reseq_db = tmp_path / "reseq.db"
    journal.initialize(reseq_db, scope_a, exec_a, pol_sig_a)
    reseq_raw = journal.dispatch(reseq_db, catalog_operator.issue(scope_a, op_a / "roles/issuer.key", "22" * 16, DATA, catalog.MUL.digest), exec_a)
    reseq_bundle = tmp_path / "reseq.cbor"
    reseq_bundle.write_bytes(reseq_raw)
    reseq_pkg = tmp_path / "reseq_pkg.cbor"
    export_package(trust_path=op_a / "roles/trust.cbor", trust_sha256=pin_a, bundle_path=reseq_bundle, out_path=reseq_pkg)
    reseq_sha = sha256_bytes(reseq_pkg.read_bytes()).hex()
    stage_package(outbox_dir=op_a / "outbox", package_path=reseq_pkg)

    tls_a = _make_tls_domain(tmp_path / "tls-a", "tr-a")
    tls_b = _make_tls_domain(tmp_path / "tls-b", "tr-b")
    proc, port = _start_serve_proc(op_a / "outbox", tls_a, tls_b.ca_cert, tls_b.client_spki, tls_a.bearer_file)
    try:
        ep = f"https://127.0.0.1:{port}"
        for name, sha in (("two", exp2["package_sha256"]), ("trunc", trunc_sha), ("cross", cross_sha), ("reseq", reseq_sha)):
            fetch_https_package(
                endpoint=ep, package_sha256=sha, out_path=tmp_path / f"f_{name}.cbor",
                ca_cert=tls_a.ca_cert, server_spki_sha256=tls_a.server_spki,
                client_cert=tls_b.client_cert, client_key=tls_b.client_key, bearer_token_file=tls_a.bearer_file,
            )
    finally:
        _stop_proc(proc)

    run_interchange(
        "import", "--directory", str(rec_b), "--package", str(tmp_path / "f_two.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid, "--verifier-bin", str(VERIFY),
    )
    run_interchange(
        "import", "--directory", str(rec_b), "--package", str(tmp_path / "f_trunc.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid, "--verifier-bin", str(VERIFY),
        error="ERR_HISTORY_INVALID",
    )
    run_interchange(
        "import", "--directory", str(rec_b), "--package", str(tmp_path / "f_reseq.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid, "--verifier-bin", str(VERIFY),
        error="ERR_HISTORY_ROLLBACK",
    )
    run_interchange(
        "import", "--directory", str(rec_b), "--package", str(tmp_path / "f_cross.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid, "--verifier-bin", str(VERIFY),
        error="ERR_INTERCHANGE_PROFILE_MISMATCH",
    )


def test_network_offline_recovery_restart_and_corrupt_witness_and_store(tmp_path: Path):
    op_a = tmp_path / "net-a"
    op_b = tmp_path / "net-b"
    hid = "d1" * 16
    info_a = run_interchange("operator-provision", "--directory", str(op_a), "--history-id", hid)
    info_b = run_interchange("operator-provision", "--directory", str(op_b), "--history-id", "d2" * 16)
    pin_a, wit_a = info_a["trust_sha256"], info_a["witness_key"]
    run_interchange(
        "pin-peer", "--directory", str(op_b / "peer_store"), "--trust", str(op_a / "roles/trust.cbor"),
        "--trust-sha256", pin_a, "--witness-key", wit_a, "--require-witness",
    )
    run_interchange(
        "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
        "--nonce", "11" * 16, "--input-hex", DATA.hex(), "--module", "add",
        "--bundle-out", str(op_a / "a1.cbor"), "--witness-out", str(op_a / "a1.sig"),
    )
    exp = run_interchange(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
        "--state", str(op_a / "local_state.db"), "--witness", str(op_a / "a1.sig"),
        "--witness-key", wit_a, "--out", str(op_a / "pkg1.cbor"),
    )
    stage_package(outbox_dir=op_a / "outbox", package_path=op_a / "pkg1.cbor")

    tls_a = _make_tls_domain(tmp_path / "tls-a", "net-a")
    tls_b = _make_tls_domain(tmp_path / "tls-b", "net-b")
    port = _free_port()
    env_a = _isolated_env(tmp_path / "home-a", tmp_path / "tmp-a", VERIFY)

    # Peer offline -> bounded retry fails closed with ERR_TRANSPORT_UNAVAILABLE and no output file.
    out_pkg = op_b / "recovered.cbor"
    run_interchange(
        "transport-fetch-https", "--endpoint", f"https://127.0.0.1:{port}",
        "--package-sha256", exp["package_sha256"], "--ca-cert", str(tls_a.ca_cert),
        "--server-spki-sha256", tls_a.server_spki, "--client-cert", str(tls_b.client_cert),
        "--client-key", str(tls_b.client_key), "--bearer-token-file", str(tls_a.bearer_file),
        "--max-retries", "1", "--retry-backoff", "0.05", "--out", str(out_pkg),
        error="ERR_TRANSPORT_UNAVAILABLE",
    )
    assert not out_pkg.exists()

    # Peer comes online -> fetch succeeds, stop server, import offline succeeds.
    proc, bound_port = _start_serve_with_port(
        op_a / "outbox", tls_a, tls_b.ca_cert, tls_b.client_spki, tls_a.bearer_file, port=port, env=env_a
    )
    try:
        assert bound_port == port
        run_interchange(
            "transport-fetch-https", "--endpoint", f"https://127.0.0.1:{port}",
            "--package-sha256", exp["package_sha256"], "--ca-cert", str(tls_a.ca_cert),
            "--server-spki-sha256", tls_a.server_spki, "--client-cert", str(tls_b.client_cert),
            "--client-key", str(tls_b.client_key), "--bearer-token-file", str(tls_a.bearer_file),
            "--out", str(out_pkg),
        )
    finally:
        _stop_proc(proc)
    ok = run_interchange(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(out_pkg),
        "--peer-trust-sha256", pin_a, "--history-id", hid, "--verifier-bin", str(VERIFY),
    )
    assert ok["verdict"]["witness_verification"] == "pinned_signature_matched"

    # Producer hold after unavailable Node does not corrupt committed prefix or leak held grant.
    hold_env = {**os.environ, "PATH": ""}
    run_interchange(
        "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
        "--nonce", "22" * 16, "--input-hex", "deadbeefcafebabe", "--module", "mul",
        env=hold_env, error="ENGINE_UNAVAILABLE",
    )
    run_interchange(
        "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
        "--nonce", "22" * 16, "--input-hex", "deadbeefcafebabe", "--module", "mul",
        error="UNRESOLVED_HOLD",
    )
    held_exp = run_interchange(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
        "--state", str(op_a / "local_state.db"), "--out", str(op_a / "held.cbor"),
    )
    assert held_exp["local_reservation_state"] == "unresolved_hold"
    assert bytes.fromhex("deadbeefcafebabe") not in (op_a / "held.cbor").read_bytes()

    # Corrupt witness.db refuses signing without resetting.
    wdb = op_a / "witness/witness.db"
    with contextlib.closing(sqlite3.connect(wdb)) as conn, conn:
        raw = conn.execute("SELECT snapshot FROM journal").fetchone()[0]
        doc = h.canonical(raw)
        doc["signature"] = bytes(64)
        conn.execute("UPDATE journal SET snapshot=?", (encode_cbor(doc),))
    wit_err = subprocess.run(
        [
            sys.executable, "-B", "-m", "pilots.execution_history.witness", "sign",
            "--directory", str(op_a / "witness"), "--trust", str(op_a / "roles/trust.cbor"),
            "--trust-sha256", pin_a, "--witness-key", wit_a,
            "--bundle", str(op_a / "a1.cbor"), "--out", str(op_a / "bad.sig"),
        ],
        capture_output=True, text=True, timeout=10, check=False,
    )
    assert wit_err.returncode == 1 and json.loads(wit_err.stderr)["error"] == "INVALID_SIGNATURE"
