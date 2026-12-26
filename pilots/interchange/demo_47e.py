"""Reproducible two-operator v47 interoperability demo for Don and DOT.

Creates two isolated local operator setups (separate HOME, TMPDIR, keys, DBs,
persistent witnesses, peer stores, outboxes, TLS 1.3 mTLS domains, and separate
copied verifier binaries) on the local host. Synthetic test data only; no
operational authority, independent administration, or live network claim.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from pilots.execution_history import operator, producer, profile as h
from pilots.interchange.contract import (
    MAX_PACKAGE_BYTES,
    decode_strict_cbor,
    encode_strict_cbor,
    manifest_digest,
)
from pilots.interchange.exporter import export_package
from pilots.interchange.tests.test_transport import _make_tls_domain, _start_serve_proc, _stop_proc
from pilots.interchange.transport import fetch_https_package, stage_package
from pilots.runtime_execution import auth_profile, catalog_operator, journal, profile as catalog

DATA = bytes.fromhex("1100000019000000")


def _run(*args: str, env: dict[str, str], expect_error: str | None = None) -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "pilots.interchange", *args],
        capture_output=True,
        timeout=25,
        check=False,
        env=env,
    )
    if expect_error is not None:
        assert proc.returncode == 1 and not proc.stdout, (proc.returncode, proc.stdout, proc.stderr)
        err = json.loads(proc.stderr.decode("utf-8"))
        assert err["error"] == expect_error, err
        assert err["local_execution_authorized"] is False
        return err
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    return json.loads(proc.stdout.decode("utf-8"))


def _env(home: Path, tmp: Path, verifier: Path, repo_root: Path) -> dict[str, str]:
    home.mkdir(parents=True, exist_ok=True)
    tmp.mkdir(parents=True, exist_ok=True)
    return {
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": os.pathsep.join((str(repo_root), str(repo_root / "sdk/ailee-interop"))),
        "AILEE_VERIFY_BIN": str(verifier),
    }


def _copy_verifier(src: Path, dst_dir: Path) -> Path:
    dst_dir.mkdir(mode=0o700, parents=True)
    target = dst_dir / "ailee-verify"
    shutil.copy2(src, target)
    target.chmod(0o755)
    return target


def main() -> None:
    if not __debug__:
        raise RuntimeError("run without Python -O")
    verifier_src = Path(os.environ["AILEE_VERIFY_BIN"]).resolve()
    assert verifier_src.is_file(), f"missing AILEE_VERIFY_BIN: {verifier_src}"
    repo_root = Path(__file__).resolve().parents[2]
    work = Path(tempfile.mkdtemp(prefix="ailee-v47-demo-"))
    print(f"Disposable synthetic demo directory: {work}")

    ver_a = _copy_verifier(verifier_src, work / "install-a/bin")
    ver_b = _copy_verifier(verifier_src, work / "install-b/bin")
    op_a = work / "env-a/operator"
    op_b = work / "env-b/operator"
    env_a = _env(work / "env-a/home", work / "env-a/tmp", ver_a, repo_root)
    env_b = _env(work / "env-b/home", work / "env-b/tmp", ver_b, repo_root)
    hid_a, hid_b = "11" * 16, "22" * 16

    info_a = _run("operator-provision", "--directory", str(op_a), "--history-id", hid_a, env=env_a)
    info_b = _run("operator-provision", "--directory", str(op_b), "--history-id", hid_b, env=env_b)
    pin_a, wit_a = info_a["trust_sha256"], info_a["witness_key"]
    pin_b, wit_b = info_b["trust_sha256"], info_b["witness_key"]

    tls_a = _make_tls_domain(work / "env-a/tls", "demo-a")
    tls_b = _make_tls_domain(work / "env-b/tls", "demo-b")

    _run(
        "pin-peer", "--directory", str(op_b / "peer_store"), "--trust", str(op_a / "roles/trust.cbor"),
        "--trust-sha256", pin_a, "--peer-label", "operator-a", "--witness-key", wit_a, "--require-witness", env=env_b,
    )
    _run(
        "pin-peer", "--directory", str(op_a / "peer_store"), "--trust", str(op_b / "roles/trust.cbor"),
        "--trust-sha256", pin_b, "--peer-label", "operator-b", "--witness-key", wit_b, "--require-witness", env=env_a,
    )

    # 1. A -> B: add(17,25)=42, mul(17,25)=425 over TLS 1.3 mTLS HTTPS, then offline import after shutdown.
    _run(
        "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
        "--nonce", "aa" * 16, "--input-hex", DATA.hex(), "--module", "add",
        "--bundle-out", str(op_a / "a1.cbor"), "--witness-out", str(op_a / "a1.sig"), env=env_a,
    )
    exp_a1 = _run(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
        "--state", str(op_a / "local_state.db"), "--witness", str(op_a / "a1.sig"),
        "--witness-key", wit_a, "--out", str(op_a / "pkg_a1.cbor"), env=env_a,
    )
    exp_a1_nowit = _run(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
        "--state", str(op_a / "local_state.db"), "--out", str(op_a / "pkg_a1_nowit.cbor"), env=env_a,
    )
    _run(
        "operator-run", "--directory", str(op_a), "--trust-sha256", pin_a,
        "--nonce", "ab" * 16, "--input-hex", DATA.hex(), "--module", "mul",
        "--bundle-out", str(op_a / "a2.cbor"), "--witness-out", str(op_a / "a2.sig"), env=env_a,
    )
    exp_a2 = _run(
        "export", "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a,
        "--state", str(op_a / "local_state.db"), "--witness", str(op_a / "a2.sig"),
        "--witness-key", wit_a, "--out", str(op_a / "pkg_a2.cbor"), env=env_a,
    )
    for name in ("pkg_a1.cbor", "pkg_a1_nowit.cbor", "pkg_a2.cbor"):
        stage_package(outbox_dir=op_a / "outbox", package_path=op_a / name)

    # Signed false mul output under A's own keys (simulating dishonest executor).
    scope_a, pol_sig_a = catalog_operator.load_trust(op_a / "roles/trust.cbor", pin_a)
    issuer_a = operator.load_key(op_a / "roles/issuer.key", scope_a.issuer)
    exec_a = producer.Executor(scope_a, operator.load_key(op_a / "roles/executor.key", scope_a.executor))
    req_lie = auth_profile.request(scope_a, "cc" * 16, DATA, catalog.MUL.digest)
    grant_lie = {"request": req_lie, "signature": issuer_a.sign(h.message("request", req_lie))}
    rec_lie = auth_profile.receipt(grant_lie, 1, h.GENESIS, "24.3.0", b"lie!", scope_a)
    ev_lie = {"grant": grant_lie, "receipt": rec_lie, "signature": exec_a.sign("receipt", rec_lie)}
    false_bundle = work / "false.cbor"
    false_bundle.write_bytes(
        h.encode_cbor({
            "history_id": hid_a,
            "policy": auth_profile.policy(scope_a),
            "policy_signature": pol_sig_a,
            "artifacts": [m.artifact for m in auth_profile.MODULES],
            "events": [ev_lie],
            "head": h.digest("event", ev_lie),
        })
    )
    false_pkg = work / "false_pkg.cbor"
    exp_false = export_package(
        trust_path=op_a / "roles/trust.cbor", trust_sha256=pin_a, bundle_path=false_bundle, out_path=false_pkg
    )
    stage_package(outbox_dir=op_a / "outbox", package_path=false_pkg)

    proc_a, port_a = _start_serve_proc(op_a / "outbox", tls_a, tls_b.ca_cert, tls_b.client_spki, tls_a.bearer_file)
    try:
        ep_a = f"https://127.0.0.1:{port_a}"
        for lbl, sha in (
            ("a1", exp_a1["package_sha256"]),
            ("a1_nowit", exp_a1_nowit["package_sha256"]),
            ("a2", exp_a2["package_sha256"]),
            ("false", exp_false["package_sha256"]),
        ):
            fetch_https_package(
                endpoint=ep_a, package_sha256=sha, out_path=op_b / f"in_{lbl}.cbor",
                ca_cert=tls_a.ca_cert, server_spki_sha256=tls_a.server_spki,
                client_cert=tls_b.client_cert, client_key=tls_b.client_key, bearer_token_file=tls_a.bearer_file,
            )
    finally:
        _stop_proc(proc_a)

    res_b1 = _run(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(op_b / "in_a1.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env_b,
    )
    assert res_b1["verdict"]["witness_verification"] == "pinned_signature_matched"
    assert res_b1["verdict"]["local_execution_authorized"] is False
    assert res_b1["verdict"]["independence_proven"] is False
    assert "verified" not in res_b1 and "verified" not in res_b1["verdict"]
    res_b2 = _run(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(op_b / "in_a2.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env_b,
    )
    assert res_b2["verdict"]["retained_relation"] == "extension"
    assert [a["operation"] for a in res_b2["verdict"]["assertions"]] == ["add", "mul"]
    assert [a["replayed_output_hex"] for a in res_b2["verdict"]["assertions"]] == ["2a000000", "a9010000"]
    print(f"PASS: A -> B TLS 1.3 mTLS fetch and offline Rust replay (add/mul, {exp_a2['package_bytes']} B, local_execution_authorized=false)")

    # 2. Duplicate delivery returns exact recorded decision.
    res_b2_dup = _run(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(op_b / "in_a2.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env_b,
    )
    assert res_b2_dup["delivery"] == "duplicate" and res_b2_dup["verdict"] == res_b2["verdict"]
    assert res_b2_dup["decision_sha256"] == res_b2["decision_sha256"]
    print("PASS: duplicate delivery returned identical recorded verdict")

    # 3. Reverse direction B -> A: mul(6,7)=42, add(0xffffffff,1)=0 over B's separate mTLS server.
    _run(
        "operator-run", "--directory", str(op_b), "--trust-sha256", pin_b,
        "--nonce", "ba" * 16, "--input-hex", "0600000007000000", "--module", "mul",
        "--bundle-out", str(op_b / "b1.cbor"), "--witness-out", str(op_b / "b1.sig"), env=env_b,
    )
    _run(
        "operator-run", "--directory", str(op_b), "--trust-sha256", pin_b,
        "--nonce", "bb" * 16, "--input-hex", "ffffffff01000000", "--module", "add",
        "--bundle-out", str(op_b / "b2.cbor"), "--witness-out", str(op_b / "b2.sig"), env=env_b,
    )
    exp_b2 = _run(
        "export", "--trust", str(op_b / "roles/trust.cbor"), "--trust-sha256", pin_b,
        "--state", str(op_b / "local_state.db"), "--witness", str(op_b / "b2.sig"),
        "--witness-key", wit_b, "--out", str(op_b / "pkg_b2.cbor"), env=env_b,
    )
    stage_package(outbox_dir=op_b / "outbox", package_path=op_b / "pkg_b2.cbor")
    proc_b, port_b = _start_serve_proc(op_b / "outbox", tls_b, tls_a.ca_cert, tls_a.client_spki, tls_b.bearer_file)
    try:
        fetch_https_package(
            endpoint=f"https://127.0.0.1:{port_b}", package_sha256=exp_b2["package_sha256"],
            out_path=op_a / "in_b2.cbor", ca_cert=tls_b.ca_cert, server_spki_sha256=tls_b.server_spki,
            client_cert=tls_a.client_cert, client_key=tls_a.client_key, bearer_token_file=tls_b.bearer_file,
        )
    finally:
        _stop_proc(proc_b)
    res_a2 = _run(
        "import", "--directory", str(op_a / "peer_store"), "--package", str(op_a / "in_b2.cbor"),
        "--peer-trust-sha256", pin_b, "--history-id", hid_b, env=env_a,
    )
    assert [a["operation"] for a in res_a2["verdict"]["assertions"]] == ["mul", "add"]
    assert [a["replayed_output_hex"] for a in res_a2["verdict"]["assertions"]] == ["2a000000", "00000000"]
    print(f"PASS: B -> A TLS 1.3 mTLS fetch and offline Rust replay (mul/add, {exp_b2['package_bytes']} B, local_execution_authorized=false)")

    # 4. Equivocating fork refused by retained peer and persistent witness; fresh unwitnessed peer reports unpinned.
    fork_db = work / "fork.db"
    journal.initialize(fork_db, scope_a, exec_a, pol_sig_a)
    journal.dispatch(fork_db, catalog_operator.issue(scope_a, op_a / "roles/issuer.key", "aa" * 16, bytes(8), catalog.ADD.digest), exec_a)
    fork_raw = journal.dispatch(fork_db, catalog_operator.issue(scope_a, op_a / "roles/issuer.key", "ab" * 16, DATA, catalog.MUL.digest), exec_a)
    fork_bundle = work / "fork.cbor"
    fork_bundle.write_bytes(fork_raw)
    fork_pkg = work / "fork_pkg.cbor"
    export_package(trust_path=op_a / "roles/trust.cbor", trust_sha256=pin_a, bundle_path=fork_bundle, out_path=fork_pkg)
    wit_fork = subprocess.run(
        [
            sys.executable, "-B", "-m", "pilots.execution_history.witness", "sign",
            "--directory", str(op_a / "witness"), "--trust", str(op_a / "roles/trust.cbor"),
            "--trust-sha256", pin_a, "--witness-key", wit_a,
            "--bundle", str(fork_bundle), "--out", str(work / "fork.sig"),
        ],
        capture_output=True, text=True, timeout=10, check=False, env=env_a,
    )
    assert wit_fork.returncode == 1 and json.loads(wit_fork.stderr)["error"] == "WITNESS_FORK"
    rec_retained = work / "rec-retained"
    _run("init-recipient", "--directory", str(rec_retained), env=env_b)
    _run("pin-peer", "--directory", str(rec_retained), "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a, env=env_b)
    _run(
        "import", "--directory", str(rec_retained), "--package", str(op_b / "in_a2.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env_b,
    )
    _run(
        "import", "--directory", str(rec_retained), "--package", str(fork_pkg),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env_b, expect_error="ERR_HISTORY_FORK",
    )
    rec_unpinned = work / "rec-unpinned"
    _run("init-recipient", "--directory", str(rec_unpinned), env=env_b)
    _run("pin-peer", "--directory", str(rec_unpinned), "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a, env=env_b)
    fresh = _run(
        "import", "--directory", str(rec_unpinned), "--package", str(fork_pkg),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env_b,
    )
    assert fresh["verdict"]["retained_relation"] == "unpinned" and fresh["verdict"]["global_non_equivocation"] is False
    print("PASS: fork refused by retained peer (ERR_HISTORY_FORK) and witness (WITNESS_FORK); fresh peer reported unpinned")

    # 5. Rollback refused.
    _run(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(op_b / "in_a1.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env_b, expect_error="ERR_HISTORY_ROLLBACK",
    )
    print("PASS: older valid prefix refused (ERR_HISTORY_ROLLBACK)")

    # 6. Absent witness refused under local --require-witness policy.
    rec_strict = work / "rec-strict"
    _run("init-recipient", "--directory", str(rec_strict), env=env_b)
    _run(
        "pin-peer", "--directory", str(rec_strict), "--trust", str(op_a / "roles/trust.cbor"),
        "--trust-sha256", pin_a, "--witness-key", wit_a, "--require-witness", env=env_b,
    )
    _run(
        "import", "--directory", str(rec_strict), "--package", str(op_b / "in_a1_nowit.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env_b, expect_error="ERR_INTERCHANGE_WITNESS_REQUIRED",
    )
    print("PASS: absent witness refused under local policy (ERR_INTERCHANGE_WITNESS_REQUIRED)")

    # 7. Signed false output refused by independent Rust replay on fresh store.
    rec_lie = work / "rec-lie"
    _run("init-recipient", "--directory", str(rec_lie), env=env_b)
    _run("pin-peer", "--directory", str(rec_lie), "--trust", str(op_a / "roles/trust.cbor"), "--trust-sha256", pin_a, env=env_b)
    _run(
        "import", "--directory", str(rec_lie), "--package", str(op_b / "in_false.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env_b, expect_error="ERR_REPLAY_OUTPUT_MISMATCH",
    )
    print("PASS: signed false mul output over valid mTLS refused by Rust replay (ERR_REPLAY_OUTPUT_MISMATCH)")

    # 8. Untrusted/substituted authority refused.
    op_e = work / "op-evil"
    info_e = _run("operator-provision", "--directory", str(op_e), "--history-id", hid_a, env=env_a)
    _run(
        "operator-run", "--directory", str(op_e), "--trust-sha256", info_e["trust_sha256"],
        "--nonce", "11" * 16, "--input-hex", DATA.hex(), "--module", "add", env=env_a,
    )
    _run(
        "export", "--trust", str(op_e / "roles/trust.cbor"), "--trust-sha256", info_e["trust_sha256"],
        "--state", str(op_e / "local_state.db"), "--out", str(work / "evil.cbor"), env=env_a,
    )
    _run(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(work / "evil.cbor"),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env_b, expect_error="ERR_INTERCHANGE_TRUST_MISMATCH",
    )
    print("PASS: substituted trust authority refused (ERR_INTERCHANGE_TRUST_MISMATCH)")

    # 9. Cross-profile substitution refused.
    op_s = work / "op-single"
    info_s = _run("operator-provision", "--directory", str(op_s), "--history-id", hid_a, "--profile", "single-add", env=env_a)
    _run(
        "operator-run", "--directory", str(op_s), "--trust-sha256", info_s["trust_sha256"],
        "--nonce", "11" * 16, "--input-hex", DATA.hex(), "--module", "add", env=env_a,
    )
    _run(
        "export", "--trust", str(op_s / "roles/trust.cbor"), "--trust-sha256", info_s["trust_sha256"],
        "--state", str(op_s / "local_state.db"), "--out", str(work / "single.cbor"), env=env_a,
    )
    s_env = decode_strict_cbor((work / "single.cbor").read_bytes(), max_bytes=MAX_PACKAGE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=32)
    s_env["manifest"]["declared_trust_sha256"] = bytes.fromhex(pin_a)
    s_env["manifest_digest"] = manifest_digest(s_env["manifest"])
    cross_pkg = work / "cross.cbor"
    cross_pkg.write_bytes(encode_strict_cbor(s_env, max_bytes=MAX_PACKAGE_BYTES, max_array_items=h.MAX_EVENTS, max_map_entries=32))
    _run(
        "import", "--directory", str(op_b / "peer_store"), "--package", str(cross_pkg),
        "--peer-trust-sha256", pin_a, "--history-id", hid_a, env=env_b, expect_error="ERR_INTERCHANGE_PROFILE_MISMATCH",
    )
    print("PASS: cross-profile substitution refused (ERR_INTERCHANGE_PROFILE_MISMATCH)")

    print("Qualification boundary: synthetic single-host two-process demo only; no administrative independence, arbitrary Wasm, physical execution proof, exact time, global non-equivocation, or live Bitcoin finality claimed.")


if __name__ == "__main__":
    main()
