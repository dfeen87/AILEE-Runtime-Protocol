"""CLI validation, output classification and trust registration."""

import hashlib
import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from pilots.execution_history import profile
from pilots.interchange import cli, store
from pilots.interchange import contract as ct
from pilots.interchange import transport as tr

F = Path(ct.__file__).parent / "fixtures/interchange-v1"
M = json.loads((F / "manifest.json").read_text())
pin, hid = M["catalog_trust_sha256"], M["history_id"]


def run(*args):
    return subprocess.run(
        [sys.executable, "-B", "-m", "pilots.interchange", *map(str, args)], capture_output=True, timeout=10
    )


def state(op):
    with closing(sqlite3.connect((op / "local_state.db").as_uri() + "?mode=ro", uri=True)) as db:
        body = profile.canonical(db.execute("SELECT snapshot FROM journal").fetchone()[0])["body"]
    return len(body["history"]["events"]), body["pending"] is not None


@pytest.mark.parametrize("profile_name", ["catalog-v1", "single-add"])
@pytest.mark.parametrize(
    "bad", ["witnessonly", "existing", "existing-witness", "alias", "missing-parent", "dangling-link"]
)
def test_reject_before_dispatch(tmp_path, profile_name, bad):
    op = tmp_path / "op"
    info = cli._operator_provision(op, "aa" * 16, profile_name)
    start = state(op)
    bundle = op / "export"
    if bad == "existing":
        bundle.write_bytes(b"pre-existing")
        extra = ["--bundle-out", bundle]
    elif bad == "existing-witness":
        (op / "w.sig").write_bytes(b"pre-existing")
        extra = ["--bundle-out", bundle, "--witness-out", op / "w.sig"]
    elif bad == "alias":
        extra = ["--bundle-out", bundle, "--witness-out", op / "roles" / ".." / "export"]
    elif bad == "missing-parent":
        extra = ["--bundle-out", op / "missing" / "bundle"]
    elif bad == "dangling-link":
        bundle.symlink_to(op / "missing")
        extra = ["--bundle-out", bundle]
    else:
        extra = ["--witness-out", op / "w.sig"]
    common = [
        "operator-run",
        "--directory",
        op,
        "--trust-sha256",
        info["trust_sha256"],
        "--nonce",
        "cd" * 16,
        "--input-hex",
        "1100000019000000",
        "--module",
        "add",
    ]
    files = [op / "local_state.db", op / "witness" / "witness.db"]
    before = [hashlib.sha256(x.read_bytes()).digest() for x in files]
    result = run(*common, *extra)
    assert result.returncode == 1 and not result.stdout
    error = json.loads(result.stderr)["error"]
    new = state(op)
    assert error == ("ERR_INTERCHANGE_FIELDS" if bad in ("alias", "witnessonly") else "ERR_INTERCHANGE_FILE")
    assert [hashlib.sha256(x.read_bytes()).digest() for x in files] == before
    if bad not in ("existing", "dangling-link"):
        assert not bundle.exists()
    same = run(*common, "--bundle-out", op / "valid")
    final = state(op)
    print(
        f"CHECK {profile_name} {bad} exit=1 error={error} before={start} after={new} same_nonce_rc={same.returncode} final={final}"
    )
    if bad == "existing":
        assert bundle.read_bytes() == b"pre-existing"
    assert new == start == (0, False) and same.returncode == 0 and final == (1, False)


@pytest.mark.parametrize("transport", ["local", "https-stub"])
def test_missing_parent_is_not_exists(tmp_path, transport, monkeypatch):
    fixture = F / "catalog-two.cbor"
    raw = fixture.read_bytes()
    digest = ct.parse_package(raw).package_sha256
    box = tmp_path / "box"
    box.mkdir(mode=0o700)
    tr.stage_package(outbox_dir=box, package_path=fixture)
    out = tmp_path / "missing" / "pkg.cbor"
    with pytest.raises(ct.InterchangeError) as e:
        if transport == "local":
            tr.fetch_file_package(source_dir=box, package_sha256=digest, out_path=out)
        else:
            headers = {"X-AILEE-Interchange-Format": ct.FORMAT_VERSION, "X-AILEE-Package-SHA256": digest}
            monkeypatch.setattr(tr, "_https_get", lambda **kwargs: (raw, headers))
            tr.fetch_https_package(
                endpoint="https://localhost:1234",
                package_sha256=digest,
                out_path=out,
                ca_cert=fixture,
                client_cert=fixture,
                client_key=fixture,
            )
    assert e.value.code == "ERR_INTERCHANGE_FILE" and not out.exists()


@pytest.mark.parametrize("order", ["local-first", "peer-first"])
def test_registration_symmetry(tmp_path, order):
    p = tmp_path / "peer"
    store.init_recipient(p)
    first, second = (
        (store.register_local_trust, store.pin_peer)
        if order == "local-first"
        else (store.pin_peer, store.register_local_trust)
    )
    first(p, F / "catalog-trust.cbor", pin)
    before = (p / "peer_store.db").read_bytes()
    with pytest.raises(ct.InterchangeError) as err:
        second(p, F / "catalog-trust.cbor", pin)
    print(f"CHECK {order} code={err.value.code} db_same={before == (p / 'peer_store.db').read_bytes()}")
    assert (
        err.value.code == "ERR_INTERCHANGE_LOCAL_KEY_OVERLAP" and before == (p / "peer_store.db").read_bytes()
    )


def test_post_dispatch_publication_error_is_explicit(tmp_path, monkeypatch, capsys):
    op = tmp_path / "op"
    info = cli._operator_provision(op, "aa" * 16, "catalog-v1")

    def fail(*args):
        raise ct.InterchangeError("ERR_INTERCHANGE_FILE", "write failed")

    monkeypatch.setattr(cli, "atomic_write_new", fail)
    rc = cli.main(
        [
            "operator-run",
            "--directory",
            str(op),
            "--trust-sha256",
            info["trust_sha256"],
            "--nonce",
            "cd" * 16,
            "--input-hex",
            "1100000019000000",
            "--bundle-out",
            str(op / "out"),
        ]
    )
    output = capsys.readouterr()
    assert rc == 1 and not output.out and state(op) == (1, False)
    assert json.loads(output.err)["execution_committed"] is True


def test_ci_references_and_coverage():
    import re

    root = Path(__file__).resolve().parents[3]
    workflows = root / ".github/workflows"
    text = (workflows / "interchange-v47.yml").read_text()
    refs = re.findall(r"uses: (actions/[^@]+)@(\S+)", text)
    assert len(refs) == 3 and all(re.fullmatch("[0-9a-f]{40}", ref) for _, ref in refs)
    frozen = (workflows / "execution-history.yml").read_text()
    assert (
        dict(refs)["actions/setup-python"]
        == dict(re.findall(r"uses: (actions/[^@]+)@(\S+)", frozen))["actions/setup-python"]
    )
    assert "macos-14" not in text and "macos-26" in text
    assert "pilots/execution_history/tests pilots/runtime_execution/tests" in text
    assert "pilots/interchange/tests" in text
    assert "sh pilots/execution_history/demo.sh" in text and "sh pilots/interchange/demo_47e.sh" in text
    assert "pull_request:" in text and "workflow_dispatch:" in text
    for path in [
        "pilots/interchange/**",
        "docs/DEMO_TRANSCRIPT_47E.md",
        "docs/RELEASE_READINESS_47E.md",
        "docs/QUALIFICATION_47G.md",
    ]:
        assert path in text


@pytest.mark.parametrize("mode", ["local", "https-stub"])
def test_output_race_preserves_winner(tmp_path, monkeypatch, mode):
    fixture = F / "catalog-two.cbor"
    raw = fixture.read_bytes()
    digest = ct.parse_package(raw).package_sha256
    dest = tmp_path / "result"
    box = tmp_path / "box"
    box.mkdir(mode=0o700)
    tr.stage_package(outbox_dir=box, package_path=fixture)
    link = ct.os.link

    def concurrent_publish(src, path):
        dest.write_bytes(b"winner")
        link(src, path)

    monkeypatch.setattr(ct.os, "link", concurrent_publish)
    with pytest.raises(ct.InterchangeError, match="ERR_TRANSPORT_EXISTS"):
        if mode == "local":
            tr.fetch_file_package(source_dir=box, package_sha256=digest, out_path=dest)
        else:
            headers = {"X-AILEE-Interchange-Format": ct.FORMAT_VERSION, "X-AILEE-Package-SHA256": digest}
            monkeypatch.setattr(tr, "_https_get", lambda **kwargs: (raw, headers))
            tr.fetch_https_package(
                endpoint="https://localhost:1234",
                package_sha256=digest,
                out_path=dest,
                ca_cert=fixture,
                client_cert=fixture,
                client_key=fixture,
            )
    assert dest.read_bytes() == b"winner"
