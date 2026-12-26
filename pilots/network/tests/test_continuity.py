"""Local controls for 48A. All processes and snapshots share one trust domain."""

import argparse
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from ailee_interop import history

from pilots.execution_history import profile, witness
from pilots.execution_history.tests.test_checkpoint_bitcoin import synthetic_anchor
from pilots.interchange.tests.support import VERIFY

FIXTURES = Path(__file__).resolve().parents[2] / "interchange/fixtures/interchange-v1"
PINS = json.loads((FIXTURES / "manifest.json").read_bytes())
TRUST = FIXTURES / "catalog-trust.cbor"
PIN = PINS["catalog_trust_sha256"]
HID = PINS["history_id"]


def init_signer(directory):
    args = argparse.Namespace(command="init", directory=directory, trust=TRUST, trust_sha256=PIN)
    return witness.execute(args)["witness_key"]


def sign_package(directory, key, source, out):
    bundle = out.with_suffix(".bundle")
    bundle.write_bytes(history.parse_package((FIXTURES / source).read_bytes()).bundle_raw)
    sig = out.with_suffix(".sig")
    witness.execute(argparse.Namespace(
        command="sign", directory=directory, trust=TRUST, trust_sha256=PIN,
        witness_key=key, bundle=bundle, out=sig,
    ))
    history.export_package(
        trust_path=TRUST, trust_sha256=PIN, bundle_path=bundle, witness_path=sig,
        witness_key_hex=key, out_path=out,
    )


def accept(store, package):
    return history.import_package(
        directory=store, package_path=package, peer_trust_sha256=PIN, history_id=HID, verifier_bin=VERIFY,
    )


def test_same_history_signed_by_substituted_witness(tmp_path):
    store, signer, other = tmp_path / "store", tmp_path / "signer", tmp_path / "other"
    key, substitute = init_signer(signer), init_signer(other)
    history.init_recipient(store)
    history.pin_peer(store, TRUST, PIN, witness_key=key, require_witness=True)
    before = history.inspect_peer(store, PIN, HID)
    sign_package(other, substitute, "catalog-one-prefix.cbor", tmp_path / "wrong")
    with pytest.raises(history.InterchangeError, match="ERR_SIGNATURE_INVALID"):
        accept(store, tmp_path / "wrong")
    assert history.inspect_peer(store, PIN, HID) == before
    sign_package(signer, key, "catalog-one-prefix.cbor", tmp_path / "right")
    assert accept(store, tmp_path / "right")["row_version"] == 1


def test_changed_attachment_is_not_a_duplicate_even_with_required_witness(tmp_path):
    store, signer, first = tmp_path / "store", tmp_path / "signer", tmp_path / "first"
    key = init_signer(signer)
    history.init_recipient(store)
    history.pin_peer(store, TRUST, PIN, witness_key=key, require_witness=True)
    sign_package(signer, key, "catalog-one-prefix.cbor", first)
    original = accept(store, first)
    before = history.inspect_peer(store, PIN, HID)
    anchor, _ = synthetic_anchor(before["retained_checkpoint_digest"])
    extra = tmp_path / "anchor.json"
    extra.write_text(json.dumps(anchor), encoding="utf-8")
    changed = tmp_path / "changed"
    history.export_package(
        trust_path=TRUST, trust_sha256=PIN, bundle_path=first.with_suffix(".bundle"),
        witness_path=first.with_suffix(".sig"), witness_key_hex=key, bitcoin_anchor_path=extra, out_path=changed,
    )
    with pytest.raises(history.InterchangeError, match="ERR_INTERCHANGE_CONFLICT"):
        accept(store, changed)
    retry = accept(store, first)
    assert retry["delivery"] == "duplicate" and not retry["state_updated"]
    assert retry["decision_sha256"] == original["decision_sha256"] and retry["verdict"] == original["verdict"]
    assert history.inspect_peer(store, PIN, HID) == before


def test_whole_store_rollback_needs_an_external_checkpoint(tmp_path):
    store, signer = tmp_path / "store", tmp_path / "signer"
    key = init_signer(signer)
    history.init_recipient(store)
    history.pin_peer(store, TRUST, PIN, witness_key=key, require_witness=True)
    first, second = tmp_path / "first", tmp_path / "second"
    sign_package(signer, key, "catalog-one-prefix.cbor", first)
    assert accept(store, first)["row_version"] == 1
    # Quiescent snapshot includes both the database and its sealing key.
    restored = shutil.copytree(store, tmp_path / "restored")
    sign_package(signer, key, "catalog-two.cbor", second)
    assert accept(store, second)["row_version"] == 2
    latest = history.inspect_peer(store, PIN, HID)
    checkpoint = tmp_path / "retained.cbor"
    checkpoint.write_bytes(history.parse_package(second.read_bytes()).checkpoint_raw)
    with pytest.raises(profile.PilotError, match="WITNESS_ROLLBACK"):
        sign_package(signer, key, "catalog-one-prefix.cbor", tmp_path / "stale")
    with pytest.raises(history.InterchangeError, match="ERR_HISTORY_ROLLBACK"):
        accept(store, first)

    # Local seals still validate. This is the negative control, never a recovery rule.
    old = history.inspect_peer(restored, PIN, HID)
    assert (old["retained_count"], latest["retained_count"]) == (1, 2)
    assert accept(restored, first)["delivery"] == "duplicate"
    result = subprocess.run(
        [VERIFY, "verify-history-interchange", "--package", first, "--history-id", HID,
         "--trust", TRUST, "--trust-sha256", PIN, "--witness-key", key,
         "--previous", checkpoint, "--previous-digest", latest["retained_checkpoint_digest"]],
        env={"PATH": ""}, capture_output=True, timeout=15,
    )
    assert result.returncode != 0 and not result.stdout and result.stderr.startswith(b"ERR_HISTORY_ROLLBACK")
    assert history.inspect_peer(restored, PIN, HID) == old
    assert history.inspect_peer(store, PIN, HID) == latest
