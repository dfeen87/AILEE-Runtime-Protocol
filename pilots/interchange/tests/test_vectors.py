"""Verify every checked-in Phase 47A vector byte-for-byte and through ailee-verify."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pilots.execution_history import profile as h
from pilots.interchange import vectors
from pilots.interchange.contract import InterchangeError, parse_package
from pilots.interchange.importer import import_package
from pilots.interchange.store import init_recipient, pin_peer

from pilots.interchange.tests.support import VERIFY, assert_no_generic_verified


def test_vectors_reproduce_deterministically_and_avoid_fixture_keys():
    generated = vectors.generate()
    assert set(generated) == {p.name for p in vectors.DESTINATION.iterdir()}
    for name, raw in generated.items():
        assert raw == (vectors.DESTINATION / name).read_bytes(), name
    manifest = json.loads(generated["manifest.json"])
    assert manifest["synthetic_interchange_vector_only"] is True
    assert manifest["operational_authority"] is False
    # Ensure vector trust keys are strictly disjoint from v46 public qualification fixtures.
    fixture_keys = {h.ROOT, h.ISSUER, h.EXECUTOR}
    for trust_name in ("single-add-trust.cbor", "catalog-trust.cbor"):
        doc = h.canonical(generated[trust_name])
        assert {doc["root"], doc["issuer"], doc["executor"]}.isdisjoint(fixture_keys)


def test_every_vector_parse_verdict_matches_manifest():
    manifest = json.loads((vectors.DESTINATION / "manifest.json").read_text(encoding="utf-8"))
    for case in manifest["cases"]:
        raw = (vectors.DESTINATION / f"{case['case']}.cbor").read_bytes()
        if case["parse"] == "ok":
            parsed = parse_package(raw)
            assert parsed.package_sha256 == case["sha256"]
        else:
            with pytest.raises(InterchangeError) as exc_info:
                parse_package(raw)
            assert exc_info.value.code == case["parse"], (case["case"], exc_info.value.code, exc_info.value.detail)


def test_semantic_and_positive_vectors_through_real_verifier(tmp_path: Path):
    manifest = json.loads((vectors.DESTINATION / "manifest.json").read_text(encoding="utf-8"))
    cat_trust = vectors.DESTINATION / "catalog-trust.cbor"
    add_trust = vectors.DESTINATION / "single-add-trust.cbor"
    cat_pin = manifest["catalog_trust_sha256"]
    add_pin = manifest["single_add_trust_sha256"]
    wit_key = manifest["catalog_witness_key_hex"]
    hid = manifest["history_id"]

    # Positive single-add vector
    r_add = tmp_path / "rec-add"
    init_recipient(r_add)
    pin_peer(r_add, add_trust, add_pin, peer_label="vector-add")
    res_add = import_package(
        directory=r_add,
        package_path=vectors.DESTINATION / "single-add-one.cbor",
        peer_trust_sha256=add_pin,
        history_id=hid,
        verifier_bin=VERIFY,
    )
    assert_no_generic_verified(res_add)
    assert res_add["verdict"]["replay_verified"] is True
    assert res_add["verdict"]["replay_engine"] == "ailee-wasm-i32/1"
    assert res_add["verdict"]["local_execution_authorized"] is False

    # Positive catalog-one-prefix -> catalog-two extension -> rollback & fork rejection
    r_cat = tmp_path / "rec-cat"
    init_recipient(r_cat)
    pin_peer(r_cat, cat_trust, cat_pin, peer_label="vector-cat")
    first = import_package(
        directory=r_cat,
        package_path=vectors.DESTINATION / "catalog-one-prefix.cbor",
        peer_trust_sha256=cat_pin,
        history_id=hid,
        verifier_bin=VERIFY,
    )
    assert first["verdict"]["retained_relation"] == "unpinned"
    with pytest.raises(InterchangeError, match="ERR_HISTORY_FORK"):
        import_package(
            directory=r_cat,
            package_path=vectors.DESTINATION / "fork-at-event-1.cbor",
            peer_trust_sha256=cat_pin,
            history_id=hid,
            verifier_bin=VERIFY,
        )
    second = import_package(
        directory=r_cat,
        package_path=vectors.DESTINATION / "catalog-two.cbor",
        peer_trust_sha256=cat_pin,
        history_id=hid,
        verifier_bin=VERIFY,
    )
    assert second["verdict"]["retained_relation"] == "extension"
    assert [a["operation"] for a in second["verdict"]["assertions"]] == ["add", "mul"]
    with pytest.raises(InterchangeError, match="ERR_HISTORY_ROLLBACK"):
        import_package(
            directory=r_cat,
            package_path=vectors.DESTINATION / "catalog-one-prefix.cbor",
            peer_trust_sha256=cat_pin,
            history_id=hid,
            verifier_bin=VERIFY,
        )
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_HISTORY_MISMATCH"):
        import_package(
            directory=r_cat,
            package_path=vectors.DESTINATION / "wrong-trust-authority.cbor",
            peer_trust_sha256=cat_pin,
            history_id=hid,
            verifier_bin=VERIFY,
        )

    # Witnessed positive vector with pinned witness key
    r_wit = tmp_path / "rec-wit"
    init_recipient(r_wit)
    pin_peer(r_wit, cat_trust, cat_pin, witness_key=wit_key, require_witness=True)
    res_wit = import_package(
        directory=r_wit,
        package_path=vectors.DESTINATION / "catalog-two-witnessed.cbor",
        peer_trust_sha256=cat_pin,
        history_id=hid,
        verifier_bin=VERIFY,
    )
    assert res_wit["verdict"]["witness_verification"] == "pinned_signature_matched"

    # Witnessed and unwitnessed signed false outputs MUST fail Rust replay on fresh stores
    for name in ("signed-false-output", "signed-false-witnessed"):
        r_lie = tmp_path / f"rec-{name}"
        init_recipient(r_lie)
        pin_peer(r_lie, cat_trust, cat_pin, witness_key=wit_key if "witnessed" in name else None)
        with pytest.raises(InterchangeError, match="ERR_REPLAY_OUTPUT_MISMATCH"):
            import_package(
                directory=r_lie,
                package_path=vectors.DESTINATION / f"{name}.cbor",
                peer_trust_sha256=cat_pin,
                history_id=hid,
                verifier_bin=VERIFY,
            )
